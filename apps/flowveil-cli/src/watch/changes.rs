// Licensed under the Apache License, Version 2.0.

//! Compare complete metadata snapshots. An open path is evidence of proximity
//! only. In particular, an editor and an agent can share a workspace.
use super::*;
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags};
use std::os::fd::OwnedFd;
use std::path::Path;

const LIMIT: usize = 100;
const MAX_ENTRIES: usize = 10_000;
const MAX_PATH_BYTES: usize = 4 * 1024 * 1024;
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

#[derive(Clone, Copy, PartialEq, Serialize)]
struct Stamp {
    bytes: i64,
    modified: i64,
    #[serde(skip)]
    nanos: i64,
    #[serde(skip)]
    identity: (i32, u64),
}
type Files = BTreeMap<String, Stamp>;

#[derive(Serialize)]
struct Change {
    at: i64,
    path: String,
    before: Option<Stamp>,
    after: Option<Stamp>,
    replaced: bool,
    sensitive: bool,
    // Names and PIDs of monitored processes observed with this path open.
    open: Vec<activity::Lineage>,
}

#[derive(Serialize)]
pub(super) struct Audit {
    #[serde(skip)]
    scope: Scope,
    #[serde(skip)]
    last: Option<Files>,
    status: &'static str,
    at: Option<i64>,
    files: usize,
    counts: [u64; 3],
    sensitive: u64,
    gaps: bool,
    events: VecDeque<Change>,
}

struct Scope {
    roots: Vec<PathBuf>,
    ignore: BTreeSet<PathBuf>,
}

impl Audit {
    pub fn new(roots: &[PathBuf], output: &Path, stores: &[Option<&Path>]) -> Result<Self> {
        let mut ignore = BTreeSet::new();
        for path in stores.iter().flatten().copied().chain([output]) {
            let abs = std::env::current_dir()?.join(path);
            let resolved = abs
                .parent()
                .ok_or("invalid monitor path")?
                .canonicalize()?
                .join(abs.file_name().ok_or("invalid monitor file")?);
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut sidecar = resolved.as_os_str().to_owned();
                sidecar.push(suffix);
                ignore.insert(PathBuf::from(sidecar));
            }
            ignore.insert(resolved);
        }
        let mut dirs = Vec::new();
        for path in roots {
            let root = path.canonicalize()?;
            if root.parent().is_none() || root.to_str().is_none() {
                return Err("choose a UTF-8 workspace below the filesystem root".into());
            }
            dirs.push(root);
        }
        dirs.sort();
        let mut roots = Vec::new();
        for dir in dirs {
            if !roots.iter().any(|r: &PathBuf| dir.starts_with(r)) {
                roots.push(dir)
            }
        }
        Ok(Self {
            scope: Scope { roots, ignore },
            last: None,
            status: "waiting",
            at: None,
            files: 0,
            counts: [0; 3],
            sensitive: 0,
            gaps: false,
            events: VecDeque::new(),
        })
    }

    pub fn total(&self) -> u64 {
        self.counts.iter().sum()
    }

    pub fn delta(&self, before: u64) -> Option<u64> {
        (self.status == "active").then(|| self.total() - before)
    }

    pub fn observe(
        &mut self,
        at: i64,
        next: &Snapshot,
        previous: Option<&Snapshot>,
        targets: &BTreeSet<String>,
        rules: &FileAllowlist,
        tracker: &review::Tracker,
    ) {
        if previous.is_none() || next.partial || next.current.is_empty() {
            self.gaps |= self.last.take().is_some();
            self.status = if next.partial { "partial" } else { "waiting" };
            if next.partial || next.current.is_empty() {
                return;
            }
        }
        let files = match self.scope.scan(rules) {
            Ok(f) => f,
            Err(status) => {
                self.last = None;
                self.gaps = true;
                self.status = status;
                return;
            }
        };
        self.files = files.len();
        self.at = Some(at);
        self.status = "baseline";
        if let (Some(old), Some(prior)) = (&self.last, previous) {
            self.status = "active";
            let mut open: BTreeMap<&str, BTreeSet<activity::Lineage>> = BTreeMap::new();
            for snap in [prior, next] {
                for (pid, path) in &snap.files {
                    if old.get(path) != files.get(path) {
                        let mut chain = activity::lineage(&snap.current, targets, *pid);
                        if let Some((name, root)) = chain.first_mut() {
                            if let Some(label) = snap
                                .current
                                .get(root)
                                .and_then(|p| application::label(&p.executable))
                            {
                                *name = label.into();
                            }
                        }
                        open.entry(path).or_default().insert(chain);
                    }
                }
            }
            for path in old
                .keys()
                .chain(files.keys().filter(|p| !old.contains_key(*p)))
            {
                let (before, after) = (old.get(path).copied(), files.get(path).copied());
                if before == after {
                    continue;
                }
                self.counts[if before.is_none() {
                    0
                } else if after.is_none() {
                    2
                } else {
                    1
                }] += 1;
                let sensitive = tracker.protected(path);
                self.sensitive += u64::from(sensitive);
                let replaced = before
                    .zip(after)
                    .is_some_and(|(a, b)| a.identity != b.identity);
                self.events.push_front(Change {
                    at,
                    path: path.clone(),
                    before,
                    after,
                    replaced,
                    sensitive,
                    open: open
                        .remove(path.as_str())
                        .unwrap_or_default()
                        .into_iter()
                        .take(4)
                        .collect(),
                });
                self.events.truncate(LIMIT);
            }
        }
        self.last = Some(files);
    }
}

impl Scope {
    fn scan(&self, rules: &FileAllowlist) -> std::result::Result<Files, &'static str> {
        let mut scan = Scan {
            scope: self,
            rules,
            files: Files::new(),
            entries: 0,
            bytes: 0,
            started: Instant::now(),
        };
        for root in &self.roots {
            // Reopen each component relative to its parent, including the root
            // itself. Never descend through a link swapped in between ticks.
            let mut dir = fs::open("/", DIRECTORY, Mode::empty()).map_err(|_| "unavailable")?;
            for part in root.iter().skip(1) {
                dir =
                    fs::openat(&dir, part, DIRECTORY, Mode::empty()).map_err(|_| "unavailable")?;
            }
            scan.walk(root, &dir, 0)?;
        }
        Ok(scan.files)
    }
}

struct Scan<'a> {
    scope: &'a Scope,
    rules: &'a FileAllowlist,
    files: Files,
    entries: usize,
    bytes: usize,
    started: Instant,
}
impl Scan<'_> {
    fn walk(
        &mut self,
        root: &Path,
        dir: &OwnedFd,
        depth: usize,
    ) -> std::result::Result<(), &'static str> {
        if depth > 48 {
            return Err("limit");
        }
        for item in Dir::read_from(dir).map_err(|_| "unavailable")? {
            let item = item.map_err(|_| "unavailable")?;
            let name = item.file_name().to_str().map_err(|_| "unavailable")?;
            if matches!(name, "." | "..") {
                continue;
            }
            self.entries += 1;
            if self.entries > MAX_ENTRIES || self.started.elapsed() > Duration::from_millis(400) {
                return Err("limit");
            }
            let path = root.join(name);
            let text = path.to_str().ok_or("unavailable")?;
            if self.scope.ignore.contains(&path) || self.rules.excludes_unattributed(text) {
                continue;
            }
            let stat =
                fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| "unavailable")?;
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::Directory => {
                    if matches!(
                        name,
                        ".git"
                            | ".hg"
                            | ".svn"
                            | "node_modules"
                            | "target"
                            | "dist"
                            | "captures"
                            | ".cache"
                            | ".venv"
                            | "__pycache__"
                            | ".next"
                    ) {
                        continue;
                    }
                    let sub = fs::openat(dir, name, DIRECTORY, Mode::empty())
                        .map_err(|_| "unavailable")?;
                    self.walk(&path, &sub, depth + 1)?;
                }
                FileType::RegularFile => {
                    self.bytes += text.len();
                    if self.bytes > MAX_PATH_BYTES || text.len() > 4096 {
                        return Err("limit");
                    }
                    self.files.insert(
                        text.into(),
                        Stamp {
                            bytes: stat.st_size,
                            modified: stat
                                .st_mtime
                                .saturating_mul(1000)
                                .saturating_add(stat.st_mtime_nsec / 1_000_000),
                            nanos: stat.st_mtime_nsec,
                            identity: (stat.st_dev, stat.st_ino),
                        },
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    #[test]
    fn observes_only_scoped_metadata_and_handles_recovery() {
        let temp = tempfile::tempdir().unwrap();
        let tmp = temp.path().canonicalize().unwrap();
        let dir = tmp.join("repo");
        fs::create_dir_all(dir.join("target")).unwrap();
        let store = dir.join("daily.json");
        let output = dir.join("report");
        let allowlist = tmp.join("rules.json");
        let excluded = dir.join("ignore");
        fs::write(
            &allowlist,
            serde_json::json!({"agents":[{"executable":"tool","paths":[excluded]}]}).to_string(),
        )
        .unwrap();
        let rules = FileAllowlist::load(Some(&allowlist)).unwrap();
        let mut audit = Audit::new(std::slice::from_ref(&dir), &output, &[Some(&store)]).unwrap();
        let tracker = review::Tracker::new(vec![dir.clone()], None, vec![]).unwrap();
        let mut s = Snapshot::default();
        s.current.insert(
            1,
            Process {
                parent: 0,
                started: "now".into(),
                executable: "/bin/tool".into(),
            },
        );
        let targets = BTreeSet::from(["/bin/tool".into()]);
        let file = dir.join(".env");
        let path = file.to_str().unwrap().to_string();
        let step = |a: &mut Audit, t, next: &Snapshot, old: Option<&Snapshot>| {
            a.observe(t, next, old, &targets, &rules, &tracker)
        };
        step(&mut audit, 1, &s, None);
        fs::create_dir(&output).unwrap();
        symlink(&tmp, dir.join("link")).unwrap();
        for p in [
            excluded,
            store,
            output.join("index.html"),
            dir.join("target/cache"),
            tmp.join("elsewhere"),
        ] {
            fs::write(p, "excluded").unwrap()
        }
        fs::write(&file, "private fixture").unwrap();
        step(&mut audit, 2, &s, Some(&s));
        assert_eq!(audit.files, 1);
        assert!(audit.events[0].open.is_empty());
        let mut with_open = Snapshot {
            current: s.current.clone(),
            ..Default::default()
        };
        with_open.files.insert((1, path.clone()));
        fs::write(&file, "new").unwrap();
        step(&mut audit, 3, &with_open, Some(&s));
        assert_eq!(audit.events[0].after.unwrap().bytes, 3);
        assert_eq!(audit.events[0].open[0][0].1, 1);
        fs::remove_file(&file).unwrap();
        step(&mut audit, 4, &s, Some(&with_open));
        assert_eq!(audit.events[0].open.len(), 1);
        assert_eq!(audit.counts, [1, 1, 1]);
        assert_eq!(audit.sensitive, 3);
        assert!(!serde_json::to_string(&audit)
            .unwrap()
            .contains("private fixture"));
        fs::write(&file, "paused").unwrap();
        step(&mut audit, 5, &s, None);
        fs::rename(&dir, tmp.join("old")).unwrap();
        symlink(&tmp, &dir).unwrap();
        step(&mut audit, 6, &s, Some(&s));
        assert_eq!(audit.status, "unavailable");
        fs::remove_file(&dir).unwrap();
        fs::create_dir(&dir).unwrap();
        step(&mut audit, 7, &s, Some(&s));
        assert!(audit.gaps);
        assert_eq!(audit.counts, [1, 1, 1]);
        for i in 0..110 {
            fs::write(dir.join(i.to_string()), []).unwrap()
        }
        step(&mut audit, 8, &s, Some(&s));
        assert_eq!(audit.events.len(), LIMIT);
        assert_eq!(audit.counts, [111, 1, 1]);
    }
}
