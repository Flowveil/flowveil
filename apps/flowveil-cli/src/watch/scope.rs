// Licensed under the Apache License, Version 2.0.

use super::*;
use flowveil_detection::assets::asset_hint;
use std::path::Path;

#[derive(Serialize, Clone)]
struct Evidence {
    at: i64,
    agent: String,
    root: u32,
    program: String,
    pid: u32,
    path: String,
    hint: Option<&'static str>,
    peer: Option<(i64, String)>,
}

#[derive(Default, Serialize)]
struct Group {
    count: u64,
    rows: VecDeque<Evidence>,
}
impl Group {
    fn record(&mut self, row: Evidence) {
        self.count += 1;
        self.rows.push_front(row);
        self.rows.truncate(24);
    }
}

#[derive(Default, Serialize)]
pub(super) struct Task {
    workspace: PathBuf,
    pub started: i64,
    pub ended: Option<i64>,
    pub gaps: bool,
    comparisons: u64,
    agents: BTreeMap<String, u64>,
    inside: Group,
    routine: Group,
    outside: Group,
    sensitive: Group,
    linked: Group,
    #[serde(skip)]
    pending: VecDeque<Evidence>,
}

// Only conventional cache locations get this hint. In particular, another
// checkout in a temporary directory is still outside the chosen workspace.
pub(super) fn cache(path: &str) -> bool {
    if path.starts_with("/Library/Caches/") {
        return true;
    }
    path.strip_prefix("/Users/")
        .and_then(|p| p.split_once('/'))
        .is_some_and(|(_, rest)| {
            [
                "Library/Caches/",
                ".cargo/registry/cache/",
                ".cargo/registry/src/",
                ".npm/_cacache/",
                ".gradle/caches/",
                ".m2/repository/",
                ".cache/pip/",
            ]
            .iter()
            .any(|prefix| rest.starts_with(prefix))
        })
}

impl Task {
    pub fn boundary(&self, path: &str) -> &'static str {
        if Path::new(path).starts_with(&self.workspace) {
            "inside"
        } else if cache(path) {
            "cache"
        } else {
            "outside"
        }
    }
    pub fn identify(&mut self, p: &Process) {
        let name = application::label(&p.executable).unwrap_or_else(|| p.name());
        self.agents.entry(name.into()).or_default();
    }

    pub fn interrupt(&mut self) {
        if self.ended.is_none() {
            self.gaps = true;
            self.pending.clear();
        }
    }

    pub fn status(&self) -> serde_json::Value {
        serde_json::json!({
            "started": self.started,
            "running": self.ended.is_none(),
            "outside": self.outside.count,
            "sensitive": self.sensitive.count,
        })
    }

    pub fn finish(&mut self, dir: &Path, at: i64) -> Result<String> {
        let name = format!("task-{}.html", self.started);
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        let max = html_report::DEFAULT_MAX_REPORT_BYTES;
        let size = html_report::header(
            file.as_file_mut(),
            include_str!("../report/scope.html"),
            include_str!("../report/watch.css"),
            concat!(
                include_str!("../report/scope.js"),
                "\n",
                include_str!("../report/scope-page.js")
            ),
            max,
        )?;
        self.ended = Some(at);
        let saved = html_report::finish(file.as_file_mut(), &self, size, max).and_then(|_| {
            file.persist_noclobber(dir.join(&name))
                .map_err(|err| err.error)?;
            Ok(())
        });
        if let Err(err) = saved {
            self.ended = None;
            return Err(err);
        }
        self.pending.clear();
        Ok(name)
    }

    pub fn new(workspace: PathBuf, started: i64) -> Self {
        Self {
            workspace,
            started,
            ..Self::default()
        }
    }
    pub fn observe(
        &mut self,
        next: &Snapshot,
        previous: Option<&Snapshot>,
        at: i64,
        owners: &BTreeMap<u32, u32>,
        sensitive: &[PathBuf],
    ) {
        if self.ended.is_some() {
            return;
        }
        for (pid, root) in owners {
            if pid == root {
                self.identify(&next.current[root]);
            }
        }
        let Some(old) = previous else {
            self.interrupt();
            return;
        };
        self.comparisons += 1;
        let same = |pid: &u32| next.current.get(pid) == old.current.get(pid);
        // Only a later new peer qualifies, never one from the file's own sample.
        if !self.pending.is_empty() {
            let mut peers = BTreeMap::new();
            for (pid, peer) in next.peers.difference(&old.peers) {
                if alerts::external(peer) {
                    peers.entry(*pid).or_insert(peer);
                }
            }
            self.pending.retain(|row| {
                if !same(&row.pid) || !(1..=30_000).contains(&at.saturating_sub(row.at)) {
                    return false;
                }
                if let Some(peer) = peers.get(&row.pid) {
                    self.linked.record(Evidence {
                        peer: Some((at, peer.to_string())),
                        ..row.clone()
                    });
                    return false;
                }
                true
            });
        }
        for file @ (pid, path) in &next.files {
            if same(pid) && old.files.contains(file) {
                continue;
            }
            let root = owners[pid];
            let p = &next.current[&root];
            let name = application::label(&p.executable).unwrap_or_else(|| p.name());
            *self.agents.entry(name.into()).or_default() += 1;
            let hint = asset_hint(Path::new(path), sensitive);
            let row = Evidence {
                at,
                agent: name.into(),
                root,
                program: next.current[pid].name().into(),
                pid: *pid,
                path: path.clone(),
                hint,
                peer: None,
            };
            if hint.is_some() {
                self.pending.push_front(row.clone());
                self.pending.truncate(64);
                self.sensitive.record(row);
            } else {
                match self.boundary(path) {
                    "inside" => self.inside.record(row),
                    "cache" => self.routine.record(row),
                    _ => self.outside.record(row),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(files: &[&str], peers: &[&str]) -> Snapshot {
        let mut s = Snapshot::default();
        for (pid, parent, name) in [(1, 0, "agent"), (2, 1, "tool")] {
            s.current.insert(
                pid,
                Process {
                    parent,
                    started: "a".into(),
                    executable: format!("/bin/{name}"),
                },
            );
        }
        s.files = files.iter().map(|p| (2, p.to_string())).collect();
        s.peers = peers.iter().map(|p| (2, p.to_string())).collect();
        s
    }

    fn step(t: &mut Task, now: i64, current: &Snapshot, previous: Option<&Snapshot>) {
        t.observe(
            current,
            previous,
            now,
            &BTreeMap::from([(1, 1), (2, 1)]),
            &[PathBuf::from("/work/custom")],
        );
    }

    #[test]
    fn boundary_is_independent_of_history_and_sensitive_takes_priority() {
        let mut task = Task::new("/work".into(), 100);
        let old = sample(&["/other/already-open"], &[]);
        let next = sample(
            &[
                "/other/already-open",
                "/work/a",
                "/work-old/b",
                "/Users/me/Library/Caches/pkg",
                "/Users/me/.cargo/registry/cache/a",
                "/work/.env",
                "/work/custom/x",
                "/tmp/.ssh/id_rsa",
            ],
            &[],
        );
        step(&mut task, 200, &next, Some(&old));
        step(&mut task, 300, &next, Some(&next));
        assert_eq!(
            (
                task.inside.count,
                task.routine.count,
                task.outside.count,
                task.sensitive.count
            ),
            (1, 2, 1, 3)
        );
        assert_eq!(task.outside.rows[0].path, "/work-old/b");
        assert_eq!(task.outside.rows[0].agent, "agent");
        assert_eq!(task.outside.rows[0].program, "tool");
        assert_eq!(task.agents["agent"], 7);
    }

    #[test]
    fn only_later_external_connections_on_the_same_process_can_link() {
        let mut task = Task::new("/work".into(), 100);
        let old = sample(&[], &[]);
        let file = sample(&["/work/.env"], &["192.0.2.1:443"]);
        let next = sample(&[], &["192.0.2.1:443", "127.0.0.1:90"]);
        let peer = sample(&[], &["192.0.2.2:443"]);
        step(&mut task, 200, &file, Some(&old));
        step(&mut task, 400, &next, Some(&file));
        assert_eq!(task.linked.count, 0);
        step(&mut task, 600, &peer, Some(&next));
        assert_eq!(task.linked.count, 1);
        assert_eq!(task.linked.rows[0].path, "/work/.env");
        for case in ["gap", "replacement", "late", "other"] {
            let mut t = Task::new("/work".into(), 100);
            step(&mut t, 200, &file, Some(&old));
            let mut later = sample(&[], &["192.0.2.3:443"]);
            if case == "replacement" {
                later.current.get_mut(&2).unwrap().started = "b".into();
            }
            if case == "other" {
                later.peers = BTreeSet::from([(1, "192.0.2.3:443".into())]);
            }
            step(
                &mut t,
                if case == "late" { 30201 } else { 400 },
                &later,
                (case != "gap").then_some(&file),
            );
            assert_eq!(t.linked.count, 0, "{case}");
        }
    }

    #[test]
    fn gaps_do_not_turn_existing_files_into_new_accesses_and_evidence_is_bounded() {
        let mut t = Task::new("/work".into(), 100);
        let mut s = sample(&["/private/already-open"], &[]);
        step(&mut t, 200, &s, None);
        assert!(t.gaps);
        let prior = sample(&["/private/already-open"], &[]);
        for i in 0..500 {
            s.files.insert((2, format!("/else/{i}")));
        }
        step(&mut t, 300, &s, Some(&prior));
        assert_eq!(t.outside.count, 500);
        assert!(t.outside.rows.len() <= 32);
        t.ended = Some(400);
        step(&mut t, 500, &s, Some(&prior));
        assert_eq!(t.outside.count, 500);
    }
}
