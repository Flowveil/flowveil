// Licensed under the Apache License, Version 2.0.

//! Best-effort macOS snapshots. File descriptors never become read events.
mod activity;
mod alerts;
mod application;
mod changes;
mod daily;
mod feedback;
mod health;
mod inbox;
pub mod monitor;
mod network;
mod notify;
mod prompts;
mod replay;
mod resources;
mod review;
mod scope;
mod targets;
mod trust;

const MAX_INTERVAL_MS: i64 = 7000;

use crate::{display, html_report, Result};
use flowveil_collectors::allowlist::FileAllowlist;
use flowveil_events::limits::InputLimits;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(PartialEq, Clone)]
struct Process {
    parent: u32,
    started: String,
    executable: String,
}

impl Process {
    fn name(&self) -> &str {
        self.executable.rsplit('/').next().unwrap_or_default()
    }
}

type Processes = BTreeMap<u32, Process>;
type Entries = BTreeSet<(u32, String)>;

fn output(cmd: &mut Command, limit: usize) -> Result<(Vec<u8>, bool)> {
    let mut child = cmd
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut bytes = Vec::new();
    let read = child
        .stdout
        .take()
        .unwrap()
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes);
    if read.is_err() || bytes.len() > limit {
        let _ = child.kill();
    }
    let status = child.wait()?;
    read?;
    if bytes.len() > limit {
        return Err("snapshot exceeds --max-bytes".into());
    }
    // macOS lsof returns 1 with usable records if a selected child has just exited.
    let partial =
        cmd.get_program() == "/usr/sbin/lsof" && status.code() == Some(1) && !bytes.is_empty();
    if !status.success() && !partial {
        return Err("could not obtain a complete process or descriptor snapshot".into());
    }
    Ok((bytes, partial))
}

fn processes(limit: usize) -> Result<Processes> {
    let (bytes, _) = output(
        Command::new("/bin/ps").args(["-x", "-ww", "-o", "pid=,ppid=,state=,lstart=,comm="]),
        limit,
    )?;
    process_table(&bytes)
}

fn process_table(bytes: &[u8]) -> Result<Processes> {
    let mut table = Processes::new();
    for line in String::from_utf8_lossy(bytes).lines() {
        let mut fields = line.split_whitespace();
        let (Some(pid), Some(parent)) = (fields.next(), fields.next()) else {
            continue;
        };
        // Unreaped children have exited and no longer own descriptors.
        // Including them in the lsof selection can invalidate every sample.
        if fields.next().is_none_or(|state| state.starts_with('Z')) {
            continue;
        }
        let started = fields.by_ref().take(5).collect::<Vec<_>>().join(" ");
        // Keep spaces inside the executable path intact for exact matching.
        let mut executable = line.trim_start();
        for _ in 0..8 {
            executable = executable
                .split_once(char::is_whitespace)
                .map_or("", |(_, tail)| tail.trim_start());
        }
        let executable = executable.to_owned();
        if !executable.is_empty() {
            table.insert(
                pid.parse()?,
                Process {
                    parent: parent.parse()?,
                    started,
                    executable,
                },
            );
        }
    }
    Ok(table)
}

fn tree(all: &Processes, mut ids: BTreeSet<u32>) -> BTreeSet<u32> {
    loop {
        let n = ids.len();
        for (&pid, process) in all {
            if process.parent != 0 && ids.contains(&process.parent) && pid != std::process::id() {
                ids.insert(pid);
            }
        }
        if ids.len() == n {
            return ids;
        }
    }
}

fn descriptors(bytes: &[u8], tree: &Processes, rules: &FileAllowlist) -> (Entries, Entries) {
    let (mut files, mut peers) = (Entries::new(), Entries::new());
    let mut proc = None;
    // lsof -F0 terminates fields with NUL and records with NUL + newline.
    for record in String::from_utf8_lossy(bytes).split("\0\n") {
        let mut fields = record.split('\0');
        let Some(head) = fields.next() else { continue };
        if let Some(id) = head.strip_prefix('p') {
            proc = id
                .parse::<u32>()
                .ok()
                .and_then(|pid| tree.get(&pid).map(|p| (pid, p)));
            continue;
        }
        let Some((pid, process)) = proc else { continue };
        if head
            .strip_prefix('f')
            .and_then(|s| s.parse::<u32>().ok())
            .is_none()
        {
            continue;
        }
        let (mut kind, mut path, mut established) = ("", "", false);
        for field in fields {
            if let Some(value) = field.strip_prefix('t') {
                kind = value;
            }
            if let Some(value) = field.strip_prefix('n') {
                path = value;
            }
            if field == "TST=ESTABLISHED" {
                established = true;
            }
        }
        match kind {
            "REG" if path.starts_with('/') && !rules.excludes(&process.executable, path) => {
                files.insert((pid, path.to_string()));
            }
            "IPv4" | "IPv6" if established => {
                if let Some((_, peer)) = path.rsplit_once("->") {
                    peers.insert((pid, peer.to_string()));
                }
            }
            _ => {}
        }
    }
    (files, peers)
}

#[derive(Serialize)]
struct Sample {
    at: i64,
    files: usize,
    connections: usize,
    processes: usize,
    // Process instances, per-process TCP peers, per-process file paths.
    // None marks a baseline or a gap in coverage.
    appeared: Option<[usize; 3]>,
    disappeared: Option<[usize; 3]>,
}
#[derive(Serialize)]
struct Frame<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    review: Option<&'a review::Review>,
    #[serde(skip_serializing_if = "Option::is_none")]
    changes: Option<&'a changes::Audit>,
    daily: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    health: Option<&'a health::Health>,
    #[serde(skip_serializing_if = "Option::is_none")]
    targets: Option<&'a [targets::Status]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    controls: Option<&'a trust::Controls>,
    series: &'a [Sample],
    name: &'a str,
    at: i64,
    remaining: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<&'a str>,
    visits: u64,
    rules: usize,
    processes: BTreeMap<u32, (&'a str, u32)>,
    files: &'a Entries,
    peers: &'a Entries,
    recent: &'a VecDeque<(i64, String, String)>,
    partial: bool,
}

#[derive(Default)]
struct Snapshot {
    // Only used for launch-chain fingerprints. Keep file exclusions and
    // existing process grouping on their original observed identifiers.
    resolved: BTreeMap<u32, String>,
    current: Processes,
    files: Entries,
    peers: Entries,
    partial: bool,
}

impl Snapshot {
    fn additions(&self, old: &Self) -> [usize; 3] {
        let same = |id: &u32| self.current.get(id) == old.current.get(id);
        let added = |items: &Entries, previous: &Entries| {
            items
                .iter()
                .filter(|item| !same(&item.0) || !previous.contains(item))
                .count()
        };
        [
            self.current.keys().filter(|id| !same(id)).count(),
            added(&self.peers, &old.peers),
            added(&self.files, &old.files),
        ]
    }

    fn sample(&self, at: i64, previous: Option<(&Self, i64)>) -> Sample {
        // A long sleep or a clock adjustment breaks the comparison window.
        let baseline = previous.and_then(|(old, t)| {
            (!old.partial && !self.partial && (1..=MAX_INTERVAL_MS).contains(&at.saturating_sub(t)))
                .then_some(old)
        });
        Sample {
            at,
            files: self.files.len(),
            connections: self.peers.len(),
            processes: self.current.len(),
            appeared: baseline.map(|old| self.additions(old)),
            disappeared: baseline.map(|old| old.additions(self)),
        }
    }
}

fn executable_path(pid: u32) -> Option<String> {
    let mut bytes = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: proc_pidpath receives a writable buffer of the advertised size.
    let length = unsafe {
        libc::proc_pidpath(
            i32::try_from(pid).ok()?,
            bytes.as_mut_ptr().cast(),
            bytes.len() as u32,
        )
    };
    if length <= 0 {
        return None;
    }
    let path = std::ffi::CStr::from_bytes_until_nul(&bytes)
        .ok()?
        .to_str()
        .ok()?;
    path.starts_with('/').then(|| path.into())
}

fn snapshot(
    mut current: Processes,
    roots: &BTreeSet<u32>,
    rules: &FileAllowlist,
    limits: InputLimits,
) -> Result<Snapshot> {
    // Never pass an empty PID selection to lsof.
    if roots.is_empty() {
        return Ok(Snapshot::default());
    }
    let ids = tree(&current, roots.clone());
    if ids.len() > limits.max_events {
        return Err("too many processes in snapshot".into());
    }
    current.retain(|id, _| ids.contains(id));
    let mut resolved: BTreeMap<_, _> = current
        .iter()
        .filter(|(_, p)| !p.executable.starts_with('/'))
        .filter_map(|(&pid, _)| executable_path(pid).map(|path| (pid, path)))
        .collect();
    let names = ids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
    let (bytes, missing) = output(
        Command::new("/usr/sbin/lsof").args(["-nP", "-a", "-p", &names, "-F0pftnT"]),
        limits.max_bytes,
    )?;
    let after = processes(limits.max_bytes)?;
    current.retain(|id, p| after.get(id) == Some(p));
    if roots.iter().any(|pid| !current.contains_key(pid)) {
        return Err("selected process changed during sampling".into());
    }
    if missing && current.len() == ids.len() {
        return Err("some process descriptors were unavailable".into());
    }
    let partial = current.len() != ids.len();
    let (files, peers) = descriptors(&bytes, &current, rules);
    if current.len() + files.len() + peers.len() > limits.max_events {
        return Err("snapshot exceeds --max-events".into());
    }

    resolved.retain(|pid, path| {
        current.contains_key(pid) && executable_path(*pid).as_ref() == Some(path)
    });
    Ok(Snapshot {
        resolved,
        current,
        files,
        peers,
        partial,
    })
}

// macOS can clone the fixed prefix on APFS instead of streaming the
// chart runtime to disk at every tick. Each published HTML stays portable.
struct Dashboard {
    scratch: tempfile::TempDir,
    size: usize,
}
impl Dashboard {
    fn new(dir: &std::path::Path, port: Option<u16>) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let scratch = tempfile::Builder::new()
            .prefix(".flowveil-")
            .tempdir_in(dir)?;
        let file = std::fs::File::options()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(scratch.path().join("header"))?;
        let mut page = include_str!("report/watch.html").to_owned();
        if let Some(port) = port {
            page = page.replace(
                "base-uri 'none'",
                &format!("base-uri 'none';connect-src http://127.0.0.1:{port}"),
            );
        }
        let size = html_report::header(
            file,
            &page,
            include_str!("report/watch.css"),
            concat!(
                include_str!("report/navigation.js"),
                "\n",
                include_str!("report/feedback.js"),
                "\n",
                include_str!("report/alerts.js"),
                "\n",
                include_str!("report/resources.js"),
                "\n",
                include_str!("report/relevance.js"),
                "\n",
                include_str!("report/sessions.js"),
                "\n",
                include_str!("report/scope.js"),
                "\n",
                include_str!("report/tasks.js"),
                "\n",
                include_str!("report/repetition.js"),
                "\n",
                include_str!("report/audit.js"),
                "\n",
                include_str!("report/replay.js"),
                "\n",
                include_str!("report/watch.js")
            ),
            html_report::DEFAULT_MAX_REPORT_BYTES,
        )?;
        Ok(Self { scratch, size })
    }
    fn daily(&self, data: &impl Serialize) -> Result<()> {
        let dir = self.scratch.path();
        let temp = dir.join("daily-next");
        let header = dir.join("daily-header");
        if !header.exists() {
            use std::os::unix::fs::OpenOptionsExt;
            let file = std::fs::File::options()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&temp)?;
            html_report::header(
                file,
                include_str!("report/daily.html"),
                include_str!("report/daily.css"),
                include_str!("report/daily.js"),
                html_report::DEFAULT_MAX_REPORT_BYTES,
            )?;
            std::fs::rename(&temp, &header)?;
        }
        let size = std::fs::copy(&header, &temp)?;
        let file = std::fs::File::options().append(true).open(&temp)?;
        html_report::finish(
            file,
            data,
            size as usize,
            html_report::DEFAULT_MAX_REPORT_BYTES,
        )?;
        std::fs::rename(temp, dir.parent().unwrap().join("daily.html"))?;
        Ok(())
    }
    fn publish(&self, frame: &Frame<'_>) -> Result<()> {
        let dir = self.scratch.path();
        let temp = dir.join("next");
        std::fs::copy(dir.join("header"), &temp)?;
        let file = std::fs::File::options().append(true).open(&temp)?;
        html_report::finish(
            file,
            frame,
            self.size,
            html_report::DEFAULT_MAX_REPORT_BYTES,
        )?;
        std::fs::rename(temp, dir.parent().unwrap().join("index.html"))?;
        Ok(())
    }
}

pub fn run(
    pid: u32,
    dir: PathBuf,
    seconds: u64,
    rules: FileAllowlist,
    limits: InputLimits,
) -> Result<()> {
    let initial = processes(limits.max_bytes)?;
    let root = initial
        .get(&pid)
        .ok_or("PID is not visible for the current user")?;
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let page = dir.join("index.html");
    let dashboard = Dashboard::new(&dir, None)?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut series: Vec<Sample> = Vec::new();
    let mut previous: Option<Snapshot> = None;
    let mut recent = VecDeque::new();
    let mut partial = false;
    for visits in 1.. {
        let current = processes(limits.max_bytes)?;
        if current.get(&pid) != Some(root) {
            return Err("selected process exited or changed identity; sampling stopped".into());
        }
        let snapshot = snapshot(current, &BTreeSet::from([pid]), &rules, limits)?;
        partial |= snapshot.partial;
        let Snapshot {
            current,
            files,
            peers,
            ..
        } = &snapshot;
        let at = chrono::Utc::now().timestamp_millis();
        if let Some(old) = &previous {
            for (owner, path) in files.difference(&old.files) {
                recent.push_front((at, current[owner].name().to_owned(), path.clone()));
                recent.truncate(12);
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now()).as_secs();
        series.push(snapshot.sample(at, previous.as_ref().zip(series.last().map(|s| s.at))));
        let frame = Frame {
            review: None,
            changes: None,
            daily: None,
            controls: None,
            health: None,
            targets: None,
            series: &series,
            name: application::label(&root.executable).unwrap_or_else(|| root.name()),
            at,
            remaining,
            state: None,
            visits,
            rules: rules.rule_count(),
            partial,
            processes: current
                .iter()
                .map(|(&id, p)| (id, (p.name(), p.parent)))
                .collect(),
            files,
            peers,
            recent: &recent,
        };
        dashboard.publish(&frame)?;
        if visits == 1 {
            display::line(format_args!(
                "Local snapshot: {}",
                display::visible(page.display())
            ))?;
        }
        if remaining == 0 {
            break;
        }
        previous = Some(snapshot);
        std::thread::sleep(Duration::from_secs(remaining.min(2)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_departed_child_does_not_discard_the_root_snapshot() {
        let ids = format!("{},999999", std::process::id());
        let snapshot = output(
            Command::new("/usr/sbin/lsof").args(["-nP", "-a", "-p", &ids, "-F0pftnT"]),
            1 << 20,
        );
        assert!(snapshot.unwrap().1);
    }
}

#[cfg(test)]
mod changes_tests {
    use super::*;
    #[test]
    fn excludes_exited_children_and_preserves_command_spacing() {
        let table=process_table(b"1 0 S+ Mon Dec  7 10:20:30 2026 /opt/my  agent\n2 1 Z Mon Dec  7 10:21:22 2026 tool\n").unwrap();
        assert_eq!(table.len(), 1);
        assert_eq!(table[&1].executable, "/opt/my  agent");
        assert_eq!(table[&1].started, "Mon Dec 7 10:20:30 2026");
        assert!(executable_path(std::process::id())
            .unwrap()
            .starts_with('/'));
    }
    fn frame(started: &str, file: &str, peer: &str) -> Snapshot {
        Snapshot {
            current: BTreeMap::from([(
                9,
                Process {
                    parent: 2,
                    started: started.into(),
                    executable: "/agent".into(),
                },
            )]),
            files: BTreeSet::from([(9, file.into())]),
            peers: BTreeSet::from([(9, peer.into())]),
            resolved: BTreeMap::new(),
            partial: false,
        }
    }
    #[test]
    fn counts_replacements_with_flat_totals_and_skips_gaps() {
        let old = frame("one", "/old", "192.0.2.1:443");
        let next = frame("one", "/new", "192.0.2.2:443");
        let after = frame("two", "/new", "192.0.2.2:443");
        let sample = next.sample(2000, Some((&old, 0)));
        assert_eq!(sample.appeared, Some([0, 1, 1]));
        assert_eq!(sample.disappeared, Some([0, 1, 1]));
        assert_eq!(
            after.sample(4000, Some((&next, 2000))).appeared,
            Some([1, 1, 1])
        );
        assert_eq!(after.sample(4000, None).appeared, None);
        assert_eq!(after.sample(12000, Some((&next, 2000))).appeared, None);
        let unavailable = Snapshot {
            partial: true,
            ..next
        };
        assert_eq!(unavailable.sample(3000, Some((&old, 1000))).appeared, None);
        assert_eq!(
            after.sample(4000, Some((&unavailable, 2000))).disappeared,
            None
        );
    }
}
