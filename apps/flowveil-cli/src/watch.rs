// Licensed under the Apache License, Version 2.0.

//! Best-effort macOS snapshots. File descriptors never become read events.
pub mod monitor;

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
        Command::new("/bin/ps").args(["-x", "-ww", "-o", "pid=,ppid=,lstart=,comm="]),
        limit,
    )?;
    let mut table = Processes::new();
    for line in String::from_utf8_lossy(&bytes).lines() {
        let mut fields = line.split_whitespace();
        let (Some(pid), Some(parent)) = (fields.next(), fields.next()) else {
            continue;
        };
        let started = fields.by_ref().take(5).collect::<Vec<_>>().join(" ");
        // Keep spaces inside the executable path intact for exact matching.
        let mut executable = line.trim_start();
        for _ in 0..7 {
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
}
#[derive(Serialize)]
struct Frame<'a> {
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
    current: Processes,
    files: Entries,
    peers: Entries,
    partial: bool,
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

    Ok(Snapshot {
        current,
        files,
        peers,
        partial,
    })
}

fn publish(dir: &std::path::Path, frame: &Frame<'_>) -> Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    html_report::render(
        temp.as_file_mut(),
        frame,
        html_report::DEFAULT_MAX_REPORT_BYTES,
        include_str!("report/watch.html"),
        include_str!("report/watch.css"),
        include_str!("report/watch.js"),
    )?;
    temp.persist(dir.join("index.html"))?;

    Ok(())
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
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut series = Vec::new();
    let mut previous = None;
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
        } = snapshot;
        let at = chrono::Utc::now().timestamp_millis();
        if let Some(old) = &previous {
            for (owner, path) in files.difference(old) {
                recent.push_front((at, current[owner].name().to_owned(), path.clone()));
                recent.truncate(12);
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now()).as_secs();
        series.push(Sample {
            at,
            files: files.len(),
            connections: peers.len(),
            processes: current.len(),
        });
        let frame = Frame {
            series: &series,
            name: root.name(),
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
            files: &files,
            peers: &peers,
            recent: &recent,
        };
        publish(&dir, &frame)?;
        if visits == 1 {
            display::line(format_args!(
                "Local snapshot: {}",
                display::visible(page.display())
            ))?;
        }
        if remaining == 0 {
            break;
        }
        previous = Some(files);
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
