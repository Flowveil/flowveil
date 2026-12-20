// Licensed under the Apache License, Version 2.0.

// The discovery baseline answers "is this new to this executable?". Replay
// compares consecutive snapshots so familiar actions can appear again.
use super::*;
use flowveil_detection::assets::asset_hint;
use sha2::{Digest, Sha256};
use std::path::Path;

pub(super) const LIMIT: usize = 512;
const WINDOW_MS: i64 = 30_000;
const TASK_MS: i64 = 600_000;
const IDLE_MS: i64 = 60_000;

// One replay chapter is short enough to step through. A longer task can
// cover several chapters, but only on one continuously sampled branch.
struct Window {
    chapter: u64,
    chapter_start: i64,
    task: u64,
    task_start: i64,
    latest: i64,
}

impl Window {
    fn new(id: u64, at: i64) -> Self {
        Self {
            chapter: id,
            chapter_start: at,
            task: id,
            task_start: at,
            latest: at,
        }
    }
}

#[derive(Serialize)]
pub(super) struct Event {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boundary: Option<&'static str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    after_sensitive: bool,
    pub id: u64,
    group: u64,
    task: u64,
    pub at: i64,
    agent: String,
    kind: &'static str,
    pub resource: String,
    pub chain: activity::Lineage,
    pub hint: Option<&'static str>,
    baseline: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    family: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    listener: Option<network::Listener>,
}

#[derive(Default, Serialize)]
pub(super) struct Log {
    events: VecDeque<Event>,
    total: u64,
    generation: u64,
    #[serde(skip)]
    windows: BTreeMap<(u32, u32), Window>,
}

pub(super) struct Context<'a> {
    pub task: Option<&'a scope::Task>,
    pub activity: &'a activity::Activity,
    pub targets: &'a BTreeSet<String>,
    pub listeners: &'a network::Listeners,
    pub owners: &'a BTreeMap<u32, u32>,
    pub sensitive: &'a [PathBuf],
    pub workspaces: &'a [PathBuf],
}

impl Log {
    pub fn cursor(&self) -> u64 {
        self.total
    }

    pub fn new_peers(&self, since: u64) -> impl Iterator<Item = &Event> {
        self.events
            .iter()
            .rev()
            .take_while(move |e| e.id > since)
            .filter(|e| !e.baseline && e.kind == "peer" && alerts::external(&e.resource))
    }

    pub fn link_prompts(
        &self,
        since: u64,
        snapshot: &Snapshot,
        targets: &BTreeSet<String>,
        prompts: &mut prompts::Timeline,
    ) {
        for event in self.events.iter().filter(|e| e.id > since) {
            let Some((_, root)) = event.chain.first() else {
                continue;
            };
            if let Some(owner) = snapshot
                .current
                .get(root)
                .filter(|p| targets.contains(&p.executable))
            {
                if event.baseline {
                    prompts.context(event.at, event.id, *root, owner, true);
                    continue;
                }
                let path = matches!(event.kind, "file" | "workspace" | "outside")
                    .then_some(event.resource.as_str());
                prompts.link(event.at, event.id, *root, owner, path);
            }
        }
    }

    // Resolve only the exact evidence used by a finding. Like the offline
    // lookup, reject ambiguous keys and unrelated tasks. A baseline ID
    // can carry only separately marked context, never a link.
    pub fn alert_observation(
        &self,
        at: i64,
        chain: &activity::Lineage,
        resource: &str,
        kind: &str,
        task: Option<u64>,
    ) -> Option<&Event> {
        let mut matches = self
            .events
            .iter()
            .filter(|e| e.at == at && e.resource == resource && e.chain == *chain);
        let e = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        match kind {
            "sensitive" if e.hint.is_some() => Some(e),
            "repeat" if e.kind == "program" && task == Some(e.task) => Some(e),
            "outside" | "peer" if e.kind == kind => Some(e),
            _ => None,
        }
    }

    // Mirror the replay panel's family, time and sample boundaries. Emit only
    // on the first crossing, never for a fan-out within one or two samples.
    pub fn alerts(
        &self,
        at: i64,
        owners: &BTreeMap<u32, u32>,
        snapshot: &Snapshot,
        ids: &BTreeMap<String, usize>,
        center: &mut alerts::Center,
    ) {
        let sensitive: BTreeSet<_> = self
            .events
            .iter()
            .filter(|e| e.hint.is_some())
            .map(|e| e.task)
            .collect();
        let mut runs = BTreeMap::new();
        for e in &self.events {
            let Some(key) = e
                .family
                .as_deref()
                .filter(|_| e.kind == "program" && !e.baseline && e.chain.len() > 1)
            else {
                continue;
            };
            let run = runs.entry(key).or_insert((e.at, e.at, 0, 1, false));
            if !(0..=45_000).contains(&e.at.saturating_sub(run.1))
                || e.at.saturating_sub(run.0) > 600_000
            {
                *run = (e.at, e.at, 0, 1, false);
            }
            run.4 |= sensitive.contains(&e.task);
            let reached = run.2 >= 6 && run.3 >= 3;
            let escalated = run.2 >= 24 && run.3 >= 6;
            if run.1 != e.at {
                run.3 += 1;
            }
            run.1 = e.at;
            run.2 += 1;
            let growth = !escalated && run.2 >= 24 && run.3 >= 6;
            if e.at == at && (growth || (!reached && run.2 >= 6 && run.3 >= 3)) {
                let pid = e.chain.last().unwrap().1;
                let Some(root) = owners.get(&pid) else {
                    continue;
                };
                let id = ids[&snapshot.current[root].executable];
                let mut finding = alerts::Finding::new(at, "repeat", id, &e.agent)
                    .evidence(&e.resource, &e.chain)
                    .measure(run.2 as f64, if growth { 24. } else { 6. });
                if growth {
                    finding = finding.sustained_launches();
                }
                finding.task = Some(e.task);
                if !run.4 {
                    finding.pattern = e.pattern.clone();
                }
                center.add(finding);
            }
        }
        // A path may appear after a launch was marked expected.
        center.protect(&sensitive);
    }

    pub fn interrupt(&mut self) {
        self.windows.clear();
        self.generation += 1;
    }

    // A family matches sibling instances of one executable. Include every
    // ancestor's sampled identity so a reused PID, a nested target or a gap
    // cannot join two runs. A target's own files stay scoped to its instance.
    pub fn family(&self, snapshot: &Snapshot, chain: &activity::Lineage) -> Option<String> {
        family(self.generation, snapshot, chain)
    }

    pub fn observe(
        &mut self,
        at: i64,
        next: &Snapshot,
        previous: Option<&Snapshot>,
        ctx: Context<'_>,
    ) {
        if next.partial {
            self.interrupt();
            return;
        }
        let old = previous.filter(|s| !s.partial);
        if old.is_none() {
            self.interrupt();
        }
        let generation = self.generation;
        let same = |pid: &u32| {
            old.is_some_and(|s| {
                next.current.contains_key(pid) && s.current.get(pid) == next.current.get(pid)
            })
        };
        self.windows.retain(|(root, branch), window| {
            same(root)
                && same(branch)
                && (0..TASK_MS).contains(&at.saturating_sub(window.task_start))
                && (0..=IDLE_MS).contains(&at.saturating_sub(window.latest))
        });
        let mut add = |pid: u32, kind, resource: &str, hint| {
            let root = ctx.owners[&pid];
            let owner = &next.current[&root];
            let chain = activity::lineage(&next.current, ctx.targets, pid);
            // Keep siblings separate even when they run at the same time.
            // A truncated lineage cannot establish a shared branch.
            let complete = chain.first().is_some_and(|x| x.1 == root);
            let branch = if complete {
                chain.get(1).map_or(root, |x| x.1)
            } else {
                pid
            };
            self.total += 1;
            let window = self
                .windows
                .entry((root, branch))
                .or_insert_with(|| Window::new(self.total, at));
            if at.saturating_sub(window.chapter_start) >= WINDOW_MS {
                window.chapter = self.total;
                window.chapter_start = at;
            }
            window.latest = at;
            let group = window.chapter;
            // Root observations and incomplete chains lack a direct branch.
            // Keep them confined to their original replay chapter.
            let task = if complete && branch != root {
                window.task
            } else {
                group
            };
            let agent = application::label(&owner.executable)
                .unwrap_or_else(|| owner.name())
                .to_owned();
            if self.events.len() == LIMIT {
                self.events.pop_front();
            }
            self.events.push_back(Event {
                // Freeze the folder comparison now. Starting another task must
                // not change the meaning of earlier observations.
                boundary: if matches!(kind, "file" | "workspace" | "outside") {
                    ctx.task.map(|task| task.boundary(resource)).or_else(|| {
                        (kind == "outside" && scope::cache(resource)).then_some("cache")
                    })
                } else {
                    None
                },
                after_sensitive: kind == "peer" && ctx.activity.after_sensitive(at, pid, resource),
                id: self.total,
                group,
                task,
                at,
                agent,
                kind,
                resource: resource.into(),
                pattern: if kind == "program" && complete {
                    pattern(next, &chain)
                } else {
                    None
                },
                family: if kind == "program" {
                    family(generation, next, &chain)
                } else {
                    None
                },
                chain,
                hint,
                baseline: old.is_none(),
                listener: if kind == "peer" {
                    ctx.listeners.get(resource).cloned()
                } else {
                    None
                },
            });
        };
        if old.is_some() {
            for (&pid, p) in &next.current {
                if !same(&pid) {
                    add(
                        pid,
                        if ctx.owners[&pid] == pid {
                            "target"
                        } else {
                            "program"
                        },
                        p.name(),
                        None,
                    );
                }
            }
        }
        for entry @ (pid, path) in &next.files {
            if same(pid) && old.is_some_and(|s| s.files.contains(entry)) {
                continue;
            }
            let hint = asset_hint(Path::new(path), ctx.sensitive);
            // On startup and after a gap only flag sensitive matches, without
            // treating an already open file as a change.
            if old.is_none() && hint.is_none() {
                continue;
            }
            let kind = if ctx.workspaces.is_empty() {
                "file"
            } else if ctx
                .workspaces
                .iter()
                .any(|w| Path::new(path).starts_with(w))
            {
                "workspace"
            } else {
                "outside"
            };
            add(*pid, kind, path, hint);
        }
        if let Some(old) = old {
            for entry @ (pid, peer) in &next.peers {
                if !same(pid) || !old.peers.contains(entry) {
                    add(*pid, "peer", peer, None);
                }
            }
        }
    }
}

// An expectation follows executable paths across restarts. Never use
// display names, truncated chains or instance IDs as persistent rules.
fn pattern(snapshot: &Snapshot, chain: &activity::Lineage) -> Option<String> {
    let mut hash = Sha256::new().chain_update(b"flowveil/launch/v1\0");
    for (_, pid) in chain {
        let path = snapshot
            .resolved
            .get(pid)
            .unwrap_or(&snapshot.current.get(pid)?.executable);
        if *pid == 0
            || !path.starts_with('/')
            || path.contains(char::REPLACEMENT_CHARACTER)
            || path[1..].split('/').any(|p| matches!(p, "" | "." | ".."))
        {
            return None;
        }
        hash.update(path.as_bytes());
        hash.update([0]);
    }
    Some(format!("{:x}", hash.finalize()))
}

fn family(generation: u64, snapshot: &Snapshot, chain: &activity::Lineage) -> Option<String> {
    let (_, leaf) = chain.last()?;
    let mut key = Sha256::new().chain_update(generation.to_le_bytes());
    for (_, pid) in chain {
        let process = snapshot.current.get(pid)?;
        if *pid == 0 {
            return None;
        }
        if pid != leaf || chain.len() == 1 {
            key.update(pid.to_le_bytes());
            key.update(process.started.as_bytes());
            key.update([0]);
        }
        key.update(process.executable.as_bytes());
        key.update([0]);
    }
    Some(format!("{:x}", key.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Snapshot {
        let mut s = Snapshot::default();
        for (pid, parent, exe) in [
            (10, 1, "/opt/agent"),
            (11, 10, "/bin/sh"),
            (12, 11, "/bin/git"),
            (13, 10, "/bin/sh"),
        ] {
            s.current.insert(
                pid,
                Process {
                    parent,
                    started: "a".into(),
                    executable: exe.into(),
                },
            );
        }
        s
    }
    fn step(log: &mut Log, at: i64, s: &Snapshot, old: Option<&Snapshot>) {
        log.observe(
            at,
            s,
            old,
            Context {
                task: Some(&scope::Task::new("/other".into(), 0)),
                activity: &activity::Activity::default(),
                targets: &BTreeSet::from(["/opt/agent".into()]),
                listeners: &network::Listeners::default(),
                owners: &BTreeMap::from([(10, 10), (11, 10), (12, 10), (13, 10)]),
                sensitive: &[],
                workspaces: &[PathBuf::from("/repo")],
            },
        );
    }

    #[test]
    fn separates_siblings_and_does_not_span_restarts_or_gaps() {
        let mut log = Log::default();
        let mut s = fixture();
        s.files.insert((11, "/repo/active".into()));
        step(&mut log, 1, &s, None);
        assert_eq!(log.total, 0);
        step(&mut log, 2001, &s, Some(&Snapshot::default()));
        let e = &log.events;
        assert_eq!(e[1].group, e[2].group);
        assert_ne!(e[1].group, e[3].group);
        assert_eq!(e[4].kind, "workspace");
        assert_eq!(e[4].boundary, Some("outside"));
        let group = e[4].group;
        step(&mut log, 4001, &s, Some(&s));
        assert_eq!(log.total, 5);
        let mut replaced = fixture();
        replaced.current.get_mut(&11).unwrap().started = "b".into();
        step(&mut log, 6001, &replaced, Some(&s));
        assert_ne!(log.events.back().unwrap().group, group);
        replaced.files.insert((11, "/outside/.env".into()));
        step(&mut log, 8001, &replaced, None);
        assert!(log.events.back().unwrap().baseline);
        assert!(log.events.back().unwrap().hint.is_some());
        assert_eq!(log.events.back().unwrap().kind, "outside");
        assert_ne!(log.events[5].group, log.events[6].group);
    }

    #[test]
    fn records_reappearance_after_close_but_not_across_a_partial_sample() {
        let mut log = Log::default();
        let empty = fixture();
        let mut next = fixture();
        next.files.insert((12, "/repo/again".into()));
        step(&mut log, 2000, &next, Some(&empty));
        step(&mut log, 4000, &empty, Some(&next));
        step(&mut log, 6000, &next, Some(&empty));
        assert_eq!(log.total, 2);
        assert_eq!(log.events[0].group, log.events[1].group);
        let mut partial = fixture();
        partial.partial = true;
        step(&mut log, 8000, &partial, Some(&next));
        step(&mut log, 10000, &next, Some(&partial));
        assert_eq!(log.total, 2);
        step(&mut log, 12000, &empty, Some(&next));
        step(&mut log, 14000, &next, Some(&empty));
        assert_ne!(log.events[0].group, log.events[2].group);
    }

    #[test]
    fn launch_patterns_follow_paths_only_and_reject_ambiguous_chains() {
        let mut s = fixture();
        let chain = vec![("agent".into(), 10), ("sh".into(), 11), ("git".into(), 12)];
        let id = pattern(&s, &chain).unwrap();
        s.current.get_mut(&12).unwrap().executable = "git".into();
        assert!(pattern(&s, &chain).is_none());
        s.resolved.insert(12, "/bin/git".into());
        assert_eq!(pattern(&s, &chain).unwrap(), id);
        s.resolved.clear();
        s.current.get_mut(&12).unwrap().executable = "/bin/git".into();
        s.current.get_mut(&11).unwrap().started = "b".into();
        assert_eq!(pattern(&s, &chain).unwrap(), id);
        s.current.get_mut(&11).unwrap().executable = "/custom/sh".into();
        assert_ne!(pattern(&s, &chain).unwrap(), id);
        s.current.get_mut(&11).unwrap().executable = "/bin/sh".into();
        s.current.get_mut(&10).unwrap().executable = "/other/agent".into();
        assert_ne!(pattern(&s, &chain).unwrap(), id);
        s.current.get_mut(&12).unwrap().executable = "/a/../git".into();
        assert!(pattern(&s, &chain).is_none());
        assert!(pattern(&s, &vec![("…".into(), 0)]).is_none());
    }

    #[test]
    fn families_separate_executables_restarts_truncated_chains_and_gaps() {
        let mut log = Log::default();
        let mut s = fixture();
        step(&mut log, 1000, &s, Some(&Snapshot::default()));
        let chain = vec![("agent".into(), 10), ("sh".into(), 11), ("git".into(), 12)];
        let id = log.family(&s, &chain);
        assert!(id.is_some());
        assert_eq!(log.events[2].family, id);
        let mut truncated = chain.clone();
        truncated[0] = ("…".into(), 0);
        assert_eq!(log.family(&s, &truncated), None);
        s.current.get_mut(&12).unwrap().started = "b".into();
        assert_eq!(log.family(&s, &chain), id);
        s.current.get_mut(&12).unwrap().executable = "/custom/git".into();
        assert_ne!(log.family(&s, &chain), id);
        s.current.get_mut(&12).unwrap().executable = "/bin/git".into();
        s.current.get_mut(&11).unwrap().started = "b".into();
        assert_ne!(log.family(&s, &chain), id);
        s.current.get_mut(&11).unwrap().started = "a".into();
        log.interrupt();
        assert_ne!(log.family(&s, &chain), id);
        let after = log.family(&s, &chain);
        step(&mut log, 3000, &s, None);
        assert_ne!(log.family(&s, &chain), after);
    }

    #[test]
    fn task_spans_chapters_but_never_joins_siblings_restarts_or_gaps() {
        let mut log = Log::default();
        let mut s = fixture();
        let base = fixture();
        for pid in [10, 11, 12, 13] {
            s.files.insert((pid, "/repo/first".into()));
        }
        step(&mut log, 1, &s, Some(&base));
        let id = log.events[1].task;
        let root = log.events[0].task;
        assert_eq!(id, log.events[2].task);
        assert_ne!(id, log.events[3].task);
        step(&mut log, WINDOW_MS + 1, &s, Some(&base));
        assert_ne!(root, log.events[4].task);
        assert_eq!(id, log.events[5].task);
        assert_ne!(log.events[1].group, log.events[5].group);
        step(&mut log, WINDOW_MS + IDLE_MS + 2, &s, Some(&base));
        assert_ne!(id, log.events[9].task);
        let mut changed = fixture();
        changed.current.get_mut(&11).unwrap().started = "later".into();
        changed.files.insert((12, "/repo/a".into()));
        step(&mut log, 92000, &changed, Some(&s));
        let next = log.events.back().unwrap().task;
        assert_ne!(log.events[9].task, next);
        step(&mut log, 94000, &changed, None);
        let mut after = fixture();
        after.current.get_mut(&11).unwrap().started = "later".into();
        after.files.insert((12, "/repo/b".into()));
        step(&mut log, 96000, &after, Some(&changed));
        assert_ne!(log.events.back().unwrap().task, next);
    }

    #[test]
    fn tasks_expire_even_when_busy() {
        let mut log = Log::default();
        let base = fixture();
        let mut s = fixture();
        s.files.insert((12, "/repo/activity".into()));
        for at in (0..=TASK_MS).step_by(IDLE_MS as usize) {
            step(&mut log, at, &s, Some(&base));
        }
        assert_eq!(log.events[0].task, log.events[9].task);
        assert_ne!(log.events[0].task, log.events[10].task);
    }

    #[test]
    fn bounds_history_and_expires_windows() {
        let mut log = Log::default();
        let mut s = fixture();
        for i in 0..LIMIT + 10 {
            s.files.insert((11, format!("/repo/{i}")));
        }
        step(&mut log, 0, &s, Some(&fixture()));
        assert_eq!(log.events.len(), LIMIT);
        let group = log.events.back().unwrap().group;
        s.peers.insert((12, "127.0.0.1:1234".into()));
        step(&mut log, WINDOW_MS, &s, Some(&fixture()));
        let last = log.events.back().unwrap();
        assert_ne!(last.group, group);
        assert_eq!(last.kind, "peer");
        assert_eq!(last.chain[0].1, 10);
    }
}
