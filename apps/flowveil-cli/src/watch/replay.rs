// Licensed under the Apache License, Version 2.0.

// The discovery baseline answers "is this new to this executable?". Replay
// compares consecutive snapshots so familiar actions can appear again.
use super::*;
use flowveil_detection::assets::asset_hint;
use sha2::{Digest, Sha256};
use std::path::Path;

const LIMIT: usize = 512;
const WINDOW_MS: i64 = 30_000;

#[derive(Serialize)]
struct Event {
    id: u64,
    group: u64,
    at: i64,
    agent: String,
    kind: &'static str,
    resource: String,
    chain: activity::Lineage,
    hint: Option<&'static str>,
    baseline: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    family: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    listener: Option<network::Listener>,
}

#[derive(Default, Serialize)]
pub(super) struct Log {
    events: VecDeque<Event>,
    total: u64,
    generation: u64,
    #[serde(skip)]
    windows: BTreeMap<(u32, u32), (u64, i64)>,
}

pub(super) struct Context<'a> {
    pub targets: &'a BTreeSet<String>,
    pub listeners: &'a network::Listeners,
    pub owners: &'a BTreeMap<u32, u32>,
    pub sensitive: &'a [PathBuf],
    pub workspaces: &'a [PathBuf],
}

impl Log {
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
        self.windows.retain(|(root, branch), (_, start)| {
            same(root) && same(branch) && (0..WINDOW_MS).contains(&at.saturating_sub(*start))
        });
        let mut add = |pid: u32, kind, resource: &str, hint| {
            let root = ctx.owners[&pid];
            let owner = &next.current[&root];
            let chain = activity::lineage(&next.current, ctx.targets, pid);
            // Keep siblings separate even when they run at the same time.
            // A truncated lineage cannot establish a shared branch.
            let branch = if chain.first().is_some_and(|x| x.1 == root) {
                chain.get(1).map_or(root, |x| x.1)
            } else {
                pid
            };
            self.total += 1;
            let group = self
                .windows
                .entry((root, branch))
                .or_insert((self.total, at))
                .0;
            let agent = application::label(&owner.executable)
                .unwrap_or_else(|| owner.name())
                .to_owned();
            if self.events.len() == LIMIT {
                self.events.pop_front();
            }
            self.events.push_back(Event {
                id: self.total,
                group,
                at,
                agent,
                kind,
                resource: resource.into(),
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
