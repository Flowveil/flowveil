// Licensed under the Apache License, Version 2.0.

//! Observations in complete, consecutive snapshots. No inferred reads or sends.
use super::*;
use flowveil_detection::assets::asset_hint;
use std::path::Path;

const MAX_TRACES: usize = 64;
const MAX_DEPTH: usize = 12;
const WINDOW_MS: i64 = 30_000;

// Keep the process context at observation time, even after the child exits.
pub(super) type Lineage = Vec<(String, u32)>;
pub(super) fn lineage(current: &Processes, targets: &BTreeSet<String>, mut pid: u32) -> Lineage {
    let mut chain = Vec::new();
    while let Some(p) = current.get(&pid) {
        if chain.len() == MAX_DEPTH {
            chain.push(("…".into(), 0));
            break;
        }
        chain.push((p.name().to_owned(), pid));
        if targets.contains(&p.executable) {
            break;
        }
        pid = p.parent;
    }
    chain.reverse();
    chain
}

#[derive(Serialize)]
struct Trace {
    serial: u64,
    at: i64,
    pid: u32,
    path: String,
    hint: &'static str,
    chain: Lineage,
    peer: Option<(i64, String)>,
    #[serde(skip)]
    eligible: bool,
}

#[derive(Default, Serialize)]
pub(super) struct Activity {
    since: i64,
    date: Option<chrono::NaiveDate>,
    samples: u64,
    pub gaps: bool,
    programs: u64,
    outside: u64,
    peers: u64,
    matches: u64,
    linked: u64,
    current: Vec<(usize, &'static str)>,
    traces: VecDeque<Trace>,
}

impl Activity {
    pub fn after_sensitive(&self, at: i64, pid: u32, peer: &str) -> bool {
        alerts::external(peer)
            && self.traces.iter().any(|trace| {
                trace.pid == pid
                    && trace
                        .peer
                        .as_ref()
                        .is_some_and(|(when, addr)| *when == at && addr == peer)
            })
    }

    pub fn sensitive(&self, index: usize) -> bool {
        self.current
            .binary_search_by_key(&index, |&(i, _)| i)
            .is_ok()
    }

    pub fn linked_alerts(
        &self,
        at: i64,
        owners: &BTreeMap<u32, u32>,
        snapshot: &Snapshot,
        ids: &BTreeMap<String, usize>,
        center: &mut alerts::Center,
    ) {
        for trace in self.traces.iter().rev() {
            let Some((_, addr)) = trace
                .peer
                .as_ref()
                .filter(|(when, peer)| *when == at && alerts::external(peer))
            else {
                continue;
            };
            let Some(root) = owners.get(&trace.pid) else {
                continue;
            };
            let p = &snapshot.current[root];
            let name = application::label(&p.executable).unwrap_or_else(|| p.name());
            let mut event = alerts::Finding::new(at, "linked", ids[&p.executable], name)
                .evidence(&trace.path, &trace.chain)
                .measure((at - trace.at) as f64 / 1000., 30.);
            event.samples.push(addr.clone());
            center.add(event);
        }
    }

    pub fn signals(&self, at: i64) -> (u64, u64) {
        let date = chrono::DateTime::from_timestamp_millis(at)
            .map(|t| t.with_timezone(&chrono::Local).date_naive());
        if self.date == date {
            (self.matches, self.linked)
        } else {
            (0, 0)
        }
    }

    pub fn discovery(&mut self, kind: &str) {
        match kind {
            "program" => self.programs += 1,
            "outside" => self.outside += 1,
            "peer" => self.peers += 1,
            _ => unreachable!(),
        }
    }

    pub fn observe(
        &mut self,
        next: &Snapshot,
        previous: Option<&Snapshot>,
        targets: &BTreeSet<String>,
        rules: &[PathBuf],
        at: i64,
    ) {
        let date = chrono::DateTime::from_timestamp_millis(at)
            .map(|t| t.with_timezone(&chrono::Local).date_naive());
        if self.date != date {
            *self = Self {
                date,
                since: at,
                ..Self::default()
            };
        }
        self.current.clear();
        let previous = previous.filter(|old| !next.partial && !old.partial);
        self.gaps |= next.partial || (self.samples > 0 && previous.is_none());
        if !next.partial {
            self.samples += 1;
        }
        // The caller breaks continuity on pause, errors, incomplete samples,
        // clock jumps and sleep. A PID alone cannot identify a process.
        let same = |pid: &u32| {
            previous.is_some_and(|old| {
                next.current.contains_key(pid) && next.current.get(pid) == old.current.get(pid)
            })
        };
        let mut appeared = BTreeMap::new();
        if let Some(old) = previous {
            for (pid, peer) in next.peers.difference(&old.peers) {
                // Prefer the non-loopback peer when several appear together.
                let candidate = appeared.entry(*pid).or_insert(peer);
                if !alerts::external(candidate) && alerts::external(peer) {
                    *candidate = peer;
                }
            }
        }
        for trace in &mut self.traces {
            trace.eligible &=
                (1..=WINDOW_MS).contains(&at.saturating_sub(trace.at)) && same(&trace.pid);
            if trace.eligible {
                if let Some(peer) = appeared.get(&trace.pid) {
                    trace.peer = Some((at, (*peer).clone()));
                    trace.eligible = false;
                    self.linked += 1;
                }
            }
        }
        // Add open paths last. Simultaneous observations have no ordering.
        for (index, entry @ (pid, path)) in next.files.iter().enumerate() {
            let Some(hint) = asset_hint(Path::new(path), rules) else {
                continue;
            };
            self.current.push((index, hint));
            if next.partial
                || (self.samples > 1
                    && same(pid)
                    && previous.is_some_and(|old| old.files.contains(entry)))
            {
                continue;
            }
            self.matches += 1;
            self.traces.push_front(Trace {
                serial: self.matches,
                at,
                pid: *pid,
                path: path.clone(),
                hint,
                chain: lineage(&next.current, targets, *pid),
                peer: None,
                eligible: true,
            });
            self.traces.truncate(MAX_TRACES);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn snapshot() -> Snapshot {
        let mut s = Snapshot::default();
        for (pid, parent, executable) in [
            (1, 0, "/app/agent"),
            (2, 1, "/bin/sh"),
            (3, 2, "/bin/helper"),
        ] {
            s.current.insert(
                pid,
                Process {
                    parent,
                    executable: executable.into(),
                    started: "a".into(),
                },
            );
        }
        s.files.insert((3, "/work/.env".into()));
        s.peers.insert((3, "192.0.2.1:443".into()));
        s
    }
    #[test]
    fn chains_only_later_same_instance_observations_and_retains_context() {
        let mut a = Activity::default();
        let targets = BTreeSet::from(["/app/agent".to_string()]);
        let s = snapshot();
        a.observe(&s, None, &targets, &[], 0);
        assert_eq!(a.current, [(0, "Environment file")]);
        assert_eq!(a.linked, 0);
        let mut t = snapshot();
        t.peers.insert((2, "192.0.2.3:443".into()));
        a.observe(&t, Some(&s), &targets, &[], 2000);
        assert_eq!(a.linked, 0);
        let mut u = snapshot();
        u.files.clear();
        u.peers.insert((3, "192.0.2.4:443".into()));
        a.observe(&u, Some(&t), &targets, &[], 4000);
        assert_eq!(a.matches, 1);
        assert_eq!(a.linked, 1);
        assert!(a.after_sensitive(4000, 3, "192.0.2.4:443"));
        assert!(!a.after_sensitive(4000, 2, "192.0.2.4:443"));
        assert!(!a.after_sensitive(6000, 3, "192.0.2.4:443"));
        let trace = &a.traces[0];
        assert_eq!(trace.peer, Some((4000, "192.0.2.4:443".into())));
        assert_eq!(
            trace.chain,
            [("agent".into(), 1), ("sh".into(), 2), ("helper".into(), 3)]
        );
        a.observe(&u, Some(&u), &targets, &[], 6000);
        assert_eq!(a.linked, 1);
    }
    #[test]
    fn ignores_reuse_gaps_and_late_peers_and_limits_retention() {
        for (reuse, gap, elapsed) in [
            (true, false, 2000),
            (false, true, 2000),
            (false, false, 30001),
        ] {
            let mut a = Activity::default();
            let mut s = snapshot();
            for i in 0..100 {
                s.files.insert((3, format!("/work/{i}/.env")));
            }
            let targets = BTreeSet::new();
            a.observe(&s, None, &targets, &[], 0);
            assert_eq!(a.matches, 101);
            assert_eq!(a.traces.len(), MAX_TRACES);
            let mut t = snapshot();
            t.files.clear();
            if reuse {
                t.current.get_mut(&3).unwrap().started = "b".into();
            }
            t.peers.insert((3, "192.0.2.4:443".into()));
            a.observe(&t, (!gap).then_some(&s), &targets, &[], elapsed);
            assert_eq!(a.linked, 0);
            a.discovery("program");
            a.observe(&t, None, &targets, &[], 86_400_000);
            assert_eq!((a.programs, a.matches, a.traces.len()), (0, 0, 0));
        }
    }
}
