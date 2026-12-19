// Licensed under the Apache License, Version 2.0.

//! Process counters for the existing monitored tree. Never sum kernel child
//! counters because live descendants have their own entry in the snapshot.
use super::*;
const HISTORY: usize = 180;
const MAX_AGENTS: usize = 32;

#[derive(Clone, Copy, Default)]
struct Counters {
    start: u64,
    cpu_ns: u64,
    rss: u64,
    read: u64,
    written: u64,
}

fn counters(pid: u32) -> Option<Counters> {
    let pid = i32::try_from(pid).ok().filter(|id| *id > 0)?;
    let mut info = std::mem::MaybeUninit::<libc::rusage_info_v2>::zeroed();
    // SAFETY: the flavor selects exactly rusage_info_v2 and Darwin expects
    // the address of that structure cast to its opaque buffer pointer.
    let usage = unsafe {
        if libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V2, info.as_mut_ptr().cast()) != 0 {
            return None;
        }
        info.assume_init()
    };
    static TIMEBASE: std::sync::OnceLock<Option<(u64, u64)>> = std::sync::OnceLock::new();
    // libc still exports Darwin's timebase ABI but plans to move the binding to mach2.
    #[allow(deprecated)]
    let (num, den) = (*TIMEBASE.get_or_init(|| {
        let mut scale = libc::mach_timebase_info { numer: 0, denom: 0 };
        // SAFETY: the output parameter is a valid writable timebase structure.
        if unsafe { libc::mach_timebase_info(&mut scale) } != 0
            || scale.denom == 0
            || scale.numer == 0
        {
            return None;
        }
        Some((scale.numer.into(), scale.denom.into()))
    }))?;
    let ticks = usage.ri_user_time.checked_add(usage.ri_system_time)?;
    Some(Counters {
        start: usage.ri_proc_start_abstime,
        cpu_ns: u64::try_from(u128::from(ticks) * u128::from(num) / u128::from(den)).ok()?,
        rss: usage.ri_resident_size,
        read: usage.ri_diskio_bytesread,
        written: usage.ri_diskio_byteswritten,
    })
}

#[derive(Default, Serialize)]
struct Totals {
    processes: usize,
    measured: usize,
    paired: usize,
    rss: u64,
    cpu: f64,
    read: f64,
    written: f64,
}

impl Totals {
    fn record(&mut self, now: Option<Counters>, previous: Option<(Counters, f64)>) {
        self.processes += 1;
        let Some(now) = now else { return };
        self.measured += 1;
        self.rss = self.rss.saturating_add(now.rss);
        let Some((old, seconds)) = previous else {
            return;
        };
        if now.start != old.start || now.start == 0 || seconds <= 0.0 {
            return;
        }
        let (Some(cpu), Some(read), Some(written)) = (
            now.cpu_ns.checked_sub(old.cpu_ns),
            now.read.checked_sub(old.read),
            now.written.checked_sub(old.written),
        ) else {
            return;
        };
        self.paired += 1;
        self.cpu += cpu as f64 / 10_000_000.0 / seconds;
        self.read += read as f64 / seconds;
        self.written += written as f64 / seconds;
    }
}

#[derive(Serialize)]
struct Point {
    at: i64,
    continuous: bool,
    apps: BTreeMap<usize, Totals>,
    omitted: usize,
}

#[derive(Default, Serialize)]
pub(super) struct Usage {
    #[serde(skip)]
    previous: BTreeMap<u32, (usize, Counters)>,
    names: BTreeMap<usize, String>,
    points: VecDeque<Point>,
}

impl Usage {
    pub fn alerts(&self, center: &mut alerts::Center) {
        let Some(last) = self.points.back() else {
            return;
        };
        center.retain_agents(|id| last.apps.contains_key(&id));
        for &id in last.apps.keys() {
            let name = &self.names[&id];
            for (kind, floor, cap, factor) in
                [("cpu", 100., 200., 3.), ("memory", 1024., 4096., 2.)]
            {
                // Separate the minute under test from the earlier reference
                // window. A missing counter or sample breaks the entire run.
                let mut low = f64::INFINITY;
                let mut covered = false;
                let mut reference = Vec::new();
                for point in self.points.iter().rev() {
                    if !point.continuous {
                        break;
                    }
                    let Some(a) = point.apps.get(&id) else {
                        break;
                    };
                    let value = match kind {
                        "cpu" if a.paired == a.processes => a.cpu,
                        "memory" if a.measured == a.processes => a.rss as f64 / 1048576.,
                        _ => break,
                    };
                    if covered {
                        reference.push(value);
                    } else {
                        low = low.min(value);
                        covered = last.at.saturating_sub(point.at) >= 60_000;
                    }
                }
                let threshold = if reference.len() >= 30 {
                    reference.sort_by(f64::total_cmp);
                    (reference[reference.len() / 2] * factor).clamp(floor, cap)
                } else {
                    cap
                };
                center.level(
                    last.at,
                    id,
                    name,
                    kind,
                    if covered { low } else { 0. },
                    threshold,
                );
            }
        }
    }

    pub fn observe(
        &mut self,
        at: i64,
        continuous: bool,
        snapshot: &Snapshot,
        owners: &BTreeMap<u32, u32>,
        ordinals: &BTreeMap<String, usize>,
    ) {
        let seconds = self
            .points
            .back()
            .map(|p| at.saturating_sub(p.at))
            .filter(|delta| continuous && (1..=MAX_INTERVAL_MS).contains(delta))
            .map(|ms| ms as f64 / 1000.);
        let mut point = Point {
            at,
            continuous: seconds.is_some(),
            apps: BTreeMap::new(),
            omitted: 0,
        };
        let mut fresh = BTreeMap::new();
        for (&pid, &root) in owners {
            let agent = &snapshot.current[&root];
            let id = ordinals[&agent.executable];
            if point.apps.len() >= MAX_AGENTS && !point.apps.contains_key(&id) {
                point.omitted += 1;
                continue;
            }
            self.names.entry(id).or_insert_with(|| {
                application::label(&agent.executable)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("{} #{id}", agent.name()))
            });
            let current = counters(pid);
            let before = self
                .previous
                .get(&pid)
                .filter(|(prior, _)| *prior == id)
                .and_then(|(_, c)| seconds.map(|s| (*c, s)));
            point.apps.entry(id).or_default().record(current, before);
            if let Some(c) = current {
                fresh.insert(pid, (id, c));
            }
        }
        self.previous = fresh;
        self.points.push_back(point);
        if self.points.len() > HISTORY {
            let old = self.points.pop_front().unwrap();
            for id in old.apps.keys() {
                if !self.points.iter().any(|p| p.apps.contains_key(id)) {
                    self.names.remove(id);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rates_require_matching_process_identity_and_consecutive_counters() {
        let mut stats = Totals::default();
        let old = Counters {
            start: 11,
            cpu_ns: 1_000_000_000,
            rss: 90,
            read: 40,
            written: 60,
        };
        let now = Counters {
            start: 11,
            cpu_ns: 4_000_000_000,
            rss: 100,
            read: 120,
            written: 100,
        };
        stats.record(None, None);
        stats.record(Some(now), None);
        stats.record(Some(now), Some((Counters { start: 12, ..old }, 2.)));
        stats.record(Some(old), Some((now, 2.)));
        assert_eq!(
            (stats.processes, stats.measured, stats.paired, stats.rss),
            (4, 3, 0, 290)
        );
        stats.record(Some(now), Some((old, 2.)));
        assert_eq!(
            (stats.paired, stats.cpu, stats.read, stats.written),
            (1, 150., 40., 20.)
        );
    }
    #[test]
    fn pressure_requires_a_full_minute_and_uses_only_earlier_reference_data() {
        for (history, gap, missing, expected) in [
            (false, false, false, 0),
            (true, true, false, 0),
            (true, false, true, 0),
            (true, false, false, 2),
        ] {
            let mut usage = Usage::default();
            usage.names.insert(1, "app".into());
            let mut center = alerts::Center::default();
            for i in 0..=61 {
                let busy = i >= 30;
                if busy || history {
                    let count = usize::from(!missing || i != 55);
                    usage.points.push_back(Point {
                        at: i * 2000,
                        continuous: !gap || i != 40,
                        omitted: 0,
                        apps: BTreeMap::from([(
                            1,
                            Totals {
                                processes: 1,
                                measured: count,
                                paired: count,
                                cpu: if busy { 160. } else { 50. },
                                rss: if busy { 1600 << 20 } else { 700 << 20 },
                                ..Default::default()
                            },
                        )]),
                    });
                    usage.alerts(&mut center);
                    let result = serde_json::to_value(&center).unwrap();
                    assert_eq!(result["total"], if i < 60 { 0 } else { expected });
                    if i == 60 && expected == 2 {
                        assert_eq!(result["items"][0]["threshold"], 1400.);
                        assert_eq!(result["items"][1]["threshold"], 150.);
                    }
                }
            }
        }
    }

    #[test]
    fn reads_own_usage_and_breaks_rates_at_gaps() {
        let pid = std::process::id();
        let mut snapshot = Snapshot::default();
        snapshot.current.insert(
            pid,
            Process {
                parent: 0,
                started: "test".into(),
                executable: "/test".into(),
            },
        );
        let mut usage = Usage::default();
        let owners = BTreeMap::from([(pid, pid)]);
        let ids = BTreeMap::from([("/test".to_owned(), 1)]);
        for n in 0..=HISTORY {
            usage.observe(n as i64 * 2000, n != HISTORY, &snapshot, &owners, &ids);
        }
        assert_eq!(usage.points.len(), HISTORY);
        assert!(usage.points[0].apps[&1].rss > 0);
        assert_eq!(usage.points[0].apps[&1].paired, 1);
        assert_eq!(usage.points.back().unwrap().apps[&1].paired, 0);
    }
}
