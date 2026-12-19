// Licensed under the Apache License, Version 2.0.

use super::*;

// Darwin's monotonic raw clock includes system sleep, uptime raw excludes it.
// Only subtract elapsed intervals. A wall clock jump is never proof of sleep.
#[derive(Clone, Copy)]
struct Clocks {
    elapsed: i64,
    awake: i64,
}

impl Clocks {
    fn now() -> Option<Self> {
        fn read(id: libc::clockid_t) -> Option<i64> {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: ts is writable for one timespec and checked before use.
            if unsafe { libc::clock_gettime(id, &mut ts) } != 0 {
                return None;
            }
            Some(ts.tv_sec * 1000 + ts.tv_nsec / 1_000_000)
        }
        Some(Self {
            elapsed: read(libc::CLOCK_MONOTONIC_RAW)?,
            awake: read(libc::CLOCK_UPTIME_RAW)?,
        })
    }
}

fn slept(old: Option<Clocks>, now: Option<Clocks>, wall_ms: i64) -> i64 {
    let (Some(a), Some(b)) = (old, now) else {
        return 0;
    };
    let elapsed = b.elapsed - a.elapsed;
    let awake = b.awake - a.awake;
    if awake < 0 || elapsed.abs_diff(wall_ms) > 1000 || elapsed - awake < 1000 {
        return 0;
    }
    (elapsed - awake).min(wall_ms.max(0))
}

#[derive(Serialize)]
struct Gap {
    sleep_ms: i64,
    from: i64,
    to: i64,
    reason: &'static str,
}

#[derive(Default, Serialize)]
pub(super) struct Health {
    #[serde(skip)]
    last: Option<i64>,
    #[serde(skip)]
    clocks: Option<Clocks>,
    last_complete: Option<i64>,
    sleep_ms: i64,
    complete: u64,
    partial: u64,
    failed: u64,
    continuous_ms: i64,
    gap_ms: i64,
    gaps: u64,
    recent: VecDeque<Gap>,
    open: Option<Gap>,
}

impl Health {
    pub fn sample(&mut self, at: i64, partial: bool) -> bool {
        self.record(at, partial, Clocks::now())
    }

    fn record(&mut self, at: i64, partial: bool, now: Option<Clocks>) -> bool {
        let mut interrupted = false;
        if partial {
            self.partial += 1;
            self.interrupt(at, "Process set changed during sampling");
            return true;
        }
        self.complete += 1;
        if let Some(last) = self.last {
            let elapsed = at.saturating_sub(last);
            let sleep = slept(self.clocks, now, elapsed);
            if self.open.is_none() && (sleep > 0 || !(1..=MAX_INTERVAL_MS).contains(&elapsed)) {
                self.interrupt(
                    at,
                    if sleep > 0 {
                        "System sleep"
                    } else if elapsed <= 0 {
                        "Clock changed"
                    } else {
                        "Delayed sample · cause unknown"
                    },
                );
            }
            if let Some(mut gap) = self.open.take() {
                interrupted = true;
                gap.sleep_ms = sleep;
                self.sleep_ms += sleep;
                gap.to = at;
                self.gap_ms += at.saturating_sub(gap.from).max(0);
                self.recent.push_front(gap);
                self.recent.truncate(20);
            } else {
                self.continuous_ms += elapsed;
            }
        }
        self.last = Some(at);
        self.last_complete = Some(at);
        self.clocks = now;
        interrupted
    }

    pub fn resumed_from_sleep(&self, at: i64) -> bool {
        self.recent
            .front()
            .is_some_and(|gap| gap.to == at && gap.sleep_ms > 0)
    }

    pub fn refresh(&mut self, at: i64) {
        if let Some(gap) = &mut self.open {
            gap.sleep_ms = slept(self.clocks, Clocks::now(), at.saturating_sub(gap.from));
        }
    }

    pub fn failure(&mut self, at: i64) {
        self.failed += 1;
        self.interrupt(at, "Snapshot failed");
    }

    pub fn interrupt(&mut self, at: i64, reason: &'static str) {
        if self.last.is_none() {
            self.clocks = Clocks::now();
        }
        let last = *self.last.get_or_insert(at);
        if self.open.is_none() {
            self.gaps += 1;
            self.open = Some(Gap {
                sleep_ms: 0,
                from: last,
                to: at,
                reason,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_sleep_from_failures_and_keeps_clock_jumps_unverified() {
        let mut h = Health::default();
        let c = |elapsed, awake| Some(Clocks { elapsed, awake });
        h.record(0, false, c(0, 0));
        assert!(!h.record(2000, false, c(2000, 2000)));
        assert!(h.record(64000, false, c(64000, 4000)));
        assert!(h.resumed_from_sleep(64000));
        assert!(!h.resumed_from_sleep(66000));
        assert_eq!(h.recent[0].reason, "System sleep");
        h.failure(65000);
        h.record(80000, false, c(80000, 10000));
        assert_eq!(h.recent[0].reason, "Snapshot failed");
        assert_eq!(h.recent[0].sleep_ms, 10000);
        assert_eq!(
            (h.sleep_ms, h.gap_ms, h.continuous_ms),
            (70000, 78000, 2000)
        );
        h.record(200000, false, c(82000, 12000));
        assert_eq!(h.sleep_ms, 70000);
        assert_eq!(h.recent[0].sleep_ms, 0);
        assert_eq!(slept(None, c(2000, 0), 2000), 0);
    }

    #[test]
    fn counts_disjoint_spans_and_coalesces_repeated_failures() {
        let mut h = Health::default();
        h.sample(0, false);
        h.sample(2000, false);
        h.sample(455100, false);
        h.failure(457100);
        h.failure(459100);
        h.sample(461100, true);
        h.sample(463100, false);
        h.interrupt(464100, "Paused");
        h.sample(470100, false);
        assert_eq!((h.complete, h.failed, h.partial), (5, 2, 1));
        assert_eq!((h.continuous_ms, h.gap_ms, h.gaps), (2000, 468100, 3));
        assert_eq!(h.recent[0].reason, "Paused");
        assert_eq!(h.recent[1].reason, "Snapshot failed");
        h.sample(100, false);
        assert_eq!(h.recent[0].reason, "Clock changed");
        assert_eq!(h.gap_ms, 468100);
    }
}
