// Licensed under the Apache License, Version 2.0.

use super::*;

#[derive(Serialize)]
struct Gap {
    from: i64,
    to: i64,
    reason: &'static str,
}

#[derive(Default, Serialize)]
pub(super) struct Health {
    #[serde(skip)]
    last: Option<i64>,
    last_complete: Option<i64>,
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
    pub fn sample(&mut self, at: i64, partial: bool) {
        if partial {
            self.partial += 1;
            self.interrupt(at, "Process set changed during sampling");
            return;
        }
        self.complete += 1;
        if let Some(last) = self.last {
            let elapsed = at.saturating_sub(last);
            if self.open.is_none() && !(1..=MAX_INTERVAL_MS).contains(&elapsed) {
                self.interrupt(
                    at,
                    if elapsed <= 0 {
                        "Clock changed"
                    } else {
                        "Delayed sample · cause unknown"
                    },
                );
            }
            if let Some(mut gap) = self.open.take() {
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
    }

    pub fn failure(&mut self, at: i64) {
        self.failed += 1;
        self.interrupt(at, "Snapshot failed");
    }

    pub fn interrupt(&mut self, at: i64, reason: &'static str) {
        let last = *self.last.get_or_insert(at);
        if self.open.is_none() {
            self.gaps += 1;
            self.open = Some(Gap {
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
