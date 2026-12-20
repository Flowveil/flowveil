// Licensed under the Apache License, Version 2.0.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Vote {
    Expected,
    Abnormal,
    Correct,
    Wrong,
}

#[derive(Default, Deserialize, Serialize)]
pub(super) struct Totals {
    expected: u32,
    abnormal: u32,
    correct: u32,
    wrong: u32,
}

impl Totals {
    fn counter(&mut self, vote: Vote) -> &mut u32 {
        match vote {
            Vote::Expected => &mut self.expected,
            Vote::Abnormal => &mut self.abnormal,
            Vote::Correct => &mut self.correct,
            Vote::Wrong => &mut self.wrong,
        }
    }
}

#[derive(Clone, Default, Serialize)]
struct Entry {
    #[serde(skip_serializing_if = "Option::is_none")]
    verdict: Option<Vote>,
    links: BTreeMap<u8, Vote>,
}

#[derive(Default, Serialize)]
pub(super) struct Feedback {
    totals: Totals,
    entries: BTreeMap<u64, Entry>,
}

impl Feedback {
    // Finding IDs restart with each monitor run. Only totals cross that boundary.
    pub(super) fn restore(&mut self, totals: Totals) {
        self.totals = totals;
        self.entries.clear();
    }

    // A fresh finding replaces the old evidence. Its verdict starts empty.
    pub(super) fn retire(&mut self, id: u64) {
        self.entries.remove(&id);
    }

    pub(super) fn apply(&mut self, id: u64, dimension: &str, value: &str) -> bool {
        if id == 0 {
            return false;
        }
        let sample = match dimension {
            "verdict" => None,
            "0" => Some(0),
            "1" => Some(1),
            _ => return false,
        };
        let vote = match (sample, value) {
            (None, "expected") => Some(Vote::Expected),
            (None, "abnormal") => Some(Vote::Abnormal),
            (Some(_), "correct") => Some(Vote::Correct),
            (Some(_), "wrong") => Some(Vote::Wrong),
            (_, "clear") => None,
            _ => return false,
        };
        let mut entry = self.entries.get(&id).cloned().unwrap_or_default();
        let previous = match (sample, vote) {
            (None, _) => std::mem::replace(&mut entry.verdict, vote),
            (Some(index), Some(v)) => entry.links.insert(index, v),
            (Some(index), None) => entry.links.remove(&index),
        };
        if previous == vote {
            return true;
        }
        if let Some(v) = vote {
            let count = self.totals.counter(v);
            let Some(next) = count.checked_add(1) else {
                return false;
            };
            *count = next;
        }
        if let Some(v) = previous {
            *self.totals.counter(v) -= 1;
        }
        if entry.verdict.is_none() && entry.links.is_empty() {
            self.entries.remove(&id);
        } else {
            self.entries.insert(id, entry);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn one_verdict_and_independent_link_reviews_per_finding() {
        let mut f = Feedback::default();
        for _ in 0..2 {
            assert!(f.apply(7, "verdict", "expected"));
            assert!(f.apply(7, "0", "correct"));
            assert!(f.apply(7, "1", "wrong"));
        }
        assert!(f.apply(7, "verdict", "abnormal"));
        assert!(f.apply(7, "1", "correct"));
        assert_eq!(
            json!(f),
            json!({
                "totals": {"expected":0, "abnormal":1, "correct":2, "wrong":0},
                "entries": {"7":{"verdict":"abnormal", "links":{"0":"correct","1":"correct"}}}
            })
        );
        for dimension in ["verdict", "1", "0"] {
            assert!(f.apply(7, dimension, "clear"));
            assert!(f.apply(7, dimension, "clear"));
        }
        assert_eq!(
            json!(f),
            json!({
                "totals": {"expected":0, "abnormal":0, "correct":0, "wrong":0},
                "entries": {}
            })
        );
    }

    #[test]
    fn eviction_and_restart_keep_totals_without_reusing_reviews() {
        let mut f = Feedback::default();
        assert!(f.apply(1, "verdict", "expected"));
        assert!(f.apply(2, "0", "wrong"));
        f.retire(1);
        assert_eq!(json!(f)["entries"], json!({"2":{"links":{"0":"wrong"}}}));
        let prior = serde_json::from_value(json!(f)["totals"].take()).unwrap();
        f.restore(prior);
        assert_eq!(json!(f)["entries"], json!({}));
        assert!(f.apply(1, "verdict", "expected"));
        assert!(f.apply(2, "0", "clear"));
        assert_eq!(
            json!(f)["totals"],
            json!({
                "expected":2, "abnormal":0, "correct":0, "wrong":1
            })
        );
    }

    #[test]
    fn invalid_input_and_overflow_leave_reviews_unchanged() {
        let mut f = Feedback::default();
        f.restore(Totals {
            correct: u32::MAX,
            ..Totals::default()
        });
        assert!(f.apply(8, "0", "wrong"));
        let before = json!(f);
        for (dimension, value) in [
            ("0", "correct"),
            ("0", "expected"),
            ("1", "abnormal"),
            ("verdict", "wrong"),
            ("verdict", "private text"),
            ("2", "wrong"),
            ("01", "clear"),
            ("other", "clear"),
        ] {
            assert!(!f.apply(8, dimension, value));
        }
        assert!(!f.apply(0, "verdict", "expected"));
        assert_eq!(json!(f), before);
    }
}
