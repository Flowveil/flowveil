// Licensed under the Apache License, Version 2.0.

use crate::SecurityEvent;
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Context from all available observations in a capture, independently of an
/// application's selection or a timeline page. It never asserts completeness.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CaptureCoverage {
    pub session_id: String,
    pub events_observed: u64,
    pub synthetic_events: u64,
    pub first_observed: DateTime<Utc>,
    pub last_observed: DateTime<Utc>,
    pub observed_sequence_gaps: u64,
    pub gap_count_saturated: bool,
}

impl CaptureCoverage {
    pub fn new(session: &str, timestamp: DateTime<Utc>) -> Self {
        Self {
            session_id: session.into(),
            events_observed: 0,
            synthetic_events: 0,
            first_observed: timestamp,
            last_observed: timestamp,
            observed_sequence_gaps: 0,
            gap_count_saturated: false,
        }
    }

    pub fn observe(&mut self, timestamp: DateTime<Utc>, gap: u64, synthetic: bool) {
        self.events_observed = self.events_observed.saturating_add(1);
        self.synthetic_events = self.synthetic_events.saturating_add(u64::from(synthetic));
        self.first_observed = self.first_observed.min(timestamp);
        self.last_observed = self.last_observed.max(timestamp);
        self.gap_count_saturated |= self.observed_sequence_gaps.checked_add(gap).is_none();
        self.observed_sequence_gaps = self.observed_sequence_gaps.saturating_add(gap);
    }
}

pub fn summarize_captures(events: &[SecurityEvent]) -> Vec<CaptureCoverage> {
    let mut captures = BTreeMap::new();
    for event in events {
        let Some(source) = &event.source else {
            continue;
        };
        let summary = captures
            .entry(&source.session_id)
            .or_insert_with(|| CaptureCoverage::new(&source.session_id, event.timestamp));
        summary.observe(
            event.timestamp,
            event
                .attributes
                .get("source_sequence_gap")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            source.synthetic,
        );
    }
    captures.into_values().collect()
}

pub fn retain_relevant_captures(captures: &mut Vec<CaptureCoverage>, events: &[SecurityEvent]) {
    let sessions: BTreeSet<_> = events
        .iter()
        .filter_map(|event| {
            event
                .source
                .as_ref()
                .map(|source| source.session_id.as_str())
        })
        .collect();
    captures.retain(|capture| sessions.contains(capture.session_id.as_str()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_context_handles_out_of_order_input_and_marks_saturated_gap_counts() {
        let start: DateTime<Utc> = "2026-11-12T10:00:00Z".parse().unwrap();
        let end = start + chrono::Duration::seconds(10);
        let mut summary = CaptureCoverage::new("capture", end);
        summary.observe(end, u64::MAX, true);
        summary.observe(start, 1, false);
        assert_eq!(summary.events_observed, 2);
        assert_eq!(summary.synthetic_events, 1);
        assert_eq!(summary.first_observed, start);
        assert_eq!(summary.last_observed, end);
        assert_eq!(summary.observed_sequence_gaps, u64::MAX);
        assert!(summary.gap_count_saturated);
    }
}
