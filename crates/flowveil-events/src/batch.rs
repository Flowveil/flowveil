// Licensed under the Apache License, Version 2.0.

use crate::{
    coverage::{summarize_captures, CaptureCoverage},
    EventError, SecurityEvent,
};
use chrono::{DateTime, Utc};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use thiserror::Error;

type ProcessKey<'a> = (Option<&'a str>, &'a str);
type ProcessIdentity = (u32, Option<DateTime<Utc>>);

#[derive(Debug)]
pub struct EventBatch {
    pub events: Vec<SecurityEvent>,
    pub captures: Vec<CaptureCoverage>,
}

impl EventBatch {
    pub fn new(events: Vec<SecurityEvent>) -> Self {
        let captures = summarize_captures(&events);
        Self { events, captures }
    }
}

#[derive(Debug, Error)]
pub enum BatchError {
    #[error("event {event_id}: {error}")]
    Event { event_id: String, error: EventError },
    #[error("duplicate event_id: {0}")]
    DuplicateEvent(String),
    #[error("conflicting {field} for process instance {instance} in capture {session}")]
    ProcessIdentity {
        field: &'static str,
        instance: String,
        session: String,
    },
    #[error("duplicate source sequence {sequence} for collector {collector} in capture {session}")]
    DuplicateSequence {
        collector: String,
        session: String,
        sequence: u64,
    },
}

/// Validate relationships between individually valid observations. This detects
/// contradictions in imported claims; it does not authenticate their origin.
pub fn validate_batch(events: &[SecurityEvent]) -> Result<(), BatchError> {
    let mut ids = HashSet::new();
    let mut sequences = HashSet::new();
    let mut processes: HashMap<ProcessKey<'_>, ProcessIdentity> = HashMap::new();
    for event in events {
        event.validate().map_err(|error| BatchError::Event {
            event_id: event.event_id.clone(),
            error,
        })?;
        if !ids.insert(&event.event_id) {
            return Err(BatchError::DuplicateEvent(event.event_id.clone()));
        }
        if let Some(source) = &event.source {
            if let Some(sequence) = source.sequence {
                if !sequences.insert((&source.session_id, &source.collector, sequence)) {
                    return Err(BatchError::DuplicateSequence {
                        collector: source.collector.clone(),
                        session: source.session_id.clone(),
                        sequence,
                    });
                }
            }
        }
        let Some(context) = &event.process else {
            continue;
        };
        let session = event
            .source
            .as_ref()
            .map(|source| source.session_id.as_str());
        let key = (session, event.process_instance_id.as_str());
        let known = processes
            .entry(key)
            .or_insert((context.pid, context.started_at));
        let conflict = |field| BatchError::ProcessIdentity {
            field,
            instance: event.process_instance_id.clone(),
            session: session.unwrap_or("legacy/unknown").into(),
        };
        if known.0 != context.pid {
            return Err(conflict("PID"));
        }
        if let (Some(previous), Some(current)) = (known.1, context.started_at) {
            if previous != current {
                return Err(conflict("start time"));
            }
        }
        if known.1.is_none() {
            known.1 = context.started_at;
        }
    }
    Ok(())
}

/// A total display order. Source grouping makes the comparator transitive when
/// multiple collectors share a timestamp. Display order is not causal evidence.
pub fn event_order(a: &SecurityEvent, b: &SecurityEvent) -> Ordering {
    a.timestamp
        .cmp(&b.timestamp)
        .then_with(|| source_key(a).cmp(&source_key(b)))
        .then_with(|| a.event_id.cmp(&b.event_id))
}

fn source_key(event: &SecurityEvent) -> Option<(&str, &str, Option<u64>)> {
    event.source.as_ref().map(|source| {
        (
            source.session_id.as_str(),
            source.collector.as_str(),
            source.sequence,
        )
    })
}

/// Equal wall-clock timestamps require comparable source sequence numbers.
/// Event IDs never establish that one observation happened before another.
pub fn precedes(access: &SecurityEvent, activity: &SecurityEvent) -> bool {
    if access.timestamp < activity.timestamp {
        return true;
    }
    if access.timestamp != activity.timestamp {
        return false;
    }
    let (Some(left), Some(right)) = (&access.source, &activity.source) else {
        return false;
    };
    if left.session_id != right.session_id || left.collector != right.collector {
        return false;
    }
    matches!((left.sequence, right.sequence), (Some(a), Some(b)) if a < b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events() -> Vec<SecurityEvent> {
        include_str!("../../../samples/synthetic-events.jsonl")
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn rejects_conflicting_pid_and_start_time_without_rejecting_missing_metadata() {
        let original = events();
        let mut input = original.clone();
        input[1].process.as_mut().unwrap().pid += 1;
        assert!(matches!(
            validate_batch(&input),
            Err(BatchError::ProcessIdentity { field: "PID", .. })
        ));
        let mut input = original.clone();
        input[1].process.as_mut().unwrap().started_at =
            Some("2026-11-12T10:00:01Z".parse().unwrap());
        assert!(matches!(
            validate_batch(&input),
            Err(BatchError::ProcessIdentity {
                field: "start time",
                ..
            })
        ));
        let mut input = original;
        input[0].process.as_mut().unwrap().started_at = None;
        validate_batch(&input).unwrap();
    }

    #[test]
    fn process_identity_is_scoped_to_capture_and_sequence_to_collector() {
        let mut input = events();
        input[1].process.as_mut().unwrap().pid += 1;
        input[1].source.as_mut().unwrap().session_id = "another-capture".into();
        validate_batch(&input).unwrap();
        let mut input = events();
        input[1].source.as_mut().unwrap().sequence = input[0].source.as_ref().unwrap().sequence;
        assert!(matches!(
            validate_batch(&input),
            Err(BatchError::DuplicateSequence { .. })
        ));
        input[1].source.as_mut().unwrap().collector = "another-collector".into();
        validate_batch(&input).unwrap();
    }

    #[test]
    fn sequence_order_disambiguates_ties_but_ids_and_unrelated_sources_do_not() {
        let mut input = events();
        input[1].timestamp = input[0].timestamp;
        input[0].event_id = "z-file".into();
        input[1].event_id = "a-network".into();
        assert!(precedes(&input[0], &input[1]));
        assert_eq!(event_order(&input[0], &input[1]), Ordering::Less);
        input[1].source.as_mut().unwrap().collector = "another-collector".into();
        assert!(!precedes(&input[0], &input[1]));
        input[1].source = None;
        assert!(!precedes(&input[0], &input[1]));
    }
}
