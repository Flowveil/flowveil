// Licensed under the Apache License, Version 2.0.

pub mod assets;
use chrono::Duration;
use flowveil_events::{
    batch::{event_order, precedes, validate_batch},
    EventType, Outcome, SecurityEvent,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Component, Path};

pub const RULE_ID: &str = "FV-PRIV-001";
pub const DEFAULT_MAX_FINDING_BYTES: usize = 16 * 1024 * 1024;
pub const LIMITATION: &str =
    "Temporal correlation only. No file content or data exfiltration has been verified.";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Finding {
    pub finding_id: String,
    pub rule_id: String,
    pub severity: String,
    pub confidence: String,
    pub status: String,
    pub application_id: String,
    pub summary: String,
    pub evidence_event_ids: Vec<String>,
    pub sensitivity_basis: String,
    pub limitation: String,
}

/// A measured read, independent of any subsequent network observation.
/// Borrow input strings so retained metadata stays linear in the event count.
#[derive(Debug, Serialize)]
pub struct SensitiveRead<'a> {
    pub event_id: &'a str,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub session_id: Option<&'a str>,
    pub application_id: &'a str,
    pub process_instance_id: &'a str,
    pub resource: &'a str,
    pub bytes_read: u64,
    pub sensitivity_basis: &'static str,
}

#[derive(Debug, Serialize)]
pub struct AuditResult<'a> {
    pub sensitive_reads: Vec<SensitiveRead<'a>>,
    pub findings: Vec<Finding>,
}

// Preserve an earlier timestamp when a same-time observation has no proven
// ordering relative to a network event. Two observations per key keep this bounded.
#[derive(Default)]
struct AccessHistory<'a> {
    latest: Option<(&'a SecurityEvent, &'static str)>,
    earlier: Option<(&'a SecurityEvent, &'static str)>,
}

pub fn audit(events: &[SecurityEvent], window_seconds: i64) -> Result<Vec<Finding>, String> {
    audit_with_paths(events, window_seconds, &[])
}

/// Classify configured paths without modifying collected events. Path matching is
/// lexical and component-based; it does not resolve symlinks on the analyst's host.
pub fn audit_with_paths(
    events: &[SecurityEvent],
    window_seconds: i64,
    sensitive_paths: &[String],
) -> Result<Vec<Finding>, String> {
    audit_with_paths_and_limit(
        events,
        window_seconds,
        sensitive_paths,
        DEFAULT_MAX_FINDING_BYTES,
    )
}

/// Bound retained finding data before cloning evidence identities. Input limits
/// alone do not bound a long access ID repeated in thousands of findings.
pub fn audit_with_paths_and_limit(
    events: &[SecurityEvent],
    window_seconds: i64,
    sensitive_paths: &[String],
    max_finding_bytes: usize,
) -> Result<Vec<Finding>, String> {
    Ok(inspect(events, window_seconds, sensitive_paths, max_finding_bytes)?.findings)
}

/// Apply a single path policy to both measured reads and candidate correlations.
pub fn inspect<'a>(
    events: &'a [SecurityEvent],
    window_seconds: i64,
    sensitive_paths: &[String],
    max_finding_bytes: usize,
) -> Result<AuditResult<'a>, String> {
    if max_finding_bytes == 0 {
        return Err("max_finding_bytes must be positive".into());
    }
    if !(1..=3600).contains(&window_seconds) {
        return Err("window_seconds must be between 1 and 3600".into());
    }
    for path in sensitive_paths {
        if !Path::new(path).is_absolute()
            || Path::new(path)
                .components()
                .any(|part| part == Component::ParentDir)
        {
            return Err("sensitive paths must be absolute and contain no '..' components".into());
        }
    }
    validate_batch(events).map_err(|error| error.to_string())?;
    let mut ordered: Vec<_> = events.iter().collect();
    ordered.sort_by(|a, b| event_order(a, b));
    let mut accesses: HashMap<_, AccessHistory<'_>> = HashMap::new();
    let mut findings = Vec::new();
    let mut sensitive_reads = Vec::new();
    let mut remaining = max_finding_bytes;
    for event in ordered {
        if matches!(event.outcome, Outcome::Failure | Outcome::Attempt) {
            continue;
        }
        let key = (
            &event.application_id,
            &event.process_instance_id,
            event.source.as_ref().map(|s| &s.session_id),
        );
        if event.event_type == EventType::FileAccess {
            let operation = event.attribute("operation");
            if !matches!(operation, Some("read" | "open")) {
                continue;
            }
            let bytes_read = event
                .attributes
                .get("bytes_read")
                .and_then(serde_json::Value::as_u64);
            if operation == Some("read") && bytes_read == Some(0) {
                continue;
            }
            if operation == Some("open")
                && event
                    .attributes
                    .get("read_capable")
                    .and_then(serde_json::Value::as_bool)
                    == Some(false)
            {
                continue;
            }
            if event
                .attributes
                .get("path_truncated")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
            {
                continue;
            }
            let path = Path::new(&event.resource);
            let from_policy = !path.components().any(|part| part == Component::ParentDir)
                && sensitive_paths.iter().any(|root| path.starts_with(root));
            if !from_policy && event.attribute("sensitivity") != Some("high") {
                continue;
            }
            let basis = if from_policy {
                "configured_path"
            } else {
                "imported_event_attribute"
            };
            if let (Some("read"), Outcome::Success, Some(bytes_read @ 1..)) =
                (operation, event.outcome, bytes_read)
            {
                sensitive_reads.push(SensitiveRead {
                    event_id: &event.event_id,
                    timestamp: event.timestamp,
                    session_id: event
                        .source
                        .as_ref()
                        .map(|source| source.session_id.as_str()),
                    application_id: &event.application_id,
                    process_instance_id: &event.process_instance_id,
                    resource: &event.resource,
                    bytes_read,
                    sensitivity_basis: basis,
                });
            }
            let history = accesses.entry(key).or_default();
            if history
                .latest
                .is_some_and(|(previous, _)| previous.timestamp < event.timestamp)
            {
                history.earlier = history.latest;
            }
            history.latest = Some((event, basis));
            continue;
        }
        if event.attribute("direction") != Some("outbound") {
            continue;
        }
        let (rule_id, summary) = match event.event_type {
            EventType::NetworkConnect => (RULE_ID, "Sensitive file access was followed by an outbound connection observation from the same process instance."),
            EventType::NetworkTransfer if event.attributes.get("bytes_sent").and_then(serde_json::Value::as_u64).is_some_and(|n| n > 0) =>
                ("FV-PRIV-002", "Sensitive file access was followed by observed outbound bytes from the same process instance."),
            _ => continue,
        };
        let Some(history) = accesses.get(&key) else {
            continue;
        };
        let Some((access, basis)) = history
            .latest
            .filter(|(access, _)| precedes(access, event))
            .or_else(|| {
                history
                    .earlier
                    .filter(|(access, _)| precedes(access, event))
            })
        else {
            continue;
        };
        if event.timestamp - access.timestamp > Duration::seconds(window_seconds) {
            continue;
        }
        // Account for owned strings and record/reference storage, including
        // the fixed-length generated ID. This is a data budget, not exact RSS.
        let bytes = [
            rule_id,
            "medium",
            "low",
            "candidate",
            &event.application_id,
            summary,
            &access.event_id,
            &event.event_id,
            basis,
            LIMITATION,
        ]
        .into_iter()
        .try_fold(
            size_of::<Finding>() + 2 * size_of::<String>() + 35,
            |total, value| total.checked_add(value.len()),
        );
        let Some(bytes) = bytes.filter(|bytes| *bytes <= remaining) else {
            return Err(format!("finding data limit exceeded ({max_finding_bytes} bytes); narrow the audit scope or explicitly increase --max-finding-bytes; no complete report was produced"));
        };
        remaining -= bytes;
        findings.push(Finding {
            finding_id: finding_id(rule_id, &access.event_id, &event.event_id),
            rule_id: rule_id.into(),
            severity: "medium".into(),
            confidence: "low".into(),
            status: "candidate".into(),
            application_id: event.application_id.clone(),
            summary: summary.into(),
            evidence_event_ids: vec![access.event_id.clone(), event.event_id.clone()],
            sensitivity_basis: basis.into(),
            limitation: LIMITATION.into(),
        });
    }
    Ok(AuditResult {
        sensitive_reads,
        findings,
    })
}

fn finding_id(rule: &str, access: &str, activity: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"flowveil.finding.v1\0");
    for part in [rule, access, activity] {
        // Event IDs can themselves contain separators, including ':' and NUL.
        // Frame their UTF-8 byte lengths so different pairs cannot concatenate
        // into the same hash input. Retain 128 bits for the displayed identifier.
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part.as_bytes());
    }
    let mut id = format!("FV-{:x}", digest.finalize());
    id.truncate(3 + 32);
    id
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowveil_events::EventSource;
    use serde_json::json;

    fn fixture() -> Vec<SecurityEvent> {
        include_str!("../../../samples/synthetic-events.jsonl")
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn candidate_is_deterministic_and_cites_evidence() {
        let mut events = fixture();
        let findings = audit(&events, 30).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence_event_ids, vec!["evt-01", "evt-02"]);
        assert_eq!(findings[0].status, "candidate");
        assert!(findings[0].limitation.contains("No file content"));
        events.reverse();
        assert_eq!(findings, audit(&events, 30).unwrap());
    }

    #[test]
    fn derived_finding_budget_stops_repeated_large_evidence_ids() {
        let mut events = fixture();
        events.truncate(2);
        events[0].event_id = "a".repeat(64 * 1024);
        let network = events.pop().unwrap();
        for index in 0..400 {
            let mut event = network.clone();
            event.event_id = format!("network-{index}");
            event.source.as_mut().unwrap().sequence = Some(index + 2);
            events.push(event);
        }
        assert!(audit(&events, 30)
            .unwrap_err()
            .contains("finding data limit"));
        assert!(audit_with_paths_and_limit(&events, 30, &[], 0).is_err());
        let admitted = audit_with_paths_and_limit(&events[..2], 30, &[], 128 * 1024).unwrap();
        assert_eq!(admitted.len(), 1);
        assert_eq!(admitted[0].evidence_event_ids[0], events[0].event_id);
        assert!(audit_with_paths_and_limit(&events[..2], 30, &[], 64 * 1024).is_err());
    }

    #[test]
    fn finding_identity_keeps_evidence_id_boundaries_unambiguous() {
        let mut events = fixture();
        events.truncate(2);
        events[0].event_id = "a:b".into();
        events[1].event_id = "c".into();
        let mut next = events.clone();
        next[0].event_id = "a".into();
        next[1].event_id = "b:c".into();
        for (index, event) in next.iter_mut().enumerate() {
            event.timestamp += Duration::seconds(4);
            event.source.as_mut().unwrap().sequence = Some(index as u64 + 3);
        }
        events.extend(next);
        let findings = audit(&events, 30).unwrap();
        assert_eq!(findings.len(), 2);
        assert_ne!(
            findings[0].evidence_event_ids,
            findings[1].evidence_event_ids
        );
        assert_ne!(findings[0].finding_id, findings[1].finding_id);
        events.reverse();
        assert_eq!(findings, audit(&events, 30).unwrap());
    }

    #[test]
    fn rejects_wrong_process_failures_and_out_of_window_events() {
        assert!(audit(&fixture(), 1).unwrap().is_empty());
        assert!(audit(&fixture(), 0).is_err());
        let mut events = fixture();
        events[1].process_instance_id = "reused-pid-new-lifetime".into();
        assert!(audit(&events, 30).unwrap().is_empty());
        for outcome in [Outcome::Attempt, Outcome::Failure] {
            let mut events = fixture();
            events[0].outcome = outcome;
            assert!(audit(&events, 30).unwrap().is_empty());
            let mut events = fixture();
            events[1].outcome = outcome;
            assert!(audit(&events, 30).unwrap().is_empty());
        }
    }

    #[test]
    fn never_correlates_across_capture_sessions() {
        let mut events = fixture();
        for (index, event) in events.iter_mut().enumerate() {
            event.source = Some(EventSource {
                collector: "test".into(),
                session_id: index.to_string(),
                sequence: None,
                synthetic: true,
            });
        }
        assert!(audit(&events, 30).unwrap().is_empty());
    }

    #[test]
    fn policy_matches_path_components_without_mutating_events() {
        let mut events = fixture();
        events[0].attributes.remove("sensitivity");
        events[0].resource = "/Users/test/.ssh/id_ed25519".into();
        let before = events.clone();
        let findings = audit_with_paths(&events, 30, &["/Users/test/.ssh".into()]).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].sensitivity_basis, "configured_path");
        assert_eq!(events, before);
        assert!(audit_with_paths(&events, 30, &["/Users/test/.ss".into()])
            .unwrap()
            .is_empty());
        events[0]
            .attributes
            .insert("path_truncated".into(), json!(true));
        assert!(audit_with_paths(&events, 30, &["/Users/test/.ssh".into()])
            .unwrap()
            .is_empty());
    }

    #[test]
    fn handles_outbound_bytes_on_an_existing_connection() {
        let mut events = fixture();
        events[1].event_type = EventType::NetworkTransfer;
        assert!(audit(&events, 30).is_err());
        events[1].attributes.insert("bytes_sent".into(), json!(512));
        let findings = audit(&events, 30).unwrap();
        assert_eq!(findings[0].rule_id, "FV-PRIV-002");
        events[1].attributes.insert("bytes_sent".into(), json!(0));
        assert!(audit(&events, 30).unwrap().is_empty());
    }

    #[test]
    fn non_readable_opens_do_not_trigger_or_replace_eligible_accesses() {
        let mut events = fixture();
        events.truncate(2);
        events[0]
            .attributes
            .insert("operation".into(), json!("open"));
        for readable in [None, Some(true), Some(false)] {
            events[0].attributes.remove("read_capable");
            if let Some(readable) = readable {
                events[0]
                    .attributes
                    .insert("read_capable".into(), json!(readable));
            }
            assert_eq!(
                audit(&events, 30).unwrap().len(),
                usize::from(readable != Some(false))
            );
        }
        let mut earlier = events[0].clone();
        earlier.event_id = "earlier-read".into();
        earlier.timestamp -= Duration::seconds(1);
        earlier.source.as_mut().unwrap().sequence = Some(0);
        earlier.attributes.insert("operation".into(), json!("read"));
        earlier.attributes.remove("read_capable");
        events.push(earlier);
        let findings = audit(&events, 30).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence_event_ids, ["earlier-read", "evt-02"]);
    }

    #[test]
    fn zero_byte_reads_do_not_replace_actual_reads_or_start_a_candidate() {
        let mut events = fixture();
        events.truncate(2);
        events[0].attributes.insert("bytes_read".into(), json!(42));
        let mut eof = events[0].clone();
        eof.event_id = "end-of-file".into();
        eof.timestamp += Duration::seconds(1);
        eof.source.as_mut().unwrap().sequence = Some(2);
        eof.attributes.insert("bytes_read".into(), json!(0));
        events[1].source.as_mut().unwrap().sequence = Some(3);
        events.push(eof);
        let findings = audit(&events, 30).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence_event_ids, ["evt-01", "evt-02"]);
        events.remove(0);
        assert!(audit(&events, 30).unwrap().is_empty());
        // Older imports can report a read without measuring its byte count.
        events[1].attributes.remove("bytes_read");
        assert_eq!(audit(&events, 30).unwrap().len(), 1);
    }

    #[test]
    fn tied_observations_use_source_sequence_and_never_event_ids() {
        let mut events = fixture();
        events[1].timestamp = events[0].timestamp;
        events[0].event_id = "z-file".into();
        events[1].event_id = "a-network".into();
        assert_eq!(audit(&events, 30).unwrap().len(), 1);
        events[0].event_id = "a-file".into();
        events[1].event_id = "z-network".into();
        assert_eq!(audit(&events, 30).unwrap().len(), 1);
        events[0].source.as_mut().unwrap().sequence = Some(2);
        events[1].source.as_mut().unwrap().sequence = Some(1);
        assert!(audit(&events, 30).unwrap().is_empty());
        events[0].source.as_mut().unwrap().sequence = None;
        events[1].source.as_mut().unwrap().sequence = None;
        assert!(audit(&events, 30).unwrap().is_empty());
    }

    #[test]
    fn incomparable_tie_preserves_an_earlier_eligible_access() {
        let mut events = fixture();
        let mut ambiguous = events[0].clone();
        ambiguous.event_id = "ambiguous-access".into();
        ambiguous.timestamp = events[1].timestamp;
        ambiguous.source.as_mut().unwrap().collector = "a-unrelated-source".into();
        events.push(ambiguous);
        let findings = audit(&events, 30).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence_event_ids, ["evt-01", "evt-02"]);
        events.remove(0);
        assert!(audit(&events, 30).unwrap().is_empty());
    }

    #[test]
    fn contradictory_identity_is_an_error_instead_of_a_finding() {
        let mut events = fixture();
        events[1].process.as_mut().unwrap().pid += 1;
        assert!(audit(&events, 30).unwrap_err().contains("conflicting PID"));
    }
}
