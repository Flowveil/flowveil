// Licensed under the Apache License, Version 2.0.

use chrono::Duration;
use flowveil_events::{EventType, Outcome, SecurityEvent};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path};

pub const RULE_ID: &str = "FV-PRIV-001";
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
    let mut seen = HashSet::new();
    for event in events {
        event.validate().map_err(|e| e.to_string())?;
        if !seen.insert(&event.event_id) {
            return Err(format!("duplicate event_id: {}", event.event_id));
        }
    }
    let mut ordered: Vec<_> = events.iter().collect();
    ordered.sort_by(|a, b| (a.timestamp, &a.event_id).cmp(&(b.timestamp, &b.event_id)));
    let mut accesses = HashMap::new();
    let mut findings = Vec::new();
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
            if !matches!(event.attribute("operation"), Some("read" | "open")) {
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
            accesses.insert(key, (event, basis));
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
        let Some((access, basis)) = accesses.get(&key) else {
            continue;
        };
        if event.timestamp - access.timestamp > Duration::seconds(window_seconds) {
            continue;
        }
        let value = format!("{rule_id}:{}:{}", access.event_id, event.event_id);
        let id = format!("FV-{:x}", Sha256::digest(value.as_bytes()));
        findings.push(Finding {
            finding_id: id[..15].to_string(),
            rule_id: rule_id.into(),
            severity: "medium".into(),
            confidence: "low".into(),
            status: "candidate".into(),
            application_id: event.application_id.clone(),
            summary: summary.into(),
            evidence_event_ids: vec![access.event_id.clone(), event.event_id.clone()],
            sensitivity_basis: (*basis).into(),
            limitation: LIMITATION.into(),
        });
    }
    Ok(findings)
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
        assert!(audit(&events, 30).unwrap().is_empty());
        events[1].attributes.insert("bytes_sent".into(), json!(512));
        let findings = audit(&events, 30).unwrap();
        assert_eq!(findings[0].rule_id, "FV-PRIV-002");
        events[1].attributes.insert("bytes_sent".into(), json!(0));
        assert!(audit(&events, 30).unwrap().is_empty());
    }
}
