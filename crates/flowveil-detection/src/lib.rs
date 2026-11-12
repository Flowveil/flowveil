// Licensed under the Apache License, Version 2.0.

use chrono::Duration;
use flowveil_events::{EventType, SecurityEvent};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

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
    pub limitation: String,
}

/// Report correlation candidates; no inference about transferred payloads.
pub fn audit(events: &[SecurityEvent], window_seconds: i64) -> Result<Vec<Finding>, String> {
    if !(1..=3600).contains(&window_seconds) {
        return Err("window_seconds must be between 1 and 3600".into());
    }
    let mut ordered = events.to_vec();
    ordered.sort_by(|a, b| (a.timestamp, &a.event_id).cmp(&(b.timestamp, &b.event_id)));
    let mut seen = HashSet::new();
    let mut findings = Vec::new();
    for connection in ordered.iter().filter(|e| e.event_type == EventType::NetworkConnect
        && e.attribute("direction") == Some("outbound")) {
        let candidate = ordered.iter().filter(|access| {
            access.event_type == EventType::FileAccess
                && access.attribute("sensitivity") == Some("high")
                && matches!(access.attribute("operation"), Some("read" | "open"))
                && access.application_id == connection.application_id
                && access.process_instance_id == connection.process_instance_id
                && connection.timestamp - access.timestamp >= Duration::zero()
                && connection.timestamp - access.timestamp <= Duration::seconds(window_seconds)
        }).last();
        if let Some(access) = candidate {
            if !seen.insert((access.event_id.clone(), connection.event_id.clone())) {
                continue;
            }
            let value = format!("{RULE_ID}:{}:{}", access.event_id, connection.event_id);
            let id = format!("FV-{:x}", Sha256::digest(value.as_bytes()));
            findings.push(Finding {
                finding_id: id[..15].to_string(),
                rule_id: RULE_ID.into(), severity: "medium".into(),
                confidence: "low".into(), status: "candidate".into(),
                application_id: connection.application_id.clone(),
                summary: "Sensitive file access was followed by an outbound connection from the same process instance.".into(),
                evidence_event_ids: vec![access.event_id.clone(), connection.event_id.clone()],
                limitation: LIMITATION.into(),
            });
        }
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Vec<SecurityEvent> {
        include_str!("../../../samples/synthetic-events.jsonl").lines()
            .map(|line| serde_json::from_str(line).unwrap()).collect()
    }

    #[test]
    fn detects_candidate_with_explicit_limitation() {
        let findings = audit(&fixture(), 30).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence_event_ids, vec!["evt-01".to_string(), "evt-02".to_string()]);
        assert_eq!(findings[0].status, "candidate");
        assert!(findings[0].limitation.contains("No file content"));
    }

    #[test]
    fn rejects_out_of_window_and_invalid_window() {
        assert!(audit(&fixture(), 1).unwrap().is_empty());
        assert!(audit(&fixture(), 0).is_err());
    }
}
