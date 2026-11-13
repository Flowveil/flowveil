// Licensed under the Apache License, Version 2.0.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

pub const SCHEMA_VERSION: &str = "1.1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    #[serde(rename = "file.access")]
    FileAccess,
    #[serde(rename = "network.connect")]
    NetworkConnect,
    #[serde(rename = "process.exec")]
    ProcessExec,
    #[serde(rename = "process.fork")]
    ProcessFork,
    #[serde(rename = "process.exit")]
    ProcessExit,
    #[serde(rename = "network.transfer")]
    NetworkTransfer,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    #[default]
    Unknown,
    Attempt,
    Success,
    Failure,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EventSource {
    pub collector: String,
    /// Identifies one capture on one host and boot. Never reuse across captures.
    pub session_id: String,
    pub sequence: Option<u64>,
    #[serde(default)]
    pub synthetic: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProcessContext {
    pub pid: u32,
    pub executable: String,
    pub parent_instance_id: Option<String>,
    pub user_id: Option<u32>,
    pub started_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SecurityEvent {
    pub schema_version: String,
    pub event_id: String,
    pub timestamp: DateTime<Utc>,
    pub event_type: EventType,
    pub application_id: String,
    /// Must uniquely identify a process lifetime, not merely an OS PID.
    pub process_instance_id: String,
    pub resource: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<EventSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessContext>,
    #[serde(default)]
    pub outcome: Outcome,
    #[serde(default)]
    pub attributes: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Error)]
pub enum EventError {
    #[error("unsupported event schema: {0}")]
    UnsupportedSchema(String),
    #[error("event field {0} must not be empty")]
    EmptyField(&'static str),
    #[error("schema 1.1 requires event source and process context")]
    MissingContext,
}

impl SecurityEvent {
    pub fn validate(&self) -> Result<(), EventError> {
        if !matches!(self.schema_version.as_str(), "1.0" | SCHEMA_VERSION) {
            return Err(EventError::UnsupportedSchema(self.schema_version.clone()));
        }
        if self.schema_version == SCHEMA_VERSION
            && (self.source.is_none() || self.process.is_none())
        {
            return Err(EventError::MissingContext);
        }
        if let Some(source) = &self.source {
            for (name, value) in [
                ("source.collector", &source.collector),
                ("source.session_id", &source.session_id),
            ] {
                if value.trim().is_empty() {
                    return Err(EventError::EmptyField(name));
                }
            }
        }
        if let Some(process) = &self.process {
            if process.executable.trim().is_empty() {
                return Err(EventError::EmptyField("process.executable"));
            }
        }
        for (name, value) in [
            ("event_id", &self.event_id),
            ("application_id", &self.application_id),
            ("process_instance_id", &self.process_instance_id),
            ("resource", &self.resource),
        ] {
            if value.trim().is_empty() {
                return Err(EventError::EmptyField(name));
            }
        }
        Ok(())
    }

    pub fn attribute(&self, key: &str) -> Option<&str> {
        self.attributes.get(key).and_then(serde_json::Value::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_existing_jsonl_schema() {
        let event: SecurityEvent = serde_json::from_str(concat!(
            r#"{"schema_version":"1.0","event_id":"e1","timestamp":"2026-11-12T10:00:00Z","event_type":"file.access", "#,
            r#""application_id":"app","process_instance_id":"instance","resource":"redacted","attributes":{"operation":"read"}}"#
        )).unwrap();
        event.validate().unwrap();
        assert_eq!(event.attribute("operation"), Some("read"));
    }

    #[test]
    fn rejects_blank_identity() {
        let mut event: SecurityEvent = serde_json::from_str(
            include_str!("../../../samples/synthetic-events.jsonl")
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        event.process_instance_id.clear();
        assert!(event.validate().is_err());
    }

    #[test]
    fn version_1_1_requires_provenance_and_process_context() {
        let mut event: SecurityEvent = serde_json::from_str(
            include_str!("../../../samples/synthetic-events.jsonl")
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        event.validate().unwrap();
        event.source = None;
        assert!(matches!(event.validate(), Err(EventError::MissingContext)));
        event.schema_version = "1.0".into();
        event.process = None;
        event.validate().unwrap();
        event.schema_version = "9.0".into();
        assert!(matches!(
            event.validate(),
            Err(EventError::UnsupportedSchema(_))
        ));
    }
}
