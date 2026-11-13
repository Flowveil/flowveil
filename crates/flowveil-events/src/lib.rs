// Licensed under the Apache License, Version 2.0.

pub mod batch;
pub mod coverage;
pub mod limits;
pub mod query;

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
    #[error("invalid event field {0}: {1}")]
    InvalidField(&'static str, &'static str),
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
        if let Some(parent) = self
            .process
            .as_ref()
            .and_then(|p| p.parent_instance_id.as_deref())
        {
            if parent.trim().is_empty() || parent == self.process_instance_id {
                return Err(EventError::InvalidField(
                    "process.parent_instance_id",
                    "must identify a distinct, nonempty parent instance",
                ));
            }
        }
        // Preserve readable 1.0 imports; enforce event-specific fields for 1.1.
        if self.schema_version == SCHEMA_VERSION {
            match self.event_type {
                EventType::FileAccess => self.require_choice(
                    "operation",
                    &[
                        "open", "read", "write", "close", "create", "rename", "unlink", "metadata",
                    ],
                )?,
                EventType::NetworkConnect => {
                    self.require_choice("direction", &["inbound", "outbound"])?
                }
                EventType::NetworkTransfer => {
                    self.require_choice("direction", &["inbound", "outbound"])?;
                    let field = if self.attribute("direction") == Some("outbound") {
                        "bytes_sent"
                    } else {
                        "bytes_received"
                    };
                    if self
                        .attributes
                        .get(field)
                        .and_then(serde_json::Value::as_u64)
                        .is_none()
                    {
                        return Err(EventError::InvalidField(
                            field,
                            "must be an unsigned integer byte delta",
                        ));
                    }
                }
                _ => {}
            }
        }
        for field in [
            "bytes_sent",
            "bytes_received",
            "bytes_read",
            "bytes_written",
            "source_sequence_gap",
            "open_flags",
            "device",
            "inode",
        ] {
            if self
                .attributes
                .get(field)
                .is_some_and(|value| value.as_u64().is_none())
            {
                return Err(EventError::InvalidField(
                    field,
                    "must be an unsigned integer",
                ));
            }
        }
        for field in ["path_truncated", "read_capable"] {
            if self
                .attributes
                .get(field)
                .is_some_and(|value| !value.is_boolean())
            {
                return Err(EventError::InvalidField(field, "must be a boolean"));
            }
        }
        Ok(())
    }

    fn require_choice(&self, field: &'static str, choices: &[&str]) -> Result<(), EventError> {
        if self
            .attribute(field)
            .is_some_and(|value| choices.contains(&value))
        {
            return Ok(());
        }
        Err(EventError::InvalidField(
            field,
            "missing or unsupported value",
        ))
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
    #[test]
    fn rejects_malformed_event_specific_fields() {
        let base: SecurityEvent = serde_json::from_str(
            include_str!("../../../samples/synthetic-events.jsonl")
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        for value in [
            serde_json::json!(null),
            serde_json::json!(17),
            serde_json::json!("raed"),
        ] {
            let mut event = base.clone();
            event.attributes.insert("operation".into(), value);
            assert!(event.validate().is_err());
        }
        for value in [
            serde_json::json!(null),
            serde_json::json!(0),
            serde_json::json!("false"),
        ] {
            let mut event = base.clone();
            event.attributes.insert("read_capable".into(), value);
            assert!(event.validate().is_err());
            event.schema_version = "1.0".into();
            assert!(event.validate().is_err());
        }
        for value in [true, false] {
            let mut event = base.clone();
            event
                .attributes
                .insert("read_capable".into(), serde_json::json!(value));
            event.validate().unwrap();
        }
        let mut event = base;
        event.event_type = EventType::NetworkTransfer;
        event
            .attributes
            .insert("direction".into(), serde_json::json!("outbound"));
        for value in [
            serde_json::json!(-1),
            serde_json::json!("512"),
            serde_json::json!(1.5),
            serde_json::json!(null),
        ] {
            event.attributes.insert("bytes_sent".into(), value);
            assert!(event.validate().is_err());
        }
        event
            .attributes
            .insert("bytes_sent".into(), serde_json::json!(0));
        event.validate().unwrap();
        event
            .attributes
            .insert("path_truncated".into(), serde_json::json!("false"));
        assert!(event.validate().is_err());
    }

    #[test]
    fn rejects_self_parent_identity() {
        let mut event: SecurityEvent = serde_json::from_str(
            include_str!("../../../samples/synthetic-events.jsonl")
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        event.process.as_mut().unwrap().parent_instance_id =
            Some(event.process_instance_id.clone());
        assert!(event.validate().is_err());
    }
}
