// Licensed under the Apache License, Version 2.0.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

pub const SCHEMA_VERSION: &str = "1.0";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    #[serde(rename = "file.access")]
    FileAccess,
    #[serde(rename = "network.connect")]
    NetworkConnect,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    #[serde(default)]
    pub attributes: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Error)]
pub enum EventError {
    #[error("unsupported event schema: {0}")]
    UnsupportedSchema(String),
    #[error("event field {0} must not be empty")]
    EmptyField(&'static str),
}

impl SecurityEvent {
    pub fn validate(&self) -> Result<(), EventError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(EventError::UnsupportedSchema(self.schema_version.clone()));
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
        let mut event: SecurityEvent = serde_json::from_str(include_str!("../../../samples/synthetic-events.jsonl")
            .lines().next().unwrap()).unwrap();
        event.process_instance_id.clear();
        assert!(event.validate().is_err());
    }
}
