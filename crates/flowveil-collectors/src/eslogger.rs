// Licensed under the Apache License, Version 2.0.

use crate::{Collector, CollectorError};
use flowveil_events::limits::{InputBudget, InputLimits};
use flowveil_events::{
    EventSource, EventType, Outcome, ProcessContext, SecurityEvent, SCHEMA_VERSION,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, Read};

/// Offline adapter, not a privileged client or a stable Apple wire protocol.
/// Accepts consecutive JSON objects, including eslogger's pretty-printed output.
pub struct EsloggerCollector<R: BufRead> {
    reader: R,
    budget: InputBudget,
    session: String,
    synthetic: bool,
    previous_sequence: Option<u64>,
    pub observed_sequence_gaps: u64,
}

impl<R: BufRead> EsloggerCollector<R> {
    pub fn new(reader: R, session: &str, synthetic: bool) -> Result<Self, CollectorError> {
        Self::with_limits(reader, session, synthetic, InputLimits::default())
    }

    pub fn with_limits(
        reader: R,
        session: &str,
        synthetic: bool,
        limits: InputLimits,
    ) -> Result<Self, CollectorError> {
        if session.len() > 128 {
            return Err(invalid("session must be at most 128 bytes"));
        }
        if session.is_empty()
            || !session
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err(invalid(
                "session must contain only ASCII letters, digits, hyphens or underscores",
            ));
        }
        Ok(Self {
            reader,
            budget: InputBudget::new(limits),
            session: session.into(),
            synthetic,
            previous_sequence: None,
            observed_sequence_gaps: 0,
        })
    }

    fn identity(&self, token: &Value) -> Result<String, CollectorError> {
        let pid = number(token, "/pid")?;
        let version = number(token, "/pidversion")?;
        Ok(format!("{}:{pid}:{version}", self.session))
    }

    fn normalize(&mut self, raw: Value) -> Result<SecurityEvent, CollectorError> {
        if raw.get("schema_version").and_then(Value::as_u64) != Some(1) {
            return Err(invalid("unsupported eslogger schema_version; expected 1"));
        }
        if raw.get("action_type").and_then(Value::as_u64) != Some(1) {
            return Err(invalid("only eslogger NOTIFY records are supported"));
        }
        let sequence = number(&raw, "/global_seq_num")?;
        let mut gap = 0;
        if let Some(previous) = self.previous_sequence {
            if sequence <= previous {
                return Err(invalid(
                    "eslogger sequence reset or duplicate; use one ordered capture per session",
                ));
            }
            gap = sequence - previous - 1;
        }
        let event = raw
            .get("event")
            .and_then(Value::as_object)
            .ok_or_else(|| invalid("missing event object"))?;
        if event.len() != 1 {
            return Err(invalid("expected exactly one eslogger event kind"));
        }
        let (kind, detail) = event.iter().next().unwrap();
        let (event_type, process, outcome) = match kind.as_str() {
            "exec" => (EventType::ProcessExec, &detail["target"], Outcome::Success),
            "fork" => (EventType::ProcessFork, &detail["child"], Outcome::Success),
            "exit" => (EventType::ProcessExit, &raw["process"], Outcome::Success),
            "open" => (EventType::FileAccess, &raw["process"], Outcome::Unknown),
            _ => {
                return Err(invalid(
                    "unsupported eslogger event; capture only exec fork exit open",
                ))
            }
        };
        let token = &process["audit_token"];
        if process
            .pointer("/executable/path_truncated")
            .and_then(Value::as_bool)
            == Some(true)
        {
            return Err(invalid(
                "truncated executable path cannot establish application identity",
            ));
        }
        let process_instance_id = self.identity(token)?;
        let executable = string(process, "/executable/path")?.to_string();
        let parent_instance_id = if kind == "fork" {
            Some(self.identity(&raw["process"]["audit_token"])?)
        } else {
            process
                .get("parent_audit_token")
                .filter(|v| !v.is_null())
                .map(|v| self.identity(v))
                .transpose()?
        };
        let mut attributes = BTreeMap::new();
        attributes.insert("source_sequence_gap".into(), json!(gap));
        for key in ["signing_id", "team_id", "is_platform_binary"] {
            if let Some(value) = process.get(key).filter(|v| !v.is_null()) {
                attributes.insert(key.into(), value.clone());
            }
        }
        let mut resource = executable.clone();
        if kind == "open" {
            resource = string(detail, "/file/path")?.to_string();
            attributes.insert("operation".into(), json!("open"));
            if let Some(flags) = detail.get("fflag").and_then(Value::as_u64) {
                // Endpoint Security reports kernel FREAD (1) / FWRITE (2),
                // not the O_RDONLY (0) / O_WRONLY (1) open syscall encoding.
                // Event-only descriptors do not grant data-read access.
                const FREAD: u64 = 1;
                const O_EVTONLY: u64 = 0x8000;
                attributes.insert(
                    "read_capable".into(),
                    json!(flags & FREAD != 0 && flags & O_EVTONLY == 0),
                );
            }
            for (path, name) in [
                ("/fflag", "open_flags"),
                ("/file/stat/st_dev", "device"),
                ("/file/stat/st_ino", "inode"),
                ("/file/path_truncated", "path_truncated"),
            ] {
                if let Some(value) = detail.pointer(path) {
                    attributes.insert(name.into(), value.clone());
                }
            }
        }
        if kind == "exit" {
            if let Some(status) = detail.get("stat") {
                attributes.insert("wait_status".into(), status.clone());
            }
        }
        let started_at = process
            .get("start_time")
            .filter(|v| !v.is_null())
            .map(|value| {
                let text = value
                    .as_str()
                    .ok_or_else(|| invalid("start_time must be an RFC3339 timestamp"))?;
                text.parse().map_err(|_| invalid("invalid start_time"))
            })
            .transpose()?;
        let event = SecurityEvent {
            schema_version: SCHEMA_VERSION.into(),
            event_id: format!("eslogger:{}:{sequence}", self.session),
            timestamp: string(&raw, "/time")?
                .parse()
                .map_err(|_| invalid("invalid time"))?,
            event_type,
            // Path identity is explicit; bundle ownership/signature trust is not inferred.
            application_id: executable.clone(),
            process_instance_id,
            resource,
            source: Some(EventSource {
                collector: "macos.eslogger.import".into(),
                session_id: self.session.clone(),
                sequence: Some(sequence),
                synthetic: self.synthetic,
            }),
            process: Some(ProcessContext {
                pid: u32::try_from(number(token, "/pid")?)
                    .map_err(|_| invalid("PID exceeds u32"))?,
                executable,
                parent_instance_id,
                user_id: token
                    .get("euid")
                    .and_then(Value::as_u64)
                    .map(u32::try_from)
                    .transpose()
                    .map_err(|_| invalid("UID exceeds u32"))?,
                started_at,
            }),
            outcome,
            attributes,
        };
        event.validate().map_err(|e| invalid(&e.to_string()))?;
        self.previous_sequence = Some(sequence);
        self.observed_sequence_gaps += gap;
        Ok(event)
    }
}

impl<R: BufRead> Collector for EsloggerCollector<R> {
    fn next_event(&mut self) -> Result<Option<SecurityEvent>, CollectorError> {
        // Skip whitespace with the same total-input budget, then deserialize exactly
        // one object through a limited reader. Never collect an unbounded raw Value.
        loop {
            let buffer = self.reader.fill_buf()?;
            if buffer.is_empty() {
                return Ok(None);
            }
            let whitespace = buffer
                .iter()
                .take_while(|byte| byte.is_ascii_whitespace())
                .count();
            if whitespace == 0 {
                if buffer[0] != b'{' {
                    return Err(invalid("eslogger input must contain JSON objects"));
                }
                break;
            }
            self.budget.add_bytes(whitespace)?;
            self.reader.consume(whitespace);
        }
        let allowance = self
            .budget
            .remaining_bytes()
            .min(self.budget.limits.max_record_bytes);
        let mut limited = self.reader.by_ref().take(allowance as u64 + 1);
        let parsed = Value::deserialize(&mut serde_json::Deserializer::from_reader(&mut limited));
        let consumed = (allowance as u64 + 1 - limited.limit()) as usize;
        self.budget.add_bytes(consumed)?;
        self.budget.add_record(consumed)?;
        let raw = parsed.map_err(|error| invalid(&format!("invalid eslogger JSON: {error}")))?;
        self.normalize(raw).map(Some)
    }
}

fn invalid(message: &str) -> CollectorError {
    CollectorError::Invalid(message.into())
}

fn string<'a>(value: &'a Value, path: &str) -> Result<&'a str, CollectorError> {
    value
        .pointer(path)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| invalid(&format!("missing or invalid {path}")))
}

fn number(value: &Value, path: &str) -> Result<u64, CollectorError> {
    value
        .pointer(path)
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid(&format!("missing or invalid {path}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Value {
        json!({"schema_version": 1, "action_type": 1, "global_seq_num": 8,
            "time": "2026-11-12T10:00:00Z",
            "process": {"audit_token": {"pid": 42, "pidversion": 3, "euid": 501},
                "executable": {"path": "/Applications/Example.app/Contents/MacOS/Example"}},
            "event": {"open": {"fflag": 1, "file": {"path": "/Users/example/.ssh/id_ed25519"}}}})
    }

    fn parse(raw: &Value) -> SecurityEvent {
        let data = serde_json::to_vec_pretty(raw).unwrap();
        EsloggerCollector::new(data.as_slice(), "test", true)
            .unwrap()
            .next_event()
            .unwrap()
            .unwrap()
    }

    #[test]
    fn open_is_not_reported_as_read_and_secrets_are_not_copied() {
        let mut raw = record();
        raw["event"]["open"]["args"] = json!(["--token=secret"]);
        let event = parse(&raw);
        assert_eq!(event.attribute("operation"), Some("open"));
        assert_eq!(event.outcome, Outcome::Unknown);
        assert_eq!(event.process_instance_id, "test:42:3");
        assert!(event.source.as_ref().unwrap().synthetic);
        assert!(!serde_json::to_string(&event).unwrap().contains("secret"));
    }

    #[test]
    fn open_read_capability_uses_kernel_fflags_and_preserves_missing_flags() {
        let mut raw = record();
        for (flags, readable) in [
            (0, false),
            (1, true),
            (2, false),
            (3, true),
            (0x102, false),
            (0x8001, false),
            (0x8003, false),
            (0x40000000, false),
        ] {
            raw["event"]["open"]["fflag"] = json!(flags);
            let event = parse(&raw);
            assert_eq!(event.attributes["read_capable"], json!(readable));
            assert_eq!(event.attributes["open_flags"], json!(flags));
            assert_eq!(event.attribute("operation"), Some("open"));
            assert_eq!(event.outcome, Outcome::Unknown);
        }
        raw["event"]["open"]
            .as_object_mut()
            .unwrap()
            .remove("fflag");
        assert!(!parse(&raw).attributes.contains_key("read_capable"));
    }

    #[test]
    fn exec_uses_target_and_fork_uses_child_identity() {
        let mut raw = record();
        let mut target = raw["process"].clone();
        target["audit_token"]["pidversion"] = json!(4);
        target["executable"]["path"] = json!("/usr/bin/child");
        raw["event"] =
            json!({"exec": {"target": target, "args": ["secret"], "env": ["TOKEN=secret"]}});
        let event = parse(&raw);
        assert_eq!(event.process_instance_id, "test:42:4");
        assert_eq!(event.application_id, "/usr/bin/child");
        assert!(!serde_json::to_string(&event).unwrap().contains("secret"));
        raw["event"] = json!({"fork": {"child": target}});
        assert_eq!(
            parse(&raw).process.unwrap().parent_instance_id.as_deref(),
            Some("test:42:3")
        );
    }

    #[test]
    fn preserves_gaps_and_rejects_sequence_resets() {
        let first = record();
        let mut second = record();
        second["global_seq_num"] = json!(11);
        let data = format!("{first}\n{second}\n{first}");
        let mut reader = EsloggerCollector::new(data.as_bytes(), "test", true).unwrap();
        reader.next_event().unwrap();
        let event = reader.next_event().unwrap().unwrap();
        assert_eq!(event.attributes["source_sequence_gap"], json!(2));
        assert_eq!(reader.observed_sequence_gaps, 2);
        assert!(reader.next_event().is_err());
    }

    #[test]
    fn rejects_unknown_event_and_missing_process_generation() {
        let mut raw = record();
        raw["process"]["audit_token"]
            .as_object_mut()
            .unwrap()
            .remove("pidversion");
        let input = raw.to_string();
        assert!(EsloggerCollector::new(input.as_bytes(), "test", true)
            .unwrap()
            .next_event()
            .is_err());
        raw["event"] = json!({"unknown": {}});
        let input = raw.to_string();
        assert!(EsloggerCollector::new(input.as_bytes(), "test", true)
            .unwrap()
            .next_event()
            .is_err());
    }
    #[test]
    fn parses_adjacent_objects_and_escaped_braces_with_exact_record_budget() {
        let mut first = record();
        first["event"]["open"]["file"]["path"] = json!("/tmp/a}\\\"{b");
        let mut second = first.clone();
        second["global_seq_num"] = json!(9);
        let input = format!("{first}{second}");
        let limits = InputLimits {
            max_bytes: input.len(),
            max_record_bytes: first.to_string().len(),
            max_events: 2,
        };
        let mut reader =
            EsloggerCollector::with_limits(input.as_bytes(), "test", true, limits).unwrap();
        assert!(reader.next_event().unwrap().is_some());
        assert!(reader.next_event().unwrap().is_some());
        assert!(reader.next_event().unwrap().is_none());
        let mut reader = EsloggerCollector::with_limits(
            input.as_bytes(),
            "test",
            true,
            InputLimits {
                max_record_bytes: limits.max_record_bytes - 1,
                ..limits
            },
        )
        .unwrap();
        assert!(matches!(reader.next_event(), Err(CollectorError::Limit(_))));
    }

    #[test]
    fn bounds_large_raw_metadata_and_trailing_whitespace() {
        let mut raw = record();
        raw["event"]["open"]["ignored"] = json!("x".repeat(4096));
        let data = raw.to_string();
        let limits = InputLimits {
            max_record_bytes: 1024,
            ..InputLimits::default()
        };
        let mut reader =
            EsloggerCollector::with_limits(data.as_bytes(), "test", true, limits).unwrap();
        assert!(matches!(reader.next_event(), Err(CollectorError::Limit(_))));
        let data = format!("{}{}", record(), " ".repeat(4096));
        let mut reader = EsloggerCollector::with_limits(
            data.as_bytes(),
            "test",
            true,
            InputLimits {
                max_bytes: 1024,
                ..limits
            },
        )
        .unwrap();
        reader.next_event().unwrap();
        assert!(matches!(reader.next_event(), Err(CollectorError::Limit(_))));
    }
}
