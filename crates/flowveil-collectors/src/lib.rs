// Licensed under the Apache License, Version 2.0.

pub mod allowlist;
pub mod eslogger;
pub mod inventory;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    any(target_env = "gnu", target_env = "musl")
))]
pub mod linux;
pub mod recording;

use flowveil_events::{
    limits::{InputBudget, InputLimits, LimitError},
    SecurityEvent,
};
use serde::Serialize;
use std::collections::HashSet;
use std::io::{BufRead, Read};
use thiserror::Error;

#[derive(Debug, Clone, Serialize)]
pub struct Capability {
    pub name: &'static str,
    pub supported: bool,
    pub limitations: &'static str,
}

pub fn capabilities() -> Vec<Capability> {
    vec![
        Capability { name: "application.inventory", supported: cfg!(any(target_os = "macos", target_os = "linux")), limitations: "Directory snapshot only; no trust or signature assessment" },
        Capability { name: "events.jsonl", supported: true, limitations: "Imported events; completeness and authenticity are not independently verified" },
        Capability { name: "events.eslogger", supported: true, limitations: "Offline macOS log adapter: exec, fork, exit, open; no network events; output format may change" },
        Capability { name: "process.snapshot", supported: cfg!(target_os="macos"), limitations: "Opt-in macOS snapshots by PID or by executable path, including visible descendants. Open descriptors and TCP peers only. No read or transfer attribution." },
        Capability { name: "command.record", supported: cfg!(all(target_os = "linux", target_arch = "x86_64", any(target_env = "gnu", target_env = "musl"))), limitations: "On-demand launched command and descendants only; Linux 5.6+ and pidfd_getfd permission; selected file and Internet socket syscalls; bounded duration; tracing changes timing" },
        Capability { name: "recording.read", supported: true, limitations: "Local recording bundle with SHA-256 consistency check and retained stop/omission metadata; not independently authenticated" },
        Capability { name: "process.monitor", supported: false, limitations: "Continuous system-wide monitoring is not implemented; scoped command.record is separate" },
        Capability { name: "file.monitor", supported: false, limitations: "Continuous system-wide monitoring is not implemented; scoped command.record is separate" },
        Capability { name: "network.monitor", supported: false, limitations: "Continuous system-wide monitoring is not implemented; scoped command.record is separate" },
    ]
}

#[derive(Debug, Error)]
pub enum CollectorError {
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Limit(#[from] LimitError),
}

/// Pull one observation at a time. Implementations must disclose coverage gaps.
/// A future live source may block until an event arrives; None means end of stream.
pub trait Collector {
    fn next_event(&mut self) -> Result<Option<SecurityEvent>, CollectorError>;
}

pub struct JsonlCollector<R> {
    reader: R,
    line: usize,
    seen: HashSet<String>,
    budget: InputBudget,
}

impl<R: BufRead> JsonlCollector<R> {
    pub fn new(reader: R) -> Self {
        Self::with_limits(reader, InputLimits::default())
    }

    pub fn with_limits(reader: R, limits: InputLimits) -> Self {
        Self {
            reader,
            line: 0,
            seen: HashSet::new(),
            budget: InputBudget::new(limits),
        }
    }
}

impl<R: BufRead> Collector for JsonlCollector<R> {
    fn next_event(&mut self) -> Result<Option<SecurityEvent>, CollectorError> {
        loop {
            let mut input = String::new();
            let allowance = self
                .budget
                .remaining_bytes()
                .min(self.budget.limits.max_record_bytes);
            let bytes = self
                .reader
                .by_ref()
                .take(allowance as u64 + 1)
                .read_line(&mut input)?;
            if bytes == 0 {
                return Ok(None);
            }
            self.budget.add_bytes(bytes)?;
            if bytes > self.budget.limits.max_record_bytes {
                return Err(LimitError {
                    kind: "record bytes",
                    limit: self.budget.limits.max_record_bytes,
                }
                .into());
            }
            self.line += 1;
            if input.trim().is_empty() {
                continue;
            }
            self.budget.add_record(bytes)?;
            let invalid = |error| CollectorError::Invalid(format!("line {}: {error}", self.line));
            let event: SecurityEvent =
                serde_json::from_str(&input).map_err(|e| invalid(e.to_string()))?;
            event.validate().map_err(|e| invalid(e.to_string()))?;
            if !self.seen.insert(event.event_id.clone()) {
                return Err(invalid("duplicate event_id".into()));
            }
            return Ok(Some(event));
        }
    }
}

pub fn read_events(reader: impl BufRead) -> Result<Vec<SecurityEvent>, CollectorError> {
    read_events_with_limits(reader, InputLimits::default())
}

pub fn read_events_with_limits(
    reader: impl BufRead,
    limits: InputLimits,
) -> Result<Vec<SecurityEvent>, CollectorError> {
    let mut collector = JsonlCollector::with_limits(reader, limits);
    let mut events = Vec::new();
    while let Some(event) = collector.next_event()? {
        events.push(event);
    }
    flowveil_events::batch::validate_batch(&events)
        .map_err(|error| CollectorError::Invalid(error.to_string()))?;
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_ids_and_reports_line() {
        let event = include_str!("../../../samples/synthetic-events.jsonl")
            .lines()
            .next()
            .unwrap();
        let input = format!("\n{event}\n{event}\n");
        assert!(read_events(input.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("line 3: duplicate"));
    }

    #[test]
    fn rejects_naive_timestamp() {
        let input = include_str!("../../../samples/synthetic-events.jsonl")
            .replace("10:00:00Z", "10:00:00");
        assert!(read_events(input.as_bytes()).is_err());
    }
    #[test]
    fn enforces_exact_byte_and_count_boundaries_without_returning_a_prefix() {
        let input = include_str!("../../../samples/synthetic-events.jsonl");
        let limits = InputLimits {
            max_events: 3,
            max_bytes: input.len(),
            ..InputLimits::default()
        };
        assert_eq!(
            read_events_with_limits(input.as_bytes(), limits)
                .unwrap()
                .len(),
            3
        );
        assert!(matches!(
            read_events_with_limits(
                input.as_bytes(),
                InputLimits {
                    max_events: 2,
                    ..limits
                }
            ),
            Err(CollectorError::Limit(_))
        ));
        assert!(matches!(
            read_events_with_limits(
                input.as_bytes(),
                InputLimits {
                    max_bytes: input.len() - 1,
                    ..limits
                }
            ),
            Err(CollectorError::Limit(_))
        ));
        let line = input.lines().next().unwrap();
        let limits = InputLimits {
            max_record_bytes: line.len(),
            ..limits
        };
        assert_eq!(
            read_events_with_limits(line.as_bytes(), limits)
                .unwrap()
                .len(),
            1
        );
        assert!(matches!(
            read_events_with_limits(
                line.as_bytes(),
                InputLimits {
                    max_record_bytes: line.len() - 1,
                    ..limits
                }
            ),
            Err(CollectorError::Limit(_))
        ));
    }

    #[test]
    fn bounds_whitespace_and_records_without_a_newline() {
        let limits = InputLimits {
            max_bytes: 32,
            max_record_bytes: 16,
            ..InputLimits::default()
        };
        assert!(matches!(
            read_events_with_limits(" ".repeat(1000).as_bytes(), limits),
            Err(CollectorError::Limit(_))
        ));
        assert!(matches!(
            read_events_with_limits("\n".repeat(1000).as_bytes(), limits),
            Err(CollectorError::Limit(_))
        ));
    }
}
