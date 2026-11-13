// Licensed under the Apache License, Version 2.0.

pub mod eslogger;
pub mod inventory;

use flowveil_events::SecurityEvent;
use serde::Serialize;
use std::collections::HashSet;
use std::io::BufRead;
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
        Capability { name: "process.monitor", supported: false, limitations: "Native live collection is not implemented" },
        Capability { name: "file.monitor", supported: false, limitations: "Native live collection is not implemented" },
        Capability { name: "network.monitor", supported: false, limitations: "Native live collection is not implemented" },
    ]
}

#[derive(Debug, Error)]
pub enum CollectorError {
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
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
}

impl<R: BufRead> JsonlCollector<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            line: 0,
            seen: HashSet::new(),
        }
    }
}

impl<R: BufRead> Collector for JsonlCollector<R> {
    fn next_event(&mut self) -> Result<Option<SecurityEvent>, CollectorError> {
        loop {
            let mut input = String::new();
            if self.reader.read_line(&mut input)? == 0 {
                return Ok(None);
            }
            self.line += 1;
            if input.trim().is_empty() {
                continue;
            }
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
    let mut collector = JsonlCollector::new(reader);
    let mut events = Vec::new();
    while let Some(event) = collector.next_event()? {
        events.push(event);
    }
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
}
