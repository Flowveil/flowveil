// Licensed under the Apache License, Version 2.0.

use flowveil_events::SecurityEvent;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub name: &'static str,
    pub supported: bool,
    pub limitations: &'static str,
}

#[derive(Debug)]
pub enum CollectorError {
    PermissionDenied,
    Unavailable(String),
    Failed(String),
}

/// A collector emits observed facts, not inferred security findings.
/// Implementations must document which events and attributes can be missing.
pub trait Collector {
    fn name(&self) -> &str;
    fn capabilities(&self) -> Vec<Capability>;
    fn collect_snapshot(&mut self) -> Result<Vec<SecurityEvent>, CollectorError>;
}
