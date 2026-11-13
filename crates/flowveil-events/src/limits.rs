// Licensed under the Apache License, Version 2.0.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_MAX_EVENTS: usize = 20_000;
pub const DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_RECORD_BYTES: usize = 256 * 1024;

/// Bounds encoded input and retained record count, not exact process RSS.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct InputLimits {
    pub max_events: usize,
    pub max_bytes: usize,
    pub max_record_bytes: usize,
}

impl Default for InputLimits {
    fn default() -> Self {
        Self {
            max_events: DEFAULT_MAX_EVENTS,
            max_bytes: DEFAULT_MAX_BYTES,
            max_record_bytes: MAX_RECORD_BYTES,
        }
    }
}

#[derive(Debug, Error)]
#[error("{kind} limit exceeded ({limit}); use a smaller capture or explicitly increase the applicable limit; no complete report was produced")]
pub struct LimitError {
    pub kind: &'static str,
    pub limit: usize,
}

pub struct InputBudget {
    pub limits: InputLimits,
    bytes: usize,
    events: usize,
}

impl InputBudget {
    pub fn new(limits: InputLimits) -> Self {
        Self {
            limits,
            bytes: 0,
            events: 0,
        }
    }

    pub fn remaining_bytes(&self) -> usize {
        self.limits.max_bytes - self.bytes
    }

    pub fn add_bytes(&mut self, bytes: usize) -> Result<(), LimitError> {
        if bytes > self.remaining_bytes() {
            return Err(LimitError {
                kind: "encoded bytes",
                limit: self.limits.max_bytes,
            });
        }
        self.bytes += bytes;
        Ok(())
    }

    pub fn add_record(&mut self, bytes: usize) -> Result<(), LimitError> {
        if bytes > self.limits.max_record_bytes {
            return Err(LimitError {
                kind: "record bytes",
                limit: self.limits.max_record_bytes,
            });
        }
        if self.events >= self.limits.max_events {
            return Err(LimitError {
                kind: "event count",
                limit: self.limits.max_events,
            });
        }
        self.events += 1;
        Ok(())
    }
}
