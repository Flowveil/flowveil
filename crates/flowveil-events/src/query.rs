// Licensed under the Apache License, Version 2.0.

use crate::SecurityEvent;
use chrono::{DateTime, Utc};
use serde::Serialize;
use thiserror::Error;

/// All predicates are conjunctive. Time bounds form the half-open interval
/// [since, until), so adjacent windows do not duplicate boundary observations.
#[derive(Debug, Default, Clone, Serialize)]
pub struct EventQuery<'a> {
    pub application_id: Option<&'a str>,
    pub process_instance_id: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

#[derive(Debug, Error)]
#[error("since must be earlier than until")]
pub struct QueryError;

impl EventQuery<'_> {
    pub fn validate(&self) -> Result<(), QueryError> {
        if matches!((self.since, self.until), (Some(start), Some(end)) if start >= end) {
            return Err(QueryError);
        }
        Ok(())
    }

    pub fn matches(&self, event: &SecurityEvent) -> bool {
        if self
            .application_id
            .is_some_and(|app| event.application_id != app)
            || self
                .process_instance_id
                .is_some_and(|process| event.process_instance_id != process)
            || self.session_id.is_some_and(|session| {
                event
                    .source
                    .as_ref()
                    .map(|source| source.session_id.as_str())
                    != Some(session)
            })
            || self.since.is_some_and(|start| event.timestamp < start)
            || self.until.is_some_and(|end| event.timestamp >= end)
        {
            return false;
        }
        true
    }
}
