// Licensed under the Apache License, Version 2.0.

use crate::{EventStore, StorageError};
use flowveil_events::{
    batch::EventBatch,
    coverage::{retain_relevant_captures, CaptureCoverage},
    limits::InputLimits,
    query::EventQuery,
    SecurityEvent,
};
use rusqlite::Connection;
use std::collections::BTreeSet;

impl EventStore {
    pub fn select_batch(
        &self,
        query: &EventQuery<'_>,
        limits: InputLimits,
    ) -> Result<EventBatch, StorageError> {
        query
            .validate()
            .map_err(|error| StorageError::Query(error.to_string()))?;
        self.limit_sqlite_records(limits)?;
        let snapshot = self.connection.unchecked_transaction()?;
        if !self.current_schema {
            let mut batch = EventBatch::new(self.query_legacy(None, limits)?);
            batch.events.retain(|event| query.matches(event));
            retain_relevant_captures(&mut batch.captures, &batch.events);
            snapshot.commit()?;
            return Ok(batch);
        }
        let events = self.select(query, limits)?;
        let captures = capture_context(&snapshot, &events)?;
        snapshot.commit()?;
        Ok(EventBatch { events, captures })
    }
}

pub(crate) fn capture_context(
    connection: &Connection,
    events: &[SecurityEvent],
) -> Result<Vec<CaptureCoverage>, StorageError> {
    // One summary per represented capture: bounded by admitted page/batch size.
    // The source index scans metadata, never the other applications' JSON payloads.
    let sessions: BTreeSet<_> = events
        .iter()
        .filter_map(|event| {
            event
                .source
                .as_ref()
                .map(|source| source.session_id.as_str())
        })
        .collect();
    let mut statement = connection.prepare(
        "SELECT time_seconds, time_nanos, source_gap, source_synthetic FROM events WHERE source_session = ?1")?;
    let mut captures = Vec::new();
    for session in sessions {
        let mut rows = statement.query([session])?;
        let mut summary = None;
        while let Some(row) = rows.next()? {
            let timestamp = chrono::DateTime::from_timestamp(row.get(0)?, row.get(1)?)
                .ok_or_else(|| StorageError::Metadata("capture timestamp".into()))?;
            let gap = row
                .get_ref(2)?
                .as_str()
                .map_err(rusqlite::Error::from)?
                .parse()
                .map_err(|_| StorageError::Metadata("capture sequence gap".into()))?;
            summary
                .get_or_insert_with(|| CaptureCoverage::new(session, timestamp))
                .observe(timestamp, gap, row.get(3)?);
        }
        if let Some(summary) = summary {
            captures.push(summary);
        }
    }
    Ok(captures)
}
