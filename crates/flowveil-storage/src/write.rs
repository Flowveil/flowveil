// Licensed under the Apache License, Version 2.0.

use crate::StorageError;
use flowveil_events::{batch::BatchError, SecurityEvent};
use rusqlite::{params, Connection, OptionalExtension};

pub(crate) fn insert(
    connection: &Connection,
    event: &SecurityEvent,
    payload: &str,
) -> Result<bool, StorageError> {
    let existing: Option<String> = connection
        .query_row(
            "SELECT payload FROM events WHERE event_id = ?1",
            [&event.event_id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(payload) = existing {
        let stored: SecurityEvent = serde_json::from_str(&payload)?;
        if stored != *event {
            return Err(StorageError::Conflict(event.event_id.clone()));
        }
        return Ok(false);
    }
    check_identity(connection, event)?;
    if let Some(source) = &event.source {
        if let Some(sequence) = source.sequence {
            let duplicate: bool = connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM events WHERE source_session = ?1 AND source_collector = ?2 AND source_sequence = ?3)",
                params![source.session_id, source.collector, format!("{sequence:020}")],
                |row| row.get(0),
            )?;
            if duplicate {
                return Err(BatchError::DuplicateSequence {
                    collector: source.collector.clone(),
                    session: source.session_id.clone(),
                    sequence,
                }
                .into());
            }
        }
    }
    connection.execute(
        "INSERT INTO events VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            event.event_id,
            event.timestamp.to_rfc3339(),
            serde_json::to_value(&event.event_type)?.as_str().unwrap(),
            event.application_id,
            event.process_instance_id,
            payload,
            event.timestamp.timestamp(),
            event.timestamp.timestamp_subsec_nanos(),
            event.source.as_ref().map(|source| &source.session_id),
            event.source.as_ref().map(|source| &source.collector),
            event.source.as_ref().and_then(|source| source.sequence).map(|sequence| format!("{sequence:020}")),
            event.process.as_ref().map(|process| process.pid),
            event.process.as_ref().and_then(|process| process.started_at).map(|time| time.to_rfc3339()),
            event.source.as_ref().map(|source| source.synthetic),
            event.attributes.get("source_sequence_gap").and_then(serde_json::Value::as_u64).unwrap_or(0).to_string(),
        ],
    )?;
    Ok(true)
}

fn check_identity(connection: &Connection, event: &SecurityEvent) -> Result<(), StorageError> {
    let Some(process) = &event.process else {
        return Ok(());
    };
    let session = event
        .source
        .as_ref()
        .map(|source| source.session_id.as_str());
    let conflict = |field| BatchError::ProcessIdentity {
        field,
        instance: event.process_instance_id.clone(),
        session: session.unwrap_or("legacy/unknown").into(),
    };
    // Index endpoints make consistency checks independent of the number of old
    // observations for this process. Never materialize its entire history.
    for order in ["ASC", "DESC"] {
        let pid: Option<u32> = connection.query_row(
            &format!("SELECT process_pid FROM events WHERE process_instance_id = ?1 AND source_session IS ?2 AND process_pid IS NOT NULL ORDER BY process_pid {order} LIMIT 1"),
            params![event.process_instance_id, session], |row| row.get(0),
        ).optional()?;
        if pid.is_some_and(|known| known != process.pid) {
            return Err(conflict("PID").into());
        }
        let Some(started) = process.started_at else {
            continue;
        };
        let known: Option<String> = connection.query_row(
            &format!("SELECT process_start FROM events WHERE process_instance_id = ?1 AND source_session IS ?2 AND process_pid = ?3 AND process_start IS NOT NULL ORDER BY process_start {order} LIMIT 1"),
            params![event.process_instance_id, session, process.pid], |row| row.get(0),
        ).optional()?;
        if known.is_some_and(|known| known != started.to_rfc3339()) {
            return Err(conflict("start time").into());
        }
    }
    Ok(())
}
