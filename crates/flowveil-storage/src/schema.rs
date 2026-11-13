// Licensed under the Apache License, Version 2.0.

use crate::StorageError;
use rusqlite::Connection;

/// "FVL1" identifies Flowveil history files. user_version tracks schema changes.
pub(crate) const APPLICATION_ID: i64 = 0x4656_4c31;
pub(crate) const VERSION: i64 = 2;

pub(crate) const CREATE_EVENTS: &str = "CREATE TABLE events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    application_id TEXT NOT NULL,
    process_instance_id TEXT NOT NULL,
    payload TEXT NOT NULL
);";

pub(crate) const ORDER: &str = "time_seconds, time_nanos, coalesce(source_session, ''), coalesce(source_collector, ''), coalesce(source_sequence, ''), event_id";

const INDEXES: [(&str, &str); 4] = [
    ("idx_event_time", "CREATE INDEX idx_event_time ON events(time_seconds, time_nanos, coalesce(source_session, ''), coalesce(source_collector, ''), coalesce(source_sequence, ''), event_id)"),
    ("idx_event_app_time", "CREATE INDEX idx_event_app_time ON events(application_id, time_seconds, time_nanos)"),
    ("idx_event_process_time", "CREATE INDEX idx_event_process_time ON events(process_instance_id, source_session, process_pid, process_start)"),
    ("idx_event_sequence", "CREATE UNIQUE INDEX idx_event_sequence ON events(source_session, source_collector, source_sequence)"),
];

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Schema {
    Empty,
    Legacy,
    Current,
}

pub(crate) fn create(connection: &Connection) -> Result<(), StorageError> {
    connection.execute_batch(CREATE_EVENTS)?;
    connection.execute_batch(
        "ALTER TABLE events ADD COLUMN time_seconds INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE events ADD COLUMN time_nanos INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE events ADD COLUMN source_session TEXT;
         ALTER TABLE events ADD COLUMN source_collector TEXT;
         ALTER TABLE events ADD COLUMN source_sequence TEXT;
         ALTER TABLE events ADD COLUMN process_pid INTEGER;
         ALTER TABLE events ADD COLUMN process_start TEXT;
         ALTER TABLE events ADD COLUMN source_synthetic INTEGER;
         ALTER TABLE events ADD COLUMN source_gap TEXT NOT NULL DEFAULT '0';",
    )?;
    for (_, sql) in INDEXES {
        connection.execute_batch(sql)?;
    }
    Ok(())
}

/// An absent application marker is accepted only for the known legacy shape.
/// This is a format check, not authentication against deliberate forgery.
pub(crate) fn inspect(connection: &Connection) -> Result<Schema, StorageError> {
    let application: i64 =
        connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
    if application != 0 && application != APPLICATION_ID {
        return Err(StorageError::NotFlowveil);
    }
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if !(0..=VERSION).contains(&version) {
        return Err(StorageError::Version(version));
    }
    let current = application == APPLICATION_ID && version == VERSION;
    if version == VERSION && !current {
        return Err(StorageError::NotFlowveil);
    }
    let mut statement = connection.prepare(
        "SELECT type, name, sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY name LIMIT 6",
    )?;
    let objects = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if objects.is_empty() && application == 0 && version == 0 {
        return Ok(Schema::Empty);
    }
    let expected_len = if current { INDEXES.len() + 1 } else { 2 };
    if objects.is_empty() || objects.len() > expected_len {
        return Err(StorageError::NotFlowveil);
    }
    if current && objects.len() != expected_len {
        return Err(StorageError::NotFlowveil);
    }
    for (kind, name, sql) in &objects {
        if kind == "table" && name == "events" {
            continue;
        }
        if kind != "index" {
            return Err(StorageError::NotFlowveil);
        }
        if !current && name == "idx_event_app_time" {
            continue;
        }
        if !current
            || !INDEXES
                .iter()
                .any(|(index, expected)| name == index && sql == expected)
        {
            return Err(StorageError::NotFlowveil);
        }
    }
    let mut expected = vec![
        ("event_id", "TEXT", false, None, 1),
        ("timestamp", "TEXT", true, None, 0),
        ("event_type", "TEXT", true, None, 0),
        ("application_id", "TEXT", true, None, 0),
        ("process_instance_id", "TEXT", true, None, 0),
        ("payload", "TEXT", true, None, 0),
    ];
    if current {
        expected.extend([
            ("time_seconds", "INTEGER", true, Some("0"), 0),
            ("time_nanos", "INTEGER", true, Some("0"), 0),
            ("source_session", "TEXT", false, None, 0),
            ("source_collector", "TEXT", false, None, 0),
            ("source_sequence", "TEXT", false, None, 0),
            ("process_pid", "INTEGER", false, None, 0),
            ("process_start", "TEXT", false, None, 0),
            ("source_synthetic", "INTEGER", false, None, 0),
            ("source_gap", "TEXT", true, Some("'0'"), 0),
        ]);
    }
    let mut statement = connection.prepare("PRAGMA table_xinfo(events)")?;
    let mut rows = statement.query([])?;
    for (name, datatype, not_null, default, primary) in expected {
        let Some(row) = rows.next()? else {
            return Err(StorageError::NotFlowveil);
        };
        if row.get::<_, String>(1)? != name
            || !row.get::<_, String>(2)?.eq_ignore_ascii_case(datatype)
            || row.get::<_, bool>(3)? != not_null
            || row.get::<_, Option<String>>(4)?.as_deref() != default
            || row.get::<_, i64>(5)? != primary
            || row.get::<_, i64>(6)? != 0
        {
            return Err(StorageError::NotFlowveil);
        }
    }
    if rows.next()?.is_some() {
        return Err(StorageError::NotFlowveil);
    }
    if !current
        && objects
            .iter()
            .any(|(_, name, _)| name == "idx_event_app_time")
    {
        let mut statement = connection.prepare("PRAGMA index_info(idx_event_app_time)")?;
        let columns = statement
            .query_map([], |row| row.get::<_, String>(2))?
            .collect::<Result<Vec<_>, _>>()?;
        if columns != ["application_id", "timestamp"] {
            return Err(StorageError::NotFlowveil);
        }
    }
    if current {
        return Ok(Schema::Current);
    }
    Ok(Schema::Legacy)
}
