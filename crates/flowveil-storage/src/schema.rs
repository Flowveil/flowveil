// Licensed under the Apache License, Version 2.0.

use crate::StorageError;
use rusqlite::Connection;

/// "FVL1" identifies Flowveil history files. user_version tracks schema changes.
pub(crate) const APPLICATION_ID: i64 = 0x4656_4c31;
pub(crate) const VERSION: i64 = 1;

pub(crate) const CREATE_EVENTS: &str = "CREATE TABLE events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    application_id TEXT NOT NULL,
    process_instance_id TEXT NOT NULL,
    payload TEXT NOT NULL
);";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Schema {
    Empty,
    Legacy,
    Current,
}

/// An absent application marker is accepted only for the exact known legacy
/// shape. This is a format check, not authentication against deliberate forgery.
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
    let mut statement = connection.prepare(
        "SELECT type, name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name LIMIT 4",
    )?;
    let objects = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if objects.is_empty() && application == 0 && version == 0 {
        return Ok(Schema::Empty);
    }
    let expected = [("table", "events"), ("index", "idx_event_app_time")];
    if objects.is_empty()
        || objects.len() > expected.len()
        || objects
            .iter()
            .any(|(kind, name)| !expected.iter().any(|(t, n)| kind == t && name == n))
        || !objects
            .iter()
            .any(|(kind, name)| kind == "table" && name == "events")
    {
        return Err(StorageError::NotFlowveil);
    }
    let mut statement = connection.prepare("PRAGMA table_xinfo(events)")?;
    let mut rows = statement.query([])?;
    let expected = [
        ("event_id", false, 1),
        ("timestamp", true, 0),
        ("event_type", true, 0),
        ("application_id", true, 0),
        ("process_instance_id", true, 0),
        ("payload", true, 0),
    ];
    for (name, not_null, primary) in expected {
        let Some(row) = rows.next()? else {
            return Err(StorageError::NotFlowveil);
        };
        if row.get::<_, String>(1)? != name
            || !row.get::<_, String>(2)?.eq_ignore_ascii_case("TEXT")
            || row.get::<_, bool>(3)? != not_null
            || row.get::<_, Option<String>>(4)?.is_some()
            || row.get::<_, i64>(5)? != primary
            || row.get::<_, i64>(6)? != 0
        {
            return Err(StorageError::NotFlowveil);
        }
    }
    if rows.next()?.is_some() {
        return Err(StorageError::NotFlowveil);
    }
    if objects.iter().any(|(_, name)| name == "idx_event_app_time") {
        let mut statement = connection.prepare("PRAGMA index_info(idx_event_app_time)")?;
        let columns = statement
            .query_map([], |row| row.get::<_, String>(2))?
            .collect::<Result<Vec<_>, _>>()?;
        if columns != ["application_id", "timestamp"] {
            return Err(StorageError::NotFlowveil);
        }
    }
    if application == 0 {
        return Ok(Schema::Legacy);
    }
    if version != VERSION {
        return Err(StorageError::Version(version));
    }
    Ok(Schema::Current)
}
