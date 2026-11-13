// Licensed under the Apache License, Version 2.0.

use flowveil_events::{EventError, SecurityEvent};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Event(#[from] EventError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("event_id {0} already exists with different evidence; import rolled back")]
    Conflict(String),
    #[error("unsupported database version {0}")]
    Version(i64),
}

pub struct EventStore {
    connection: Connection,
}

impl EventStore {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let connection = Connection::open(path)?;
        Self::check_version(&connection)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                application_id TEXT NOT NULL,
                process_instance_id TEXT NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_event_app_time ON events(application_id, timestamp);
            PRAGMA user_version = 1;",
        )?;
        Ok(Self { connection })
    }

    /// Reading a report never creates a missing database or changes its schema.
    pub fn open_read_only(path: &Path) -> Result<Self, StorageError> {
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        Self::check_version(&connection)?;
        Ok(Self { connection })
    }

    fn check_version(connection: &Connection) -> Result<(), StorageError> {
        let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if !(0..=1).contains(&version) {
            return Err(StorageError::Version(version));
        }
        Ok(())
    }

    /// One transaction per import. Replays are idempotent; conflicts fail closed.
    pub fn ingest(&mut self, events: &[SecurityEvent]) -> Result<usize, StorageError> {
        let tx = self.connection.transaction()?;
        let mut inserted = 0;
        for event in events {
            event.validate()?;
            let existing: Option<String> = tx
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
                continue;
            }
            tx.execute(
                "INSERT INTO events VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    event.event_id,
                    event.timestamp.to_rfc3339(),
                    serde_json::to_value(&event.event_type)?.as_str().unwrap(),
                    event.application_id,
                    event.process_instance_id,
                    serde_json::to_string(event)?
                ],
            )?;
            inserted += 1;
        }
        tx.commit()?;
        Ok(inserted)
    }

    /// No implicit row cap: an audit must never silently omit later evidence.
    pub fn query(&self, app: Option<&str>) -> Result<Vec<SecurityEvent>, StorageError> {
        let mut statement = self
            .connection
            .prepare("SELECT payload FROM events WHERE (?1 IS NULL OR application_id = ?1)")?;
        let rows = statement.query_map([app], |row| row.get::<_, String>(0))?;
        let mut events = Vec::new();
        for row in rows {
            let event: SecurityEvent = serde_json::from_str(&row?)?;
            event.validate()?;
            events.push(event);
        }
        // Parse before sorting to support offset timestamps from the former prototype.
        events.sort_by(|a, b| (a.timestamp, &a.event_id).cmp(&(b.timestamp, &b.event_id)));
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Vec<SecurityEvent> {
        include_str!("../../../samples/synthetic-events.jsonl")
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn persists_replays_and_filters_without_overwriting_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.sqlite");
        let mut store = EventStore::open(&path).unwrap();
        assert_eq!(store.ingest(&fixture()).unwrap(), 3);
        assert_eq!(store.ingest(&fixture()).unwrap(), 0);
        drop(store);
        let store = EventStore::open_read_only(&path).unwrap();
        assert_eq!(store.query(Some("com.example.editor")).unwrap().len(), 2);
        assert_eq!(store.query(None).unwrap(), fixture());
    }

    #[test]
    fn conflicting_import_rolls_back_every_new_row() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = EventStore::open(&directory.path().join("events.sqlite")).unwrap();
        store.ingest(&fixture()).unwrap();
        let mut events = fixture();
        events[0].event_id = "new-event".into();
        events[1].resource = "changed-evidence".into();
        assert!(matches!(
            store.ingest(&events),
            Err(StorageError::Conflict(_))
        ));
        assert_eq!(store.query(None).unwrap(), fixture());
    }

    #[test]
    fn read_only_does_not_create_missing_database() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("missing.sqlite");
        assert!(EventStore::open_read_only(&path).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn reads_prototype_schema_and_orders_actual_instants() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("legacy.sqlite");
        let connection = Connection::open(&path).unwrap();
        connection.execute_batch("CREATE TABLE events (event_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, event_type TEXT NOT NULL, application_id TEXT NOT NULL, process_instance_id TEXT NOT NULL, payload TEXT NOT NULL);").unwrap();
        for (index, event) in fixture().iter().enumerate() {
            let mut value = serde_json::to_value(event).unwrap();
            let object = value.as_object_mut().unwrap();
            object.insert("schema_version".into(), "1.0".into());
            object.remove("source");
            object.remove("process");
            object.remove("outcome");
            if index == 0 {
                object.insert("timestamp".into(), "2026-11-12T11:00:00+02:00".into());
            }
            connection
                .execute(
                    "INSERT INTO events VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        event.event_id,
                        value["timestamp"].as_str().unwrap(),
                        value["event_type"].as_str().unwrap(),
                        event.application_id,
                        event.process_instance_id,
                        value.to_string()
                    ],
                )
                .unwrap();
        }
        drop(connection);
        let store = EventStore::open_read_only(&path).unwrap();
        let events = store.query(None).unwrap();
        assert_eq!(events[0].event_id, "evt-01");
        assert!(events.iter().all(|event| event.source.is_none()));
        drop(store);
        let mut store = EventStore::open(&path).unwrap();
        assert_eq!(store.ingest(&events).unwrap(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn new_database_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.sqlite");
        EventStore::open(&path).unwrap();
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
