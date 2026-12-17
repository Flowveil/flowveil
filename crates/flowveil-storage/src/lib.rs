// Licensed under the Apache License, Version 2.0.

pub mod baseline;
mod coverage;
mod query;
mod schema;
pub use query::EventPage;
mod write;

use flowveil_events::{
    limits::{InputBudget, InputLimits, LimitError},
    EventError, SecurityEvent,
};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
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
    Batch(#[from] flowveil_events::batch::BatchError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("event_id {0} already exists with different evidence; import rolled back")]
    Conflict(String),
    #[error("unsupported database version {0}")]
    Version(i64),
    #[error("not a recognized Flowveil history database; choose a new file or an existing Flowveil store")]
    NotFlowveil,
    #[error("legacy history needs migration for bounded queries; run flowveil migrate --db PATH")]
    MigrationRequired,
    #[error("invalid query: {0}")]
    Query(String),
    #[error("stored index fields disagree with event payload for {0}")]
    Projection(String),
    #[error("invalid stored metadata: {0}")]
    Metadata(String),
    #[error(transparent)]
    Limit(#[from] LimitError),
    #[error("database size exceeds the configured limit ({0} bytes); choose another history file or explicitly increase --max-db-bytes")]
    DatabaseSize(u64),
}

pub const DEFAULT_MAX_DB_BYTES: u64 = 128 * 1024 * 1024;

pub struct EventStore {
    connection: Connection,
    current_schema: bool,
}

impl EventStore {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        Self::open_with_max_bytes(path, DEFAULT_MAX_DB_BYTES)
    }

    pub fn open_with_max_bytes(path: &Path, max_bytes: u64) -> Result<Self, StorageError> {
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
        let mut connection = Connection::open(path)?;
        configure(&connection)?;
        limit_records(&connection, InputLimits::default())?;
        schema::inspect(&connection)?;
        let page_size: u64 = connection.pragma_query_value(None, "page_size", |row| row.get(0))?;
        let page_count: u64 =
            connection.pragma_query_value(None, "page_count", |row| row.get(0))?;
        let max_pages = max_bytes / page_size;
        if max_pages < 4 || page_count > max_pages {
            return Err(StorageError::DatabaseSize(max_bytes));
        }
        connection.pragma_update(None, "max_page_count", max_pages)?;
        let effective: u64 =
            connection.pragma_query_value(None, "max_page_count", |row| row.get(0))?;
        if effective > max_pages {
            return Err(StorageError::DatabaseSize(max_bytes));
        }
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        match schema::inspect(&tx)? {
            schema::Schema::Empty => schema::create(&tx)?,
            schema::Schema::Legacy => Self::migrate(&tx)?,
            schema::Schema::Current => {}
        }
        tx.pragma_update(None, "application_id", schema::APPLICATION_ID)?;
        tx.pragma_update(None, "user_version", schema::VERSION)?;
        tx.commit()?;
        Ok(Self {
            connection,
            current_schema: true,
        })
    }

    /// Reading a report never creates a missing database or changes its schema.
    pub fn open_read_only(path: &Path) -> Result<Self, StorageError> {
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        configure(&connection)?;
        limit_records(&connection, InputLimits::default())?;
        let schema = schema::inspect(&connection)?;
        if schema == schema::Schema::Empty {
            return Err(StorageError::NotFlowveil);
        }
        Ok(Self {
            connection,
            current_schema: schema == schema::Schema::Current,
        })
    }

    fn migrate(connection: &Connection) -> Result<(), StorageError> {
        connection.execute_batch(
            "DROP INDEX IF EXISTS idx_event_app_time; ALTER TABLE events RENAME TO events_legacy",
        )?;
        schema::create(connection)?;
        // Stream the migration; a history need not fit an audit's event budget.
        // Malformed or contradictory evidence rolls back the entire transaction.
        let mut statement = connection.prepare("SELECT payload, event_id, timestamp, event_type, application_id, process_instance_id FROM events_legacy")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let payload = row.get_ref(0)?.as_str().map_err(rusqlite::Error::from)?;
            if payload.len() > flowveil_events::limits::MAX_RECORD_BYTES {
                return Err(LimitError {
                    kind: "record bytes",
                    limit: flowveil_events::limits::MAX_RECORD_BYTES,
                }
                .into());
            }
            let event: SecurityEvent = serde_json::from_str(payload)?;
            event.validate()?;
            query::verify_common(row, &event)?;
            write::insert(connection, &event, payload)?;
        }
        drop(rows);
        drop(statement);
        connection.execute_batch("DROP TABLE events_legacy")?;
        Ok(())
    }

    /// One transaction per import. Replays are idempotent; conflicts fail closed.
    pub fn ingest(&mut self, events: &[SecurityEvent]) -> Result<usize, StorageError> {
        self.ingest_with_limits(events, InputLimits::default())
    }

    pub fn ingest_with_limits(
        &mut self,
        events: &[SecurityEvent],
        limits: InputLimits,
    ) -> Result<usize, StorageError> {
        if events.len() > limits.max_events {
            return Err(LimitError {
                kind: "event count",
                limit: limits.max_events,
            }
            .into());
        }
        flowveil_events::batch::validate_batch(events)?;
        self.limit_sqlite_records(limits)?;
        let mut budget = InputBudget::new(limits);
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut inserted = 0;
        for event in events {
            event.validate()?;
            let payload = serde_json::to_string(event)?;
            budget.add_bytes(payload.len())?;
            budget.add_record(payload.len())?;
            inserted += usize::from(write::insert(&tx, event, &payload)?);
        }
        tx.commit()?;
        Ok(inserted)
    }

    fn limit_sqlite_records(&self, limits: InputLimits) -> Result<(), StorageError> {
        limit_records(&self.connection, limits)
    }

    /// Exceeding a budget fails the query; no truncated audit input is returned.
    pub fn query(&self, app: Option<&str>) -> Result<Vec<SecurityEvent>, StorageError> {
        self.query_with_limits(app, InputLimits::default())
    }

    pub fn query_with_limits(
        &self,
        app: Option<&str>,
        limits: InputLimits,
    ) -> Result<Vec<SecurityEvent>, StorageError> {
        self.select(
            &flowveil_events::query::EventQuery {
                application_id: app,
                ..Default::default()
            },
            limits,
        )
    }

    fn query_legacy(
        &self,
        app: Option<&str>,
        limits: InputLimits,
    ) -> Result<Vec<SecurityEvent>, StorageError> {
        self.limit_sqlite_records(limits)?;
        let mut budget = InputBudget::new(limits);
        let mut sql = "SELECT payload, event_id, timestamp, event_type, application_id, process_instance_id FROM events".to_owned();
        if app.is_some() {
            sql.push_str(" WHERE application_id = ?1");
        }
        let mut statement = self.connection.prepare(&sql)?;
        let mut rows = statement.query(rusqlite::params_from_iter(app))?;
        let mut events = Vec::new();
        while let Some(row) = rows.next()? {
            let payload = row.get_ref(0)?.as_str().map_err(rusqlite::Error::from)?;
            budget.add_bytes(payload.len())?;
            budget.add_record(payload.len())?;
            let event: SecurityEvent = serde_json::from_str(payload)?;
            event.validate()?;
            query::verify_common(row, &event)?;
            events.push(event);
        }
        // Parse before sorting to support offset timestamps from the former prototype.
        events.sort_by(flowveil_events::batch::event_order);
        flowveil_events::batch::validate_batch(&events)?;
        Ok(events)
    }
}

fn limit_records(connection: &Connection, limits: InputLimits) -> Result<(), StorageError> {
    // Bound SQLite's internal allocation before stepping any payload row.
    let length = limits
        .max_record_bytes
        .saturating_mul(2)
        .saturating_add(4096)
        .min(i32::MAX as usize) as i32;
    connection.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, length)?;
    Ok(())
}

fn configure(connection: &Connection) -> Result<(), StorageError> {
    // Keep SQLite's page cache small and permit large query sorts to spill.
    // These connection settings do not alter a database's persistent format.
    connection.pragma_update(None, "cache_size", -2048)?;
    connection.pragma_update(None, "temp_store", "FILE")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;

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
        events[0].source.as_mut().unwrap().sequence = Some(4);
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
    fn refuses_foreign_databases_without_changing_a_byte() {
        let directory = tempfile::tempdir().unwrap();
        for (index, setup) in [
            "CREATE TABLE notes (body TEXT); INSERT INTO notes VALUES ('keep me');",
            "CREATE TABLE notes (body TEXT); PRAGMA user_version = 1;",
            "PRAGMA application_id = 12345;",
            "CREATE TABLE events (event_id TEXT PRIMARY KEY, payload TEXT);",
        ]
        .iter()
        .enumerate()
        {
            let path = directory.path().join(format!("foreign-{index}.sqlite"));
            let connection = Connection::open(&path).unwrap();
            connection.execute_batch(setup).unwrap();
            drop(connection);
            let before = std::fs::read(&path).unwrap();
            assert!(matches!(
                EventStore::open(&path),
                Err(StorageError::NotFlowveil)
            ));
            assert!(matches!(
                EventStore::open_read_only(&path),
                Err(StorageError::NotFlowveil)
            ));
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
    }

    #[test]
    fn rejects_unknown_objects_even_alongside_a_recognized_events_table() {
        let directory = tempfile::tempdir().unwrap();
        for (index, extra) in [
            "CREATE TABLE notes (body TEXT)",
            "CREATE VIEW other AS SELECT * FROM events",
            "CREATE TRIGGER discard AFTER INSERT ON events BEGIN DELETE FROM events; END",
            "CREATE INDEX idx_event_app_time ON events(event_id)",
        ]
        .iter()
        .enumerate()
        {
            let path = directory.path().join(format!("mixed-{index}.sqlite"));
            let connection = Connection::open(&path).unwrap();
            connection.execute_batch(schema::CREATE_EVENTS).unwrap();
            connection.execute_batch(extra).unwrap();
            drop(connection);
            let before = std::fs::read(&path).unwrap();
            assert!(matches!(
                EventStore::open(&path),
                Err(StorageError::NotFlowveil)
            ));
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
    }

    #[test]
    fn schema_initialization_and_markers_roll_back_on_size_failure() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("legacy.sqlite");
        let connection = Connection::open(&path).unwrap();
        connection.execute_batch(schema::CREATE_EVENTS).unwrap();
        for i in 0..100 {
            connection
                .execute(
                    "INSERT INTO events VALUES (?1, ?2, 'file.access', ?3, 'instance', '{}')",
                    params![i.to_string(), "2026-11-12T10:00:00Z", "app".repeat(100)],
                )
                .unwrap();
        }
        drop(connection);
        let before = std::fs::read(&path).unwrap();
        assert!(EventStore::open_with_max_bytes(&path, before.len() as u64).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let connection = Connection::open(&path).unwrap();
        assert_eq!(
            schema::inspect(&connection).unwrap(),
            schema::Schema::Legacy
        );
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
        assert!(matches!(
            store.page(
                &flowveil_events::query::EventQuery::default(),
                1,
                None,
                InputLimits::default()
            ),
            Err(StorageError::MigrationRequired)
        ));
        drop(store);
        let mut store = EventStore::open(&path).unwrap();
        assert_eq!(store.ingest(&events).unwrap(), 0);
        assert_eq!(
            schema::inspect(&store.connection).unwrap(),
            schema::Schema::Current
        );
        let page = store
            .page(
                &flowveil_events::query::EventQuery::default(),
                1,
                None,
                InputLimits::default(),
            )
            .unwrap();
        assert_eq!(page.events[0], events[0]);
        assert_eq!(page.next_after.as_deref(), Some("evt-01"));
    }

    #[test]
    fn legacy_reads_reject_projection_conflicts_without_changing_the_file() {
        let directory = tempfile::tempdir().unwrap();
        let event = fixture().remove(0);
        for (column, changed) in [
            ("event_id", "different-event"),
            ("timestamp", "2020-01-01T00:00:00Z"),
            ("event_type", "process.exit"),
            ("application_id", "wrong-application"),
            ("process_instance_id", "different-lifetime"),
        ] {
            let path = directory.path().join(format!("{column}.sqlite"));
            let connection = Connection::open(&path).unwrap();
            connection.execute_batch(schema::CREATE_EVENTS).unwrap();
            connection
                .execute(
                    "INSERT INTO events VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        event.event_id,
                        event.timestamp.to_rfc3339(),
                        "file.access",
                        event.application_id,
                        event.process_instance_id,
                        serde_json::to_string(&event).unwrap(),
                    ],
                )
                .unwrap();
            connection
                .execute(&format!("UPDATE events SET {column} = ?1"), [changed])
                .unwrap();
            drop(connection);
            let before = std::fs::read(&path).unwrap();
            let store = EventStore::open_read_only(&path).unwrap();
            let selected_app = if column == "application_id" {
                changed
            } else {
                &event.application_id
            };
            assert!(
                matches!(
                    store.query(Some(selected_app)),
                    Err(StorageError::Projection(_))
                ),
                "{column}"
            );
            assert!(
                matches!(
                    store.select_batch(
                        &flowveil_events::query::EventQuery::default(),
                        InputLimits::default()
                    ),
                    Err(StorageError::Projection(_))
                ),
                "{column}"
            );
            drop(store);
            assert_eq!(std::fs::read(&path).unwrap(), before, "{column}");
        }
    }

    #[test]
    fn malformed_legacy_payload_rolls_back_migration_without_losing_original_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("legacy.sqlite");
        let connection = Connection::open(&path).unwrap();
        connection.execute_batch(schema::CREATE_EVENTS).unwrap();
        let events = fixture();
        for (index, event) in events.iter().enumerate() {
            let payload = if index == 1 {
                "invalid JSON".into()
            } else {
                serde_json::to_string(event).unwrap()
            };
            connection
                .execute(
                    "INSERT INTO events VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        event.event_id,
                        event.timestamp.to_rfc3339(),
                        serde_json::to_value(&event.event_type)
                            .unwrap()
                            .as_str()
                            .unwrap(),
                        event.application_id,
                        event.process_instance_id,
                        payload
                    ],
                )
                .unwrap();
        }
        drop(connection);
        let before = std::fs::read(&path).unwrap();
        assert!(matches!(
            EventStore::open(&path),
            Err(StorageError::Json(_))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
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
    #[test]
    fn query_and_import_budgets_fail_without_partial_results_or_rows() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = EventStore::open(&directory.path().join("events.sqlite")).unwrap();
        let limits = InputLimits {
            max_events: 2,
            ..InputLimits::default()
        };
        assert!(matches!(
            store.ingest_with_limits(&fixture(), limits),
            Err(StorageError::Limit(_))
        ));
        assert!(store.query(None).unwrap().is_empty());
        store.ingest(&fixture()).unwrap();
        assert!(matches!(
            store.query_with_limits(None, limits),
            Err(StorageError::Limit(_))
        ));
        assert_eq!(
            store
                .query_with_limits(Some("com.example.editor"), limits)
                .unwrap()
                .len(),
            2
        );
        assert!(matches!(
            store.query_with_limits(
                None,
                InputLimits {
                    max_bytes: 1,
                    ..InputLimits::default()
                }
            ),
            Err(StorageError::Limit(_))
        ));
    }

    #[test]
    fn database_size_cap_rolls_back_growth_and_preserves_history() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.sqlite");
        let max_bytes = 32 * 1024;
        let mut store = EventStore::open_with_max_bytes(&path, max_bytes).unwrap();
        store.ingest(&fixture()).unwrap();
        let mut extra = fixture()[0].clone();
        extra.event_id = "large-extra".into();
        extra.source.as_mut().unwrap().sequence = Some(4);
        extra
            .attributes
            .insert("padding".into(), serde_json::json!("x".repeat(32 * 1024)));
        assert!(store.ingest(&[extra]).is_err());
        assert_eq!(store.query(None).unwrap(), fixture());
        assert!(std::fs::metadata(&path).unwrap().len() <= max_bytes);
        drop(store);
        assert!(matches!(
            EventStore::open_with_max_bytes(&path, 4096),
            Err(StorageError::DatabaseSize(_))
        ));
        assert_eq!(
            EventStore::open_read_only(&path)
                .unwrap()
                .query(None)
                .unwrap(),
            fixture()
        );
    }

    #[test]
    fn rejects_oversized_rows_from_external_database() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.sqlite");
        let store = EventStore::open(&path).unwrap();
        let mut event = fixture()[0].clone();
        event
            .attributes
            .insert("padding".into(), serde_json::json!("x".repeat(1024 * 1024)));
        let payload = serde_json::to_string(&event).unwrap();
        let external = Connection::open(&path).unwrap();
        external
            .execute(
                "INSERT INTO events (event_id, timestamp, event_type, application_id, process_instance_id, payload) VALUES ('large', '', '', '', '', ?1)",
                [payload],
            )
            .unwrap();
        assert!(store.query(None).is_err());
    }
}
