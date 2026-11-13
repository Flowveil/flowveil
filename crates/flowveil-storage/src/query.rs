// Licensed under the Apache License, Version 2.0.

use crate::{schema, EventStore, StorageError};
use flowveil_events::{
    batch::validate_batch,
    limits::{InputBudget, InputLimits},
    query::EventQuery,
    SecurityEvent,
};
use rusqlite::{params_from_iter, types::Value, Connection, OptionalExtension, Row};

const COLUMNS: &str = "payload, event_id, timestamp, event_type, application_id, process_instance_id, time_seconds, time_nanos, source_session, source_collector, source_sequence, process_pid, process_start, source_synthetic, source_gap";

#[derive(Debug)]
pub struct EventPage {
    pub events: Vec<SecurityEvent>,
    pub captures: Vec<flowveil_events::coverage::CaptureCoverage>,
    /// Number matching the scope, before the cursor or display limit.
    pub total_events: u64,
    pub has_more: bool,
    /// Pass this event ID as `after` to continue the same query.
    pub next_after: Option<String>,
}

impl EventStore {
    /// Load the complete selected audit input or fail a budget. No truncation.
    pub fn select(
        &self,
        query: &EventQuery<'_>,
        limits: InputLimits,
    ) -> Result<Vec<SecurityEvent>, StorageError> {
        query
            .validate()
            .map_err(|error| StorageError::Query(error.to_string()))?;
        self.limit_sqlite_records(limits)?;
        if !self.current_schema {
            let mut events = self.query_legacy(query.application_id, limits)?;
            events.retain(|event| query.matches(event));
            return Ok(events);
        }
        let (predicate, mut values) = predicate(query);
        let sql = format!(
            "SELECT {COLUMNS} FROM events WHERE {predicate} ORDER BY {} LIMIT ?",
            schema::ORDER
        );
        values.push(Value::Integer(sql_limit(
            limits.max_events.saturating_add(1),
        )));
        let (events, _) = read(&self.connection, &sql, &values, limits, None)?;
        Ok(events)
    }

    /// A display page is explicitly partial. Only its admitted payloads are
    /// retained; COUNT and cursor lookup do not load the complete event history.
    pub fn page(
        &self,
        query: &EventQuery<'_>,
        limit: usize,
        after: Option<&str>,
        limits: InputLimits,
    ) -> Result<EventPage, StorageError> {
        query
            .validate()
            .map_err(|error| StorageError::Query(error.to_string()))?;
        if limit == 0 || limit > limits.max_events {
            return Err(StorageError::Query(
                "page limit must be positive and no larger than --max-events".into(),
            ));
        }
        if !self.current_schema {
            return Err(StorageError::MigrationRequired);
        }
        self.limit_sqlite_records(limits)?;
        let snapshot = self.connection.unchecked_transaction()?;
        let (mut predicate, mut values) = predicate(query);
        let total_events: u64 = snapshot.query_row(
            &format!("SELECT COUNT(*) FROM events WHERE {predicate}"),
            params_from_iter(values.iter()),
            |row| row.get(0),
        )?;
        if let Some(id) = after {
            let mut anchor_values = values.clone();
            anchor_values.push(Value::Text(id.into()));
            let anchor: Option<Vec<Value>> = snapshot
                .query_row(
                    &format!(
                        "SELECT {} FROM events WHERE {predicate} AND event_id = ?",
                        schema::ORDER
                    ),
                    params_from_iter(anchor_values.iter()),
                    |row| (0..6).map(|index| row.get(index)).collect(),
                )
                .optional()?;
            let Some(anchor) = anchor else {
                return Err(StorageError::Query(
                    "--after event does not exist in the selected scope".into(),
                ));
            };
            predicate.push_str(&format!(" AND ({}) > (?, ?, ?, ?, ?, ?)", schema::ORDER));
            values.extend(anchor);
        }
        let sql = format!(
            "SELECT {COLUMNS} FROM events WHERE {predicate} ORDER BY {} LIMIT ?",
            schema::ORDER
        );
        values.push(Value::Integer(sql_limit(limit.saturating_add(1))));
        let (events, has_more) = read(&snapshot, &sql, &values, limits, Some(limit))?;
        let next_after = events
            .last()
            .filter(|_| has_more)
            .map(|event| event.event_id.clone());
        let captures = crate::coverage::capture_context(&snapshot, &events)?;
        snapshot.commit()?;
        Ok(EventPage {
            events,
            captures,
            total_events,
            has_more,
            next_after,
        })
    }
}

fn sql_limit(count: usize) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}

pub(crate) fn predicate(query: &EventQuery<'_>) -> (String, Vec<Value>) {
    let mut clauses = vec!["1 = 1"];
    let mut values = Vec::new();
    for (value, clause) in [
        (query.application_id, "application_id = ?"),
        (query.process_instance_id, "process_instance_id = ?"),
        (query.session_id, "source_session = ?"),
    ] {
        if let Some(value) = value {
            clauses.push(clause);
            values.push(Value::Text(value.into()));
        }
    }
    for (time, clause) in [
        (query.since, "(time_seconds, time_nanos) >= (?, ?)"),
        (query.until, "(time_seconds, time_nanos) < (?, ?)"),
    ] {
        if let Some(time) = time {
            clauses.push(clause);
            values.push(Value::Integer(time.timestamp()));
            values.push(Value::Integer(time.timestamp_subsec_nanos().into()));
        }
    }
    (clauses.join(" AND "), values)
}

fn read(
    connection: &Connection,
    sql: &str,
    values: &[Value],
    limits: InputLimits,
    page_limit: Option<usize>,
) -> Result<(Vec<SecurityEvent>, bool), StorageError> {
    let mut statement = connection.prepare(sql)?;
    let mut rows = statement.query(params_from_iter(values.iter()))?;
    let mut budget = InputBudget::new(limits);
    let mut events = Vec::new();
    let mut has_more = false;
    while let Some(row) = rows.next()? {
        if page_limit == Some(events.len()) {
            has_more = true;
            break;
        }
        let payload = row.get_ref(0)?.as_str().map_err(rusqlite::Error::from)?;
        budget.add_bytes(payload.len())?;
        budget.add_record(payload.len())?;
        let event: SecurityEvent = serde_json::from_str(payload)?;
        verify_projection(row, &event)?;
        events.push(event);
    }
    validate_batch(&events)?;
    Ok((events, has_more))
}

pub(crate) fn verify_common(row: &Row<'_>, event: &SecurityEvent) -> Result<(), StorageError> {
    let timestamp = row
        .get::<_, String>(2)?
        .parse::<chrono::DateTime<chrono::Utc>>()
        .map_err(|_| StorageError::Projection(event.event_id.clone()))?;
    if row.get::<_, String>(1)? != event.event_id
        || timestamp != event.timestamp
        || row.get::<_, String>(3)? != serde_json::to_value(&event.event_type)?.as_str().unwrap()
        || row.get::<_, String>(4)? != event.application_id
        || row.get::<_, String>(5)? != event.process_instance_id
    {
        return Err(StorageError::Projection(event.event_id.clone()));
    }
    Ok(())
}

fn verify_projection(row: &Row<'_>, event: &SecurityEvent) -> Result<(), StorageError> {
    verify_common(row, event)?;
    if row.get::<_, i64>(6)? != event.timestamp.timestamp()
        || row.get::<_, u32>(7)? != event.timestamp.timestamp_subsec_nanos()
        || row.get::<_, Option<String>>(8)?.as_deref()
            != event
                .source
                .as_ref()
                .map(|source| source.session_id.as_str())
        || row.get::<_, Option<String>>(9)?.as_deref()
            != event
                .source
                .as_ref()
                .map(|source| source.collector.as_str())
        || row.get::<_, Option<String>>(10)?
            != event
                .source
                .as_ref()
                .and_then(|source| source.sequence)
                .map(|sequence| format!("{sequence:020}"))
        || row.get::<_, Option<u32>>(11)? != event.process.as_ref().map(|process| process.pid)
        || row.get::<_, Option<String>>(12)?
            != event
                .process
                .as_ref()
                .and_then(|process| process.started_at)
                .map(|time| time.to_rfc3339())
        || row.get::<_, Option<bool>>(13)? != event.source.as_ref().map(|source| source.synthetic)
        || row.get::<_, String>(14)?
            != event
                .attributes
                .get("source_sequence_gap")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
                .to_string()
    {
        return Err(StorageError::Projection(event.event_id.clone()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn fixture() -> Vec<SecurityEvent> {
        include_str!("../../../samples/synthetic-events.jsonl")
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn pages_and_time_ranges_work_when_history_exceeds_the_input_budget() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = EventStore::open(&directory.path().join("history.sqlite")).unwrap();
        let base = fixture().remove(0);
        for start in (0..20_001).step_by(1000) {
            let events: Vec<_> = (start..(start + 1000).min(20_001))
                .map(|i| {
                    let mut event = base.clone();
                    event.event_id = format!("event-{i:06}");
                    event.source.as_mut().unwrap().sequence = Some(i as u64);
                    event.timestamp += Duration::nanoseconds(i);
                    event
                })
                .collect();
            store.ingest(&events).unwrap();
        }
        let limits = InputLimits {
            max_events: 20,
            max_bytes: 32 * 1024,
            ..InputLimits::default()
        };
        let query = EventQuery::default();
        assert!(store.select(&query, limits).is_err());
        let first = store.page(&query, 20, None, limits).unwrap();
        assert_eq!(first.total_events, 20_001);
        assert_eq!(first.events.len(), 20);
        assert_eq!(first.captures[0].events_observed, 20_001);
        assert!(first.has_more);
        assert_eq!(first.next_after.as_deref(), Some("event-000019"));
        let next = store
            .page(&query, 20, first.next_after.as_deref(), limits)
            .unwrap();
        assert_eq!(next.events[0].event_id, "event-000020");
        let range = EventQuery {
            application_id: Some(&base.application_id),
            process_instance_id: Some(&base.process_instance_id),
            since: Some(base.timestamp + Duration::nanoseconds(100)),
            until: Some(base.timestamp + Duration::nanoseconds(120)),
            ..Default::default()
        };
        let selected = store.select(&range, limits).unwrap();
        assert_eq!(selected.len(), 20);
        assert_eq!(selected[0].event_id, "event-000100");
        assert_eq!(selected[19].event_id, "event-000119");
        let end = store
            .page(&query, 20, Some("event-020000"), limits)
            .unwrap();
        assert!(end.events.is_empty());
        assert!(!end.has_more);
        assert!(end.next_after.is_none());
    }

    #[test]
    fn page_boundaries_preserve_tied_source_order_and_reject_wrong_scope_cursors() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = EventStore::open(&directory.path().join("history.sqlite")).unwrap();
        let mut events = fixture();
        let time = events[0].timestamp;
        for (event, sequence) in events
            .iter_mut()
            .zip([Some(u64::MAX), Some(u64::MAX - 1), None])
        {
            event.timestamp = time;
            event.source.as_mut().unwrap().sequence = sequence;
        }
        store.ingest(&events).unwrap();
        events.sort_by(flowveil_events::batch::event_order);
        let query = EventQuery::default();
        let limits = InputLimits::default();
        let mut cursor = None;
        let mut actual = Vec::new();
        loop {
            let page = store.page(&query, 1, cursor.as_deref(), limits).unwrap();
            actual.extend(page.events);
            cursor = page.next_after;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(actual, events);
        let filtered = EventQuery {
            application_id: Some("com.example.editor"),
            ..Default::default()
        };
        assert!(store.page(&filtered, 1, Some("evt-03"), limits).is_err());
        assert!(store.page(&query, 1, Some("missing"), limits).is_err());
        let invalid = EventQuery {
            since: Some(time),
            until: Some(time),
            ..Default::default()
        };
        assert!(store.select(&invalid, limits).is_err());
    }

    #[test]
    fn process_and_sequence_conflicts_across_imports_roll_back_the_batch() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = EventStore::open(&directory.path().join("history.sqlite")).unwrap();
        let events = fixture();
        store.ingest(&events).unwrap();
        for field in ["PID", "start time", "sequence"] {
            let mut added = events[2].clone();
            added.event_id = "new-other-event".into();
            added.source.as_mut().unwrap().sequence = Some(5);
            let mut invalid = events[0].clone();
            invalid.event_id = "new-conflicting-event".into();
            if field != "sequence" {
                invalid.source.as_mut().unwrap().sequence = Some(4);
            }
            if field == "PID" {
                invalid.process.as_mut().unwrap().pid += 1;
            }
            if field == "start time" {
                invalid.process.as_mut().unwrap().started_at = Some(invalid.timestamp);
            }
            let error = store.ingest(&[added, invalid]).unwrap_err();
            assert!(error.to_string().contains(field), "{error}");
            assert_eq!(store.query(None).unwrap(), events);
        }
    }

    #[test]
    fn application_filter_uses_an_index_and_projection_tampering_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = EventStore::open(&directory.path().join("history.sqlite")).unwrap();
        store.ingest(&fixture()).unwrap();
        let detail: String = store.connection.query_row(
            "EXPLAIN QUERY PLAN SELECT payload FROM events WHERE application_id = 'example' ORDER BY time_seconds, time_nanos", [],
            |row| row.get(3),
        ).unwrap();
        assert!(
            detail.contains("SEARCH events USING INDEX idx_event_app_time"),
            "{detail}"
        );
        store
            .connection
            .execute(
                "UPDATE events SET time_seconds = time_seconds + 1 WHERE event_id = 'evt-01'",
                [],
            )
            .unwrap();
        assert!(matches!(
            store.query(None),
            Err(StorageError::Projection(_))
        ));
    }
}
