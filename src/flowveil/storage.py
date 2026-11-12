"""SQLite event store. Raw events remain on the user's own computer."""

import json
import sqlite3
from pathlib import Path

from .model import Event


class EventStore:
    def __init__(self, path: Path):
        self.path = path
        self.connection = sqlite3.connect(path)
        self.connection.execute("""CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            application_id TEXT NOT NULL,
            process_instance_id TEXT NOT NULL,
            payload TEXT NOT NULL
        )""")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_event_app_time ON events(application_id, timestamp)")

    def __enter__(self) -> "EventStore":
        return self

    def __exit__(self, *_args) -> None:
        self.connection.close()

    def ingest(self, events: list[Event]) -> int:
        rows = [(event.event_id, event.timestamp.isoformat(), event.event_type,
                 event.application_id, event.process_instance_id,
                 json.dumps({"schema_version": "1.0", "event_id": event.event_id,
                             "timestamp": event.timestamp.isoformat(), "event_type": event.event_type,
                             "application_id": event.application_id,
                             "process_instance_id": event.process_instance_id,
                             "resource": event.resource, "attributes": event.attributes})) for event in events]
        with self.connection:
            before = self.connection.total_changes
            self.connection.executemany("INSERT OR IGNORE INTO events VALUES (?, ?, ?, ?, ?, ?)", rows)
            return self.connection.total_changes - before

    def query(self, application_id: str | None = None, limit: int = 10000) -> list[Event]:
        if not 1 <= limit <= 100000:
            raise ValueError("limit must be between 1 and 100000")
        if application_id:
            rows = self.connection.execute("SELECT payload FROM events WHERE application_id = ? ORDER BY timestamp, event_id LIMIT ?",
                                           (application_id, limit)).fetchall()
        else:
            rows = self.connection.execute("SELECT payload FROM events ORDER BY timestamp, event_id LIMIT ?",
                                           (limit,)).fetchall()
        return [Event.parse(json.loads(row[0])) for row in rows]
