"""Strict, versioned, privacy-conscious event schema."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


EVENT_TYPES = {"file.access", "network.connect"}


@dataclass(frozen=True)
class Event:
    event_id: str
    timestamp: datetime
    event_type: str
    application_id: str
    process_instance_id: str
    resource: str
    attributes: dict[str, Any]

    @classmethod
    def parse(cls, obj: dict[str, Any]) -> "Event":
        if obj.get("schema_version") != "1.0":
            raise ValueError("unsupported schema_version (expected 1.0)")
        event_type = obj.get("event_type")
        if event_type not in EVENT_TYPES:
            raise ValueError(f"unsupported event_type: {event_type}")
        fields = ("event_id", "timestamp", "application_id", "process_instance_id", "resource")
        if any(not isinstance(obj.get(key), str) or not obj[key].strip() for key in fields):
            raise ValueError("event_id, timestamp, application_id, process_instance_id and resource must be nonempty strings")
        timestamp = datetime.fromisoformat(obj["timestamp"].replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            raise ValueError("timestamp must include timezone")
        attributes = obj.get("attributes", {})
        if not isinstance(attributes, dict):
            raise ValueError("attributes must be an object")
        return cls(obj["event_id"], timestamp.astimezone(timezone.utc), event_type,
                   obj["application_id"], obj["process_instance_id"], obj["resource"], attributes)
