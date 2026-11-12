"""Deterministic correlation rules; observations are not exfiltration proof."""

from dataclasses import asdict, dataclass
from datetime import timedelta
from hashlib import sha256

from .model import Event


@dataclass(frozen=True)
class Finding:
    finding_id: str
    rule_id: str
    severity: str
    confidence: str
    application_id: str
    summary: str
    evidence_event_ids: tuple[str, ...]
    limitation: str

    def to_dict(self) -> dict:
        result = asdict(self)
        result["evidence_event_ids"] = list(self.evidence_event_ids)
        return result


def audit(events: list[Event], window_seconds: int = 30) -> list[Finding]:
    """Correlate same-process sensitive file activity followed by network connection.

    This is a candidate-review rule only: an observed connection cannot prove
    transmitted bytes contained a particular file, even when temporally close.
    """
    if not 1 <= window_seconds <= 3600:
        raise ValueError("window_seconds must be between 1 and 3600")
    ordered = sorted(events, key=lambda event: (event.timestamp, event.event_id))
    accesses = [event for event in ordered if event.event_type == "file.access"
                and event.attributes.get("sensitivity") == "high"
                and event.attributes.get("operation") in ("read", "open")]
    connections = [event for event in ordered if event.event_type == "network.connect"
                   and event.attributes.get("direction") == "outbound"]
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for connection in connections:
        matches = [access for access in accesses
                   if access.application_id == connection.application_id
                   and access.process_instance_id == connection.process_instance_id
                   and timedelta(0) <= connection.timestamp - access.timestamp <= timedelta(seconds=window_seconds)]
        if not matches:
            continue
        access = matches[-1]
        pair = (access.event_id, connection.event_id)
        if pair in seen:
            continue
        seen.add(pair)
        digest = sha256(("FV-PRIV-001:" + ":".join(pair)).encode()).hexdigest()[:12]
        findings.append(Finding(
            finding_id=f"FV-{digest}", rule_id="FV-PRIV-001", severity="medium",
            confidence="low", application_id=connection.application_id,
            summary="Sensitive file access was followed by an outbound connection from the same process instance.",
            evidence_event_ids=pair,
            limitation="Temporal correlation only. No file content or data exfiltration has been verified.",
        ))
    return findings
