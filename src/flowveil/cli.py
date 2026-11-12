"""Local-only Flowveil command line interface."""

import argparse
import json
import sys
from importlib.resources import files
from pathlib import Path

from . import __version__
from .collectors import scan_inventory
from .engine import audit
from .model import Event
from .storage import EventStore


def read_events(path: Path) -> list[Event]:
    events: list[Event] = []
    seen: set[str] = set()
    with path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                event = Event.parse(json.loads(line))
                if event.event_id in seen:
                    raise ValueError("duplicate event_id")
                seen.add(event.event_id)
                events.append(event)
            except (ValueError, TypeError, KeyError) as exc:
                raise ValueError(f"{path}:{line_number}: {exc}") from exc
    return events


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="flowveil", description="Evidence-first privacy behavior auditor")
    parser.add_argument("--version", action="version", version=f"flowveil {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    audit_parser = commands.add_parser("audit", help="Audit existing local JSONL events")
    audit_source = audit_parser.add_mutually_exclusive_group(required=True)
    audit_source.add_argument("--events", type=Path)
    audit_source.add_argument("--db", type=Path)
    audit_parser.add_argument("--app", help="Only consider this application identifier")
    audit_parser.add_argument("--window", type=int, default=30, help="Correlation window in seconds")
    audit_parser.add_argument("--format", choices=("text", "json"), default="text")
    example = commands.add_parser("demo", help="Audit bundled synthetic events")
    example.add_argument("--format", choices=("text", "json"), default="text")
    inventory = commands.add_parser("scan", help="Read-only application inventory snapshot")
    inventory.add_argument("--format", choices=("text", "json"), default="text")
    ingest = commands.add_parser("ingest", help="Import local JSONL events into SQLite")
    ingest.add_argument("--events", type=Path, required=True)
    ingest.add_argument("--db", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            result = scan_inventory()
            if args.format == "json":
                print(json.dumps(result, indent=2))
            else:
                print(f"Found {len(result['applications'])} application entries; filesystem inventory only.")
                for application in result["applications"]:
                    print(f"  {application['name']}: {application['path']}")
                for capability in result["capabilities"]:
                    if not capability["supported"]:
                        print(f"  NOT AVAILABLE: {capability['name']} — {capability['detail']}")
            return 0
        if args.command == "ingest":
            events = read_events(args.events)
            with EventStore(args.db) as store:
                inserted = store.ingest(events)
            print(f"Imported {inserted} new event(s) from {len(events)} input event(s).")
            return 0
        if args.command == "demo":
            sample = Path(str(files("flowveil").joinpath("data/synthetic-events.jsonl")))
            events = read_events(sample)
        else:
            if args.db:
                with EventStore(args.db) as store:
                    events = store.query(args.app)
            else:
                events = read_events(args.events)
                if args.app:
                    events = [event for event in events if event.application_id == args.app]
        findings = audit(events, window_seconds=getattr(args, "window", 30))
    except (OSError, ValueError) as exc:
        print(f"flowveil: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps({"schema_version": "1.0", "findings": [f.to_dict() for f in findings],
                          "events_examined": len(events)}, indent=2))
    else:
        print(f"Examined {len(events)} events; {len(findings)} candidate finding(s).")
        for finding in findings:
            print(f"[{finding.severity}] {finding.finding_id} {finding.application_id}\n"
                  f"  {finding.summary}\n  Evidence: {', '.join(finding.evidence_event_ids)}\n"
                  f"  Limitation: {finding.limitation}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
