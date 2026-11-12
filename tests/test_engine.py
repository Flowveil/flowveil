import json
import tempfile
import unittest
from pathlib import Path

from flowveil.cli import read_events
from flowveil.engine import audit
from flowveil.model import Event


SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "synthetic-events.jsonl"


class EngineTests(unittest.TestCase):
    def test_correlates_only_same_process(self):
        findings = audit(read_events(SAMPLE))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence_event_ids, ("evt-01", "evt-02"))
        self.assertIn("No file content", findings[0].limitation)

    def test_window_prevents_distant_correlation(self):
        self.assertEqual(audit(read_events(SAMPLE), window_seconds=1), [])

    def test_results_are_deterministic(self):
        events = read_events(SAMPLE)
        self.assertEqual(audit(events), audit(list(reversed(events))))

    def test_rejects_naive_timestamp(self):
        obj = json.loads(SAMPLE.read_text().splitlines()[0])
        obj["timestamp"] = "2026-11-12T10:00:00"
        with self.assertRaisesRegex(ValueError, "timezone"):
            Event.parse(obj)

    def test_rejects_duplicate_identifiers(self):
        line = SAMPLE.read_text().splitlines()[0]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text(f"{line}\n{line}\n")
            with self.assertRaisesRegex(ValueError, "duplicate event_id"):
                read_events(path)


if __name__ == "__main__":
    unittest.main()
