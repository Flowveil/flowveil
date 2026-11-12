import tempfile
import unittest
from pathlib import Path

from flowveil.cli import read_events
from flowveil.collectors import ApplicationInventoryCollector, scan_inventory
from flowveil.storage import EventStore


SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "synthetic-events.jsonl"


class CollectorStorageTests(unittest.TestCase):
    def test_inventory_is_read_only_and_reports_gaps(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Example.desktop"
            path.write_text("[Desktop Entry]\nName=Example\n")
            collector = ApplicationInventoryCollector([Path(directory)])
            collector.system = "Linux"
            inventory = scan_inventory(collector)
            self.assertEqual(len(inventory["applications"]), 1)
            self.assertFalse(next(c for c in inventory["capabilities"] if c["name"] == "network.monitor")["supported"])

    def test_ingest_idempotent_and_query_filtered(self):
        with tempfile.TemporaryDirectory() as directory:
            events = read_events(SAMPLE)
            with EventStore(Path(directory) / "events.sqlite") as store:
                self.assertEqual(store.ingest(events), 3)
                self.assertEqual(store.ingest(events), 0)
                self.assertEqual(len(store.query()), 3)
                self.assertEqual(len(store.query("com.example.editor")), 2)


if __name__ == "__main__":
    unittest.main()
