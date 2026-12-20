"""Offline regression tests; no API key or Azure account required."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from normalize import normalize_indicator
from ingest import fetch_indicators, normalize_and_deduplicate, export_indicators
from network_ingest import prepare_simulated_events
from azure_ingest import upload_records


def sample(ioc="178.16.52.195:3883", last_seen="2026-12-20 12:00:00 UTC"):
    return {"ioc_type": "ip:port", "ioc": ioc, "confidence_level": "80", "last_seen": last_seen}


class PipelineTests(unittest.TestCase):
    def test_normalization(self):
        record = normalize_indicator(sample())
        self.assertEqual(record["Confidence"], 80)
        self.assertEqual(record["IOC"], "178.16.52.195:3883")
        self.assertTrue(record["LastSeen"].endswith("+00:00"))

    def test_invalid_port_rejected(self):
        with self.assertRaises(ValueError):
            normalize_indicator(sample("178.16.52.195:99999"))

    def test_dedup_prefers_latest(self):
        records, failures = normalize_and_deduplicate([
            sample(last_seen="2026-12-18 12:00:00 UTC"),
            sample(last_seen="2026-12-20 12:00:00 UTC"),
            sample("invalid"),
        ])
        self.assertEqual(len(records), 1)
        self.assertEqual(len(failures), 1)
        self.assertIn("2026-12-20", records[0]["LastSeen"])

    def test_api_status_checked(self):
        session = Mock()
        response = Mock()
        response.json.return_value = {"query_status": "error", "data": []}
        session.post.return_value = response
        with self.assertRaises(ValueError):
            fetch_indicators("fake-test-key", session=session)

    def test_api_success(self):
        session = Mock()
        response = Mock()
        response.json.return_value = {"query_status": "ok", "data": [sample()]}
        session.post.return_value = response
        self.assertEqual(len(fetch_indicators("fake-test-key", session=session)), 1)

    def test_export(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "events.json"
            self.assertEqual(export_indicators([{"IOC": "a"}], target), 1)
            self.assertEqual(json.loads(target.read_text())[0]["IOC"], "a")

    def test_simulated_events_only(self):
        with self.assertRaises(ValueError):
            prepare_simulated_events([{"IsSimulated": False}])
        source = [{"IsSimulated": True, "TimeGenerated": "old"}]
        self.assertEqual(prepare_simulated_events(source)[0]["TimeGenerated"], "old")
        self.assertNotEqual(prepare_simulated_events(source, refresh_timestamps=True)[0]["TimeGenerated"], "old")
        self.assertEqual(source[0]["TimeGenerated"], "old")

    def test_azure_batches(self):
        client = Mock()
        upload_records([{"IOC": str(i)} for i in range(5)], endpoint="https://example.invalid", rule_id="dcr", stream_name="test", client=client, batch_size=2)
        self.assertEqual(client.upload.call_count, 3)


if __name__ == "__main__":
    unittest.main()
