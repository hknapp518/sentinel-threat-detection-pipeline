import unittest
from datetime import datetime
from src.normalize import normalize_indicator

class NormalizeTests(unittest.TestCase):
    def test_mapping(self):
        result = normalize_indicator({"ioc": "192.0.2.10:443", "ioc_type": "ip:port", "confidence_level": 80, "first_seen": "2026-01-01 00:00:00 UTC"})
        self.assertEqual(result["IOC"], "192.0.2.10:443")
        self.assertEqual(result["Confidence"], 80)
        self.assertEqual(result["FirstSeen"], "2026-01-01T00:00:00+00:00")
        self.assertIsNotNone(datetime.fromisoformat(result["TimeGenerated"]).tzinfo)

    def test_optional_fields(self):
        result = normalize_indicator({"ioc": "example.org", "ioc_type": "domain"})
        self.assertIsNone(result["LastSeen"])
        self.assertEqual(result["Tags"], [])

    def test_invalid_timestamp(self):
        with self.assertRaises(ValueError):
            normalize_indicator({"ioc": "example.org", "ioc_type": "domain", "first_seen": "invalid"})

if __name__ == "__main__":
    unittest.main()
