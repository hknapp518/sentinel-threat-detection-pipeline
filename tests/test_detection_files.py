from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
RULES = ['exact-c2-match', 'suspicious-ip-match', 'repeated-c2-traffic']

class DetectionFilesTests(unittest.TestCase):
    def test_queries_exist_and_use_custom_tables(self):
        for name in RULES:
            with self.subTest(rule=name):
                query = (ROOT / 'detections' / f'{name}.kql').read_text()
                self.assertIn('ThreatFoxIndicators_CL', query)
                self.assertIn('SOCNetworkEvents_CL', query)
                self.assertIn('IsSimulated == true', query)
                self.assertIn('ago(1h)', query)

    def test_deployment_is_opt_in(self):
        template = (ROOT / 'infra' / 'sentinel-rules.bicep').read_text()
        self.assertIn('param enableRules bool = false', template)
        self.assertEqual(template.count('kind: \'Scheduled\''), 3)

if __name__ == '__main__':
    unittest.main()
