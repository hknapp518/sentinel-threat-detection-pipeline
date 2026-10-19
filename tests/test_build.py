"""Offline packaging and failure-handling checks; these do NOT execute KQL."""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from build_detection import build
from run_kql_tests import check_response


class PackagingTests(unittest.TestCase):
    def test_deployment_contains_same_logic_as_engine_tests(self):
        artifacts = build()
        function = (ROOT / 'detections/ThreatFox_IP_Port.function.kql').read_text()
        template = json.loads(artifacts['ThreatFox_IP_Port.arm.json'])
        self.assertIn(function, artifacts['ThreatFox_IP_Port.tests.kql'])
        self.assertEqual(template['resources'][0]['properties']['query'], artifacts['ThreatFox_IP_Port.kql'])
        self.assertIn(function, artifacts['ThreatFox_IP_Port.kql'])
        self.assertNotIn('NetworkFixture', artifacts['ThreatFox_IP_Port.kql'])

    def test_lab_deployment_defaults_disabled_without_incidents(self):
        template = json.loads(build()['ThreatFox_IP_Port.arm.json'])
        self.assertIs(template['parameters']['enabled']['defaultValue'], False)
        self.assertIs(template['resources'][0]['properties']['incidentConfiguration']['createIncident'], False)

    def test_invalid_confidence_and_schedule_fail_build(self):
        original = json.loads((ROOT / 'detections/ThreatFox_IP_Port.rule.json').read_text())
        for key, invalid in [('minimumConfidence', -1), ('minimumConfidence', 101),
                             ('minimumConfidence', True), ('queryFrequency', 'PT5M'),
                             ('queryPeriod', 'P1D')]:
            with self.subTest(key=key, invalid=invalid), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / 'detections').mkdir()
                changed = copy.deepcopy(original)
                changed[key] = invalid
                (root / 'detections/ThreatFox_IP_Port.rule.json').write_text(json.dumps(changed))
                with self.assertRaises(ValueError):
                    build(root)


class QueryResponseTests(unittest.TestCase):
    def response(self, rows):
        return {'tables': [{'name': 'PrimaryResult', 'columns': [
            {'name': 'Failure'}, {'name': 'DeviceName'}], 'rows': rows}]}

    def test_empty_success_is_accepted(self):
        check_response(self.response([]))

    def test_failure_rows_are_rejected(self):
        with self.assertRaises(RuntimeError):
            check_response(self.response([['Unexpected result', 'clean']]))

    def test_partial_error_is_rejected_even_with_empty_results(self):
        response = self.response([])
        response['error'] = {'code': 'PartialError'}
        with self.assertRaises(RuntimeError):
            check_response(response)

    def test_missing_result_is_not_a_pass(self):
        with self.assertRaises(RuntimeError):
            check_response({'tables': []})


if __name__ == '__main__':
    unittest.main()
