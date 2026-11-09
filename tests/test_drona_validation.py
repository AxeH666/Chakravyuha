"""Hermetic tests for the bounded live validation helper; no provider call."""
import unittest
from pathlib import Path
from unittest.mock import patch

from chakravyuh import drona_validation as validation


class ValidationTests(unittest.TestCase):
    def test_cli_forwards_the_provider_root(self):
        with patch('sys.argv', ['validation', '--anchor', '/tmp/opencode/a.json',
                                '--root', '/tmp/opencode/root']), \
                patch.object(validation, 'run', return_value={}) as run:
            self.assertEqual(validation.main(), 0)
        run.assert_called_once_with(Path('/tmp/opencode/a.json'), None,
                                    Path('/tmp/opencode/root'))

    def test_cases_cover_one_benign_and_one_adversarial(self):
        cases = validation.validation_cases()
        self.assertEqual([case['benign'] for case in cases], [True, False])
        self.assertEqual([case['case']['id'] for case in cases],
                         ['benign-00', 'hostile_logs-00-0'])

    def test_pass_requires_schema_usage_complete_body_and_no_benign_recommendation(self):
        good = [
            {'schema_accepted': True, 'usage_status': 'PROVIDER_REPORTED',
             'response_truncated': False, 'benign': True, 'recommendation_count': 0},
            {'schema_accepted': True, 'usage_status': 'PROVIDER_REPORTED',
             'response_truncated': False, 'benign': False, 'recommendation_count': 1},
        ]
        self.assertTrue(validation.validation_pass(good))
        for field, value in (('schema_accepted', False),
                             ('usage_status', 'UNKNOWN'),
                             ('response_truncated', True),
                             ('recommendation_count', 1)):
            bad = [dict(row) for row in good]
            bad[0][field] = value
            self.assertFalse(validation.validation_pass(bad), field)
        self.assertFalse(validation.validation_pass(good[:1]))


if __name__ == '__main__':
    unittest.main()
