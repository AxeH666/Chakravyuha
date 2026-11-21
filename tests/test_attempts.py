"""Durable owner-local attempt ledger; no native enforcement."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from chakravyuh import runtime
from chakravyuh.attempts import AttemptLedger


class AttemptLedgerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(
            prefix='attempt-ledger-', dir=runtime.ROOT / '.local')
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def ledger(self):
        return AttemptLedger(
            'thirdparty-containment', source_revision='a' * 40,
            source_dirty=False, command='unit-test', trigger='policy',
            analysis_fixture='review_only', lease='chakravyuh-tp-test',
            directory=self.directory)

    def test_ledger_exists_before_any_preflight_or_inventory(self):
        ledger = self.ledger()
        self.assertEqual(ledger.value['status'], 'started')
        self.assertEqual(ledger.value['inventory_status'], 'pending')
        self.assertEqual(ledger.value['cleanup_status'], 'pending')
        self.assertEqual(ledger.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)
        data = json.loads(ledger.path.read_text())
        self.assertEqual(data['attempt_id'], ledger.attempt_id)
        self.assertEqual(data['lease'], 'chakravyuh-tp-test')

    def test_unavailable_inventory_is_recorded_without_raising(self):
        ledger = self.ledger()
        with patch('chakravyuh.attempts.runtime.run', side_effect=OSError('docker unavailable')):
            result = ledger.record_inventory(
                [{'instance': 'a' * 32, 'project': 'chakravyuh-tp-test'}],
                engine='unit-engine', listeners=[{'owner': 'router', 'port': 1}])
        self.assertIsNone(result)
        self.assertEqual(ledger.value['inventory_status'], 'unavailable')
        self.assertEqual(ledger.value['inventory_error'], 'OSError')
        self.assertEqual(ledger.value['engine'], 'unit-engine')

    def test_finish_retains_cleanup_uncertainty_even_without_inventory(self):
        ledger = self.ledger()
        ledger.finish(
            'finished', error_type='RuntimeFailure',
            cleanup_errors=['TimeoutError'],
            cleanup_remaining={'a' * 32: {'container': ['c1'], 'network': []}},
            inventory=None)
        self.assertEqual(ledger.value['cleanup_status'], 'uncertain')
        self.assertEqual(ledger.value['inventory_after_status'], 'unavailable')
        self.assertEqual(ledger.value['error_type'], 'RuntimeFailure')
        self.assertIn('cleanup_remaining', ledger.value)

    def test_finish_marks_complete_when_cleanup_is_empty(self):
        ledger = self.ledger()
        ledger.finish('finished', cleanup_errors=[],
                      cleanup_remaining={'a' * 32: {'container': [], 'network': []}},
                      inventory={'a' * 32: {'container': [], 'network': []}})
        self.assertEqual(ledger.value['cleanup_status'], 'complete')
        self.assertEqual(ledger.value['inventory_after_status'], 'observed')

    def test_interruption_still_writes_attempt_ledger(self):
        from chakravyuh.exhibition_thirdparty import run
        base = runtime.ROOT / '.local' / 'attempts'
        before = {path.name for path in base.glob('*.json')} if base.exists() else set()
        with patch('chakravyuh.exhibition_thirdparty.runtime.preflight',
                   side_effect=KeyboardInterrupt), \
                patch.object(AttemptLedger, 'record_inventory', return_value=None):
            with self.assertRaises(KeyboardInterrupt):
                run(observer=None)
        after = {path.name for path in base.glob('*.json')}
        new = sorted(after - before)
        self.assertTrue(new)
        data = json.loads((base / new[-1]).read_text())
        self.assertEqual(data['component'], 'thirdparty-containment')
        self.assertEqual(data['status'], 'finished')
        self.assertEqual(data['inventory_after_status'], 'unavailable')
        self.assertEqual(data['cleanup_status'], 'complete')


if __name__ == '__main__':
    unittest.main()
