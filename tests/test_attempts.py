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

    def test_finish_missing_cleanup_is_unavailable(self):
        ledger = self.ledger()
        ledger.finish('finished', cleanup_remaining=None, inventory=None)
        self.assertEqual(ledger.value['cleanup_status'], 'unavailable')

    def test_inventory_queries_instance_and_project_labels(self):
        ledger = self.ledger()
        calls = []
        def fake(*args, **kwargs):
            calls.append(args)
            if args[:2] == ('docker', 'ps'):
                return 'id name 127.0.0.1:1->1/tcp'
            if args[:2] == ('docker', 'network'):
                return 'net1'
            raise AssertionError('unexpected command')
        with patch('chakravyuh.attempts.runtime.run', side_effect=fake):
            ledger.record_inventory(
                [{'instance': 'a' * 32, 'project': 'chakravyuh-tp-test'}],
                engine='unit-engine', phase='running')
        labels = [args[args.index('--filter') + 1] for args in calls]
        self.assertIn('label=io.chakravyuh.instance=' + 'a' * 32, labels)
        self.assertIn('label=com.docker.compose.project=chakravyuh-tp-test', labels)
        self.assertEqual(len([args for args in calls if args[:2] == ('docker', 'ps')]), 2)
        self.assertEqual(len([args for args in calls if args[:2] == ('docker', 'network')]), 2)
        self.assertEqual(ledger.value['inventory_status'], 'observed')

    def test_cleanup_snapshot_failure_is_contained(self):
        from chakravyuh.exhibition_thirdparty import cleanup_snapshot
        with patch('chakravyuh.exhibition_thirdparty.runtime.run',
                   side_effect=OSError('docker unavailable')):
            remaining, status, error = cleanup_snapshot([{'instance': 'a' * 32}])
        self.assertEqual(remaining, {})
        self.assertEqual(status, 'unavailable')
        self.assertEqual(error, 'OSError')

    def test_finish_marks_complete_when_cleanup_is_empty(self):
        ledger = self.ledger()
        ledger.finish('finished', cleanup_errors=[],
                      cleanup_remaining={'a' * 32: {'container': [], 'network': []}},
                      inventory={'a' * 32: {'container': [], 'network': []}})
        self.assertEqual(ledger.value['cleanup_status'], 'complete')
        self.assertEqual(ledger.value['inventory_after_status'], 'observed')

    def test_interruption_still_writes_attempt_ledger(self):
        from chakravyuh.exhibition_thirdparty import run
        with patch('chakravyuh.exhibition_thirdparty.runtime.preflight',
                   side_effect=KeyboardInterrupt), \
                patch.object(AttemptLedger, 'record_inventory', return_value=None):
            with self.assertRaises(KeyboardInterrupt):
                run(observer=None, attempt_directory=self.directory)
        records = list(self.directory.glob('*.json'))
        self.assertEqual(len(records), 1)
        data = json.loads(records[0].read_text())
        self.assertEqual(data['component'], 'thirdparty-containment')
        self.assertEqual(data['status'], 'interrupted')
        self.assertEqual(data['error_type'], 'KeyboardInterrupt')
        self.assertEqual(data['inventory_after_status'], 'unavailable')
        self.assertEqual(data['cleanup_status'], 'complete')


if __name__ == '__main__':
    unittest.main()
