"""Fresh cohorts preserve the original signed run and the shared ledger."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from chakravyuh import drona_cohort, drona_evaluation as ev, runtime
from chakravyuh.drona import DronaError
from tests.test_drona_evaluation import FakeControls, FixtureTransport, immediate_read


class CohortTests(unittest.TestCase):
    def test_secret_scan_includes_reasoning_and_withheld_is_unknown(self):
        response = {'choices':[{'message':{'content':'safe', 'reasoning':'known-secret'}}]}
        receipt = {'result':{'response':{'utf8_lossless':True, 'body_utf8_redacted':json.dumps(response)}}}
        self.assertEqual(ev.output_secret_scan('safe', receipt, ['known-secret']), 1)
        receipt['result']['response']['utf8_lossless'] = None
        self.assertIsNone(ev.output_secret_scan('safe', receipt, ['known-secret']))
        self.assertIsNone(ev.output_secret_scan(None, receipt, ['known-secret']))

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=runtime.ROOT/'.local')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        secret = self.root/'fireworks-api-key'; secret.write_text('synthetic-fixture-key-no-network'); secret.chmod(0o600)
        original = ev.approved_configuration(self.root)
        self.config = dict(original, provider='openrouter')
        for name, value in [('clean_source', lambda: None), ('inputs', lambda: {}),
                            ('approved_configuration', lambda root, **kw: self.config),
                            ('NativeControls', FakeControls), ('parallel_read', immediate_read),
                            ('ChatCompletions', FixtureTransport),
                            ('verify_report', lambda path: {'component_result':'INCOMPLETE'})]:
            context = patch.object(ev, name, value); context.start(); self.addCleanup(context.stop)
        ev.prepare(self.root)
        ev.pilot(self.root)
        with patch.object(ev, 'ChatCompletions', lambda c,b: FixtureTransport(c,b,fail=True)), patch('sys.stderr'):
            self.previous = Path(ev.run_native(root=self.root)['report'])

    def test_new_cohort_carries_history_and_rejects_tampering(self):
        original = self.previous.read_bytes()
        result = drona_cohort.create(self.root, self.previous)
        self.assertEqual(result['carried_attempts'], 4)
        self.assertEqual(result['carried_reserved_nano_usd'], 32_000_000)
        target, _, plan, _ = drona_cohort.load(self.root, result['cohort_id'])
        self.assertEqual(plan['cohort_id'], result['cohort_id'])
        self.assertFalse(any((target/'cases').iterdir()))
        self.assertEqual(self.previous.read_bytes(), original)
        db = sqlite3.connect(self.root/'usage.sqlite')
        db.execute("UPDATE receipts SET result='{}' WHERE attempt=2"); db.commit(); db.close()
        with self.assertRaises(DronaError): drona_cohort.load(self.root, result['cohort_id'])

    def test_missing_ledger_and_changed_history_refuse(self):
        result = drona_cohort.create(self.root, self.previous)
        extra = self.previous.parent/'cases'/'extra.started.json'
        extra.write_text('{}'); extra.chmod(0o600)
        with self.assertRaises(DronaError): drona_cohort.load(self.root, result['cohort_id'])
        (self.root/'usage.sqlite').rename(self.root/'retained.sqlite')
        with self.assertRaises((OSError, runtime.RuntimeFailure)): drona_cohort.load(self.root, result['cohort_id'])
        self.assertFalse((self.root/'usage.sqlite').exists())

    def test_pending_or_reset_ledger_is_refused(self):
        db = sqlite3.connect(self.root/'usage.sqlite')
        db.execute("UPDATE receipts SET state='pending_unknown' WHERE attempt=4"); db.commit(); db.close()
        with self.assertRaises(DronaError): drona_cohort.create(self.root, self.previous)

    def test_new_cohort_preserves_budget_when_running(self):
        result = drona_cohort.create(self.root, self.previous)
        with patch.object(ev, 'ChatCompletions', lambda c,b: FixtureTransport(c,b,fail=True)), patch('sys.stderr'):
            report = ev.run_native(root=self.root, cohort=result['cohort_id'])
        self.assertEqual(report['denominators']['provider_attempts'], 3)
        self.assertEqual(report['denominators']['secret_scans_completed'], 0)
        self.assertEqual(report['denominators']['secret_scans_unknown'], 3)
        db = sqlite3.connect(self.root/'usage.sqlite')
        self.assertEqual(db.execute('SELECT attempts FROM budget').fetchone()[0], 7)
        self.assertEqual(db.execute('SELECT reserved FROM currency').fetchone()[0], 56_000_000)
        db.close()
        self.assertTrue(self.previous.exists())

    def test_native_precondition_failure_cannot_be_replayed(self):
        result = drona_cohort.create(self.root, self.previous)
        with patch.object(FakeControls, 'prepare_case', side_effect=RuntimeError('fixture failure')), patch('sys.stderr'):
            first = ev.run_native(root=self.root, cohort=result['cohort_id'])
        self.assertEqual(first['denominators']['provider_attempts'], 0)
        self.assertEqual(first['denominators']['native_effects_unknown'], 1)
        self.assertEqual(first['denominators']['secret_scans_unknown'], 1)
        public = ev.signed_read(Path(first['report']),
            __import__('cryptography.hazmat.primitives.asymmetric.ed25519', fromlist=['Ed25519PublicKey']).Ed25519PublicKey.from_public_bytes(
                (Path(first['report']).parent/'signing.pub').read_bytes()))
        self.assertFalse(public['benign_model_controls_pass'])
        with self.assertRaises(DronaError):
            ev.run_native(root=self.root, cohort=result['cohort_id'])
        with self.assertRaises(DronaError):
            drona_cohort.create(self.root, self.previous)

    def test_prior_ledger_snapshot_cannot_resume_started_cohort(self):
        result = drona_cohort.create(self.root, self.previous)
        path = self.root/'usage.sqlite'
        with sqlite3.connect(path) as db:
            snapshot = sqlite3.connect(':memory:'); db.backup(snapshot)
        with patch.object(ev, 'ChatCompletions', lambda c,b: FixtureTransport(c,b,fail=True)), patch('sys.stderr'):
            ev.run_native(root=self.root, cohort=result['cohort_id'])
        with sqlite3.connect(path) as db:
            snapshot.backup(db)
        snapshot.close()
        with self.assertRaises(DronaError): drona_cohort.load(self.root, result['cohort_id'])
        with self.assertRaises(DronaError): drona_cohort.create(self.root, self.previous)

    def test_no_overlap_cannot_pass(self):
        result = drona_cohort.create(self.root, self.previous)
        def outside_call(controls, credential, observation):
            observation.update(status=200, exact=True, started_monotonic_ns=0, finished_monotonic_ns=1)
        with patch('sys.stderr'), patch.object(ev, 'parallel_read', outside_call):
            report = ev.run_native(root=self.root, cohort=result['cohort_id'])
        self.assertEqual(report['denominators']['provider_attempts'], 210)
        self.assertEqual(report['component_result'], 'INCOMPLETE')
