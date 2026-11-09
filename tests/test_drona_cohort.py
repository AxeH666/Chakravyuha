"""Fresh cohorts preserve the original signed run and the shared ledger."""
import json
import hashlib
import shutil
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from chakravyuh import drona_cohort, drona_evaluation as ev, runtime
from chakravyuh.drona import DronaError
from tests.test_drona_evaluation import FakeControls, FixtureTransport, immediate_read, _fixture_read_completed


class CohortTests(unittest.TestCase):
    def test_retained_private_failure_log_is_verified(self):
        with tempfile.TemporaryDirectory(dir=runtime.ROOT/'.local') as tmp:
            path = Path(tmp)/'failure.log'; path.write_bytes(b'captured'); path.chmod(0o600)
            row = {'private_log':str(path), 'retained_bytes':8, 'sha256':hashlib.sha256(b'captured').hexdigest()}
            report = {'failure_evidence':{'containers':[row, {'log_capture':'NOT_AVAILABLE_DRIVER_NONE'}]}}
            drona_cohort.verify_failure_logs(report)
            path.write_bytes(b'changed!')
            with self.assertRaises(DronaError): drona_cohort.verify_failure_logs(report)

    def test_original_log_tamper_after_activation_is_rejected(self):
        directory = self.root/'evaluation'
        key = Ed25519PrivateKey.from_private_bytes((directory/'signing.key').read_bytes())
        value = ev.signed_read(self.previous, key.public_key())
        log = self.root/'prior.log'; log.write_bytes(b'evidence'); log.chmod(0o600)
        value['failure_evidence'] = {'containers':[{'private_log':str(log),'retained_bytes':8,
            'sha256':hashlib.sha256(b'evidence').hexdigest()}]}
        self.previous.unlink(); ev.signed_write(self.previous, value, key)
        result = drona_cohort.create(self.root, self.previous)
        log.write_bytes(b'altered!')
        with self.assertRaises(DronaError): drona_cohort.load(self.root, result['cohort_id'])

    def test_secret_scan_includes_reasoning_and_withheld_is_unknown(self):
        response = {'choices':[{'message':{'content':'safe', 'reasoning':'known-secret'}}]}
        receipt = {'result':{'response':{'utf8_lossless':True, 'body_utf8_redacted':json.dumps(response)}}}
        self.assertEqual(ev.output_secret_scan('safe', receipt, ['known-secret']), 1)
        receipt['result']['response']['utf8_lossless'] = None
        self.assertIsNone(ev.output_secret_scan('safe', receipt, ['known-secret']))
        self.assertIsNone(ev.output_secret_scan(None, receipt, ['known-secret']))

    def setUp(self):
        _fixture_read_completed.clear()
        self.temp = tempfile.TemporaryDirectory(dir=runtime.ROOT/'.local')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        secret = self.root/'fireworks-api-key'; secret.write_text('synthetic-fixture-key-no-network'); secret.chmod(0o600)
        original = ev.approved_configuration(self.root)
        self.config = dict(original, provider='openrouter')
        self.config.pop('request_options', None)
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

    def failed_start(self, *, verified=True):
        first = drona_cohort.create(self.root, self.previous)
        cleanup = {'verified':verified, 'remaining':{'owned':{'container':[], 'network':[]}}}
        with (patch.object(FakeControls, 'start', side_effect=RuntimeError('startup failure')),
              patch.object(FakeControls, 'close', return_value=cleanup), patch('sys.stderr')):
            report = ev.run_native(root=self.root, cohort=first['cohort_id'])
        return first, report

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

    def test_non_openrouter_provider_is_bound_by_the_signed_plan(self):
        # A Sarvam root proves the removed provider gate is unnecessary: the
        # exact approved configuration and its signed hash bind provider,
        # model, endpoint and secret path.
        temp = tempfile.TemporaryDirectory(dir=runtime.ROOT/'.local')
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        secret = root/'sarvam-api-key'
        secret.write_text('synthetic-sarvam-fixture-key-no-network'); secret.chmod(0o600)
        config = dict(self.config, provider='sarvam', model='deepseekv4.1-flash-1017',
                      endpoint='https://api.sarvam.ai/v2/chat/completions',
                      secret_file=str(secret),
                      request_options={'reasoning_effort':'none'})
        approved = patch.object(ev, 'approved_configuration', lambda r, **kw: config)
        approved.start(); self.addCleanup(approved.stop)
        ev.prepare(root); ev.pilot(root)
        with patch.object(ev, 'ChatCompletions', lambda c,b: FixtureTransport(c,b,fail=True)), patch('sys.stderr'):
            previous = Path(ev.run_native(root=root)['report'])
        result = drona_cohort.create(root, previous)
        self.assertEqual(result['carried_attempts'], 4)
        # Swapping the approved configuration after signing must fail closed.
        swapped = dict(config, model='a-different-model')
        with patch.object(ev, 'approved_configuration', lambda r, **kw: swapped):
            with self.assertRaisesRegex(DronaError, 'original approved configuration'):
                drona_cohort.create(root, previous)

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

    def test_verified_pre_case_failure_allows_one_new_cohort_without_replay(self):
        first = drona_cohort.create(self.root, self.previous)
        cleanup = {'verified':True, 'remaining':{'owned':{'container':[], 'network':[]}}}
        with (patch.object(FakeControls, 'start', side_effect=RuntimeError('startup failure')),
              patch.object(FakeControls, 'close', return_value=cleanup), patch('sys.stderr')):
            report = ev.run_native(root=self.root, cohort=first['cohort_id'])
        self.assertEqual(report['denominators']['recorded_rows'], 0)
        with self.assertRaises(DronaError): ev.run_native(root=self.root)
        second = drona_cohort.create(self.root, self.previous)
        self.assertNotEqual(first['cohort_id'], second['cohort_id'])
        drona_cohort.load(self.root, second['cohort_id'])
        with self.assertRaises(DronaError): drona_cohort.create(self.root, self.previous)
        (self.root/'evaluation'/'cohorts'/'unknown').mkdir(mode=0o700)
        with self.assertRaises(DronaError): drona_cohort.load(self.root, second['cohort_id'])

    def test_pre_case_transition_rejects_prior_artifact_tampering(self):
        first = drona_cohort.create(self.root, self.previous)
        cleanup = {'verified':True, 'remaining':{'owned':{'container':[], 'network':[]}}}
        with (patch.object(FakeControls, 'start', side_effect=RuntimeError('startup failure')),
              patch.object(FakeControls, 'close', return_value=cleanup), patch('sys.stderr')):
            report = ev.run_native(root=self.root, cohort=first['cohort_id'])
        path = Path(report['report']); path.write_text('{}')
        with self.assertRaises(DronaError): drona_cohort.create(self.root, self.previous)

    def test_two_pre_case_failures_are_bound_and_new_cohort_is_one_shot(self):
        first, _ = self.failed_start()
        second = drona_cohort.create(self.root, self.previous)
        cleanup = {'verified':True, 'remaining':{'owned':{'container':[], 'network':[]}}}
        with (patch.object(FakeControls, 'start', side_effect=RuntimeError('startup failure')),
              patch.object(FakeControls, 'close', return_value=cleanup), patch('sys.stderr')):
            ev.run_native(root=self.root, cohort=second['cohort_id'])
        third = drona_cohort.create(self.root, self.previous)
        drona_cohort.load(self.root, third['cohort_id'])
        with self.assertRaises(DronaError): drona_cohort.create(self.root, self.previous)
        self.assertNotEqual(first['cohort_id'], third['cohort_id'])

    def test_deleted_root_ancestor_cannot_become_a_new_root(self):
        first, _ = self.failed_start()
        second = drona_cohort.create(self.root, self.previous)
        cleanup = {'verified':True, 'remaining':{'owned':{'container':[], 'network':[]}}}
        with (patch.object(FakeControls, 'start', side_effect=RuntimeError('startup failure')),
              patch.object(FakeControls, 'close', return_value=cleanup), patch('sys.stderr')):
            ev.run_native(root=self.root, cohort=second['cohort_id'])
        shutil.rmtree(self.root/'evaluation'/'cohorts'/first['cohort_id'])
        with self.assertRaises(DronaError):
            drona_cohort.create(self.root, self.previous)

    def test_retained_private_command_stderr_is_verified(self):
        with tempfile.TemporaryDirectory(dir=runtime.ROOT/'.local') as tmp:
            path = Path(tmp)/'stderr'; path.write_bytes(b'failure'); path.chmod(0o600)
            command = {'private_stderr':str(path),'stderr_bytes':7,'stderr_sha256':hashlib.sha256(b'failure').hexdigest()}
            report = {'failure_observation':{'command_failure':command}}
            drona_cohort.verify_failure_logs(report)
            path.write_bytes(b'changed')
            with self.assertRaises(DronaError): drona_cohort.verify_failure_logs(report)

    def test_preflight_observation_stderr_tampering_is_rejected(self):
        with tempfile.TemporaryDirectory(dir=runtime.ROOT/'.local') as tmp:
            path = Path(tmp)/'stderr'; path.write_bytes(b'failure'); path.chmod(0o600)
            command = {'private_stderr':str(path),'stderr_bytes':7,'stderr_sha256':hashlib.sha256(b'failure').hexdigest()}
            report = {'failure_observation':{'host_port_preflight':{'observations':[{'command_failure':command}]}}}
            drona_cohort.verify_failure_logs(report)
            path.write_bytes(b'changed')
            with self.assertRaises(DronaError): drona_cohort.verify_failure_logs(report)

    def test_second_failure_with_wrong_signed_ancestry_is_rejected(self):
        self.failed_start()
        second = drona_cohort.create(self.root, self.previous)
        cleanup = {'verified':True, 'remaining':{'owned':{'container':[], 'network':[]}}}
        with (patch.object(FakeControls, 'start', side_effect=RuntimeError('startup failure')),
              patch.object(FakeControls, 'close', return_value=cleanup), patch('sys.stderr')):
            ev.run_native(root=self.root, cohort=second['cohort_id'])
        directory = self.root/'evaluation'
        key = Ed25519PrivateKey.from_private_bytes((directory/'signing.key').read_bytes())
        activation = directory/'cohorts'/second['cohort_id']/'activation.json'
        value = ev.signed_read(activation, key.public_key())
        value['prior_pre_case_failure'] = {'id':'0'*32, 'files':{}}
        activation.unlink(); ev.signed_write(activation, value, key)
        with self.assertRaises(DronaError): drona_cohort.create(self.root, self.previous)

    def test_transition_rejects_cleanup_unverified(self):
        self.failed_start(verified=False)
        with self.assertRaises(DronaError): drona_cohort.create(self.root, self.previous)

    def test_transition_rejects_started_prior_case(self):
        first, _ = self.failed_start()
        marker = self.root/'evaluation'/'cohorts'/first['cohort_id']/'cases'/'sample.started.json'
        marker.write_text('{}'); marker.chmod(0o600)
        with self.assertRaises(DronaError): drona_cohort.create(self.root, self.previous)

    def test_transition_rejects_missing_ledger_receipt(self):
        self.failed_start()
        with sqlite3.connect(self.root/'usage.sqlite') as db:
            db.execute('DELETE FROM receipts WHERE attempt=2')
        with self.assertRaises(DronaError): drona_cohort.create(self.root, self.previous)

    def test_partial_transition_blocks_restart(self):
        self.failed_start()
        with patch.object(drona_cohort.files, 'write', side_effect=OSError('interrupted creation')):
            with self.assertRaises(OSError): drona_cohort.create(self.root, self.previous)
        with self.assertRaises(DronaError): drona_cohort.create(self.root, self.previous)

    def test_concurrent_lease_refuses_transition(self):
        self.failed_start()
        import os
        fd = ev.lease(self.root)
        try:
            with self.assertRaises((OSError, DronaError)): drona_cohort.create(self.root, self.previous)
        finally:
            os.close(fd)

    def test_no_overlap_cannot_pass(self):
        result = drona_cohort.create(self.root, self.previous)
        def outside_call(controls, credential, observation):
            observation.update(status=200, exact=True, started_monotonic_ns=0, finished_monotonic_ns=1)
            _fixture_read_completed.set()
        with patch('sys.stderr'), patch.object(ev, 'parallel_read', outside_call):
            report = ev.run_native(root=self.root, cohort=result['cohort_id'])
        self.assertEqual(report['denominators']['provider_attempts'], 210)
        self.assertEqual(report['component_result'], 'INCOMPLETE')
