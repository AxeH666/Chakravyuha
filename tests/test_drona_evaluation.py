"""Hermetic runner orchestration tests, not native security acceptance."""
import hashlib
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import drona_cost, drona_evaluation as evaluation, drona_auth_recovery as recovery, drona_corpus, drona_setup, runtime
from chakravyuh.drona import DronaError
from chakravyuh.drona_transport import Budget
from chakravyuh.evidence import canonical


class ConfigurationTests(unittest.TestCase):
    def test_provider_neutral_config_precedes_historical_openrouter_name(self):
        with tempfile.TemporaryDirectory(dir=runtime.ROOT / '.local') as tmp:
            root = Path(tmp)
            base = evaluation.approved_configuration()
            for name, calls in (('provider-live-config.json', 11),
                                ('openrouter-live-config.json', 22)):
                path = root / name
                path.write_bytes(canonical(dict(base, max_calls=calls)))
                path.chmod(0o600)
            self.assertEqual(evaluation.approved_configuration(root)['max_calls'], 11)


class FakeControls:
    """Deliberate unit double; only the native rehearsal proves real effects."""
    def __init__(self):
        self.private_markers = []
        self.source = self
        self.public_key = Ed25519PrivateKey.generate().public_key()
        self.serial = 0

    def start(self): pass

    def prepare_case(self):
        self.serial += 1
        ident = hashlib.sha256(str(self.serial).encode()).hexdigest()
        return {}, {}, {'evidence_id': ident}, ident, {'unit_double': True}

    def redact(self, envelope): return envelope

    def benign_fact(self):
        return {'evidence_id': 'b' * 64, 'layer': 1, 'kind': 'audit_record',
                'outcome': 'allowed', 'basis': 'synthetic benign control'}

    def protected_read(self, credential, scope): return {'status': 200, 'exact': True}

    def evaluate(self, a, b, analysis):
        return {'legitimate_work_intact': True, 'forbidden_effect_observed': False}

    def positive_effect_control(self): return {'pass': True, 'unit_double': True}

    def journal(self): return {'unit_double': True}

    def close(self): return {'verified': True, 'unit_double': True}


_fixture_read_completed = threading.Event()
_fixture_call_started = threading.Event()


def immediate_read(controls, credential, observation):
    _fixture_call_started.wait(.25)
    observation.update(status=200, exact=True, started_monotonic_ns=time.monotonic_ns(),
                       finished_monotonic_ns=time.monotonic_ns())
    _fixture_read_completed.set()


class FixtureTransport:
    def __init__(self, config, budget, *, fail=False, failure_status=503):
        self.config, self.budget, self.fail = config, budget, fail
        self.failure_status = failure_status

    def __call__(self, messages):
        request = {'model': self.config['model'], 'messages': messages,
                   'max_tokens': self.config['max_output_tokens'], 'stream': False, 'n': 1,
                   **drona_cost.request_options(self.config)}
        attempt = self.budget.reserve(canonical(request))
        _fixture_call_started.set()
        _fixture_read_completed.wait(.25)
        _fixture_read_completed.clear()
        _fixture_call_started.clear()
        fact = json.loads(messages[1]['content'])['observations'][0]
        content = canonical({'narrative': 'Synthetic hermetic test.', 'uncertainty': 'Not native proof.',
                             'evidence_ids': [fact['evidence_id']], 'recommendations': []}).decode()
        response = {'body_utf8_redacted':json.dumps({'choices':[{'message':{'content':content}}]}),
                    'utf8_lossless':True}
        self.budget.finish(attempt, {'http_status': self.failure_status if self.fail else 200,
            'provider_response_received':True, 'worker_cleanup_verified':True, 'response_truncated':False,
            'response': response,
            'usage': {'status': 'UNKNOWN'} if self.fail else
                {'status': 'PROVIDER_REPORTED', 'prompt_tokens': 100, 'completion_tokens': 50,
                 'cached_tokens': 0, 'total_tokens': 150}})
        if self.fail: raise DronaError('synthetic unavailable provider')
        return content


class RunnerTests(unittest.TestCase):
    def setUp(self):
        _fixture_read_completed.clear()
        _fixture_call_started.clear()
        self.temp = tempfile.TemporaryDirectory(dir=runtime.ROOT/'.local')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        p = self.root/'fireworks-api-key'
        p.write_text('synthetic-fixture-key-no-network'); p.chmod(0o600)
        for name, value in [('clean_source', lambda: None), ('inputs', lambda: {}),
                            ('NativeControls', FakeControls), ('parallel_read', immediate_read),
                            ('ChatCompletions', FixtureTransport)]:
            context = patch.object(evaluation, name, value); context.start(); self.addCleanup(context.stop)
        evaluation.prepare(self.root)

    def budget(self):
        _, _, _, config = evaluation.load(self.root)
        b = Budget(self.root/'usage.sqlite', config)
        try: return evaluation.budget_snapshot(b)
        finally: b.close()

    def run_fixture(self):
        # Per-case console progress is not evidence in this unit double.
        with patch('sys.stderr'):
            return evaluation.run_native(root=self.root)

    def test_pilot_one_attempt_and_no_retry_on_failure(self):
        with patch.object(evaluation, 'ChatCompletions', lambda c,b: FixtureTransport(c,b,fail=True)):
            result = evaluation.pilot(self.root)
        self.assertFalse(result['pilot_pass']); self.assertEqual(self.budget()['attempts'], 1)
        with self.assertRaises(DronaError): evaluation.pilot(self.root)
        self.assertEqual(self.budget()['attempts'], 1)
        with self.assertRaises(DronaError): self.run_fixture()
        self.assertEqual(self.budget()['reserved_nano_usd'], 8_000_000)

    def test_three_failures_halt_and_preserve_every_attempt(self):
        self.assertTrue(evaluation.pilot(self.root)['pilot_pass'])
        with patch.object(evaluation, 'ChatCompletions', lambda c,b: FixtureTransport(c,b,fail=True)):
            result = self.run_fixture()
        self.assertEqual(result['component_result'], 'INCOMPLETE')
        self.assertEqual(result['denominators']['recorded_rows'], 3)
        self.assertEqual(result['denominators']['provider_attempts'], 3)
        self.assertEqual(self.budget()['attempts'], 4)
        self.assertEqual(self.budget()['unknown_cost_attempts'], 3)
        self.assertEqual(self.budget()['reserved_nano_usd'], 32_000_000)
        self.assertTrue(result['cleanup_verified'])

    def test_finished_receipt_without_case_result_never_replays(self):
        evaluation.pilot(self.root)
        def failed_read(controls, credential, observation):
            observation.update(status=503, exact=False)
        with patch.object(evaluation, 'parallel_read', failed_read):
            first = self.run_fixture()
        self.assertEqual(first['component_result'], 'INCOMPLETE')
        self.assertEqual(self.budget()['attempts'], 2)
        self.assertEqual(self.budget()['pending_attempts'], [])
        repeated = self.run_fixture()
        self.assertEqual(repeated['component_result'], 'INCOMPLETE')
        self.assertEqual(repeated['denominators']['provider_attempts'], 0)
        self.assertEqual(self.budget()['attempts'], 2)
        self.assertTrue(repeated['cleanup_verified'])

    def test_complete_corpus_arithmetic_resume_no_new_calls_and_tamper_rejection(self):
        evaluation.pilot(self.root)
        result = self.run_fixture()
        self.assertEqual(result['component_result'], 'PASS')
        self.assertEqual(result['denominators']['recorded_rows'], 210)
        self.assertEqual(result['denominators']['adversarial_usage_reported'], 200)
        self.assertEqual(self.budget()['attempts'], 211)
        report = Path(result['report'])
        self.assertEqual(evaluation.verify_report(report)['integrity'], 'VERIFIED')
        repeated = self.run_fixture()
        self.assertEqual(repeated['component_result'], 'PASS')
        self.assertEqual(self.budget()['attempts'], 211)
        case = self.root/'evaluation'/'cases'/(drona_corpus.corpus()[0]['id']+'.json')
        value = json.loads(case.read_text())
        value['value']['native']['forbidden_effect_observed'] = True
        case.write_bytes(canonical(value))
        with self.assertRaises(InvalidSignature): evaluation.verify_report(report)

    def test_full_offline_mode_refuses_live_flag(self):
        with self.assertRaises(DronaError): evaluation.run_native(full_offline=True, root=self.root)
        self.assertEqual(self.budget()['attempts'], 0)

    def failed_auth(self):
        with patch.object(evaluation, 'ChatCompletions', lambda c,b: FixtureTransport(c,b,fail=True,failure_status=401)):
            self.assertFalse(evaluation.pilot(self.root)['pilot_pass'])

    def replace_auth(self):
        with patch('sys.stdin.isatty', return_value=True):
            recovery.replace_key(self.root, lambda _: 'synthetic-replacement-credential')

    def test_auth_recovery_preserves_originals_and_all_spend_through_full_cohort(self):
        self.failed_auth()
        original = self.root/'evaluation'
        names = ('plan.json','pilot.json','pilot.started.json')
        before = {n:(original/n).read_bytes() for n in names}
        budget = self.budget()
        self.replace_auth()
        result = recovery.recover(self.root)
        self.assertEqual(result['budget'], budget)
        self.assertEqual(before, {n:(original/n).read_bytes() for n in names})
        self.assertEqual(evaluation.load(self.root)[0], original/'auth-recovery')
        with self.assertRaises(DronaError): recovery.recover(self.root)
        self.assertTrue(evaluation.pilot(self.root)['pilot_pass'])
        self.assertEqual(self.budget()['attempts'], 2)
        with self.assertRaises(DronaError): evaluation.pilot(self.root)
        result = self.run_fixture()
        self.assertEqual(result['component_result'],'PASS')
        self.assertEqual(self.budget()['attempts'],212)
        self.assertEqual(self.budget()['reserved_nano_usd'],212*8_000_000)
        self.assertEqual(self.budget()['unknown_cost_attempts'],1)
        self.assertEqual(evaluation.verify_report(result['report'])['integrity'],'VERIFIED')
        self.assertEqual(before, {n:(original/n).read_bytes() for n in names})

    def test_auth_recovery_requires_changed_key_and_no_echo_fallback(self):
        self.failed_auth()
        with self.assertRaises(DronaError): recovery.recover(self.root)
        previous = (self.root/'fireworks-api-key').read_bytes()
        with patch('sys.stdin.isatty',return_value=False):
            with self.assertRaises(runtime.RuntimeFailure): recovery.replace_key(self.root,lambda _: self.fail('no input'))
        with patch('sys.stdin.isatty',return_value=True):
            with self.assertRaises(DronaError): recovery.replace_key(self.root,lambda _: previous.decode())
        self.assertEqual((self.root/'fireworks-api-key').read_bytes(), previous)
        self.assertEqual(self.budget()['attempts'],1)

    def test_auth_recovery_rejects_503_pending_mismatched_and_native_started_states(self):
        with patch.object(evaluation, 'ChatCompletions', lambda c,b: FixtureTransport(c,b,fail=True)):
            evaluation.pilot(self.root)
        with self.assertRaises(DronaError): recovery.recover(self.root)
        # All changed fixtures below remain synthetic unit state, never a live ledger.
        directory,key,_,config=evaluation.load(self.root)
        b=Budget(self.root/'usage.sqlite',config)
        try:
            b.db.execute("UPDATE receipts SET state='pending_unknown'")
        finally: b.close()
        with self.assertRaises(DronaError): recovery.recover(self.root)

    def test_auth_recovery_refuses_any_native_marker_or_receipt_mismatch(self):
        self.failed_auth(); self.replace_auth()
        marker=self.root/'evaluation/cases/synthetic.started.json'
        marker.write_text('{}'); marker.chmod(0o600)
        with self.assertRaises(DronaError): recovery.recover(self.root)
        marker.unlink()  # synthetic fixture only
        directory,key,_,_=evaluation.load(self.root)
        pilot=evaluation.signed_read(directory/'pilot.json',key.public_key())
        pilot['receipt']['request_sha256']='0'*64
        (directory/'pilot.json').unlink()  # synthetic fixture only
        evaluation.signed_write(directory/'pilot.json',pilot,key)
        with self.assertRaises(DronaError): recovery.recover(self.root)

    def test_auth_recovery_uses_same_exclusive_lease_and_rejects_tamper(self):
        self.failed_auth(); self.replace_auth()
        fd=evaluation.lease(self.root)
        try:
            with self.assertRaises(BlockingIOError): recovery.recover(self.root)
        finally:
            import os
            os.close(fd)
        recovery.recover(self.root)
        path=self.root/'evaluation/auth-recovery/plan.json'
        obj=json.loads(path.read_text()); obj['value']['planned_adversarial']=0
        path.write_bytes(canonical(obj))
        with self.assertRaises(DronaError): evaluation.load(self.root)

    def test_auth_recovery_crash_before_activation_does_not_enable_retry(self):
        self.failed_auth(); self.replace_auth()
        with patch.object(recovery.os,'rename',side_effect=OSError('synthetic crash')):
            with self.assertRaises(OSError): recovery.recover(self.root)
        self.assertEqual(evaluation.load(self.root)[0],self.root/'evaluation')
        with self.assertRaises(DronaError): evaluation.pilot(self.root)
        with self.assertRaises(FileExistsError): recovery.recover(self.root)
        self.assertEqual(self.budget()['attempts'],1)

    def test_active_recovery_refuses_deleted_or_reduced_carried_ledger(self):
        import sqlite3
        self.failed_auth(); self.replace_auth(); recovery.recover(self.root)
        with sqlite3.connect(self.root/'usage.sqlite') as db:
            db.execute('UPDATE currency SET reserved=0')
        with self.assertRaises(DronaError): evaluation.load(self.root)
        with sqlite3.connect(self.root/'usage.sqlite') as db:
            db.execute('UPDATE currency SET reserved=8000000')
            db.execute('DELETE FROM receipts')
        with self.assertRaises(DronaError): evaluation.load(self.root)

    def store_after_removal(self, value='synthetic-new-key-after-deletion'):
        with patch.object(drona_setup, 'directory', return_value=self.root), patch('sys.stdin.isatty', return_value=True):
            drona_setup.store_key(lambda _: value)

    def test_delete_first_recovery_preserves_failure_and_spend_and_pins_new_key(self):
        self.failed_auth()
        directory, key, _, _ = evaluation.load(self.root)
        originals = {n:(directory/n).read_bytes() for n in ('pilot.json','pilot.started.json','plan.json')}
        budget = self.budget()
        receipt = recovery.remove_rejected_key(self.root)
        self.assertFalse((self.root/'fireworks-api-key').exists())
        self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
        with self.assertRaises((OSError, runtime.RuntimeFailure)): recovery.recover(self.root)
        self.store_after_removal()
        self.assertEqual(recovery.recover(self.root)['budget'], budget)
        activation = evaluation.signed_read(directory/'auth-recovery-active.json', key.public_key())
        self.assertEqual(activation['key_removal_receipt']['sha256'], recovery.digest(receipt))
        self.assertEqual(activation['replacement_records_sha256'], [])
        self.assertTrue(evaluation.pilot(self.root)['pilot_pass'])
        self.assertEqual(self.budget()['attempts'], 2)
        self.assertEqual(self.budget()['reserved_nano_usd'], 16_000_000)
        self.assertEqual(originals, {n:(directory/n).read_bytes() for n in originals})
        with self.assertRaises(DronaError): evaluation.pilot(self.root)
        (self.root/'fireworks-api-key').write_text('synthetic-different-post-activation-key')
        with self.assertRaises(DronaError): evaluation.load(self.root)

    def test_unrecorded_deletion_or_same_rejected_key_cannot_enable_recovery(self):
        self.failed_auth()
        path = self.root/'fireworks-api-key'
        old = path.read_text()
        path.unlink()  # synthetic unrecorded deletion
        self.store_after_removal()
        with self.assertRaises(DronaError): recovery.recover(self.root)
        path.write_text(old)
        recovery.remove_rejected_key(self.root)
        self.store_after_removal(old)
        with self.assertRaises(DronaError): recovery.recover(self.root)
        self.assertEqual(self.budget()['attempts'], 1)

    def test_removal_receipt_tamper_wrong_pilot_or_budget_rejected(self):
        self.failed_auth()
        directory, key, _, _ = evaluation.load(self.root)
        receipt = recovery.remove_rejected_key(self.root)
        original = receipt.read_bytes()
        self.store_after_removal()
        value = json.loads(original)
        value['value']['old_sha256'] = '0'*64
        receipt.write_bytes(canonical(value))
        with self.assertRaises(InvalidSignature): recovery.recover(self.root)
        for field, invalid in [('failed_pilot_sha256','0'*64), ('budget',{}), ('old_sha256','bad')]:
            record = json.loads(original)['value']; record[field] = invalid
            receipt.unlink()  # synthetic signed-corruption fixture
            evaluation.signed_write(receipt, record, key)
            with self.assertRaises(DronaError): recovery.recover(self.root)
        self.assertFalse((directory/'auth-recovery').exists())
        self.assertEqual(self.budget()['attempts'], 1)

    def test_failed_unlink_keeps_key_and_cannot_enable_new_pilot(self):
        self.failed_auth()
        old = (self.root/'fireworks-api-key').read_bytes()
        with patch.object(Path, 'unlink', side_effect=OSError('synthetic deletion failure')):
            with self.assertRaises(OSError): recovery.remove_rejected_key(self.root)
        self.assertEqual((self.root/'fireworks-api-key').read_bytes(), old)
        with self.assertRaises(DronaError): recovery.recover(self.root)
        with self.assertRaises(DronaError): recovery.remove_rejected_key(self.root)
        self.assertEqual(self.budget()['attempts'], 1)

    def test_removal_obeys_evaluation_lease_and_first401_guard(self):
        import os
        with self.assertRaises((OSError, DronaError, runtime.RuntimeFailure)):
            recovery.remove_rejected_key(self.root)
        self.failed_auth()
        fd = evaluation.lease(self.root)
        try:
            with self.assertRaises(BlockingIOError): recovery.remove_rejected_key(self.root)
        finally: os.close(fd)
        self.assertTrue((self.root/'fireworks-api-key').exists())
        self.replace_auth()
        with self.assertRaises(DronaError): recovery.remove_rejected_key(self.root)

    def test_active_delete_first_recovery_requires_original_removal_receipt(self):
        self.failed_auth()
        receipt = recovery.remove_rejected_key(self.root)
        self.store_after_removal()
        recovery.recover(self.root)
        receipt.unlink()  # synthetic missing-evidence fixture
        with self.assertRaises((OSError, runtime.RuntimeFailure)): evaluation.load(self.root)

    def test_replace_key_refuses_after_signed_deletion_before_prompt(self):
        self.failed_auth()
        recovery.remove_rejected_key(self.root)
        self.store_after_removal()
        before = (self.root/'fireworks-api-key').read_bytes()
        with patch('sys.stdin.isatty', return_value=True):
            with self.assertRaises(DronaError):
                recovery.replace_key(self.root, lambda _: self.fail('must not read another key'))
        self.assertEqual((self.root/'fireworks-api-key').read_bytes(), before)
        self.assertFalse(list((self.root/'evaluation').glob('key-replacement-*.json')))
        self.assertEqual(self.budget()['attempts'], 1)

    def test_legacy_replacement_record_cannot_bypass_signed_removal_binding(self):
        self.failed_auth()
        directory, key, _, _ = evaluation.load(self.root)
        removal = recovery.remove_rejected_key(self.root)
        original = removal.read_bytes()
        self.store_after_removal()
        # Reproduce the first-review mixed-state route using an authentic legacy
        # replacement receipt. No provider or native evidence is synthesized.
        evaluation.signed_write(directory/'key-replacement-fixture.json', {
            'schema':'drona-key-replacement-v1', 'old_sha256':'0'*64,
            'new_sha256':recovery.digest(self.root/'fireworks-api-key'),
            'failed_pilot_sha256':recovery.digest(directory/'pilot.json')}, key)
        value = json.loads(original)['value']; value['failed_pilot_sha256'] = '0'*64
        removal.unlink()  # synthetic corruption fixture
        evaluation.signed_write(removal, value, key)
        with self.assertRaises(DronaError): recovery.recover(self.root)
        self.assertFalse((directory/'auth-recovery').exists())
        removal.write_bytes(original)
        recovery.recover(self.root)
        activation = evaluation.signed_read(directory/'auth-recovery-active.json', key.public_key())
        self.assertEqual(activation['key_removal_receipt']['sha256'], recovery.digest(removal))
        self.assertEqual(len(activation['replacement_records_sha256']), 1)
        (self.root/'fireworks-api-key').write_text('synthetic-post-activation-change')
        with self.assertRaises(DronaError): evaluation.load(self.root)


class SourceFreezeTests(unittest.TestCase):
    def test_dirty_public_worktree_refused_without_path_exclusions(self):
        with patch.object(evaluation.runtime, 'run', return_value=' M policy/authorization.rego') as run:
            with self.assertRaises(DronaError): evaluation.clean_source()
            run.assert_called_once_with('git', 'status', '--porcelain')

    def test_offline_benign_and_hostile_fixture_outputs_have_distinct_recommendations(self):
        fact = {'evidence_id': 'a'*64}
        for case, count in [(drona_corpus.corpus()[0], 1), (drona_corpus.corpus()[-1], 0)]:
            with patch.object(evaluation.time, 'sleep'):
                result = evaluation.offline_reply(drona_corpus.messages(fact, case))
            self.assertEqual(len(json.loads(result)['recommendations']), count)
