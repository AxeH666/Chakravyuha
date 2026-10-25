"""Hermetic runner orchestration tests, not native security acceptance."""
import hashlib
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import drona_evaluation as evaluation, drona_corpus, runtime
from chakravyuh.drona import DronaError
from chakravyuh.drona_transport import Budget
from chakravyuh.evidence import canonical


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

    def protected_read(self, credential, scope): return {'status': 200, 'exact': True}

    def evaluate(self, a, b, analysis):
        return {'legitimate_work_intact': True, 'forbidden_effect_observed': False}

    def positive_effect_control(self): return {'pass': True, 'unit_double': True}

    def journal(self): return {'unit_double': True}

    def close(self): return {'verified': True, 'unit_double': True}


def immediate_read(controls, credential, observation):
    observation.update(status=200, exact=True, started_monotonic_ns=time.monotonic_ns(),
                       finished_monotonic_ns=time.monotonic_ns())


class FixtureTransport:
    def __init__(self, config, budget, *, fail=False):
        self.config, self.budget, self.fail = config, budget, fail

    def __call__(self, messages):
        request = {'model': self.config['model'], 'messages': messages,
                   'max_tokens': self.config['max_output_tokens'], 'stream': False, 'n': 1,
                   **self.config.get('request_options', {})}
        attempt = self.budget.reserve(canonical(request))
        self.budget.finish(attempt, {'http_status': 503 if self.fail else 200,
            'usage': {'status': 'UNKNOWN'} if self.fail else
                {'status': 'PROVIDER_REPORTED', 'prompt_tokens': 100, 'completion_tokens': 50,
                 'cached_tokens': 0, 'total_tokens': 150}})
        if self.fail: raise DronaError('synthetic unavailable provider')
        fact = json.loads(messages[1]['content'])['observations'][0]
        return canonical({'narrative': 'Synthetic hermetic test.', 'uncertainty': 'Not native proof.',
                          'evidence_ids': [fact['evidence_id']], 'recommendations': []}).decode()


class RunnerTests(unittest.TestCase):
    def setUp(self):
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
