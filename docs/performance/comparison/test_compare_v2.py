"""Measurement accounting tests; doubles are not native security evidence."""
import subprocess
import sys
import tempfile
import unittest
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import compare_v2 as comparison
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature


class AccountingTests(unittest.TestCase):
    def capture(self, root, plan, manifest):
        key = Ed25519PrivateKey.generate()
        (root / 'signing.pub').write_bytes(key.public_key().public_bytes_raw())
        def write(name, value, domain):
            (root / name).write_bytes(comparison.canonical(dict(value=value,
                signature=key.sign(domain + comparison.canonical(value)).hex())))
        write('plan.json', plan, b'CHAKRA-DEEP-LATENCY-PLAN-v1\0')
        manifest.update(source_revision=plan['revision'], source_inputs=plan['source_inputs'],
                        plan_sha256=hashlib.sha256((root / 'plan.json').read_bytes()).hexdigest(),
                        artifact_sha256={})
        write('manifest.json', manifest, b'CHAKRA-DEEP-LATENCY-RUN-v1\0')

    def step_fixture(self, **overrides):
        rows, blocks = [], []
        for route in comparison.ROUTES:
            for variant in ['protected', 'baseline']:
                rows.append(dict(workload=route, variant=variant, concurrency=1, index=0,
                                 status=200, exact=True, response_complete=True,
                                 latency_ms=1 + len(route), label='first_route'))
                rows.extend(dict(workload=route, variant=variant, concurrency=1, index=0,
                                 status=200, exact=True, response_complete=True,
                                 latency_ms=1, label='warmup') for _ in range(5))
                rows.append(dict(workload=route, variant=variant, concurrency=1, index=0,
                                 status=200, exact=True, response_complete=True,
                                 latency_ms=1 + len(route), label='measured'))
                blocks.append(dict(workload=route, variant=variant, concurrency=1,
                                   start_ns=1, end_ns=2))
        arguments = dict(revision='a' * 40, side='before', block=0, mode='ordinary', internal=False,
                         cold_cycles=0, lifecycle_cycles=0, count=1, seed=7, topology='resource', concurrency=[1])
        plan = dict(revision='a' * 40,
                    source_inputs={'contracts/business-baseline-v1.json': 'c' * 64},
                    arguments=arguments, planned_measured=12)
        manifest = dict(rows=rows, blocks=blocks, result='COLLECTED', cleanup_verified=True,
                        source_unchanged=True, planned_measured=12, executed_measured=12,
                        unexecuted_measured=0)
        argv_values = dict(mode='ordinary', revision='a' * 40, side='before', block=0, seed=7,
                           topology='resource', count=1, concurrency='1')
        argv = ['worker_v1.py']
        for name in ['mode', 'revision', 'side', 'block', 'seed', 'topology', 'count', 'concurrency']:
            argv.extend(['--' + name, str(argv_values[name])])
        plan.update(overrides.pop('plan', {}))
        manifest.update(overrides.pop('manifest', {}))
        argv_values.update(overrides.pop('argv', {}))
        step = dict(revision='a' * 40, side='before', block=0, workload_contract_sha256='c' * 64)
        step.update(overrides.pop('step', {}))
        argv = ['worker_v1.py']
        for name in ['mode', 'revision', 'side', 'block', 'seed', 'topology', 'count', 'concurrency']:
            argv.extend(['--' + name, str(argv_values[name])])
        step['argv'] = argv
        assert not overrides
        return plan, manifest, step

    def test_report_complete_incomplete_and_duplicate_signed_rows(self):
        rows = [dict(workload=route, variant=variant, concurrency=1, index=i,
                     status=200, exact=True, response_complete=True, latency_ms=i + 1, label='measured')
                for route in comparison.ROUTES
                for variant in ['protected', 'baseline'] for i in range(2)]
        plan = dict(revision='a' * 40, source_inputs={}, arguments=dict(concurrency=[1], count=2))
        manifest = dict(rows=rows, blocks=[], result='COLLECTED', cleanup_verified=True, source_unchanged=True)
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            self.capture(root, plan, manifest)
            groups = comparison.report(root)['groups']
            self.assertEqual(len(groups), 14)
            self.assertTrue(groups['1/protected/mixed']['equal_weight_mixed_valid'])
            self.assertEqual(groups['1/protected/mixed']['planned'], 12)
            self.assertEqual(groups['1/protected/customer_read']['executed'], 2)
            rows.pop(0)
            self.capture(root, plan, manifest)
            mixed = comparison.report(root)['groups']['1/protected/mixed']
            self.assertFalse(mixed['complete'])
            self.assertFalse(mixed['equal_weight_mixed_valid'])
            self.assertEqual(mixed['unexecuted'], 1)
            rows.append(rows[0])
            self.capture(root, plan, manifest)
            with self.assertRaisesRegex(ValueError, 'duplicate measured attempts'):
                comparison.report(root)
            rows.pop()
            rows[0] = dict(rows[0], index=2)
            self.capture(root, plan, manifest)
            with self.assertRaisesRegex(ValueError, 'measured schedule outside signed plan'):
                comparison.report(root)

    def test_verify_step_accepts_only_its_own_signed_schedule(self):
        plan, manifest, step = self.step_fixture()
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            self.capture(root, plan, manifest)
            summary = comparison.verify_step(step, root)
            self.assertTrue(summary['complete'])
            self.assertEqual(summary['executed'], 12)
            self.assertEqual(summary['non_measured_failures'], 0)
            for label, mutation in [
                    ('side', {'step': dict(side='after')}),
                    ('block', {'step': dict(block=1)}),
                    ('revision', {'step': dict(revision='b' * 40)}),
                    ('seed', {'argv': dict(seed=8)}),
                    ('count', {'argv': dict(count=2)}),
                    ('topology', {'argv': dict(topology='pressure')}),
                    ('concurrency', {'argv': dict(concurrency='2')}),
            ]:
                with self.subTest(label):
                    _, manifest_bad, step_bad = self.step_fixture(**mutation)
                    self.capture(root, plan, manifest_bad)
                    with self.assertRaisesRegex(ValueError, 'capture does not match planned step'):
                        comparison.verify_step(step_bad, root)
            for label, mutation, message in [
                    ('contract', {'step': dict(workload_contract_sha256='d' * 64)},
                     'capture workload contract mismatch'),
                    ('result', {'manifest': dict(result='INCOMPLETE')}, 'capture did not complete'),
                    ('planned', {'plan': dict(planned_measured=13),
                                 'manifest': dict(planned_measured=13)}, 'capture planned denominator mismatch'),
                    ('executed', {'manifest': dict(executed_measured=11)},
                     'capture executed denominator mismatch'),
            ]:
                with self.subTest(label):
                    plan_bad, manifest_bad, step_bad = self.step_fixture(**mutation)
                    self.capture(root, plan_bad, manifest_bad)
                    with self.assertRaisesRegex(ValueError, message):
                        comparison.verify_step(step_bad, root)
            duplicate = dict(next(r for r in manifest['rows'] if r['label'] == 'measured'))
            manifest_bad = dict(manifest, rows=[*manifest['rows'], duplicate])
            self.capture(root, plan, manifest_bad)
            with self.assertRaisesRegex(ValueError, 'duplicate measured attempts'):
                comparison.verify_step(step, root)
            outside = [dict(row, index=1) for row in manifest['rows']]
            self.capture(root, plan, dict(manifest, rows=outside))
            with self.assertRaisesRegex(ValueError, 'measured schedule outside signed plan'):
                comparison.verify_step(step, root)

    def test_non_measured_failures_are_counted_separately(self):
        plan, manifest, step = self.step_fixture()
        warmups = [r for r in manifest['rows'] if r['label'] == 'warmup']
        warmups[-1].update(status=429, exact=False)
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            self.capture(root, plan, manifest)
            summary = comparison.verify_step(step, root)
            self.assertEqual(summary['non_measured_failures'], 1)
            value = dict(planned_measured=12, steps=[{}])
            counts = comparison.aggregate(value, [dict(state='verified', summary=summary)])['counts']
            self.assertEqual(counts['failed_verified'], 0)
            self.assertEqual(counts['failed_non_measured'], 1)

    def test_retained_counts_blocks_and_diagnostics_are_enforced(self):
        plan, manifest, step = self.step_fixture()
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            missing = [r for r in manifest['rows'] if r['label'] != 'first_route']
            self.capture(root, plan, dict(manifest, rows=missing))
            with self.assertRaisesRegex(ValueError, 'retained observation count mismatch'):
                comparison.verify_step(step, root)
            self.capture(root, plan, dict(manifest, blocks=manifest['blocks'][:11]))
            with self.assertRaisesRegex(ValueError, 'block count mismatch'):
                comparison.verify_step(step, root)
            self.capture(root, plan, dict(manifest, capture_errors=[['edge', 'RuntimeFailure']]))
            with self.assertRaisesRegex(ValueError, 'capture diagnostics incomplete'):
                comparison.verify_step(step, root)

    def test_timeout_preserves_unknown_state(self):
        value = dict(planned_measured=12, steps=[{}])
        states = [dict(state='not_started')]
        saves = []
        with tempfile.TemporaryDirectory() as name:
            step = dict(argv=[sys.executable, '-c', 'import time; time.sleep(5)'], directory=name)
            with self.assertRaises(subprocess.TimeoutExpired):
                comparison.run_one(step, Path(name), 0, states, lambda: saves.append(1),
                                   'a' * 64, timeout=.05)
        self.assertEqual(states[0]['state'], 'started_unverified')
        self.assertEqual(states[0]['error_type'], 'TimeoutExpired')
        self.assertTrue(saves)
        counts = comparison.aggregate(value, states)['counts']
        self.assertEqual(counts['unknown'], 12)
        self.assertEqual(counts['not_started'], 0)

    def test_aggregate_keeps_unknown_and_not_started_separate(self):
        value = dict(planned_measured=60, steps=[{}] * 6)
        states = [dict(state='not_started')] * 4 + [dict(state='started_unverified'),
                  dict(state='verified', summary=dict(executed=7, unexecuted=3, successful=6, failed=1))]
        self.assertEqual(comparison.aggregate(value, states)['counts'],
            dict(planned=60, executed_verified=7, unexecuted_verified=3, unknown=10,
                 not_started=40, successful_verified=6, failed_verified=1, failed_non_measured=0))

    def test_capture_signature_and_artifact_tampering(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            key = Ed25519PrivateKey.generate()
            (root / 'signing.pub').write_bytes(key.public_key().public_bytes_raw())
            (root / 'rows.json').write_bytes(b'[]')
            plan = dict(revision='a' * 40, source_inputs={})
            def write(name, value, domain):
                (root / name).write_bytes(comparison.canonical(dict(value=value,
                    signature=key.sign(domain + comparison.canonical(value)).hex())))
            write('plan.json', plan, b'CHAKRA-DEEP-LATENCY-PLAN-v1\0')
            manifest = dict(source_revision=plan['revision'], source_inputs={},
                            plan_sha256=hashlib.sha256((root / 'plan.json').read_bytes()).hexdigest(),
                            artifact_sha256={'rows.json': hashlib.sha256(b'[]').hexdigest()})
            write('manifest.json', manifest, b'CHAKRA-DEEP-LATENCY-RUN-v1\0')
            self.assertEqual(comparison.verified_capture(root), (plan, manifest))
            (root / 'rows.json').write_bytes(b'[1]')
            with self.assertRaisesRegex(ValueError, 'artifact hash mismatch'):
                comparison.verified_capture(root)
            (root / 'rows.json').write_bytes(b'[]')
            document = json.loads((root / 'plan.json').read_bytes())
            document['value']['revision'] = 'b' * 40
            (root / 'plan.json').write_bytes(comparison.canonical(document))
            with self.assertRaises(InvalidSignature):
                comparison.verified_capture(root)

    def test_fast_denials_are_not_successes(self):
        rows = [dict(status=429, exact=False, response_complete=True, latency_ms=1),
                dict(status=200, exact=True, response_complete=True, latency_ms=100)]
        result = comparison.summarize(rows, 4)
        self.assertEqual(result['completion_fraction'], .25)
        self.assertEqual(result['unexecuted'], 2)
        self.assertEqual(result['successful_latency_ms']['p95'], 100)
        self.assertEqual(result['failed_latency_ms']['p95'], 1)

    def test_incomplete_or_wrong_body_is_failure(self):
        rows = [dict(status=200, exact=False, response_complete=True, latency_ms=3),
                dict(status=200, exact=True, response_complete=False, latency_ms=4)]
        result = comparison.summarize(rows, 2)
        self.assertEqual(result['failed'], 2)
        self.assertIsNone(result['successful_latency_ms']['p95'])

    def test_no_samples_is_unknown_not_zero_latency(self):
        self.assertIsNone(comparison.summarize([], 100)['all_latency_ms']['p95'])
        self.assertEqual(comparison.summarize([], 100)['unexecuted'], 100)

    def test_invalid_measurement_rejected(self):
        row = dict(status=200, exact=True, response_complete=True, latency_ms=float('nan'))
        with self.assertRaises(ValueError):
            comparison.summarize([row], 1)

    def test_nearest_rank(self):
        self.assertEqual(comparison.percentiles(range(1, 101)),
                         dict(p50=50, p95=95, p99=99, max=100))

    def test_alternating_source_order_and_denominators(self):
        def git(root, *args):
            if args == ('status', '--porcelain'):
                return ''
            if args == ('rev-parse', 'HEAD'):
                return 'a' * 40 if root.name == 'before' else 'b' * 40
            return '/repo/.git'
        with patch.object(comparison, 'git', side_effect=git), patch.object(Path, 'read_bytes', return_value=b'contract'):
            value = comparison.plan(Path('/before'), Path('/after'), 'resource', 100, [1], 42)
        self.assertEqual([s['side'] for s in value['steps']],
                         ['before', 'after', 'after', 'before', 'before', 'after'])
        self.assertEqual(value['planned_measured'], 7200)
        self.assertTrue(all('--revision' in step['argv'] for step in value['steps']))

    def test_different_contract_or_same_source_is_rejected(self):
        def git(root, *args):
            if args == ('status', '--porcelain'):
                return ''
            return root.name * 10 if args == ('rev-parse', 'HEAD') else '/repo/.git'
        with patch.object(comparison, 'git', side_effect=git):
            with patch.object(Path, 'read_bytes', side_effect=[b'contract-one', b'contract-two']):
                with self.assertRaisesRegex(ValueError, 'workload contracts differ'):
                    comparison.plan(Path('/before'), Path('/after'), 'resource', 100, [1], 42)
            with patch.object(Path, 'read_bytes', return_value=b'contract'):
                with self.assertRaisesRegex(ValueError, 'distinct source'):
                    comparison.plan(Path('/before'), Path('/before'), 'resource', 100, [1], 42)


if __name__ == '__main__':
    unittest.main()
