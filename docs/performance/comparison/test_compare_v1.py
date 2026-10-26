"""Measurement accounting tests; doubles are not native security evidence."""
import tempfile
import unittest
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import compare_v1 as comparison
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

    def test_report_complete_incomplete_and_duplicate_signed_rows(self):
        rows = [dict(workload=route, variant=variant, concurrency=1, index=i,
                     status=200, exact=True, response_complete=True, latency_ms=i + 1, label='measured')
                for route in ['customer_read', 'billing_read', 'config_read',
                              'customer_update', 'billing_update', 'config_update']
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

    def test_aggregate_keeps_unknown_and_not_started_separate(self):
        value = dict(planned_measured=60, steps=[{}] * 6)
        states = [dict(state='not_started')] * 4 + [dict(state='started_unverified'),
                  dict(state='verified', summary=dict(executed=7, unexecuted=3, successful=6, failed=1))]
        self.assertEqual(comparison.aggregate(value, states)['counts'],
            dict(planned=60, executed_verified=7, unexecuted_verified=3, unknown=10,
                 not_started=40, successful_verified=6, failed_verified=1))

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
