"""Failure-accounting regression only; doubles do not establish native gates."""
import threading
import unittest
from unittest.mock import patch

from chakravyuh import pressure_probe, runtime


class PressureFailureEvidenceTests(unittest.TestCase):
    def test_benign_attempts_survive_early_worker_failure(self):
        for method, field in (
            ('resources', 'resource_benign'),
            ('compromised_workload_pressure', 'compromised_workload_benign'),
        ):
            for call_failure in ('response', 'exception'):
                with self.subTest(method=method, call_failure=call_failure):
                    probe = pressure_probe.Probe(recovery=False)
                    probe.manifest = {}
                    probe.oracle = {'customer_b': {'record': 'expected'}, 'billing_a': {'record': 'expected'}}
                    called = threading.Event()
                    def call(*args, **kwargs):
                        called.set()
                        if call_failure == 'exception':
                            raise TimeoutError('test-only transport failure')
                        return 503, {'evidence_correlation_id': 'test-only-correlation'}, 17.0
                    def worker(*args, **kwargs):
                        if not called.wait(2):
                            raise AssertionError('benign request did not start')
                        raise runtime.RuntimeFailure('test-only worker failure')
                    with patch.object(probe, 'login'), patch.object(probe, 'call', side_effect=call), \
                            patch.object(probe, 'worker', side_effect=worker), \
                            patch.object(pressure_probe.trap_lab, 'create', return_value={'container_id': 'test-only-id'}), \
                            patch.object(pressure_probe.business_lab, 'compose', return_value='test-only-id'), \
                            patch.object(pressure_probe.runtime, 'ensure_owned'), \
                            patch.object(pressure_probe.runtime, 'run', return_value='oom_kill 0\n'):
                        with self.assertRaisesRegex(runtime.RuntimeFailure, 'test-only worker failure'):
                            getattr(probe, method)()
                    self.assertIn(field, list(probe.report))
                    self.assertGreaterEqual(len(probe.report[field]), 1)
                    for row in probe.report[field]:
                        if call_failure == 'exception':
                            self.assertEqual(row, {'error_type': 'TimeoutError'})
                        else:
                            self.assertEqual(row, {'status': 503, 'exact': False, 'elapsed_ms': 17.0,
                                                   'correlation': 'test-only-correlation'})


if __name__ == '__main__':
    unittest.main()


class PressureContinuityChecksTests(unittest.TestCase):
    def test_continuity_checks_reject_missing_slots_failures_or_overlap(self):
        good = dict(accounting_ok=True, accounting_complete=True, missed=0,
                    attempted=60, failed=0, execution_overlap_requests=1,
                    p95_ns=100_000_000, max_ns=2_000_000_000,
                    lead_ns=30_000_000_000, tail_ns=30_000_000_000)
        probe = pressure_probe.Probe(continuity=True)
        probe.continuity_checks('continuity', good)
        self.assertTrue(all(probe.checks.values()))
        for change in ({'attempted': 59}, {'missed': 1}, {'failed': 1},
                       {'execution_overlap_requests': 0}, {'max_ns': 2_000_000_001},
                       {'p95_ns': 1_000_000_001},
                       {'lead_ns': 29_999_999_999},
                       {'tail_ns': 29_999_999_999},
                       {'accounting_complete': False}):
            with self.subTest(change=sorted(change)):
                bad = dict(good, **change)
                probe = pressure_probe.Probe(continuity=True)
                with self.assertRaises(runtime.RuntimeFailure):
                    probe.continuity_checks('continuity', bad)
