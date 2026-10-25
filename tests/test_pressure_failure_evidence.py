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
