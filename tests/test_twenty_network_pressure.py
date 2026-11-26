"""Focused regressions for the Twenty network/pressure qualifier."""
import unittest
from unittest.mock import Mock, patch

from tools import qualify_twenty_network_pressure as network
from tools.qualify_twenty_principals import NativeRefusal


class NetworkCheckTests(unittest.TestCase):
    def test_dependency_checks_cover_allowed_and_denied_pairs(self):
        with patch.object(network, 'tcp', side_effect=[
                True, True, True, True, False, True, False]), \
                patch.object(network, 'dns', side_effect=[True, False]):
            result = network.network_checks({
                'server': 's', 'worker': 'w'})
        self.assertEqual(result, {
            'server_db': True, 'worker_db': True, 'server_redis': True,
            'worker_redis': True, 'worker_server': False,
            'internal_dns': True, 'server_external': True,
            'worker_external': False, 'external_dns': False})

    def test_counts_preserve_status_denominators(self):
        self.assertEqual(network.counts(['ENQUEUED', 'RUNNING', 'ENQUEUED']),
                         {'ENQUEUED': 2, 'RUNNING': 1})


class CpuTests(unittest.TestCase):
    def test_effective_cgroup_quota_is_checked(self):
        results = [
            Mock(returncode=0, stdout='', stderr=''),
            Mock(returncode=0, stdout='250000000', stderr=''),
            Mock(returncode=0, stdout='25000 100000\n', stderr=''),
        ]
        with patch.object(network, 'command', side_effect=results):
            state = network.set_cpu(Mock(), 'worker', 0.25)
        self.assertEqual(state, {'nano_cpus': 250000000,
                                 'cpu_max': '25000 100000'})

    def test_wrong_effective_quota_is_refused(self):
        results = [
            Mock(returncode=0, stdout='', stderr=''),
            Mock(returncode=0, stdout='250000000', stderr=''),
            Mock(returncode=0, stdout='100000 100000\n', stderr=''),
        ]
        with patch.object(network, 'command', side_effect=results):
            with self.assertRaises(NativeRefusal):
                network.set_cpu(Mock(), 'worker', 0.25)

    def test_pressure_cycle_restores_the_original_limit_on_failure(self):
        lab = Mock()
        calls = []
        def fake_set(lab_arg, worker_id, cpus):
            calls.append(cpus)
            return {'nano_cpus': int(cpus * 1_000_000_000),
                    'cpu_max': f'{int(cpus * 100_000)} 100000'}
        with patch.object(network, 'set_cpu', side_effect=fake_set):
            with self.assertRaises(RuntimeError):
                network.pressure_cycle(lab, 'worker',
                                       Mock(side_effect=RuntimeError('pressure failed')))
        self.assertEqual(calls, [0.25, 1])
        lab.attempt.update.assert_called()


if __name__ == '__main__':
    unittest.main()