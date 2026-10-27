"""Control-flow tests only; native enforcement belongs to probe.py."""
import contextlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lifecycle import Lifecycle, Unavailable, CapacityExceeded
from chakravyuh.sessions import Denied


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.registry, self.issuers, self.policy = MagicMock(), MagicMock(), MagicMock()
        self.registry.guard.return_value.__enter__.return_value = {
            'principal': 'service-a', 'family': 'family', 'epoch': 1}
        with patch.object(Lifecycle, 'rows', return_value=[]):
            self.manager = Lifecycle(self.registry, self.issuers, self.policy, Path(self.directory.name) / 'lease')
        self.addCleanup(self.manager.close)

    def test_live_denial_never_requests_policy_or_crypto(self):
        self.registry.guard.side_effect = Denied('revoked')
        with self.assertRaises(Denied), self.manager.operation('token', 'config_a', 'encrypt', {}):
            self.fail('output permitted')
        self.policy.decide.assert_not_called()
        self.issuers.client.assert_not_called()

    def test_fresh_policy_denial_cannot_use_warm_leaf(self):
        self.policy.decide.return_value = False
        with patch.object(self.manager, '_credential') as credential:
            with self.assertRaises(Denied), self.manager.operation('token', 'config_a', 'encrypt', {}):
                self.fail('output permitted')
            credential.assert_not_called()
        self.issuers.client.assert_not_called()

    def test_inventory_failure_prevents_transit_and_requires_recovery(self):
        self.policy.decide.return_value = True
        with patch.object(self.manager, '_credential', side_effect=OSError('commit unavailable')):
            with self.assertRaises(OSError), self.manager.operation('token', 'config_a', 'encrypt', {}):
                self.fail('output permitted')
        self.assertFalse(self.manager.ready)
        self.issuers.client.assert_not_called()

    def test_result_consumption_holds_live_guard(self):
        held = []
        @contextlib.contextmanager
        def guard(_):
            held.append(True)
            try:
                yield {'principal': 'service-a', 'family': 'family', 'epoch': 1}
            finally:
                held.pop()
        self.registry.guard.side_effect = guard
        self.policy.decide.return_value = True
        with patch.object(self.manager, '_credential', return_value=('private', 'warm')):
            with self.manager.operation('token', 'config_a', 'encrypt', {}):
                self.assertEqual(held, [True])
        self.assertEqual(held, [])

    def test_failed_recovery_cannot_enable_admission(self):
        with patch.object(self.manager, 'rows', return_value=[{'id': 'pending'}]), \
             patch.object(self.manager, 'retire', side_effect=Unavailable('Vault offline')):
            with self.assertRaises(Unavailable):
                self.manager.recover()
        self.assertFalse(self.manager.ready)

    def test_capacity_refusal_preserves_existing_family_availability(self):
        self.policy.decide.return_value = True
        with patch.object(self.manager, '_credential', side_effect=CapacityExceeded('full')):
            with self.assertRaises(CapacityExceeded), self.manager.operation('token', 'config_a', 'encrypt', {}):
                self.fail('output permitted')
        self.assertTrue(self.manager.ready)
        self.issuers.client.assert_not_called()
        self.assertEqual(self.registry.audit.call_args.args[2:5], ('capacity-denied', 503, 'lp04-capacity'))

    def test_registry_drain_is_not_crypto_containment(self):
        self.registry.revoke.return_value = {'active_operations': 1}
        with patch.object(self.manager, 'retire') as retire:
            with self.assertRaises(Unavailable):
                self.manager.revoke('family')
            retire.assert_not_called()


if __name__ == '__main__':
    unittest.main()
