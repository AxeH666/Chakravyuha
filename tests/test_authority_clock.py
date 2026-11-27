import time
import unittest
from unittest.mock import Mock, patch

from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.adapters.credential_response import ELAPSED_SCHEMA, live_deadline
from chakravyuh.response_broker import BrokerDenied


class AuthorityClockTests(unittest.TestCase):
    def test_roles_restart_and_profile_selection(self):
        broker, writer = DeadlineEpoch(), DeadlineEpoch()
        self.addCleanup(broker.close)
        self.addCleanup(writer.close)
        end = time.time_ns() + 10_000_000_000
        grant = {'schema': ELAPSED_SCHEMA, 'expires_ns': end,
                 'writer_epoch': writer.challenge(), 'broker_epoch': broker.challenge()}
        live_deadline(grant, broker, 'broker', end)
        live_deadline(grant, writer, 'writer', end)
        for clock, role in ((writer, 'broker'), (None, 'writer'), (DeadlineEpoch(), 'writer')):
            with self.assertRaises(BrokerDenied):
                live_deadline(grant, clock, role, end)
        with self.assertRaises(BrokerDenied):
            live_deadline(dict(grant, schema='application-credential-grant-v1'), writer, 'writer', end)

    def test_continuity_loss_requires_new_challenge(self):
        monitor = Mock()
        monitor.read.side_effect = [None, OSError('clock changed'), None]
        epoch = DeadlineEpoch()
        self.addCleanup(epoch.close)
        with patch('chakravyuh.authority_clock.change_monitor', return_value=monitor):
            original = epoch.challenge()
            with self.assertRaises(BrokerDenied):
                epoch.check(original, time.time_ns() + 10**9)
            self.assertNotEqual(epoch.challenge(), original)
            with self.assertRaises(BrokerDenied):
                epoch.check(original, time.time_ns() + 10**9)

    def test_elapsed_ceiling_applies_even_with_ambiguous_wall_sample(self):
        monitor = Mock()
        monitor.read.return_value = None
        epoch = DeadlineEpoch()
        self.addCleanup(epoch.close)
        with patch('chakravyuh.authority_clock.change_monitor', return_value=monitor), \
             patch('chakravyuh.authority_clock.time.clock_gettime_ns',
                   side_effect=[10, 12, 12, 13, 20, 23]), \
             patch('chakravyuh.authority_clock.time.time_ns', side_effect=[100, 102, 110]):
            nonce = epoch.challenge()
            with self.assertRaisesRegex(BrokerDenied, 'elapsed'):
                epoch.check(nonce, 112)
