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

    def test_expiry_during_connection_setup_sends_no_native_bytes(self):
        import socket
        import uuid
        from runtime.twenty_credential_writer import TwentyOrigin

        client, server = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(server.close)
        order = []
        def connect(connection):
            connection.sock = client
            order.append('connected')

        def expired():
            order.append('deadline')
            raise BrokerDenied('expired during connect')

        origin = TwentyOrigin('127.0.0.1:3000', 'test-only', '192.168.1.8')
        with patch('runtime.twenty_credential_writer._ProbeConnection.connect', connect):
            with self.assertRaisesRegex(BrokerDenied, 'expired during connect'):
                origin.revoke(str(uuid.uuid4()), before_send=expired)
        server.settimeout(1)
        self.assertEqual(order, ['connected', 'deadline'])
        self.assertEqual(server.recv(1), b'')
