import json
import socket
import subprocess
import sys
import threading
import unittest

from tools.qualify_twenty_segmented_origin import PROBE


class SegmentedOriginTests(unittest.TestCase):
    def test_failed_http_exchange_still_proves_tcp_reachability(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            port = listener.getsockname()[1]

            def close_after_request():
                with listener.accept()[0] as conn:
                    conn.recv(4096)

            thread = threading.Thread(target=close_after_request, daemon=True)
            thread.start()
            checks = [['forbidden', '127.0.0.1', port, 'health']]
            observed = json.loads(subprocess.check_output(
                [sys.executable, '-c', PROBE, json.dumps(checks)], timeout=5))
            thread.join(timeout=3)
        self.assertEqual(observed['forbidden']['connected'], True)
        self.assertIn('http_error', observed['forbidden'])

    def test_readback_reports_a_closed_transport(self):
        with socket.socket() as closed:
            closed.bind(('127.0.0.1', 0))
            checks = [['forbidden', '127.0.0.1', closed.getsockname()[1], 'health']]
            observed = json.loads(subprocess.check_output(
                [sys.executable, '-c', PROBE, json.dumps(checks)], timeout=5))
        self.assertFalse(observed['forbidden']['connected'])

    def test_namespace_substitution_refuses_before_privileged_operation(self):
        from unittest.mock import Mock, patch
        from tools import twenty_origin_guard as guard

        native = {'State': {'Running': True}}
        state = {'services': {'server': {'id': 'pinned-id', 'binding_sha256': 'old-binding'}}}
        engine = Mock()
        engine.inspect.return_value = native
        with patch.object(guard.docker, 'Engine', return_value=engine), \
             patch.object(guard.docker, 'binding', return_value={'id': 'replacement'}), \
             patch.object(guard, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'outside the authorized fixture'):
                guard.verify_and_install({}, state)
        run.assert_not_called()

    def test_replaced_provisioning_peer_never_receives_credentials(self):
        from unittest.mock import Mock, patch
        from tools.twenty_guarded_enrollment import GuardedPrincipals

        original = {'services': {'provisioner': {'id': 'old'}}, 'addresses': {'server': {'origin': '192.0.2.1'}}}
        lab = GuardedPrincipals(None, {'origin': 'http://server:3000'}, original, None, Mock(return_value={}))
        with patch('tools.twenty_guarded_enrollment.subprocess.run') as transport:
            with self.assertRaisesRegex(RuntimeError, 'native endpoint changed'):
                lab.request('POST', '/metadata', token='synthetic')
        transport.assert_not_called()

    def test_enrollment_requires_the_topology_that_passed_reachability(self):
        from unittest.mock import Mock, patch
        from tools.twenty_guarded_enrollment import enroll

        qualified = {'services': {'provisioner': {'id': 'qualified-peer'}},
                     'addresses': {'server': {'origin': '192.0.2.10'}}}
        replaced = dict(qualified, services={'provisioner': {'id': 'replacement'}})
        with patch('tools.twenty_guarded_enrollment.infrastructure') as inventory:
            with self.assertRaisesRegex(RuntimeError, 'private enrollment identity changed'):
                enroll(None, {'origin': 'http://server:3000'}, qualified, Mock(), lambda: replaced)
        inventory.assert_not_called()
