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
