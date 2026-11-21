"""Bounded connection liveness for the one-second ordinary-workflow cadence."""
import http.client
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from runtime.transport import PersistentHandler, TLSServer


class Handler(PersistentHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        self.server.received_calls += 1
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'{}')

    def log_message(self, *_):
        pass


class ContinuityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        subprocess.run(
            ['openssl', 'req', '-x509', '-newkey', 'ed25519', '-nodes',
             '-subj', '/CN=localhost', '-addext',
             'subjectAltName=DNS:localhost,IP:127.0.0.1', '-days', '1',
             '-keyout', str(root / 'key'), '-out', str(root / 'crt')],
            check=True, capture_output=True)
        cls.server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.client_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        for context in (cls.server_context, cls.client_context):
            context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
            context.load_cert_chain(root / 'crt', root / 'key')
            context.load_verify_locations(root / 'crt')
            context.verify_mode = ssl.CERT_REQUIRED

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def setUp(self):
        self.server = TLSServer(('127.0.0.1', 0), Handler)
        self.server.context = self.server_context
        self.server.received_calls = 0
        self.server.idle_seconds = 5
        self.server.connection_seconds = 120
        self.server.max_requests = 256
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)

    def connection(self):
        return http.client.HTTPSConnection(
            'localhost', self.server.server_port, context=self.client_context,
            timeout=2)

    def request(self, connection):
        connection.request('GET', '/health')
        response = connection.getresponse()
        body = response.read()
        self.assertEqual((response.status, body), (200, b'{}'))
        return connection.sock.getsockname()[1]

    def test_authorizer_liveness_constants_are_bounded(self):
        from runtime.authorization_server import Server
        self.assertEqual((Server.idle_seconds, Server.connection_seconds,
                          Server.max_requests), (5, 120, 256))

    def test_one_second_cadence_reproduces_old_close_and_keeps_new_liveness(self):
        # The historical one-second idle closed the reused downstream
        # connection at the sampling cadence.
        self.server.idle_seconds = 1
        old = self.connection()
        try:
            first = self.request(old)
            time.sleep(1.2)
            try:
                second = self.request(old)
            except (http.client.RemoteDisconnected, ConnectionResetError,
                    BrokenPipeError, socket.timeout, OSError):
                second = None
        finally:
            old.close()
        # The historical one-second idle did not preserve the same connection
        # through the cadence; the client either reconnected or failed.
        self.assertNotEqual(first, second)
        # The current bounded setting holds the same connection through the
        # one-second cadence.
        self.server.idle_seconds = 5
        fresh = self.connection()
        try:
            first = self.request(fresh)
            time.sleep(1.05)
            second = self.request(fresh)
            self.assertEqual(first, second)
        finally:
            fresh.close()


if __name__ == '__main__':
    unittest.main()
