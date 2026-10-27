"""Policy-client pooled transport: reuse without decision caching or replay.

Unit tests use a local synthetic OPA-shaped TLS server; they prove transport
behavior, not OPA policy or native authorization acceptance.
"""
import http.client
import json
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from chakravyuh.authorization import Policy
from chakravyuh.transport_budget import Exhausted
from tests import test_transport_budget as tls_fixture


def decision(allow=True, revision='r1', extra=None):
    value = {'result': {'allow': allow, 'revision': revision}}
    if extra: value.update(extra)
    return json.dumps(value).encode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def setup(self):
        super().setup()
        self.connection.settimeout(getattr(self.server, 'idle_timeout', 2))
        with self.server.lock:
            self.server.connections += 1
            self.identity = self.server.connections

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        mode = self.server.mode
        with self.server.lock:
            self.server.calls.append({'identity': self.identity,
                                      'headers': dict(self.headers.items()), 'body': body})
        if mode == 'block':
            self.server.entered.set(); self.server.release.wait(2)
        payload = self.server.response_body()
        if mode == 'partial':
            self.send_response(200)
            self.send_header('Content-Length', str(len(payload) + 10)); self.end_headers()
            self.wfile.write(payload); self.wfile.flush(); self.close_connection = True
            return
        self.send_response(200)
        if mode == 'big-headers':
            for i in range(20): self.send_header('X-Test-' + str(i), 'x' * 1000)
        if mode == 'close':
            self.send_header('Connection', 'close')
            self.close_connection = True
        self.send_header('Content-Length', str(len(payload))); self.end_headers()
        try:
            self.wfile.write(payload); self.wfile.flush()
            if mode == 'surplus':
                self.server.surplus_sent.set(); self.server.surplus_done.wait(2)
                self.wfile.write(b'unsolicited'); self.wfile.flush()
        except OSError: pass

    def log_message(self, *_): pass


class Server(ThreadingHTTPServer):
    daemon_threads = True
    def get_request(self):
        sock, address = super().get_request()
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return self.server_context.wrap_socket(sock, server_side=True), address
    def handle_error(self, *_): pass


class PolicyTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): tls_fixture.TransportBudgetTests.setUpClass.__func__(cls)
    @classmethod
    def tearDownClass(cls): cls.directory.cleanup()

    def setUp(self):
        self.server = Server(('127.0.0.1', 0), Handler)
        self.server.server_context = self.server_context
        self.server.lock = threading.Lock(); self.server.calls = []; self.server.connections = 0
        self.server.entered = threading.Event(); self.server.release = threading.Event()
        self.server.surplus_sent = threading.Event(); self.server.surplus_done = threading.Event()
        self.server.idle_timeout = 2; self.server.mode = 'normal'
        self.server.response_body = lambda: decision()
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True); self.thread.start()
        self.policy = Policy(self.client_context, 'r1', host='localhost',
                             port=self.server.server_port, max_size=1)

    def tearDown(self):
        self.server.release.set(); self.server.surplus_sent.set()
        self.policy.close(); self.server.shutdown(); self.server.server_close(); self.thread.join(2)

    def test_reuses_connection_but_sends_and_validates_every_decision(self):
        self.assertTrue(self.policy.decide('a', 'service-a', 'customer_a', 'read'))
        self.assertTrue(self.policy.decide('b', 'service-b', 'billing_a', 'update'))
        self.assertEqual(self.server.connections, 1)
        with self.server.lock:
            self.assertEqual(len(self.server.calls), 2)
            first, second = (c['body'] for c in self.server.calls)
        self.assertIn('"subject": "a"', first.decode())
        self.assertIn('"subject": "b"', second.decode())
        self.assertTrue(all(c['headers'].get('Content-Type') == 'application/json' and
                            not any(k.startswith('X-') for k in c['headers'])
                            for c in self.server.calls))

    def test_revision_or_shape_mismatch_is_rejected_and_not_reused(self):
        for label, kwargs in [('revision', dict(revision='r2')), ('type', dict(allow='yes'))]:
            with self.subTest(label):
                self.server.response_body = lambda k=kwargs: decision(**k)
                with self.assertRaises(ValueError):
                    self.policy.decide('a', 'service-a', 'customer_a', 'read')
                self.assertEqual(self.policy.pool.idle, [])

    def test_server_connection_close_returns_one_valid_decision_per_connection(self):
        self.server.mode = 'close'
        self.assertTrue(self.policy.decide('a', 'service-a', 'customer_a', 'read'))
        self.assertTrue(self.policy.decide('a', 'service-a', 'customer_a', 'read'))
        self.assertEqual(self.server.connections, 2)

    def test_stale_idle_socket_is_discarded_without_sending(self):
        self.assertTrue(self.policy.decide('a', 'service-a', 'customer_a', 'read'))
        # Simulate a server FIN on the idle pooled connection.
        connection = self.policy.pool.idle[0][0]
        connection.sock.close()
        start = time.monotonic()
        self.assertTrue(self.policy.decide('a', 'service-a', 'customer_a', 'read'))
        self.assertLess(time.monotonic() - start, .8)
        self.assertEqual(self.server.connections, 2)

    def test_surplus_bytes_prevent_reuse(self):
        self.server.mode = 'surplus'
        self.assertTrue(self.policy.decide('a', 'service-a', 'customer_a', 'read'))
        self.server.surplus_done.wait(2)
        self.assertTrue(self.policy.decide('a', 'service-a', 'customer_a', 'read'))
        self.assertEqual(self.server.connections, 2)

    def test_short_body_against_content_length_is_not_reused(self):
        # A truncated delivery still carries parseable JSON; the decision may
        # be returned, but the connection must never be reused.
        self.server.mode = 'partial'
        self.assertTrue(self.policy.decide('a', 'service-a', 'customer_a', 'read'))
        self.assertTrue(self.policy.decide('a', 'service-a', 'customer_a', 'read'))
        self.assertEqual(self.server.connections, 2)
        self.assertEqual(self.policy.pool.idle, [])

    def test_oversized_response_is_rejected(self):
        self.server.response_body = lambda: json.dumps(
            {'result': {'allow': True, 'revision': 'r1'}, 'padding': 'x' * 20000}).encode()
        with self.assertRaises(ValueError):
            self.policy.decide('a', 'service-a', 'customer_a', 'read')
        self.assertEqual(self.policy.pool.idle, [])

    def test_oversized_headers_are_rejected(self):
        self.server.mode = 'big-headers'
        with self.assertRaises((OSError, ValueError, http.client.HTTPException)):
            self.policy.decide('a', 'service-a', 'customer_a', 'read')
        self.assertEqual(self.policy.pool.idle, [])

    def test_pool_wait_consumes_the_request_deadline_without_sending(self):
        self.server.mode = 'block'
        results = []
        def hold():
            try: results.append(self.policy.decide('a', 'service-a', 'customer_a', 'read'))
            except Exception as e: results.append(type(e).__name__)
        worker = threading.Thread(target=hold); worker.start()
        self.assertTrue(self.server.entered.wait(2))
        start = time.monotonic()
        # The only slot is held; a waiter either exhausts the pool deadline or,
        # once the holder times out, sends once under its own absolute deadline.
        # It never receives a decision and never replays after failure.
        with self.assertRaises((Exhausted, TimeoutError, OSError, ValueError, http.client.HTTPException)):
            self.policy.decide('b', 'service-b', 'billing_a', 'read')
        self.assertLess(time.monotonic() - start, 2.0)
        self.assertEqual(self.policy.pool.idle, [])
        self.server.release.set(); worker.join(3)
        self.assertEqual(len(results), 1)
        self.assertIn(results[0], ('TimeoutError', 'RemoteDisconnected', True))

    def test_concurrent_decisions_stay_independent(self):
        self.policy.pool = type(self.policy.pool)('localhost', self.server.server_port,
                                                  self.client_context, max_size=2)
        results = {}
        def decide(name, subject):
            results[name] = self.policy.decide(subject, 'service-a', 'customer_a', 'read')
        threads = [threading.Thread(target=decide, args=(n, s)) for n, s in [('a', 'a'), ('b', 'b')]]
        for t in threads: t.start()
        for t in threads: t.join(3)
        self.assertEqual(results, {'a': True, 'b': True})
        with self.server.lock:
            bodies = [c['body'] for c in self.server.calls]
        self.assertEqual(len(bodies), 2)
        self.assertNotEqual(bodies[0], bodies[1])

    def test_closed_policy_rejects_without_replay(self):
        self.policy.close()
        with self.assertRaises(Exhausted):
            self.policy.decide('a', 'service-a', 'customer_a', 'read')
        with self.server.lock:
            self.assertEqual(len(self.server.calls), 0)


if __name__ == '__main__':
    unittest.main()
