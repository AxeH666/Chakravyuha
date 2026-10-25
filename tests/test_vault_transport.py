"""Actual local TLS/HTTP reuse, deadlines and current-token checks, not Vault acceptance."""
import http.client
import json
import select
import socket
import threading
import time
import unittest
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from chakravyuh.transport_budget import HTTPSConnection, HTTPSPool, Exhausted
from chakravyuh.vault import Client
from chakravyuh.runtime import RuntimeFailure
from tests import test_transport_budget as tls_fixture


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def setup(self):
        super().setup()
        self.connection.settimeout(getattr(self.server, 'idle_timeout', 2))
        with self.server.lock:
            self.server.connections += 1
            self.identity = self.server.connections

    def do_POST(self):
        self.rfile.read(int(self.headers.get('Content-Length', '0')))
        token = self.headers.get('X-Vault-Token')
        with self.server.lock:
            self.server.calls.append((self.path, token, self.identity))
        if self.path == '/v1/revoke': self.server.revoked.add(token)
        if self.path == '/v1/block':
            self.server.entered.set(); self.server.release.wait(1)
        status = 403 if token in self.server.revoked else 200
        body = json.dumps({'connection':self.identity, 'current_token':token}).encode()
        self.send_response(status)
        if self.path == '/v1/headers':
            for i in range(20): self.send_header('X-Test-'+str(i),'x'*1000)
        if self.path == '/v1/close': self.send_header('Connection','close'); self.close_connection=True
        if self.path == '/v1/partial':
            self.send_header('Content-Length',str(len(body)+10)); self.end_headers()
            self.wfile.write(body);self.wfile.flush();self.close_connection=True
            return
        self.send_header('Content-Length',str(len(body)));self.end_headers()
        try:
            if self.path == '/v1/drip':
                for byte in body:
                    self.wfile.write(bytes([byte]));self.wfile.flush();time.sleep(.04)
            else:
                self.wfile.write(body);self.wfile.flush()
                if self.path == '/v1/surplus':
                    self.server.send_surplus.wait(1)
                    self.wfile.write(b'unsolicited');self.wfile.flush()
                    self.server.surplus_sent.set()
        except OSError: pass

    def log_message(self,*_): pass


class Server(ThreadingHTTPServer):
    daemon_threads=True
    def get_request(self):
        sock, address=super().get_request()
        sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        return self.context.wrap_socket(sock,server_side=True),address
    def handle_error(self,*_): pass


class VaultTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): tls_fixture.TransportBudgetTests.setUpClass.__func__(cls)
    @classmethod
    def tearDownClass(cls): cls.directory.cleanup()

    def setUp(self):
        self.server=Server(('127.0.0.1',0),Handler);self.server.context=self.server_context
        self.server.lock=threading.Lock();self.server.calls=[];self.server.connections=0;self.server.revoked=set()
        self.server.entered=threading.Event();self.server.release=threading.Event()
        self.server.send_surplus=threading.Event();self.server.surplus_sent=threading.Event()
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.pool=HTTPSPool('localhost',self.server.server_port,self.client_context,max_size=1)

    def tearDown(self):
        self.server.release.set();self.server.send_surplus.set();self.pool.close()
        self.server.shutdown();self.server.server_close();self.thread.join(2)

    def client(self,token='synthetic-a',timeout=.5,**kwargs):
        return Client({'vault_port':self.server.server_port},context=self.client_context,
            host='localhost',pool=self.pool,token=token,timeout=timeout,**kwargs)

    def test_reuses_tls_but_sends_current_token_and_observes_revocation(self):
        a=self.client();b=self.client('synthetic-b');none=self.client(None)
        first=a.call('POST','health')[1]
        self.assertEqual(b.call('POST','health')[1]['current_token'],'synthetic-b')
        self.assertIsNone(none.call('POST','health')[1]['current_token'])
        self.assertEqual(a.call('POST','revoke')[0],403)
        self.assertEqual(a.call('POST','health')[0],403)
        self.assertEqual(b.call('POST','health')[0],200)
        self.assertEqual({row[2] for row in self.server.calls},{first['connection']})
        self.assertEqual(self.server.connections,1)

    def test_fresh_deadline_after_idle_and_drip_failure_never_replayed(self):
        c=self.client(timeout=.2);identity=c.call('POST','health')[1]['connection']
        time.sleep(.25)
        self.assertEqual(c.call('POST','health')[1]['connection'],identity)
        start=time.monotonic()
        with self.assertRaises((OSError,ValueError,RuntimeFailure,http.client.HTTPException)):
            c.call('POST','drip')
        self.assertLess(time.monotonic()-start,.7)
        self.assertEqual(sum(p=='/v1/drip' for p,_,_ in self.server.calls),1)
        self.assertEqual(self.pool.idle,[])
        self.assertNotEqual(self.client().call('POST','health')[1]['connection'],identity)

    def test_waiting_consumes_request_deadline_without_sending_or_replaying(self):
        results=[]
        def hold():
            try:results.append(self.client(timeout=.8).call('POST','block')[0])
            except Exception as e:results.append(type(e).__name__)
        thread=threading.Thread(target=hold);thread.start()
        try:
            self.assertTrue(self.server.entered.wait(1));start=time.monotonic()
            with self.assertRaises((Exhausted,TimeoutError)):self.client(timeout=.1).call('POST','health')
            self.assertLess(time.monotonic()-start,.4)
            self.assertEqual([r[0] for r in self.server.calls],['/v1/block'])
        finally:self.server.release.set();thread.join(2)
        self.assertEqual(results,[200]);self.assertEqual(self.server.connections,1)

    def test_partial_body_is_rejected_even_if_received_json_is_valid(self):
        with self.assertRaises(RuntimeFailure):self.client().call('POST','partial')
        self.assertEqual(self.pool.idle,[])
        self.assertEqual(self.client().call('POST','health')[0],200)
        self.assertEqual(self.server.connections,2)

    def test_header_bound_and_connection_close_are_preserved(self):
        with self.assertRaises(http.client.LineTooLong):self.client().call('POST','headers')
        self.assertEqual(self.pool.idle,[])
        old=self.client().call('POST','close')[1]['connection']
        self.assertEqual(self.pool.idle,[])
        self.assertNotEqual(self.client().call('POST','health')[1]['connection'],old)

    def test_endpoint_certificate_binding_and_explicit_close(self):
        with self.assertRaises(ValueError):Client({'vault_port':self.server.server_port+1},context=self.client_context,host='localhost',pool=self.pool)
        with self.assertRaises(ValueError):Client({'vault_port':self.server.server_port},context=self.server_context,host='localhost',pool=self.pool)
        self.client().call('POST','health');self.pool.close()
        with self.assertRaises(Exhausted):self.client().call('POST','health')
        self.assertEqual(len(self.server.calls),1)

    def test_finite_request_lifetime_rotates_connection_without_losing_calls(self):
        identities=[self.client().call('POST','health')[1]['connection'] for _ in range(65)]
        self.assertEqual(len(self.server.calls),65)
        self.assertEqual(len(set(identities[:64])),1)
        self.assertNotEqual(identities[0],identities[-1])

    def test_expiry_during_cleanup_preserves_complete_response_without_reuse(self):
        original = HTTPSConnection.release_response
        def delayed_cleanup(connection):
            # Real TLS response is already read/validated. Force scheduling
            # delay only at cleanup, after successful I/O, not during the body.
            self.assertTrue(connection.received.isclosed())
            self.assertEqual(connection.received.length, 0)
            time.sleep(.25)
            return original(connection)
        with patch.object(HTTPSConnection, 'release_response', delayed_cleanup):
            status, body, _ = self.client(timeout=.2).call('POST', 'health')
        self.assertEqual(status, 200)
        self.assertEqual(body['current_token'], 'synthetic-a')
        self.assertEqual(self.pool.idle, [])
        self.assertNotEqual(self.client().call('POST', 'health')[1]['connection'], body['connection'])
        self.assertEqual(len(self.server.calls), 2)

    def test_admission_refuses_twelfth_borrower_without_sending_it(self):
        self.pool.close()
        self.pool = HTTPSPool('localhost', self.server.server_port, self.client_context, max_size=3)
        start = threading.Barrier(13)
        refused = threading.Event()
        results = []
        def borrower():
            start.wait(2)
            try:
                results.append(self.client(timeout=1.5).call('POST', 'block')[0])
            except Exhausted:
                results.append('capacity');refused.set()
            except Exception as error:
                results.append(type(error).__name__)
        threads = [threading.Thread(target=borrower) for _ in range(12)]
        for thread in threads: thread.start()
        try:
            start.wait(2)
            self.assertTrue(refused.wait(.8))
        finally:
            self.server.release.set()
            for thread in threads: thread.join(2)
        self.assertEqual(results.count('capacity'), 1)
        self.assertEqual(results.count(200), 11)
        self.assertEqual(len(self.server.calls), 11)
        self.assertLessEqual(self.server.connections, 3)

    def test_close_allows_inflight_response_but_forbids_return_or_new_borrow(self):
        results = []
        def borrower():
            try: results.append(self.client(timeout=.8).call('POST', 'block')[0])
            except Exception as error: results.append(type(error).__name__)
        thread = threading.Thread(target=borrower);thread.start()
        try:
            self.assertTrue(self.server.entered.wait(1))
            self.pool.close()
        finally:
            self.server.release.set();thread.join(2)
        self.assertEqual(results, [200])
        self.assertEqual(self.pool.idle, [])
        with self.assertRaises(Exhausted): self.client().call('POST', 'health')
        self.assertEqual(len(self.server.calls), 1)

    def test_unexpected_bytes_observed_while_idle_discard_connection(self):
        first = self.client().call('POST', 'surplus')[1]['connection']
        self.server.send_surplus.set()
        self.assertTrue(self.server.surplus_sent.wait(1))
        connection = self.pool.idle[0][0]
        self.assertTrue(connection.sock.pending() or select.select([connection.sock], [], [], 1)[0])
        self.assertNotEqual(self.client().call('POST', 'health')[1]['connection'], first)
        self.assertEqual(len(self.server.calls), 2)

    def test_real_idle_and_age_limits_rotate_live_connections(self):
        # Keep the peer alive past both pool limits, so peer closure cannot
        # accidentally provide the expected rotation. Exercise real clocks.
        self.server.idle_timeout = 60
        first = self.client().call('POST', 'health')[1]['connection']
        time.sleep(2.1)
        second = self.client().call('POST', 'health')[1]['connection']
        self.assertNotEqual(first, second)
        started = time.monotonic()
        samples = []
        while time.monotonic() - started < 31:
            time.sleep(.75)
            samples.append((time.monotonic() - started,
                self.client().call('POST', 'health')[1]['connection']))
        self.assertLess(len(samples), 64)  # request-count rotation cannot explain it
        self.assertTrue(all(identity == second for elapsed, identity in samples if elapsed < 29))
        self.assertNotEqual(samples[-1][1], second)
