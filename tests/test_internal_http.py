"""Real local mTLS framing/worker tests; native product acceptance is separate."""
import http.client
import json
import socket
import threading
import time
import unittest
from pathlib import Path

from chakravyuh.authorization import request
from chakravyuh.transport_budget import HTTPSPool
from runtime.transport import TLSServer, UnixTLSServer, PersistentHandler
from tests import test_transport_budget as tls_fixture


class Handler(PersistentHandler):
    def setup(self):
        super().setup()
        with self.server.observed:
            self.server.accepted += 1
            self.server.observed.notify_all()

    def do_GET(self):
        self.server.calls.append((self.path, self.headers.get('Authorization')))
        if self.path == '/lost':
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        if self.path != '/deny':
            self.rfile.read(int(self.headers.get('Content-Length', '0')))
        status = 403 if self.path == '/deny' or self.headers.get('Authorization') in self.server.revoked else 200
        body = json.dumps({'token': self.headers.get('Authorization')}).encode()
        self.send_response(status)
        self.send_header('Content-Length', str(len(body) + (10 if self.path == '/partial' else 0)))
        if self.path == '/duplicate':
            self.send_header('Content-Length', str(len(body)))
        if self.path == '/transfer':
            self.send_header('Transfer-Encoding', 'chunked')
        if self.path == '/partial':
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET
    def log_message(self, *_): pass


class Server(TLSServer):
    max_workers = 2
    max_connections = 4


class InternalHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): tls_fixture.TransportBudgetTests.setUpClass.__func__(cls)
    @classmethod
    def tearDownClass(cls): cls.directory.cleanup()

    def start(self, server):
        server.context = self.server_context
        server.accepted, server.calls, server.revoked = 0, [], set()
        server.observed = threading.Condition()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.servers.append((server, thread))
        return server

    def setUp(self):
        self.servers = []
        self.server = self.start(Server(('127.0.0.1', 0), Handler))
        self.pool = HTTPSPool('localhost', self.server.server_port, self.client_context,
                             max_size=2, idle_seconds=.3, max_age=20, max_uses=32)

    def tearDown(self):
        self.pool.close()
        for server, thread in self.servers:
            server.shutdown(); server.server_close(); thread.join(2)

    def call(self, path='/', **kwargs):
        return request(self.client_context, 'localhost', 'GET', path,
                       port=self.server.server_port, pool=self.pool, **kwargs)

    def raw(self):
        sock = self.client_context.wrap_socket(socket.create_connection(self.server.server_address, timeout=1),
                                               server_hostname='localhost')
        sock.settimeout(1)
        return sock

    def test_reuse_fresh_headers_and_revoked_token(self):
        self.assertEqual(self.call(headers={'Authorization':'first'})[0], 200)
        self.assertEqual(self.call(headers={'Authorization':'second'})[1]['token'], 'second')
        self.server.revoked.add('first')
        self.assertEqual(self.call(headers={'Authorization':'first'})[0], 403)
        self.assertIsNone(self.call()[1]['token'])
        self.assertEqual(self.server.accepted, 1)
        self.assertEqual(len(self.server.calls), 4)

    def test_header_accounting_resets_each_request(self):
        for _ in range(5):
            self.assertEqual(self.call(headers={'X-Padding':'a'*5000})[0], 200)
        self.assertEqual(self.server.accepted, 1)

    def test_idle_connections_do_not_hold_two_workers(self):
        clients = [http.client.HTTPSConnection('localhost', self.server.server_port,
                   context=self.client_context, timeout=1) for _ in range(2)]
        try:
            for c in clients:
                c.request('GET', '/'); self.assertEqual(c.getresponse().read(), b'{"token": null}')
            self.assertEqual(self.call()[0], 200)
            self.assertEqual(self.server.accepted, 3)
        finally:
            for c in clients: c.close()

    def test_completed_idle_connections_leave_admission_capacity(self):
        clients=[http.client.HTTPSConnection('localhost',self.server.server_port,
                 context=self.client_context,timeout=1) for _ in range(4)]
        try:
            for c in clients:
                c.request('GET','/');self.assertEqual(c.getresponse().read(),b'{"token": null}')
            self.assertLessEqual(sum(c.sock is not None for c in clients),2)
            self.assertEqual(self.call()[0],200)
        finally:
            for c in clients:c.close()

    def test_early_denial_closes_unconsumed_body(self):
        self.assertEqual(self.call('/deny', body=b'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n')[0],403)
        self.assertFalse(self.pool.idle)
        self.assertEqual(self.server.calls,[('/deny',None)])
        self.assertEqual(self.call()[0],200)

    def test_invalid_framing_never_dispatches_a_request(self):
        cases = [b'Content-Length: 1\r\nContent-Length: 1\r\n',
                 b'Content-Length: -1\r\n', b'Content-Length: 0, 0\r\n',
                 b'Content-Length: 20001\r\n', b'Transfer-Encoding: chunked\r\n',
                 b'X-Header: x\r\n folded\r\n', b'Content-Length : 0\r\n',
                 b'Trailer: X-Any\r\n', b'Upgrade: websocket\r\n',
                 b'Expect: 100-continue\r\n', b'Host: duplicate\r\n']
        for headers in cases:
            with self.subTest(headers=headers), self.raw() as sock:
                sock.sendall(b'POST / HTTP/1.1\r\nHost: localhost\r\n'+headers+b'\r\n')
                response=http.client.HTTPResponse(sock);response.begin()
                self.assertIn(response.status,(400,417));response.read()
                self.assertEqual(sock.recv(1),b'')
        self.assertEqual(self.server.calls,[])

    def test_pipelined_messages_each_dispatch_with_own_identity(self):
        with self.raw() as sock:
            sock.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: first\r\n\r\n'
                         b'GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: second\r\nConnection: close\r\n\r\n')
            data=b''
            while chunk:=sock.recv(4096):data+=chunk
            self.assertEqual(data.count(b'HTTP/1.1 200'),2)
            self.assertEqual(self.server.calls,[('/','first'),('/','second')])

    def test_slow_headers_have_absolute_deadline(self):
        self.server.request_seconds=.2
        with self.raw() as sock:
            start=time.monotonic();sock.sendall(b'GET / HTTP/1.1\r\nHost: ')
            self.assertEqual(sock.recv(1),b'')
            self.assertLess(time.monotonic()-start,.7)
        self.assertEqual(self.call()[0],200)

    def test_slow_body_has_absolute_deadline_and_no_reuse(self):
        self.server.request_seconds=.2
        with self.raw() as sock:
            sock.sendall(b'POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nx')
            self.assertEqual(sock.recv(1),b'')
        self.assertEqual(self.call()[0],200)

    def test_handler_inactivity_timeout_remains_stricter_than_absolute_budget(self):
        self.server.RequestHandlerClass.timeout=.12
        self.server.request_seconds=1
        with self.raw() as sock:
            start=time.monotonic()
            sock.sendall(b'POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nx')
            self.assertEqual(sock.recv(1),b'')
            self.assertLess(time.monotonic()-start,.6)
        self.assertEqual(self.call()[0],200)

    def test_idle_deadline_closes_without_dispatch(self):
        self.server.idle_seconds=.15
        with self.raw() as sock:
            self.assertEqual(sock.recv(1),b'')
        self.assertEqual(self.server.calls,[])

    def test_connection_use_limit_signals_close(self):
        self.server.max_requests=2
        for _ in range(3):self.assertEqual(self.call()[0],200)
        self.assertEqual(self.server.accepted,2)

    def test_absolute_connection_age_caps_idle_lifetime(self):
        self.server.connection_seconds=.2
        with self.raw() as sock:
            start=time.monotonic()
            sock.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n')
            response=http.client.HTTPResponse(sock);response.begin();response.read()
            self.assertEqual(sock.recv(1),b'')
            self.assertLess(time.monotonic()-start,.7)

    def test_last_admitted_request_keeps_its_full_deadline(self):
        self.server.connection_seconds=.15
        self.server.request_seconds=.6
        with self.raw() as sock:
            sock.sendall(b'POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\na')
            time.sleep(.2)
            sock.sendall(b'b')
            response=http.client.HTTPResponse(sock);response.begin()
            self.assertEqual(response.status,200);response.read()
            self.assertTrue(response.will_close)

    def test_open_connection_capacity_is_finite(self):
        sockets=[self.raw() for _ in range(4)]
        try:
            with self.server.observed:
                self.assertTrue(self.server.observed.wait_for(lambda:self.server.accepted==4, timeout=.5))
            with self.assertRaises(OSError):self.raw()
            self.assertEqual(self.server.accepted,4)
        finally:
            for sock in sockets:sock.close()

    def test_no_replay_after_lost_response(self):
        with self.assertRaises((OSError,http.client.HTTPException)):
            self.call('/lost')
        self.assertEqual(self.server.calls,[('/lost',None)])
        self.assertFalse(self.pool.idle)

    def test_incomplete_and_ambiguous_responses_discard_connection(self):
        for path in ('/partial','/duplicate','/transfer'):
            with self.subTest(path=path), self.assertRaises((ValueError,http.client.HTTPException)):
                self.call(path)
            self.assertFalse(self.pool.idle)

    def test_pool_certificate_and_endpoint_binding(self):
        for kwargs in ({'port':self.server.server_port+1}, {'unix_path':'/wrong/socket'}):
            args={'port':self.server.server_port,**kwargs}
            with self.assertRaises(ValueError):
                request(self.client_context,'localhost','GET','/',pool=self.pool,**args)
        with self.assertRaises(ValueError):
            request(self.server_context,'localhost','GET','/',port=self.server.server_port,pool=self.pool)
        self.assertEqual(self.server.calls,[])

    def test_unix_path_is_part_of_actual_pool_identity(self):
        path=str(Path(self.directory.name)/'rpc.sock')
        Path(path).unlink(missing_ok=True)
        server=self.start(UnixTLSServer(path,Handler))
        pool=HTTPSPool('localhost',8443,self.client_context,unix_path=path,idle_seconds=.3)
        try:
            for _ in range(2):
                self.assertEqual(request(self.client_context,'localhost','GET','/',pool=pool,unix_path=path)[0],200)
            self.assertEqual(server.accepted,1)
            with self.assertRaises(ValueError):
                request(self.client_context,'localhost','GET','/',pool=pool,unix_path=path+'-other')
        finally:pool.close()
