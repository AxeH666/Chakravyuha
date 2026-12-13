"""Actual local mTLS I/O; no security success is inferred from a mocked socket."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from unittest.mock import patch

from chakravyuh.transport_budget import HTTPSConnection, Deadline, Exhausted, addresses
from runtime.transport import TLSServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.received_calls += 1
        if self.path == '/headers':
            self.send_response(200)
            for i in range(20): self.send_header('X-Test-'+str(i), 'x'*1000)
            self.send_header('Content-Length', '2');self.end_headers();self.wfile.write(b'{}')
        elif self.path == '/drip':
            self.send_response(200); self.send_header('Content-Length', '8'); self.end_headers()
            for byte in b'{"a":1} ':
                try: self.wfile.write(bytes([byte])); self.wfile.flush()
                except OSError: break
                time.sleep(.15)
        else:
            self.send_response(200); self.send_header('Content-Length', '2'); self.end_headers(); self.wfile.write(b'{}')
    def log_message(self, *_): pass


class TransportBudgetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(); p=Path(cls.directory.name)
        subprocess.run(['openssl','req','-x509','-newkey','ed25519','-nodes','-subj','/CN=localhost',
            '-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-days','1','-keyout',str(p/'key'),'-out',str(p/'crt')],
            check=True, capture_output=True)
        cls.server_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.client_context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        for ctx in (cls.server_context,cls.client_context):
            ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(p/'crt',p/'key'); ctx.load_verify_locations(p/'crt');ctx.verify_mode=ssl.CERT_REQUIRED

    @classmethod
    def tearDownClass(cls): cls.directory.cleanup()

    def setUp(self):
        self.server=TLSServer(('127.0.0.1',0),Handler); self.server.context=self.server_context
        self.server.received_calls=0
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()

    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join(2)

    def connection(self, timeout=.8):
        return HTTPSConnection('localhost',self.server.server_port,context=self.client_context,timeout=timeout)

    def test_handler_diagnostic_preserves_stdout_for_the_probe_report(self):
        output, errors = StringIO(), StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            self.server.handle_error('private-request', 'private-peer')
        self.assertEqual(output.getvalue(), '')
        self.assertEqual(json.loads(errors.getvalue()),
                         {'event': 'transport_handler_failed', 'state': 'unknown'})

    def test_http10_drip_body_cancelled_by_absolute_deadline(self):
        connection=self.connection(.45);start=time.monotonic()
        try:
            connection.request('GET','/drip');response=connection.getresponse()
            with self.assertRaises((OSError, ValueError, __import__('http.client').client.HTTPException)):
                raw=response.read(100)
                if len(raw)!=8: raise ValueError('partial body')
            self.assertLess(time.monotonic()-start,1.0)
            self.assertTrue(connection.deadline.expired)
        finally: connection.close()

    def test_stalled_handshakes_do_not_serialize_accept(self):
        held=[socket.create_connection(self.server.server_address) for _ in range(3)]
        start=time.monotonic();connection=self.connection()
        try:
            connection.request('GET','/health');response=connection.getresponse()
            self.assertEqual((response.status,response.read()),(200,b'{}'))
            self.assertLess(time.monotonic()-start,.7)
        finally:
            connection.close()
            for sock in held: sock.close()

    def test_incoming_header_memory_bound_is_enforced(self):
        connection=self.connection()
        try:
            connection.request('GET','/health',headers={'X-Test-'+str(i):'x'*1000 for i in range(20)})
            response=connection.getresponse()
            self.assertEqual(response.status,431)
            response.read()
        finally: connection.close()

    def test_compromised_upstream_cannot_send_unbounded_headers(self):
        connection=self.connection()
        try:
            connection.request('GET','/headers')
            with self.assertRaises(__import__('http.client').client.LineTooLong):connection.getresponse()
        finally:connection.close()

    def test_dripped_headers_cancelled_and_worker_recovers(self):
        self.server.request_seconds=.35
        conn=self.client_context.wrap_socket(socket.create_connection(self.server.server_address),server_hostname='localhost')
        conn.settimeout(1);start=time.monotonic()
        try:
            conn.sendall(b'GET /health HTTP/1.0\r\nX-Slow: ')
            for _ in range(10):
                try: conn.sendall(b'a')
                except OSError: break
                time.sleep(.1)
            self.assertEqual(conn.recv(1),b'')
            self.assertLess(time.monotonic()-start,1)
        finally: conn.close()
        good=self.connection()
        try:
            good.request('GET','/health');self.assertEqual(good.getresponse().read(),b'{}')
        finally: good.close()

    def test_dns_capacity_is_bounded_and_never_sends_late_http(self):
        entered=[threading.Event(),threading.Event()];release=threading.Event();counter=[0]
        def blocked(*args,**kwargs):
            i=counter[0];counter[0]+=1;entered[i].set();release.wait(2)
            return [(socket.AF_INET,socket.SOCK_STREAM,6,'',self.server.server_address)]
        results=[]
        def resolve():
            connection=self.connection(.1)
            try:
                with self.assertRaises(TimeoutError): connection.request('GET','/health')
            except BaseException as error: results.append(error)
            finally: connection.close()
        with patch('chakravyuh.transport_budget.socket.getaddrinfo',side_effect=blocked):
            threads=[threading.Thread(target=resolve) for _ in range(2)]
            try:
                for thread in threads:thread.start()
                for item in entered:self.assertTrue(item.wait(1))
                d=Deadline(.2)
                try:
                    with self.assertRaises(Exhausted):addresses('blocked.invalid',443,d)
                finally:d.close()
                for thread in threads:thread.join(1)
                self.assertFalse(results)
                self.assertTrue(all(not t.is_alive() for t in threads))
            finally:release.set()
            time.sleep(.2)
            self.assertEqual(self.server.received_calls,0)
