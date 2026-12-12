"""Bounded TLS server shared by protected and ordinary baseline applications."""

import json
import re
import socket
import socketserver
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from chakravyuh.transport_budget import Deadline, HeaderReader


class RequestReader(HeaderReader):
    """Per-message header bound and exact remaining request body bytes."""
    def reset(self):
        self.total, self.remaining = 0, 0

    def readline(self, limit=-1):
        first = self.total == 0
        row = super().readline(limit)
        if row and (not row.endswith(b'\r\n') or (not first and row != b'\r\n'
                and not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+:[\t\x20-\x7e\x80-\xff]*\r\n", row))):
            raise ValueError('invalid request framing')
        return row

    def read(self, size=-1):
        if size < 0 or size > self.remaining:
            raise ValueError('unbounded request body read')
        data = self.stream.read(size)
        self.remaining -= len(data)
        if len(data) != size:
            raise ValueError('truncated request body')
        return data


class PersistentHandler(BaseHTTPRequestHandler):
    """Explicit opt-in for the finite internal JSON handlers only."""
    persistent = True
    protocol_version = 'HTTP/1.1'

    def release_idle(self):
        if self.idle_reserved:
            self.server.idles.release()
            self.idle_reserved = False

    def handle(self):
        server = self.server
        deadline = server.deadlines[self.connection]
        self.connection_started = time.monotonic()
        self.request_count = 0
        self.close_connection = self.idle_reserved = False
        try:
            while not self.close_connection and self.request_count < server.max_requests:
                age_left = server.connection_seconds - (time.monotonic() - self.connection_started)
                if age_left <= 0:
                    break
                # Idle sockets hold bounded idle/connection capacity, never an
                # active worker. Excess completed connections signal close.
                deadline.rearm(min(server.idle_seconds, age_left))
                self.connection.settimeout(deadline.remaining())
                if not self.rfile.peek(1):
                    break
                self.release_idle()
                if not server.slots.acquire(blocking=False):
                    break
                try:
                    if time.monotonic() - self.connection_started >= server.connection_seconds:
                        break
                    # Retirement never truncates an already admitted request's
                    # budget. Total lifetime is bounded by age + request budget.
                    deadline.rearm(server.request_seconds)
                    self.connection.settimeout(min(self.timeout or server.request_seconds, deadline.remaining()))
                    self.rfile.reset()
                    self.request_count += 1
                    self.headers = None
                    self._headers_buffer = []
                    self.path = ''
                    self.command, self.requestline, self.request_version = None, '', self.default_request_version
                    try:
                        self.handle_one_request()
                    except ValueError:
                        self.close_connection = True
                        self.send_error(400, 'Invalid request framing')
                    if self.rfile.remaining:
                        self.close_connection = True
                finally:
                    server.slots.release()
        finally:
            self.release_idle()

    def parse_request(self):
        if not re.fullmatch(rb'[A-Z]+ /[^\x00-\x20\x7f]* HTTP/1\.[01]\r\n', self.raw_requestline):
            self.close_connection = True
            self.send_error(400, 'Invalid request line')
            return False
        if not super().parse_request():
            return False
        lengths = self.headers.get_all('Content-Length', [])
        connection_tokens = {token.strip().lower() for value in self.headers.get_all('Connection', [])
                             for token in value.split(',')}
        if (self.headers.defects or len(lengths) > 1
                or (lengths and (not re.fullmatch(r'[0-9]{1,5}', lengths[0]) or int(lengths[0]) > 20000))
                or any(self.headers.get_all(name) for name in ('Transfer-Encoding', 'Trailer', 'Upgrade', 'Expect'))
                or connection_tokens - {'close', 'keep-alive'}
                or (self.request_version == 'HTTP/1.1' and len(self.headers.get_all('Host', [])) != 1)):
            self.close_connection = True
            self.send_error(400, 'Invalid request framing')
            return False
        self.rfile.remaining = int(lengths[0]) if lengths else 0
        if 'close' in connection_tokens:
            self.close_connection = True
        return True

    def handle_expect_100(self):
        self.close_connection = True
        self.send_error(417, 'Expect unsupported')
        return False

    def end_headers(self):
        if (self.rfile.remaining or self.request_count >= self.server.max_requests
                or time.monotonic() - self.connection_started >= self.server.connection_seconds - self.server.request_seconds):
            self.close_connection = True
        if not self.close_connection and not self.idle_reserved:
            self.idle_reserved = self.server.idles.acquire(blocking=False)
            if not self.idle_reserved:
                self.close_connection = True
        if self.close_connection:
            self.release_idle()
            self.send_header('Connection', 'close')
        super().end_headers()


class Handler(BaseHTTPRequestHandler):
    timeout = 2

    def do_GET(self):
        subject = dict(item for group in self.connection.getpeercert().get('subject', ()) for item in group)
        status = 200 if subject.get('commonName') == 'chakra-probe' and self.path == '/health' else 403
        payload = json.dumps({'component': 'transport-foundation', 'status': status,
                              'product_acceptance': 'NOT TESTED'}).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
        print(json.dumps({'event': 'transport_response', 'status': status}), flush=True)

    def log_message(self, *_):
        pass


class TLSServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16
    max_workers = 8
    request_seconds = 3
    max_connections = None
    max_idle_connections = 2
    idle_seconds = 1
    connection_seconds = 30
    max_requests = 64

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(self.max_workers)
        self.deadlines = {}
        self.deadline_lock = threading.Lock()
        address, handler, *rest = args
        self.persistent = bool(getattr(handler, 'persistent', False))
        self.idles = threading.BoundedSemaphore(min(self.max_idle_connections,
            max(0, (self.max_connections or self.max_workers) - 1)))
        self.connections = (threading.BoundedSemaphore(self.max_connections or self.max_workers)
                            if self.persistent else self.slots)
        class BoundedHandler(handler):
            def setup(self):
                super().setup()
                self.rfile = RequestReader(self.rfile) if self.server.persistent else HeaderReader(self.rfile)
                if self.server.persistent:
                    self.rfile.reset()
        super().__init__(address, BoundedHandler, *rest, **kwargs)

    def get_request(self):
        connection, address = self.socket.accept()
        if self.address_family != socket.AF_UNIX:
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        connection.settimeout(1)
        return connection, address

    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try: super().process_request(request, client_address)
        except BaseException:
            self.connections.release()
            raise

    def process_request_thread(self, request, client_address):
        deadline, secured = None, None
        try:
            deadline = Deadline(1)
            secured = self.context.wrap_socket(request, server_side=True, do_handshake_on_connect=False)
            deadline.bind(secured)
            secured.do_handshake()
            deadline.rearm(self.request_seconds)
            secured.settimeout(2)
            with self.deadline_lock: self.deadlines[secured] = deadline
            self.finish_request(secured, client_address)
        except (OSError, ssl.SSLError):
            pass
        except Exception:
            self.handle_error(request, client_address)
        finally:
            with self.deadline_lock: self.deadlines.pop(secured, None)
            if deadline: deadline.close()
            self.shutdown_request(secured if secured is not None else request)
            self.connections.release()

    def extend_stream(self, connection):
        # Called only by the authenticated, registered <=5s stream handler.
        with self.deadline_lock: self.deadlines[connection].rearm(7)

    def extend_export(self, connection):
        # Only the authenticated evidence operator can reach the bounded
        # <=100,000-record snapshot export; preserve that existing workflow.
        with self.deadline_lock: self.deadlines[connection].rearm(30)

    def handle_error(self, *_):
        print('{"event":"transport_handler_failed","state":"unknown"}', file=sys.stderr, flush=True)


class UnixTLSServer(TLSServer):
    address_family = socket.AF_UNIX
    max_workers = 4

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = 'authorizer', 0


if __name__ == '__main__':
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain('/run/keys/server.crt', '/run/keys/server.key')
    context.load_verify_locations('/run/keys/ca.crt')
    server = TLSServer(('0.0.0.0', 8443), Handler)
    server.context = context
    print(json.dumps({'event': 'transport_ready', 'tls_minimum': 'TLSv1.3'}), flush=True)
    server.serve_forever()
