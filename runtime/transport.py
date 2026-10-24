"""Bounded TLS server shared by protected and ordinary baseline applications."""

import json
import socket
import socketserver
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from chakravyuh.transport_budget import Deadline, HeaderReader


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

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(self.max_workers)
        self.deadlines = {}
        self.deadline_lock = threading.Lock()
        address, handler, *rest = args
        class BoundedHandler(handler):
            def setup(self):
                super().setup()
                self.rfile = HeaderReader(self.rfile)
        super().__init__(address, BoundedHandler, *rest, **kwargs)

    def get_request(self):
        connection, address = self.socket.accept()
        if self.address_family != socket.AF_UNIX:
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        connection.settimeout(1)
        return connection, address

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try: super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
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
            self.slots.release()

    def extend_stream(self, connection):
        # Called only by the authenticated, registered <=5s stream handler.
        with self.deadline_lock: self.deadlines[connection].rearm(7)

    def extend_export(self, connection):
        # Only the authenticated evidence operator can reach the bounded
        # <=100,000-record snapshot export; preserve that existing workflow.
        with self.deadline_lock: self.deadlines[connection].rearm(30)

    def handle_error(self, *_):
        print('{"event":"transport_handler_failed","state":"unknown"}', flush=True)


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
