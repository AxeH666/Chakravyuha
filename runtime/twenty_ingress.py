"""Private Envoy authorization listener for one enrolled Twenty read route."""

from contextlib import contextmanager
import http.server
import json
import os
from pathlib import Path
import socket
import sqlite3
import ssl
import sys
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from chakravyuh.adapters.application_ingress import (
    BindingDenied, IngressJournal, read_binding, record_decision, revision,
)
from chakravyuh.authorization import Policy, peer, tls_context
from chakravyuh.evidence import canonical
from chakravyuh.router import RouterFailure


class NativeIngressJournal(IngressJournal):
    """Reuse one serialized, durable SQLite connection on the owned volume."""

    journal_mode = 'wal'
    check_same_thread = False

    def __init__(self, path, key):
        self._writer = None
        self._writer_guard = threading.Lock()
        super().__init__(path, key)

    @contextmanager
    def writer(self):
        with super()._connection() as database:
            with self._writer_guard:
                if self._writer is not None:
                    raise RouterFailure('journal already has a writer connection')
                self._writer = database, self._check_storage()
            try:
                yield
            finally:
                with self._writer_guard:
                    self._writer = None

    @contextmanager
    def _connection(self):
        if not self._writer_guard.acquire(timeout=.5):
            raise RouterFailure('journal writer admission unavailable')
        try:
            if self._writer is None:
                with super()._connection() as database:
                    yield database
                return
            database, binding = self._writer
            if self._check_storage() != binding:
                raise RouterFailure('open journal identity changed')
            try:
                yield database
            finally:
                if database.in_transaction:
                    database.rollback()
        finally:
            self._writer_guard.release()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def respond(self, status, event=None, *, reuse=False):
        self.send_response(status)
        self.send_header('Content-Length', '0')
        if not reuse:
            self.send_header('Connection', 'close')
            self.close_connection = True
        if event:
            self.send_header('X-Chakra-Correlation', event)
        self.end_headers()

    def do_GET(self):
        expiry = self.connection.getpeercert().get('notAfter')
        if (peer(self.connection) != 'chakra-edge' or expiry is None
                or ssl.cert_time_to_seconds(expiry) <= time.time()
                or self.headers.get_all('Content-Length', []) not in ([], ['0'])
                or self.headers.get_all('Transfer-Encoding')):
            self.respond(403)
            return
        try:
            binding = self.server.load_binding()
            allowed, event = record_decision(
                binding, self.server.pepper,
                self.headers.get_all('X-Forwarded-Client-Cert', []),
                self.headers.get_all('Authorization', []), self.path,
                self.server.policy, self.server.journal,
            )
        except (BindingDenied, InvalidSignature):
            self.respond(403)
        except (OSError, ValueError, RuntimeError, RouterFailure, sqlite3.Error):
            self.respond(503)
        else:
            self.respond(200 if allowed else 403, event, reuse=allowed)

    def reject_method(self):
        self.respond(403)

    do_HEAD = do_POST = do_PATCH = do_PUT = do_DELETE = do_OPTIONS = reject_method


class Authorizer(http.server.ThreadingHTTPServer):
    def get_request(self):
        connection, address = self.socket.accept()
        connection.settimeout(3)
        try:
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return self.context.wrap_socket(connection, server_side=True), address
        except OSError:
            connection.close()
            raise

    def load_binding(self):
        current = read_binding(json.loads((self.keys / 'binding.json').read_bytes()),
                               self.owner, self.pepper)
        if revision(current) != self.policy.revision:
            raise BindingDenied('owner binding retired or changed')
        return current


def main():
    os.umask(0o077)
    keys = Path('/run/keys')
    witness = Ed25519PrivateKey.from_private_bytes((keys / 'witness.key').read_bytes())
    journal = NativeIngressJournal('/run/journal/decisions.sqlite', witness)
    if sys.argv[1:] == ['--export-signed-decisions']:
        sys.stdout.buffer.write(canonical(journal.entries()) + b'\n')
        return
    if sys.argv[1:]:
        raise ValueError('unknown ingress command')
    with Authorizer(('0.0.0.0', 8443), Handler) as server:
        server.context = tls_context(keys, 'authorizer', server=True)
        server.keys = keys
        server.owner = Ed25519PublicKey.from_public_bytes((keys / 'owner.pub').read_bytes())
        server.pepper = (keys / 'pepper').read_bytes()
        initial = read_binding(json.loads((keys / 'binding.json').read_bytes()),
                               server.owner, server.pepper)
        server.policy = Policy(tls_context(keys, 'authorizer'), revision(initial))
        server.journal = journal
        try:
            with journal.writer():
                server.serve_forever()
        finally:
            server.policy.close()


if __name__ == '__main__':
    main()
