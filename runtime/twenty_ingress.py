"""Private Envoy authorization listener for one enrolled Twenty read route."""

import http.server
import json
import os
from pathlib import Path
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from chakravyuh.adapters.application_ingress import (
    BindingDenied, IngressJournal, read_binding, record_decision, revision,
)
from chakravyuh.authorization import Policy, peer, tls_context
from chakravyuh.router import RouterFailure


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def respond(self, status, event=None):
        self.send_response(status)
        self.send_header('Content-Length', '0')
        self.send_header('Connection', 'close')
        if event:
            self.send_header('X-Chakra-Correlation', event)
        self.end_headers()
        self.close_connection = True

    def do_GET(self):
        if peer(self.connection) != 'chakra-edge':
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
            self.respond(200 if allowed else 403, event)

    def reject_method(self):
        self.respond(403)

    do_HEAD = do_POST = do_PATCH = do_PUT = do_DELETE = do_OPTIONS = reject_method


class Authorizer(http.server.ThreadingHTTPServer):
    def get_request(self):
        connection, address = self.socket.accept()
        connection.settimeout(3)
        try:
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
    with Authorizer(('0.0.0.0', 8443), Handler) as server:
        server.context = tls_context(keys, 'authorizer', server=True)
        server.keys = keys
        server.owner = Ed25519PublicKey.from_public_bytes((keys / 'owner.pub').read_bytes())
        server.pepper = (keys / 'pepper').read_bytes()
        initial = read_binding(json.loads((keys / 'binding.json').read_bytes()),
                               server.owner, server.pepper)
        server.policy = Policy(tls_context(keys, 'authorizer'), revision(initial))
        signing_key = Ed25519PrivateKey.from_private_bytes((keys / 'witness.key').read_bytes())
        server.journal = IngressJournal('/run/journal/decisions.sqlite', signing_key)
        try:
            server.serve_forever()
        finally:
            server.policy.close()


if __name__ == '__main__':
    main()
