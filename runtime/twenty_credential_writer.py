"""Broker-only native key revocation on an enrolled lab Twenty origin."""

from contextlib import closing, contextmanager
import http.client
import http.server
import json
import os
from pathlib import Path
import sqlite3
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from chakravyuh.adapters import application_ingress as ingress
from chakravyuh.adapters import credential_response as response
from chakravyuh.adapters.workload import distinct_keys, sign
from chakravyuh.authorization import peer, tls_context
from chakravyuh.decision_log import _private
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import BrokerDenied
from runtime.docker_adapter_host import decode


LOOKUP = 'query Key($id:UUID!){apiKey(input:{id:$id}){id expiresAt revokedAt}}'
REVOKE = 'mutation Revoke($id:UUID!){revokeApiKey(input:{id:$id}){id expiresAt revokedAt}}'


class TwentyOrigin:
    """The runtime chooses between two fixed metadata operations."""

    def __init__(self, host_header, bearer):
        if not isinstance(host_header, str) or not host_header.startswith('127.0.0.1:'):
            raise ValueError('owned Twenty host header required')
        self.host_header = host_header
        self.bearer = bearer

    def _operation(self, query, name, identity):
        if not response.matches(ingress.UUID, identity):
            raise BrokerDenied('exact credential ID required')
        connection = http.client.HTTPConnection('server', 3000, timeout=2)
        try:
            connection.request('POST', '/metadata', canonical({
                'query': query, 'variables': {'id': identity},
            }), {'Content-Type': 'application/json', 'Host': self.host_header,
                 'Authorization': 'Bearer ' + self.bearer})
            result = connection.getresponse()
            raw = result.read(8193)
            if result.status != 200 or len(raw) > 8192:
                raise BrokerDenied('native credential operation unavailable')
            body = decode(raw)
        finally:
            connection.close()
        record = body.get('data', {}).get(name) if not body.get('errors') else None
        if (not isinstance(record, dict) or set(record) != {'id', 'expiresAt', 'revokedAt'}
                or record['id'] != identity or not isinstance(record['expiresAt'], str)):
            raise BrokerDenied('native credential state unverified')
        return record

    def lookup(self, identity):
        return self._operation(LOOKUP, 'apiKey', identity)

    def revoke(self, identity):
        return self._operation(REVOKE, 'revokeApiKey', identity)


class Writer:
    def __init__(self, *, path, audience, active_grant, keys, receipt_key, origin,
                 now_ns=time.time_ns):
        self.path, self.audience = Path(path), audience
        self.active_grant, self.keys = active_grant, keys
        self.receipt_key, self.origin, self.now_ns = receipt_key, origin, now_ns
        if set(keys) != {'owner', 'witness', 'operator', 'broker', 'verifier'}:
            raise BrokerDenied('fixed writer authority required')
        distinct_keys([*keys.values(), receipt_key.public_key()])
        _private(self.path.parent, directory=True)
        if not self.path.exists():
            descriptor = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(descriptor)
        _private(self.path)
        with self.connection() as db:
            db.executescript('CREATE TABLE IF NOT EXISTS claims ('
                'deployment TEXT NOT NULL, workspace TEXT NOT NULL, credential TEXT NOT NULL, '
                'request TEXT NOT NULL UNIQUE, ticket TEXT NOT NULL, receipt TEXT, '
                'PRIMARY KEY(deployment,workspace,credential));'
                'CREATE TABLE IF NOT EXISTS authority (id INTEGER PRIMARY KEY CHECK(id=1), '
                'binding TEXT NOT NULL);')
            identity = digest({'audience': audience, 'keys': {
                name: public.public_bytes_raw().hex()
                for name, public in (keys | {'receipt': receipt_key.public_key()}).items()
            }})
            db.execute('INSERT OR IGNORE INTO authority VALUES(1,?)', (identity,))
            if db.execute('SELECT binding FROM authority WHERE id=1').fetchone()[0] != identity:
                raise BrokerDenied('stored credential writer authority differs')

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path, timeout=2)) as database:
            database.execute('PRAGMA synchronous=FULL')
            with database:
                yield database

    def dispatch(self, envelope):
        ticket, grant, preflight = response.verify_ticket(
            envelope, self.keys, self.active_grant(), self.audience, self.now_ns())
        target = grant['credential']
        native = self.origin.lookup(target)
        if (native['revokedAt'] is not None or native['expiresAt'] != preflight['expires_at']
                or ingress.expiry_ns(native['expiresAt']) <= self.now_ns()):
            raise BrokerDenied('native key is inactive or changed')
        claim_time = self.now_ns()
        try:
            with self.connection() as db:
                db.execute('INSERT INTO claims VALUES(?,?,?,?,?,NULL)', (
                    grant['deployment'], grant['workspace'], target,
                    ticket['request_id'], digest(envelope),
                ))
        except sqlite3.IntegrityError as error:
            raise BrokerDenied('credential action already claimed') from error
        # Read owner state and expiry again after the durable claim. A refusal
        # here retains the claim for operator reconciliation.
        active_grant = self.active_grant()
        response.verify_ticket(envelope, self.keys, active_grant, self.audience, self.now_ns())
        dispatch_time = self.now_ns()
        if dispatch_time >= ticket['expires_ns']:
            raise BrokerDenied('credential dispatch expired after durable claim')
        native = self.origin.revoke(target)
        completed_time = self.now_ns()
        receipt = sign({
            'schema': 'application-credential-receipt-v1', 'request_id': ticket['request_id'],
            'grant_id': ticket['intent']['grant_id'], 'policy': response.POLICY_ID,
            'credential': target, 'workspace': grant['workspace'], 'claimed_ns': claim_time,
            'dispatch_ns': dispatch_time, 'completed_ns': completed_time,
            'revoked_at': native['revokedAt'], 'expires_at': native['expiresAt'],
        }, self.receipt_key, response.RECEIPT_DOMAIN)
        response.verify_receipt(receipt, self.receipt_key.public_key(), ticket['intent'], grant,
                                ticket['request_id'], preflight['expires_at'])
        with self.connection() as db:
            if db.execute('UPDATE claims SET receipt=? WHERE request=? AND receipt IS NULL',
                          (canonical(receipt).decode(), ticket['request_id'])).rowcount != 1:
                raise BrokerDenied('durable writer receipt conflict')
        return receipt

    def status(self, request_id):
        if not response.matches(ingress.HEX, request_id):
            raise BrokerDenied('bounded writer request ID required')
        with self.connection() as db:
            row = db.execute('SELECT receipt FROM claims WHERE request=?', (request_id,)).fetchone()
        if not row or row[0] is None:
            raise BrokerDenied('writer receipt unknown')
        return json.loads(row[0])


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, value):
        encoded = canonical(value)
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_POST(self):
        if peer(self.connection) != 'credential-broker':
            self.reply(403, {'error': 'writer role denied'})
            return
        try:
            lengths = self.headers.get_all('Content-Length', [])
            if (len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal()
                    or len(lengths[0]) > 5 or not 1 <= int(lengths[0]) <= 16384
                    or self.headers.get_all('Transfer-Encoding')):
                raise BrokerDenied('bounded writer request required')
            body = decode(self.rfile.read(int(lengths[0])))
            if self.path == '/dispatch':
                result = self.server.writer.dispatch(body)
            elif self.path == '/status' and set(body) == {'request_id'}:
                result = self.server.writer.status(body['request_id'])
            else:
                raise BrokerDenied('writer route denied')
        except (BrokerDenied, ValueError, TypeError, KeyError):
            self.reply(403, {'error': 'writer request refused'})
        except (OSError, sqlite3.Error, http.client.HTTPException):
            self.reply(503, {'error': 'writer state unknown'})
        else:
            self.reply(200, result)


class Server(http.server.ThreadingHTTPServer):
    def get_request(self):
        connection, address = self.socket.accept()
        connection.settimeout(5)
        try:
            return self.context.wrap_socket(connection, server_side=True), address
        except OSError:
            connection.close()
            raise


def main():
    os.umask(0o077)
    keys = Path('/run/keys')
    config = decode((keys / 'writer.json').read_bytes())
    roles = ('owner', 'witness', 'operator', 'broker', 'verifier')
    public = {name: Ed25519PublicKey.from_public_bytes((keys / f'{name}.pub').read_bytes())
              for name in roles}
    receipt_key = Ed25519PrivateKey.from_private_bytes((keys / 'receipt.key').read_bytes())
    origin = TwentyOrigin(config['origin_host'], config['session'])

    def active_grant():
        return decode((keys / 'active-grant.json').read_bytes())

    with Server(('0.0.0.0', 8443), Handler) as server:
        server.context = tls_context(keys, 'writer', server=True)
        server.writer = Writer(path='/run/journal/credential.sqlite', audience=config['audience'],
                               active_grant=active_grant, keys=public,
                               receipt_key=receipt_key, origin=origin)
        server.serve_forever()


if __name__ == '__main__':
    main()
