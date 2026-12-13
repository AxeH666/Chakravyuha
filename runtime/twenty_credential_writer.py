"""Broker-only native key revocation on an enrolled lab Twenty origin."""

from contextlib import closing, contextmanager, nullcontext
from hashlib import sha256
import http.client
import http.server
from ipaddress import IPv4Address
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
from chakravyuh.adapters.workload import _ProbeConnection, distinct_keys, sign
from chakravyuh.authorization import peer, tls_context
from chakravyuh.decision_log import _private
from chakravyuh.evidence import authentic, canonical, digest
from chakravyuh.customer_site_package import read_regular
from chakravyuh.response_broker import BrokerDenied
from chakravyuh.router import RouterFailure
from chakravyuh.transport_budget import Deadline
from runtime.docker_adapter_host import decode


LOOKUP = 'query Key($id:UUID!){apiKey(input:{id:$id}){id expiresAt revokedAt}}'
REVOKE = 'mutation Revoke($id:UUID!){revokeApiKey(input:{id:$id}){id expiresAt revokedAt}}'


class TwentyOrigin:
    """The writer uses fixed workspace, lookup, and revocation operations."""

    def __init__(self, host_header, bearer, address):
        if not isinstance(host_header, str) or not host_header.startswith('127.0.0.1:'):
            raise ValueError('owned Twenty host header required')
        self.host_header = host_header
        self.bearer = bearer
        self.address = IPv4Address(address)
        if not self.address.is_private or self.address.is_link_local or self.address.is_loopback:
            raise ValueError('owned private Twenty address required')

    def _metadata(self, query, variables, before_send=None):
        deadline = Deadline(2)
        connection = _ProbeConnection(str(self.address), 3000, timeout=2, deadline=deadline)
        try:
            if before_send is not None:
                connection.auto_open = False
                connection.connect()
                before_send()
            connection.request('POST', '/metadata', canonical({
                'query': query, 'variables': variables,
            }), {'Content-Type': 'application/json', 'Host': self.host_header,
                 'Authorization': 'Bearer ' + self.bearer})
            result = connection.getresponse()
            raw = result.read(8193)
            if result.status != 200 or len(raw) > 8192 or result.length not in (None, 0):
                raise BrokerDenied('native credential operation unavailable')
            body = decode(raw)
        finally:
            deadline.close()
            connection.close()
        data = body.get('data') if not body.get('errors') else None
        if not isinstance(data, dict):
            raise BrokerDenied('native metadata operation unverified')
        return data

    def workspace(self):
        row = self._metadata('query {currentWorkspace{id}}', {}).get('currentWorkspace')
        if not isinstance(row, dict) or set(row) != {'id'} or not response.matches(ingress.UUID, row['id']):
            raise BrokerDenied('native workspace identity unavailable')
        return row['id']

    def _operation(self, query, name, identity, before_send=None):
        if not response.matches(ingress.UUID, identity):
            raise BrokerDenied('exact credential ID required')
        record = self._metadata(query, {'id': identity}, before_send).get(name)
        if (not isinstance(record, dict) or set(record) != {'id', 'expiresAt', 'revokedAt'}
                or record['id'] != identity or not isinstance(record['expiresAt'], str)):
            raise BrokerDenied('native credential state unverified')
        return record

    def lookup(self, identity):
        return self._operation(LOOKUP, 'apiKey', identity)

    def revoke(self, identity, *, before_send=None):
        return self._operation(REVOKE, 'revokeApiKey', identity, before_send)


class InstalledSite:
    """Independently bind each native submission to the current signed owner handoff."""

    def __init__(self, keys_dir, release, origin, public):
        site = decode(read_regular(keys_dir/'site-trust.json', 2048, private=True))
        fields = {'site_id', 'site_package_sha256', 'system_id', 'owner_sha256', 'verifier_sha256'}
        if (origin.get('roles', {}).get('writer', {}).get('release_sha256') != release
                or not isinstance(site, dict) or set(site) not in (fields, fields | {'custodian_sha256'})
                or ('custodian_sha256' in site and not response.matches(ingress.HEX, site['custodian_sha256']))
                or site['owner_sha256'] != sha256(public['owner'].public_bytes_raw()).hexdigest()
                or site['verifier_sha256'] != sha256(public['verifier'].public_bytes_raw()).hexdigest()
                or not response.matches(ingress.HEX, site['site_package_sha256'])
                or not all(response.matches(ingress.REF, site[key]) for key in ('site_id', 'system_id'))):
            raise ValueError('exact installed site and registry scope required')

        self.keys_dir, self.origin, self.public = keys_dir, origin, public
        self.binding = site | {'release_sha256': release}

    def verify(self, ticket, grant):
        def load(name):
            return decode(read_regular(self.keys_dir/name, 8192, private=True))

        selection = load('selection.json')
        activation = load('activation.json')
        selected = authentic(selection, self.public['owner'], domain=response.SITE_SELECTION_DOMAIN)
        authorized = authentic(activation, self.public['owner'], domain=response.SITE_ACTIVATION_DOMAIN)
        if (selected.get('schema') != 'twenty-site-enrollment-v1' or selected.get('mode') != 'OBSERVE_ONLY'
                or selected.get('distribution_sha256') != self.binding['release_sha256'] or selected.get('site_id') != self.binding['site_id']
                or selected.get('site_package_sha256') != self.binding['site_package_sha256']
                or selected.get('system_id') != self.binding['system_id'] or grant['deployment'] != self.binding['system_id']
                or selected.get('registration_sha256') != self.origin['registration_sha256']
                or selected.get('owner_sha256') != sha256(self.public['owner'].public_bytes_raw()).hexdigest()
                or ticket['intent'].get('activation_sha256') != digest(activation)
                or authorized != {'schema': 'twenty-site-activation-v1', 'selection_sha256': digest(selection),
                                  'grant_sha256': digest(ticket['grant']), 'workspace': grant['workspace'],
                                  'approver_sha256': sha256(self.public['operator'].public_bytes_raw()).hexdigest(),
                                  'native_verifier_sha256': sha256(self.public['verifier'].public_bytes_raw()).hexdigest()}):
            raise BrokerDenied('installed writer site authority differs')


class Writer:
    def __init__(self, *, path, audience, active_grant, keys, receipt_key, origin,
                 origin_sha256, now_ns=time.time_ns, deadline_clock=None, site=None, lifecycle_keys=None):
        self.path, self.audience = Path(path), audience
        self.active_grant, self.keys = active_grant, keys
        self.receipt_key, self.origin, self.now_ns = receipt_key, origin, now_ns
        self.origin_sha256 = origin_sha256
        self.deadline_clock = deadline_clock
        self.site = site
        if not response.matches(ingress.HEX, origin_sha256):
            raise BrokerDenied('pinned private origin required')
        if set(keys) != {'owner', 'witness', 'operator', 'broker', 'verifier'}:
            raise BrokerDenied('fixed writer authority required')
        distinct_keys([*keys.values(), receipt_key.public_key()])
        self.lifecycle = None
        if lifecycle_keys is not None:
            if site is None or deadline_clock is None or set(lifecycle_keys) != {'requester', 'custodian'}:
                raise BrokerDenied('managed lifecycle requires an installed writer and separate roles')
            distinct_keys([*keys.values(), receipt_key.public_key(), *lifecycle_keys.values()])
            from chakravyuh.adapters.site_activation import ActivationLedger, key_pin
            if site.binding.get('custodian_sha256') != key_pin(lifecycle_keys['custodian']):
                raise BrokerDenied('managed custodian differs from the installed site')
            self.lifecycle = ActivationLedger(self, **lifecycle_keys)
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
            authority = {'audience': audience, 'origin_sha256': origin_sha256, 'keys': {
                name: public.public_bytes_raw().hex()
                for name, public in (keys | {'receipt': receipt_key.public_key()}).items()
            }}
            if site is not None:
                authority['site'] = site.binding
            if self.lifecycle is not None:
                authority['activation_scope'] = self.lifecycle.scope
            identity = digest(authority)
            db.execute('INSERT OR IGNORE INTO authority VALUES(1,?)', (identity,))
            if db.execute('SELECT binding FROM authority WHERE id=1').fetchone()[0] != identity:
                raise BrokerDenied('stored credential writer authority differs')
            if self.lifecycle is not None:
                self.lifecycle.initialize(db)

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path, timeout=2)) as database:
            database.execute('PRAGMA synchronous=FULL')
            with database:
                yield database

    def verify_origin(self, grant):
        if grant['origin_sha256'] != self.origin_sha256 or self.origin.workspace() != grant['workspace']:
            raise BrokerDenied('native origin binding disagrees')

    def verify_request(self, envelope):
        ticket, grant, preflight = response.verify_ticket(
            envelope, self.keys, self.active_grant(), self.audience, self.now_ns())
        if self.site is not None:
            self.site.verify(ticket, grant)
        if self.lifecycle is not None:
            self.lifecycle.require_dispatch(ticket)
        return ticket, grant, preflight

    def dispatch(self, envelope):
        guard = self.lifecycle.serialized() if self.lifecycle is not None else nullcontext()
        with guard:
            return self._dispatch(envelope)

    def _dispatch(self, envelope):
        ticket, grant, preflight = self.verify_request(envelope)
        response.live_deadline(grant, self.deadline_clock, 'writer', ticket['expires_ns'])
        self.verify_origin(grant)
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
        self.verify_origin(grant)
        dispatch_time = None

        def authorize_send():
            nonlocal dispatch_time
            self.verify_request(envelope)
            dispatch_time = self.now_ns()
            expires = min(ticket['expires_ns'], ingress.expiry_ns(preflight['expires_at']))
            if dispatch_time >= expires:
                raise BrokerDenied('credential dispatch expired after durable claim')
            response.live_deadline(grant, self.deadline_clock, 'writer', expires)

        if self.deadline_clock is None:
            authorize_send()
            native = self.origin.revoke(target)
        else:
            native = self.origin.revoke(target, before_send=authorize_send)
            if dispatch_time is None:
                raise BrokerDenied('native submission time unavailable')
        completed_time = self.now_ns()
        receipt = sign({
            'schema': 'application-credential-receipt-v1', 'request_id': ticket['request_id'],
            'grant_id': ticket['intent']['grant_id'], 'policy': response.POLICY_ID,
            'credential': target, 'workspace': grant['workspace'], 'claimed_ns': claim_time,
            'origin_sha256': self.origin_sha256,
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
            if self.path == '/epoch' and body == {} and self.server.writer.deadline_clock is not None:
                result = {'writer_epoch': self.server.writer.deadline_clock.challenge()}
            elif self.path == '/dispatch':
                result = self.server.writer.dispatch(body)
            elif self.path == '/status' and set(body) == {'request_id'}:
                result = self.server.writer.status(body['request_id'])
            elif self.server.writer.lifecycle is not None and self.path == '/authority' and set(body) == {'activation_sha256'}:
                result = self.server.writer.lifecycle.status(body['activation_sha256'])
            elif self.server.writer.lifecycle is not None and self.path == '/handoff':
                result = self.server.writer.lifecycle.apply(body)
            elif self.server.writer.lifecycle is not None and self.path == '/authorize-request':
                result = self.server.writer.lifecycle.authorize_request(body)
            else:
                raise BrokerDenied('writer route denied')
        except (BrokerDenied, ValueError, TypeError, KeyError):
            self.reply(403, {'error': 'writer request refused'})
        except (OSError, sqlite3.Error, http.client.HTTPException, RouterFailure):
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


def main(*, installed_release=None):
    os.umask(0o077)
    keys = Path('/run/keys')
    config = decode((keys / 'writer.json').read_bytes())
    roles = ('owner', 'witness', 'operator', 'broker', 'verifier')
    public = {name: Ed25519PublicKey.from_public_bytes((keys / f'{name}.pub').read_bytes())
              for name in roles}
    receipt_key = Ed25519PrivateKey.from_private_bytes((keys / 'receipt.key').read_bytes())
    origin = TwentyOrigin(config['origin_host'], config['session'], config['origin']['server_ip'])

    def active_grant():
        return decode((keys / 'active-grant.json').read_bytes())

    from chakravyuh.authority_clock import DeadlineEpoch
    mode = config.get('deadline_profile', 'wall-v1')
    if mode not in ('wall-v1', response.ELAPSED_SCHEMA):
        raise ValueError('unsupported writer deadline profile')
    site = None
    if installed_release is not None:
        if mode != response.ELAPSED_SCHEMA:
            raise ValueError('installed writer requires the elapsed deadline profile')
        site = InstalledSite(keys, installed_release, config['origin'], public)
    lifecycle = config.get('activation_profile')
    lifecycle_keys = None
    if lifecycle is not None:
        if lifecycle != 'customer-handoff-v1' or site is None:
            raise ValueError('unsupported installed activation profile')
        lifecycle_keys = {role: Ed25519PublicKey.from_public_bytes(read_regular(keys/f'{role}.pub', 32, private=True))
                          for role in ('requester', 'custodian')}
    clock = DeadlineEpoch() if mode == response.ELAPSED_SCHEMA else None
    with Server(('0.0.0.0', 8443), Handler) as server:
        server.context = tls_context(keys, 'writer', server=True)
        server.writer = Writer(path='/run/journal/credential.sqlite', audience=config['audience'],
                               active_grant=active_grant, keys=public,
                               receipt_key=receipt_key, origin=origin, origin_sha256=digest(config['origin']),
                               deadline_clock=clock, site=site, lifecycle_keys=lifecycle_keys)
        server.serve_forever()


if __name__ == '__main__':
    main()
