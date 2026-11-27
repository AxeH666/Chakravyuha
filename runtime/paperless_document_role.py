"""Isolated Paperless writer and independent readback roles for the owned demo."""

from hashlib import sha256
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import sqlite3
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh.adapters import paperless_policy as policy
from chakravyuh.adapters.workload import distinct_keys, sign
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import BrokerDenied, identifier
from tools.application_profiles import application_request


ORIGIN = 'http://127.0.0.1:8000'
MESSAGE_LIMIT = 65536


def headers(token):
    return {'Content-Type': 'application/json', 'Accept': 'application/json; version=10',
            'Authorization': 'Token ' + token}


def request(token, method, path):
    return application_request(ORIGIN, method, path, headers=headers(token), timeout=2)


def patch_acl(token, target, permissions, authorize):
    connection = HTTPConnection('127.0.0.1', 8000, timeout=2)
    try:
        body = canonical({'set_permissions': {'view': {'users': permissions}}})
        connection.connect()
        dispatched_ns = authorize()
        connection.request('PATCH', path_for(target), body, headers(token))
        response = connection.getresponse()
        if len(response.read(1024 * 1024 + 1)) > 1024 * 1024:
            raise BrokerDenied('Paperless patch response exceeded bound')
        return response.status, dispatched_ns
    finally:
        connection.close()


def path_for(document):
    number = document['document_id']
    if not policy.native_id(number):
        raise BrokerDenied('Paperless document identity differs')
    return f'/api/documents/{number}/'


def native_acl(token, binding):
    target = binding['target']
    status, body, _, _ = request(token, 'GET', path_for(target) + '?full_perms=true')
    if (status != 200 or not isinstance(body, dict) or body.get('id') != target['document_id']
            or body.get('owner') != binding['writer'] or body.get('title') != target['document_title']):
        raise BrokerDenied('exact Paperless document and owner did not match')
    return policy.acl(body.get('permissions'))


def denied_body(status, value, raw, target):
    # A status code and a body containing protected bytes cannot verify denial.
    known_json = (isinstance(value, dict) and set(value) == {'detail'}
                  and value['detail'] in ('Not found.', 'No Document matches the given query.',
                                          'You do not have permission to perform this action.')
                  and raw == canonical(value))
    known_download = status == 403 and value is None and raw == b'Insufficient permissions'
    return (status in policy.DENIALS and (known_json or known_download)
            and target['document_title'].encode() not in raw)


def read_sample(token, document):
    path = path_for(document)
    meta, body, meta_raw, _ = request(token, 'GET', path)
    download, download_body, raw, _ = request(token, 'GET', path + 'download/?original=true')
    matched = (meta == 200 and isinstance(body, dict) and body.get('id') == document['document_id']
               and body.get('title') == document['document_title'])
    clean_denial = denied_body(meta, body, meta_raw, document) and denied_body(download, download_body, raw, document)
    return {'metadata_status': meta, 'original_status': download, 'metadata_exact': matched,
            'file_sha256': None if clean_denial else sha256(raw).hexdigest(),
            'target_bytes': 0 if clean_denial else len(raw)}


class Role:
    def __init__(self, name, key, config):
        self.name, self.key = name, key
        self.binding = config['binding']
        self.tokens = config['tokens']
        required_tokens = {'writer'} if name == 'writer' else {'subject', 'control'}
        if set(self.tokens) != required_tokens or any(not re.fullmatch('[a-zA-Z0-9]{32,128}', token)
                                                       for token in self.tokens.values()):
            raise BrokerDenied('finite Paperless role inputs required')
        self.keys = {role: Ed25519PublicKey.from_public_bytes(bytes.fromhex(value))
                     for role, value in config['keys'].items()}
        if (set(self.keys) != {'owner', 'operator', 'broker', 'writer', 'verifier'}
                or self.keys[name].public_bytes_raw() != key.public_key().public_bytes_raw()):
            raise BrokerDenied('Paperless role authority differs')
        distinct_keys(list(self.keys.values()))
        self.check_namespace()
        self.clock = self.db = None
        if name == 'writer':
            self.clock = DeadlineEpoch()
            self.db = sqlite3.connect('/journal/claims.sqlite', isolation_level=None)
            self.db.execute('PRAGMA journal_mode=WAL')
            self.db.execute('PRAGMA synchronous=FULL')
            self.db.execute('CREATE TABLE IF NOT EXISTS scope (id INTEGER PRIMARY KEY, identity TEXT)')
            identity = digest(self.binding)
            self.db.execute('INSERT OR IGNORE INTO scope VALUES (1,?)', (identity,))
            if self.db.execute('SELECT identity FROM scope WHERE id=1').fetchone()[0] != identity:
                raise BrokerDenied('Paperless writer journal scope differs')
            self.db.execute('CREATE TABLE IF NOT EXISTS claims (action TEXT PRIMARY KEY, request TEXT UNIQUE, receipt TEXT)')

    def check_namespace(self):
        if str(Path('/proc/self/ns/net').readlink()) != self.binding['network_namespace']:
            raise BrokerDenied('owned Paperless network namespace changed')

    def reads(self):
        self.check_namespace()
        results = {label: read_sample(self.tokens[label.split('_')[0]], self.binding[label.split('_')[1]])
                   for label in sorted(policy.READ_KEYS)}
        self.check_namespace()
        return results

    def preflight(self, envelope):
        grant = policy.read_grant(envelope, self.keys, time.time_ns())
        if grant['binding_sha256'] != digest(self.binding):
            raise BrokerDenied('Paperless verifier grant differs')
        reads = self.reads()
        if not policy.reads_match(reads, self.binding, restricted=grant['action'] == policy.RESTORE):
            raise BrokerDenied('Paperless positive or restricted control failed at preflight')
        return sign({'grant_id': digest(envelope), 'observed_ns': time.time_ns(), 'reads': reads}, self.key, policy.PREFLIGHT)

    def proof(self, packet):
        receipt = policy.verify_receipt(packet['receipt'], packet['ticket'], self.keys, self.binding)
        reads = self.reads()
        return sign({'receipt_id': digest(packet['receipt']), 'request_id': receipt['request_id'],
                     'observed_ns': time.time_ns(), 'reads': reads}, self.key, policy.PROOF)

    def patch(self, envelope):
        ticket, grant = policy.verify_ticket(envelope, self.keys, self.binding, time.time_ns())
        action, request_id = grant['action'], ticket['request_id']
        self.clock.check(grant['writer_epoch'], ticket['expires_ns'])
        self.check_namespace()
        before, after = policy.acl_transition(self.binding['original_acl'], self.binding['subject'], action)
        token = self.tokens['writer']
        if native_acl(token, self.binding) != before:
            raise BrokerDenied('Paperless ACL drift refused before claim')
        if action == policy.RESTORE:
            prior = self.db.execute('SELECT receipt FROM claims WHERE action=? AND request=?',
                                    (policy.RESTRICT, grant['restriction'])).fetchone()
            if not prior or not prior[0]:
                raise BrokerDenied('Paperless writer has no completed matching restriction')
        self.db.execute('INSERT INTO claims VALUES (?,?,NULL)', (action, request_id))

        def authorize_send():
            self.check_namespace()
            dispatch = time.time_ns()
            policy.verify_ticket(envelope, self.keys, self.binding, dispatch)
            self.clock.check(grant['writer_epoch'], ticket['expires_ns'])
            return dispatch

        # Paperless updates the supplied view-users field. The complete ACL is
        # checked on both sides of the write, including other permission kinds.
        status, dispatch = patch_acl(token, self.binding['target'], after['view']['users'], authorize_send)
        self.check_namespace()
        if status != 200 or native_acl(token, self.binding) != after:
            raise BrokerDenied('Paperless writer could not confirm the exact permission mutation')
        signed = sign({'ticket_id': digest(envelope), 'request_id': request_id, 'binding_sha256': digest(self.binding),
                       'action': action, 'before_acl': digest(before), 'after_acl': digest(after), 'patch_status': status,
                       'dispatch_ns': dispatch, 'completed_ns': time.time_ns()}, self.key, policy.RECEIPT)
        self.db.execute('UPDATE claims SET receipt=? WHERE request=?', (canonical(signed).decode(), request_id))
        return signed

    def status(self, identity):
        if not identifier(identity, 64):
            raise BrokerDenied('Paperless receipt request identity differs')
        row = self.db.execute('SELECT receipt FROM claims WHERE request=?', (identity,)).fetchone()
        return json.loads(row[0]) if row and row[0] is not None else None

    def close(self):
        if self.clock is not None:
            self.clock.close()
            self.db.close()


def receive():
    raw = sys.stdin.buffer.readline(MESSAGE_LIMIT + 1)
    if not raw:
        return None
    if len(raw) > MESSAGE_LIMIT or not raw.endswith(b'\n'):
        raise BrokerDenied('bounded Paperless transport required')
    return json.loads(raw)


def emit(value):
    sys.stdout.buffer.write(canonical(value) + b'\n')
    sys.stdout.buffer.flush()


def main():
    name, = sys.argv[1:]
    if name not in {'writer', 'verifier'}:
        raise BrokerDenied('unknown Paperless role')
    key = Ed25519PrivateKey.generate()
    emit({'public': key.public_key().public_bytes_raw().hex()})
    role = Role(name, key, receive())
    try:
        emit({'ready': True})
        handlers = ({'challenge': lambda _: role.clock.challenge(), 'dispatch': role.patch, 'status': role.status}
                    if name == 'writer' else {'preflight': role.preflight, 'verify': role.proof})
        while (message := receive()) is not None:
            try:
                emit({'result': handlers[message['operation']](message['value'])})
            except BrokerDenied as error:
                emit({'refused': str(error)})
            except (KeyError, OSError, TypeError, ValueError, sqlite3.Error) as error:
                emit({'refused': type(error).__name__})
    finally:
        role.close()


if __name__ == '__main__':
    main()
