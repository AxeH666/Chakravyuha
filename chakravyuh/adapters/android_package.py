"""Broker policy for one approved Android work-profile package."""

import json
import time

from cryptography.exceptions import InvalidSignature

from chakravyuh.adapters.android_admission import check_binding, key_bytes, require_signature, SECONDS
from chakravyuh.adapters.workload import check, distinct_keys, sign
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import Broker, BrokerDenied, identifier


SUSPEND, RESTORE = 'suspend_test_package', 'restore_test_package'
POLICY = {'version': 1, 'technology': 'android', 'actions': [SUSPEND, RESTORE], 'automatic': []}
POLICY_ID = digest(POLICY)
DOMAIN = b'CHAKRAVYUH-ANDROID-PACKAGE-JOURNAL-v1\0'
CHECKPOINT = b'CHAKRAVYUH-ANDROID-PACKAGE-CHECKPOINT-v1\0'
GRANT = b'CHAKRAVYUH-ANDROID-PACKAGE-GRANT-v1\0'
PREFLIGHT = b'CHAKRAVYUH-ANDROID-PACKAGE-PREFLIGHT-v1\0'
APPROVAL = b'CHAKRAVYUH-ANDROID-PACKAGE-APPROVAL-v1\0'
DISPATCH = b'CHAKRAVYUH-ANDROID-PACKAGE-DISPATCH-v1\0'
WRITER = b'CHAKRAVYUH-ANDROID-PACKAGE-WRITER-v1\0'
READBACK = b'CHAKRAVYUH-ANDROID-PACKAGE-READBACK-v1\0'
INTENT_FIELDS = {'action', 'binding_sha256', 'grant_id', 'preflight_id'}
GRANT_FIELDS = {'action', 'binding_sha256', 'broker_epoch', 'writer_nonce', 'restriction', 'starts_ns', 'expires_ns'}
PRE_FIELDS = {'binding_sha256', 'writer_nonce', 'suspended', 'sibling_ok', 'observed_ns'}
RECEIPT_FIELDS = {'request_id', 'writer_nonce', 'suspended', 'failed_packages', 'completed_ns'}
PROOF_FIELDS = {'request_id', 'binding_sha256', 'suspended', 'target_resumed', 'sibling_ok', 'observed_ns'}


def recent(value, now, seconds):
    return type(value) is int and 0 <= now - value <= seconds * SECONDS


def finite(intent):
    return (isinstance(intent, dict) and set(intent) == INTENT_FIELDS and intent['action'] in POLICY['actions']
            and all(identifier(intent[key], 64) for key in INTENT_FIELDS - {'action'}))


class PackageBroker(Broker):
    policy, policy_id = POLICY, POLICY_ID
    journal_domain, checkpoint_domain, approval_domain = DOMAIN, CHECKPOINT, APPROVAL

    def __init__(self, path, *, binding, key, keys, clock, admitted, now_ns=time.time_ns):
        check_binding(binding)
        if not binding['package'] == 'org.chakravyuh.camera':
            raise BrokerDenied('exact enrolled test camera package required')
        if set(keys) != {'owner', 'operator', 'broker', 'writer', 'verifier'}:
            raise BrokerDenied('finite Android management authority required')
        if keys['broker'].public_bytes_raw() != key.public_key().public_bytes_raw():
            raise BrokerDenied('Android broker key differs')
        distinct_keys([keys[key] for key in ('owner', 'operator', 'broker', 'verifier')])
        writer_key = key_bytes(keys['writer'])
        self.binding = json.loads(canonical(binding))
        self.binding_id = digest(binding)
        self.keys, self.clock = dict(keys), clock
        self.admitted = admitted
        super().__init__(path, key=key, evidence_key=keys['verifier'], operator_key=keys['operator'],
                         registry=None, targets={}, verify_revocation=None, now_ns=now_ns)
        authority = digest({'binding': self.binding_id, 'keys': {
            role: (writer_key if role == 'writer' else public.public_bytes_raw()).hex()
            for role, public in keys.items()
        }})
        self.db.execute('CREATE TABLE IF NOT EXISTS package_authority (slot INTEGER PRIMARY KEY CHECK(slot=1), id TEXT)')
        self.db.execute('INSERT OR IGNORE INTO package_authority VALUES (1,?)', (authority,))
        if self.db.execute('SELECT id FROM package_authority WHERE slot=1').fetchone()[0] != authority:
            self.db.close()
            raise BrokerDenied('stored Android authority differs')
        self.db.execute('CREATE TABLE IF NOT EXISTS package_claims (action TEXT PRIMARY KEY, '
                        'request TEXT UNIQUE, nonce TEXT UNIQUE, ticket TEXT)')

    def register_target(self, *_args, **_kwargs):
        raise BrokerDenied('session targets unavailable in Android policy')

    advance_target = register_target

    def _safe_payload(self, payload):
        return payload if finite(payload) else {}

    def _automatic(self, *_args):
        return False

    def ingest(self, envelope):
        value = envelope.get('value', {}) if isinstance(envelope, dict) else {}
        if isinstance(value, dict) and 'action' in value:
            check(envelope, self.keys['owner'], GRANT, GRANT_FIELDS)
        else:
            check(envelope, self.keys['verifier'], PREFLIGHT, PRE_FIELDS)
        identity = digest(envelope)
        with self.lock:
            self.db.execute('INSERT OR IGNORE INTO evidence VALUES (?,?)', (identity, canonical(envelope).decode()))
        return identity

    def _source(self, identity):
        row = self.db.execute('SELECT value FROM evidence WHERE id=?', (identity,)).fetchone()
        if row:
            value = json.loads(row[0])
            if digest(value) == identity:
                return value
        raise BrokerDenied('Android evidence missing or changed')

    def _context(self, intent):
        if not finite(intent) or intent['binding_sha256'] != self.binding_id:
            raise BrokerDenied('Android request outside enrolled package')
        owner, source = self._source(intent['grant_id']), self._source(intent['preflight_id'])
        grant = check(owner, self.keys['owner'], GRANT, GRANT_FIELDS)
        before = check(source, self.keys['verifier'], PREFLIGHT, PRE_FIELDS)
        now = self.now_ns()
        if not self.admitted(self.binding_id, now, intent['action']):
            raise BrokerDenied('active Android enrollment is required')
        before_suspended = intent['action'] == RESTORE
        if (grant['action'] != intent['action'] or grant['binding_sha256'] != self.binding_id
                or before['binding_sha256'] != self.binding_id or before['suspended'] is not before_suspended
                or grant['writer_nonce'] != before['writer_nonce'] or not identifier(grant['writer_nonce'], 64)
                or not identifier(grant['broker_epoch']) or before['sibling_ok'] is not True
                or not recent(before['observed_ns'], now, 30) or not recent(grant['starts_ns'], now, 60)
                or type(grant['expires_ns']) is not int
                or not now < grant['expires_ns'] <= grant['starts_ns'] + 60 * SECONDS):
            raise BrokerDenied('Android grant or current preflight differs')
        if before_suspended:
            if not identifier(grant['restriction'], 64):
                raise BrokerDenied('verified Android restriction needed for restore')
            prior = self.db.execute('SELECT requests.state FROM requests JOIN package_claims '
                                    'ON requests.id=package_claims.request WHERE package_claims.action=? '
                                    'AND package_claims.request=?', (SUSPEND, grant['restriction'])).fetchone()
            if not prior or prior[0] != 'verified':
                raise BrokerDenied('verified Android restriction needed for restore')
        elif grant['restriction'] is not None:
            raise BrokerDenied('Android suspend cannot reuse recovery scope')
        self.clock.check(grant['broker_epoch'], grant['expires_ns'])
        return grant

    def execute(self, request_id):
        with self.lock:
            row = self.db.execute('SELECT * FROM requests WHERE id=?', (request_id,)).fetchone()
            if not row or row['state'] != 'approved':
                return self.get(request_id)
            try:
                intent = self._bound_payload(row, request_id)
                grant = self._context(intent)
                self._verify_stored_approval(request_id, row['approval'])
                now = self.now_ns()
                expiry = min(grant['expires_ns'], json.loads(row['approval'])['value']['expires_ns'],
                             now + 20 * SECONDS)
                self.clock.check(grant['broker_epoch'], expiry)
            except (BrokerDenied, InvalidSignature, KeyError, TypeError, ValueError, OSError):
                self._transition(request_id, 'stale', {'dispatched': False})
                return self.get(request_id)
            value = {'request_id': request_id, 'action': intent['action'], 'binding_sha256': self.binding_id,
                     'writer_nonce': grant['writer_nonce'], 'issued_ns': now, 'expires_ns': expiry,
                     'package': self.binding['package'], 'signer_sha256': self.binding['signer_sha256'],
                     'profile_id': self.binding['profile_id'], 'revision': self.binding['revision']}
            ticket = sign(value, self.key, DISPATCH)
            self.db.execute('BEGIN IMMEDIATE')
            try:
                current = self.db.execute('SELECT state FROM requests WHERE id=?', (request_id,)).fetchone()
                if current[0] != 'approved':
                    self.db.execute('ROLLBACK')
                    return self.get(request_id)
                self.clock.check(grant['broker_epoch'], expiry)
                claimed = self.db.execute('INSERT OR IGNORE INTO package_claims VALUES (?,?,?,?)',
                                          (intent['action'], request_id, grant['writer_nonce'],
                                           canonical(ticket).decode())).rowcount
                state = 'executing' if claimed else 'stale'
                result = {'ticket_sha256': digest(ticket)} if claimed else {'dispatched': False}
                self.db.execute('UPDATE requests SET state=?,result=? WHERE id=?',
                                (state, canonical(result).decode(), request_id))
                self._event(request_id, state, result)
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
            return self.get(request_id)

    def ticket(self, request_id):
        with self.lock:
            row = self.db.execute('SELECT * FROM requests WHERE id=?', (request_id,)).fetchone()
            if not row or row['state'] != 'executing':
                raise BrokerDenied('Android dispatch unavailable')
            intent = self._bound_payload(row, request_id)
            grant = self._context(intent)
            stored = self.db.execute('SELECT ticket FROM package_claims WHERE request=?', (request_id,)).fetchone()
            ticket = json.loads(stored[0])
            if json.loads(row['result']) != {'ticket_sha256': digest(ticket)}:
                raise BrokerDenied('stored Android dispatch differs')
            self.clock.check(grant['broker_epoch'], ticket['value']['expires_ns'])
            return ticket

    def reconcile(self, request_id, receipt, observation):
        with self.lock:
            current = self.get(request_id)
            if current['state'] != 'executing':
                return current
            row = self.db.execute('SELECT ticket FROM package_claims WHERE request=?', (request_id,)).fetchone()
            ticket = json.loads(row[0])
            if current['result'] != {'ticket_sha256': digest(ticket)}:
                raise BrokerDenied('stored Android dispatch differs')
            target = ticket['value']
            if (not isinstance(receipt, dict) or set(receipt) != {'value', 'signature'}
                    or len(canonical(receipt)) > 2048 or not isinstance(receipt['value'], dict)
                    or set(receipt['value']) != RECEIPT_FIELDS or not isinstance(receipt['signature'], str)):
                raise BrokerDenied('invalid Android writer receipt')
            writer = receipt['value']
            try:
                require_signature(self.keys['writer'], WRITER, writer, bytes.fromhex(receipt['signature']))
            except ValueError as error:
                raise BrokerDenied('invalid Android writer signature') from error
            proof = check(observation, self.keys['verifier'], READBACK, PROOF_FIELDS)
            expected = target['action'] == SUSPEND
            now = self.now_ns()
            if (writer['request_id'] != request_id or proof['request_id'] != request_id
                    or writer['writer_nonce'] != target['writer_nonce'] or writer['suspended'] is not expected
                    or writer['failed_packages'] != [] or proof['binding_sha256'] != self.binding_id
                    or proof['suspended'] is not expected or proof['target_resumed'] is not (not expected)
                    or proof['sibling_ok'] is not True or type(writer['completed_ns']) is not int
                    or not target['issued_ns'] <= writer['completed_ns'] < target['expires_ns']
                    or not recent(proof['observed_ns'], now, 30) or proof['observed_ns'] < writer['completed_ns']):
                raise BrokerDenied('independent Android package effect unverified')
            for envelope in (receipt, observation):
                self.db.execute('INSERT OR IGNORE INTO evidence VALUES (?,?)',
                                (digest(envelope), canonical(envelope).decode()))
            self._transition(request_id, 'verified', {'action': target['action'], 'receipt_sha256': digest(receipt),
                                                      'proof_sha256': digest(observation)})
            return self.get(request_id)
