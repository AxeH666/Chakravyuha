"""Finite manual file-grant authority for an already enrolled Android installation."""

from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import time
import threading

from chakravyuh.adapters.android_file_registration import verify_registration
from chakravyuh.adapters.workload import check, distinct_keys, sign
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.decision_log import _private
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import Broker, BrokerDenied, identifier

GRANT, REVOKE, RECOVER = 'grant_file_read', 'revoke_file_read', 'recover_file_read'
POLICY = {'version': 1, 'technology': 'android-file', 'actions': [GRANT, REVOKE, RECOVER], 'automatic': []}
POLICY_ID = digest(POLICY)
DOMAIN = b'CHAKRAVYUH-ANDROID-FILE-POLICY-JOURNAL-v1\0'
CHECKPOINT = b'CHAKRAVYUH-ANDROID-FILE-POLICY-CHECKPOINT-v1\0'
OWNER = b'CHAKRAVYUH-ANDROID-FILE-POLICY-OWNER-v1\0'
PREFLIGHT = b'CHAKRAVYUH-ANDROID-FILE-POLICY-PREFLIGHT-v1\0'
APPROVAL = b'CHAKRAVYUH-ANDROID-FILE-POLICY-APPROVAL-v1\0'
DISPATCH = b'CHAKRAVYUH-ANDROID-FILE-POLICY-DISPATCH-v1\0'
RECEIPT = b'CHAKRAVYUH-ANDROID-FILE-POLICY-RECEIPT-v1\0'
PROOF = b'CHAKRAVYUH-ANDROID-FILE-POLICY-PROOF-v1\0'
ABSENCE = b'CHAKRAVYUH-ANDROID-FILE-POLICY-ABSENCE-v1\0'
INTENT_FIELDS = {'action', 'scope_id', 'grant_id', 'preflight_id'}
OWNER_FIELDS = {'scope_id', 'action', 'expected_revision', 'broker_epoch', 'writer_epoch', 'issuer_epoch',
                'starts_ns', 'expires_ns', 'access_until_ns', 'recovery_of'}
STATE_FIELDS = {'scope_id', 'revision', 'allowed', 'phase', 'last_request', 'issuer_epoch', 'access_until_ns'}
PRE_FIELDS = STATE_FIELDS | {'writer_epoch', 'live_issuer_epoch', 'observed_ns', 'sibling_ok'}
TICKET_FIELDS = {'policy', 'request_id', 'intent', 'grant', 'preflight', 'approval', 'expires_ns'}
RECEIPT_FIELDS = {'request_id', 'ticket_id', 'scope_id', 'before_revision', 'state', 'completed_ns'}
ABSENCE_FIELDS = {'request_id', 'ticket_id', 'scope_id', 'state', 'observed_ns'}
PROOF_FIELDS = {'request_id', 'receipt_id', 'scope_id', 'revision', 'observed_ns', 'target_status',
                'target_bytes', 'target_sha256', 'sibling_status', 'sibling_bytes', 'sibling_sha256',
                'retired_authority_denied', 'native_receipt_sha256', 'issuer_epoch'}
SECOND = 1_000_000_000


def fresh(value, now, seconds):
    return type(value) is int and 0 <= now - value <= seconds * SECOND


def finite(intent):
    return (isinstance(intent, dict) and set(intent) == INTENT_FIELDS and intent['action'] in POLICY['actions']
            and all(identifier(intent[k], 64) for k in INTENT_FIELDS - {'action'}))


def readonly_policy(path):
    path = _private(Path(path))
    _private(path.parent, directory=True)
    return sqlite3.connect(path.absolute().as_uri() + '?mode=ro', uri=True)


def scope_for(registration, owner, client_sha256):
    """Reuse the signed registration. A client certificate adds no permission."""
    value = verify_registration(registration, owner)
    if not identifier(client_sha256, 64):
        raise BrokerDenied('exact client certificate required')
    return {'schema': 'android-file-policy-v1', 'registration_sha256': digest(registration),
            'system_id': value['system_id'], 'resource_id': value['resource_id'],
            'installation_key_sha256': value['installation_key_sha256'], 'operation': 'read',
            'file_sha256': value['file_sha256'], 'client_sha256': client_sha256}


def check_scope(scope):
    fields = {'schema', 'registration_sha256', 'system_id', 'resource_id', 'installation_key_sha256',
              'operation', 'file_sha256', 'client_sha256'}
    if (not isinstance(scope, dict) or set(scope) != fields or scope['schema'] != 'android-file-policy-v1'
            or scope['operation'] != 'read' or not identifier(scope['system_id'])
            or not identifier(scope['resource_id'])
            or any(not identifier(scope[k], 64) for k in ('registration_sha256', 'installation_key_sha256',
                                                         'file_sha256', 'client_sha256'))):
        raise BrokerDenied('finite enrolled file capability required')


def authority(intent, owner, before, keys, scope, now):
    if not finite(intent) or intent['scope_id'] != digest(scope):
        raise BrokerDenied('file change outside enrolled client and resource')
    if digest(owner) != intent['grant_id'] or digest(before) != intent['preflight_id']:
        raise BrokerDenied('file approval evidence binding differs')
    grant = check(owner, keys['owner'], OWNER, OWNER_FIELDS)
    state = check(before, keys['verifier'], PREFLIGHT, PRE_FIELDS)
    expected_phase = {GRANT: 'ungranted', REVOKE: 'granted', RECOVER: 'revoked'}[intent['action']]
    if (grant['scope_id'] != digest(scope) or state['scope_id'] != digest(scope)
            or grant['action'] != intent['action'] or type(grant['expected_revision']) is not int
            or grant['expected_revision'] < 0 or type(state['revision']) is not int
            or state['revision'] != grant['expected_revision']
            or type(state['allowed']) is not bool or type(state['access_until_ns']) is not int
            or state['phase'] != expected_phase or state['allowed'] is not (intent['action'] == REVOKE)
            or state['sibling_ok'] is not True or not fresh(state['observed_ns'], now, 30)
            or not fresh(grant['starts_ns'], now, 60) or type(grant['expires_ns']) is not int
            or not now < grant['expires_ns'] <= grant['starts_ns'] + 60 * SECOND
            or any(not identifier(grant[k]) for k in ('broker_epoch', 'writer_epoch', 'issuer_epoch'))
            or grant['writer_epoch'] != state['writer_epoch'] or grant['issuer_epoch'] != state['live_issuer_epoch']):
        raise BrokerDenied('file change authority or current state differs')
    if intent['action'] == REVOKE:
        if type(grant['access_until_ns']) is not int or grant['access_until_ns'] != 0 or grant['recovery_of'] is not None:
            raise BrokerDenied('revocation cannot carry a file grant')
    elif type(grant['access_until_ns']) is not int or not now < grant['access_until_ns'] < 2**63:
        raise BrokerDenied('finite file access expiry required')
    if intent['action'] == RECOVER:
        if not identifier(grant['recovery_of'], 64) or grant['recovery_of'] != state['last_request']:
            raise BrokerDenied('recovery must name the observed revocation')
    elif grant['recovery_of'] is not None:
        raise BrokerDenied('recovery reference unavailable for this action')
    return grant


def verify_ticket(envelope, keys, scope, now):
    ticket = check(envelope, keys['broker'], DISPATCH, TICKET_FIELDS)
    if (ticket['policy'] != POLICY_ID or not identifier(ticket['request_id'], 64)
            or type(ticket['expires_ns']) is not int or not now < ticket['expires_ns'] <= now + 60 * SECOND):
        raise BrokerDenied('file dispatch expired or differs')
    if ticket['request_id'] != sha256(POLICY_ID.encode() + canonical(ticket['intent'])).hexdigest():
        raise BrokerDenied('file request identity differs')
    grant = authority(ticket['intent'], ticket['grant'], ticket['preflight'], keys, scope, now)
    approval = check(ticket['approval'], keys['operator'], APPROVAL, {'request_id', 'policy', 'expires_ns'})
    if (approval['request_id'] != ticket['request_id'] or approval['policy'] != POLICY_ID
            or type(approval['expires_ns']) is not int
            or ticket['expires_ns'] > min(grant['expires_ns'], approval['expires_ns'])):
        raise BrokerDenied('file dispatch extends operator or owner authority')
    return ticket, grant


class FilePolicyStore:
    """Single-resource writer state. Read-only observers never invoke apply."""

    def __init__(self, path, *, scope, keys, writer_key, clock, admitted, enrollment_guard, now_ns=time.time_ns):
        check_scope(scope)
        if set(keys) != {'owner', 'operator', 'broker', 'writer', 'verifier'}:
            raise BrokerDenied('distinct file policy roles required')
        distinct_keys(list(keys.values()))
        if keys['writer'].public_bytes_raw() != writer_key.public_key().public_bytes_raw():
            raise BrokerDenied('writer signing identity differs')
        self.path = Path(path)
        _private(self.path.parent, directory=True)
        try:
            descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            os.close(descriptor)
        except FileExistsError:
            pass
        _private(self.path)
        self.scope, self.keys, self.writer_key = json.loads(canonical(scope)), dict(keys), writer_key
        self.clock, self.now_ns, self.admitted = clock, now_ns, admitted
        self.enrollment_guard = enrollment_guard
        identity = digest({'scope': scope, 'keys': {k: v.public_bytes_raw().hex() for k, v in keys.items()}})
        with closing(self._connect()) as db:
            db.execute('CREATE TABLE IF NOT EXISTS file_policy_identity (slot INTEGER PRIMARY KEY CHECK(slot=1), id TEXT)')
            db.execute('INSERT OR IGNORE INTO file_policy_identity VALUES (1,?)', (identity,))
            if db.execute('SELECT id FROM file_policy_identity WHERE slot=1').fetchone()[0] != identity:
                raise BrokerDenied('stored file policy identity differs')
            db.execute('CREATE TABLE IF NOT EXISTS file_policy_state (slot INTEGER PRIMARY KEY CHECK(slot=1), state TEXT)')
            initial = dict(scope_id=digest(scope), revision=0, allowed=False, phase='ungranted', last_request=None,
                           issuer_epoch=None, access_until_ns=0)
            db.execute('INSERT OR IGNORE INTO file_policy_state VALUES (1,?)', (canonical(initial).decode(),))
            db.execute('CREATE TABLE IF NOT EXISTS file_policy_claims (request TEXT PRIMARY KEY, ticket TEXT UNIQUE, receipt TEXT, dispatch TEXT)')

    def _connect(self):
        _private(self.path)
        return sqlite3.connect(self.path, timeout=5, isolation_level=None)

    @staticmethod
    def observe(path):
        with closing(readonly_policy(path)) as db:
            row = db.execute('SELECT state FROM file_policy_state WHERE slot=1').fetchone()
            if row is None:
                raise BrokerDenied('file policy unavailable')
            return json.loads(row[0])

    def apply(self, envelope):
        with self.enrollment_guard():
            return self._apply(envelope)

    def _apply(self, envelope):
        ticket, grant = verify_ticket(envelope, self.keys, self.scope, self.now_ns())
        self.clock.check(grant['writer_epoch'], ticket['expires_ns'])
        with closing(self._connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                if db.execute('SELECT 1 FROM file_policy_claims WHERE request=? OR ticket=?',
                              (ticket['request_id'], digest(envelope))).fetchone():
                    raise BrokerDenied('file dispatch already claimed; reconcile read-only')
                if not self.admitted(self.scope, self.now_ns()):
                    raise BrokerDenied('file registration retired or replaced')
                state = json.loads(db.execute('SELECT state FROM file_policy_state WHERE slot=1').fetchone()[0])
                before = ticket['preflight']['value']
                if any(state[k] != before[k] for k in STATE_FIELDS):
                    raise BrokerDenied('file policy changed before dispatch')
                revision = state['revision'] + 1
                allowed = grant['action'] != REVOKE
                after = dict(scope_id=digest(self.scope), revision=revision, allowed=allowed,
                             phase='granted' if allowed else 'revoked', last_request=ticket['request_id'],
                             issuer_epoch=grant['issuer_epoch'], access_until_ns=grant['access_until_ns'])
                receipt = sign(dict(request_id=ticket['request_id'], ticket_id=digest(envelope),
                                    scope_id=digest(self.scope), before_revision=state['revision'], state=after,
                                    completed_ns=self.now_ns()), self.writer_key, RECEIPT)
                self.clock.check(grant['writer_epoch'], ticket['expires_ns'])
                db.execute('INSERT INTO file_policy_claims VALUES (?,?,?,?)',
                           (ticket['request_id'], digest(envelope), canonical(receipt).decode(), canonical(envelope).decode()))
                db.execute('UPDATE file_policy_state SET state=? WHERE slot=1', (canonical(after).decode(),))
                db.execute('COMMIT')
            except Exception:
                db.execute('ROLLBACK')
                raise
        return receipt

    def absence(self, envelope):
        """A fresh read-only proof after the old write authority has elapsed."""
        completed = envelope['value']['grant']['value']['starts_ns']
        ticket, _grant = verify_ticket(envelope, self.keys, self.scope, completed)
        if self.now_ns() < ticket['expires_ns']:
            raise BrokerDenied('unexpired file dispatch may still arrive')
        with closing(readonly_policy(self.path)) as db:
            db.execute('BEGIN')
            prior = db.execute('SELECT 1 FROM file_policy_claims WHERE request=? OR ticket=?',
                               (ticket['request_id'], digest(envelope))).fetchone()
            state = json.loads(db.execute('SELECT state FROM file_policy_state WHERE slot=1').fetchone()[0])
            if prior or any(state[k] != ticket['preflight']['value'][k] for k in STATE_FIELDS):
                raise BrokerDenied('file dispatch absence is not established')
            return sign(dict(request_id=ticket['request_id'], ticket_id=digest(envelope), scope_id=digest(self.scope),
                             state=state, observed_ns=self.now_ns()), self.writer_key, ABSENCE)

    def receipt(self, request_id):
        return self.receipt_at(self.path, request_id)

    @staticmethod
    def receipt_at(path, request_id):
        with closing(readonly_policy(path)) as db:
            row = db.execute('SELECT receipt FROM file_policy_claims WHERE request=?', (request_id,)).fetchone()
            return None if row is None else json.loads(row[0])


def policy_dispatch(path, request_id):
    with closing(readonly_policy(path)) as db:
        row = db.execute('SELECT dispatch FROM file_policy_claims WHERE request=?', (request_id,)).fetchone()
        return None if row is None else json.loads(row[0])


class FileBroker(Broker):
    """Reserve a revision before dispatch; release it only after native proof."""

    policy, policy_id = POLICY, POLICY_ID
    journal_domain, checkpoint_domain, approval_domain = DOMAIN, CHECKPOINT, APPROVAL

    def __init__(self, path, *, scope, keys, key, clock, admitted, now_ns=time.time_ns):
        check_scope(scope)
        if set(keys) != {'owner', 'operator', 'broker', 'writer', 'verifier'}:
            raise BrokerDenied('finite file authority roles required')
        distinct_keys(list(keys.values()))
        if keys['broker'].public_bytes_raw() != key.public_key().public_bytes_raw():
            raise BrokerDenied('file broker identity differs')
        self.scope, self.keys = json.loads(canonical(scope)), dict(keys)
        self.clock, self.admitted = clock, admitted
        super().__init__(path, key=key, evidence_key=keys['verifier'], operator_key=keys['operator'],
                         registry=None, targets={}, verify_revocation=None, now_ns=now_ns)
        identity = digest({'scope': scope, 'keys': {k: v.public_bytes_raw().hex() for k, v in keys.items()}})
        self.db.execute('CREATE TABLE IF NOT EXISTS file_broker_identity (slot INTEGER PRIMARY KEY CHECK(slot=1), id TEXT)')
        self.db.execute('INSERT OR IGNORE INTO file_broker_identity VALUES (1,?)', (identity,))
        if self.db.execute('SELECT id FROM file_broker_identity WHERE slot=1').fetchone()[0] != identity:
            self.db.close()
            raise BrokerDenied('stored file broker identity differs')
        self.db.execute('CREATE TABLE IF NOT EXISTS file_dispatch (request TEXT PRIMARY KEY, revision INTEGER, ticket TEXT)')

    def register_target(self, *_args, **_kwargs):
        raise BrokerDenied('session targets unavailable in file policy')

    advance_target = register_target

    def _safe_payload(self, value):
        return value if finite(value) else {}

    def _automatic(self, *_args):
        return False

    def ingest(self, envelope):
        value = envelope.get('value', {}) if isinstance(envelope, dict) else {}
        if isinstance(value, dict) and 'action' in value:
            check(envelope, self.keys['owner'], OWNER, OWNER_FIELDS)
        else:
            check(envelope, self.keys['verifier'], PREFLIGHT, PRE_FIELDS)
        identity = digest(envelope)
        with self.lock:
            self.db.execute('INSERT OR IGNORE INTO evidence VALUES (?,?)', (identity, canonical(envelope).decode()))
        return identity

    def _source(self, identity):
        row = self.db.execute('SELECT value FROM evidence WHERE id=?', (identity,)).fetchone()
        if not row or digest(json.loads(row[0])) != identity:
            raise BrokerDenied('file policy evidence missing or changed')
        return json.loads(row[0])

    def _context(self, intent):
        if not finite(intent) or not self.admitted(self.scope, self.now_ns()):
            raise BrokerDenied('current file enrollment required')
        grant = authority(intent, self._source(intent['grant_id']), self._source(intent['preflight_id']),
                          self.keys, self.scope, self.now_ns())
        self.clock.check(grant['broker_epoch'], grant['expires_ns'])
        if intent['action'] == RECOVER:
            prior = self.get(grant['recovery_of'])
            if prior['state'] != 'verified' or prior['result'].get('action') != REVOKE:
                raise BrokerDenied('verified file revocation required for recovery')
        return grant

    def execute(self, request_id):
        with self.lock:
            current = self.get(request_id)
            if current['state'] != 'approved':
                return current
            row = self.db.execute('SELECT * FROM requests WHERE id=?', (request_id,)).fetchone()
            try:
                intent = self._bound_payload(row, request_id)
                grant = self._context(intent)
                self._verify_stored_approval(request_id, row['approval'])
                expiry = min(grant['expires_ns'], json.loads(row['approval'])['value']['expires_ns'])
                self.clock.check(grant['broker_epoch'], expiry)
                ticket = sign(dict(policy=POLICY_ID, request_id=request_id, intent=intent,
                                   grant=self._source(intent['grant_id']), preflight=self._source(intent['preflight_id']),
                                   approval=json.loads(row['approval']), expires_ns=expiry), self.key, DISPATCH)
            except (BrokerDenied, ValueError, KeyError, TypeError):
                self._transition(request_id, 'stale', {'dispatched': False})
                return self.get(request_id)
            self.db.execute('BEGIN IMMEDIATE')
            try:
                latest = self.db.execute('SELECT state FROM requests WHERE id=?', (request_id,)).fetchone()
                if latest is None or latest[0] != 'approved':
                    self.db.execute('COMMIT')
                    return self.get(request_id)
                # A dispatch with unknown delivery holds its reservation. A later
                # change cannot bypass it even with a different requested revision.
                pending = self.db.execute("SELECT 1 FROM file_dispatch d JOIN requests r ON r.id=d.request "
                                          "WHERE r.state='executing'").fetchone()
                changed = self.db.execute('INSERT OR IGNORE INTO file_dispatch VALUES (?,?,?)',
                    (request_id, grant['expected_revision'], canonical(ticket).decode())).rowcount if not pending else 0
                self.clock.check(grant['broker_epoch'], expiry)
                state = 'executing' if changed else 'stale'
                result = {'ticket_sha256': digest(ticket)} if changed else {'dispatched': False}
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
            current = self.get(request_id)
            row = self.db.execute('SELECT ticket FROM file_dispatch WHERE request=?', (request_id,)).fetchone()
            if current['state'] != 'executing' or row is None:
                raise BrokerDenied('file dispatch unavailable')
            envelope = json.loads(row[0])
            if current['result'] != {'ticket_sha256': digest(envelope)}:
                raise BrokerDenied('stored file ticket differs')
            _, grant = verify_ticket(envelope, self.keys, self.scope, self.now_ns())
            self.clock.check(grant['broker_epoch'], envelope['value']['expires_ns'])
            return envelope

    def reconcile(self, request_id, receipt, observation):
        with self.lock:
            current = self.get(request_id)
            if current['state'] != 'executing':
                return current
            stored = self.db.execute('SELECT ticket FROM file_dispatch WHERE request=?', (request_id,)).fetchone()
            envelope = json.loads(stored[0])
            if current['result'] != {'ticket_sha256': digest(envelope)}:
                raise BrokerDenied('stored file ticket differs')
            written = check(receipt, self.keys['writer'], RECEIPT, RECEIPT_FIELDS)
            proof = check(observation, self.keys['verifier'], PROOF, PROOF_FIELDS)
            ticket = envelope['value']
            grant = ticket['grant']['value']
            allowed = grant['action'] != REVOKE
            state = written['state']
            access_live = (allowed and type(proof['observed_ns']) is int
                           and proof['observed_ns'] < grant['access_until_ns']
                           and proof['issuer_epoch'] == grant['issuer_epoch'])
            if (not isinstance(state, dict) or set(state) != STATE_FIELDS
                    or written['request_id'] != request_id or written['ticket_id'] != digest(envelope)
                    or written['scope_id'] != digest(self.scope) or written['before_revision'] != grant['expected_revision']
                    or state != dict(scope_id=digest(self.scope), revision=grant['expected_revision'] + 1,
                                     allowed=allowed, phase='granted' if allowed else 'revoked', last_request=request_id,
                                     issuer_epoch=grant['issuer_epoch'], access_until_ns=grant['access_until_ns'])
                    or type(written['completed_ns']) is not int
                    or not grant['starts_ns'] <= written['completed_ns'] < ticket['expires_ns']
                    or proof['request_id'] != request_id or proof['receipt_id'] != digest(receipt)
                    or proof['scope_id'] != digest(self.scope) or proof['revision'] != state['revision']
                    or not fresh(proof['observed_ns'], self.now_ns(), 30)
                    or proof['observed_ns'] < written['completed_ns']
                    or type(proof['revision']) is not int
                    or type(proof['target_status']) is not int or type(proof['target_bytes']) is not int
                    or type(proof['sibling_status']) is not int or type(proof['sibling_bytes']) is not int
                    or proof['target_status'] != (200 if access_live else 403)
                    or proof['target_bytes'] != (4096 if access_live else 0)
                    or proof['target_sha256'] != (self.scope['file_sha256'] if access_live else None)
                    or proof['sibling_status'] != 200 or proof['sibling_bytes'] != 4096
                    or proof['sibling_sha256'] != self.scope['file_sha256']
                    or proof['retired_authority_denied'] is not True
                    or not identifier(proof['native_receipt_sha256'], 64) or not identifier(proof['issuer_epoch'])):
                raise BrokerDenied('native file effect or sibling access unverified')
            result = {'action': grant['action'], 'receipt_sha256': digest(receipt),
                      'proof_sha256': digest(observation),
                      'verification': ('retired_issuer_access_denied' if allowed and proof['issuer_epoch'] != grant['issuer_epoch']
                                       else 'expired_access_denied' if allowed and not access_live else 'expected_effect')}
            return self._finish_execution(request_id, 'verified', result, (receipt, observation))

    def _finish_execution(self, request_id, state, result, sources):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            latest = self.db.execute('SELECT state FROM requests WHERE id=?', (request_id,)).fetchone()
            if latest is None or latest[0] != 'executing':
                self.db.execute('COMMIT')
                return self.get(request_id)
            for source in sources:
                self.db.execute('INSERT OR IGNORE INTO evidence VALUES (?,?)',
                                (digest(source), canonical(source).decode()))
            self.db.execute('UPDATE requests SET state=?,result=? WHERE id=?',
                            (state, canonical(result).decode(), request_id))
            self._event(request_id, state, result)
            self.db.execute('COMMIT')
        except Exception:
            self.db.execute('ROLLBACK')
            raise
        return self.get(request_id)

    def reconcile_absent(self, request_id, absence, observation):
        with self.lock:
            current = self.get(request_id)
            if current['state'] != 'executing':
                return current
            row = self.db.execute('SELECT ticket FROM file_dispatch WHERE request=?', (request_id,)).fetchone()
            envelope = json.loads(row[0])
            if current['result'] != {'ticket_sha256': digest(envelope)}:
                raise BrokerDenied('stored file ticket differs')
            ticket = envelope['value']
            absent = check(absence, self.keys['writer'], ABSENCE, ABSENCE_FIELDS)
            proof = check(observation, self.keys['verifier'], PROOF, PROOF_FIELDS)
            before = {k: ticket['preflight']['value'][k] for k in STATE_FIELDS}
            now = self.now_ns()
            live_before = (before['allowed'] and type(proof['observed_ns']) is int
                           and proof['observed_ns'] < before['access_until_ns']
                           and proof['issuer_epoch'] == before['issuer_epoch'])
            if (now < ticket['expires_ns'] or absent['request_id'] != request_id
                    or absent['ticket_id'] != digest(envelope) or absent['scope_id'] != digest(self.scope)
                    or absent['state'] != before or not fresh(absent['observed_ns'], now, 30)
                    or absent['observed_ns'] < ticket['expires_ns']
                    or proof['request_id'] != request_id or proof['receipt_id'] != digest(absence)
                    or proof['scope_id'] != digest(self.scope) or proof['revision'] != before['revision']
                    or type(proof['revision']) is not int
                    or not fresh(proof['observed_ns'], now, 30) or proof['observed_ns'] < absent['observed_ns']
                    or type(proof['target_status']) is not int or proof['target_status'] != (200 if live_before else 403)
                    or type(proof['target_bytes']) is not int or proof['target_bytes'] != (4096 if live_before else 0)
                    or proof['target_sha256'] != (self.scope['file_sha256'] if live_before else None)
                    or proof['sibling_status'] != 200 or proof['sibling_bytes'] != 4096
                    or proof['sibling_sha256'] != self.scope['file_sha256']
                    or proof['retired_authority_denied'] is not True
                    or not identifier(proof['native_receipt_sha256'], 64) or not identifier(proof['issuer_epoch'])):
                raise BrokerDenied('file dispatch absence or native state unverified')
            result = {'dispatched': True, 'effect': 'not_applied', 'verification': 'expired_dispatch_absent',
                      'absence_sha256': digest(absence), 'proof_sha256': digest(observation)}
            return self._finish_execution(request_id, 'stale', result, (absence, observation))



class FileReadAuthority:
    """Sign individual handset challenges using current, verified customer policy."""

    def __init__(self, *, path, scope, keys, key, clock, binding_id, laptop_sha256, admitted, live_until_ns, now_ns=time.time_ns):
        from cryptography.hazmat.primitives.asymmetric import ec
        if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != 'secp256r1':
            raise BrokerDenied('enrolled file read signing key required')
        if (not identifier(binding_id, 64) or not identifier(laptop_sha256, 64)
                or laptop_sha256 == scope['client_sha256']):
            raise BrokerDenied('separate enrolled file clients required')
        check_scope(scope)
        self.path, self.scope, self.keys = Path(path), json.loads(canonical(scope)), dict(keys)
        self.key, self.clock = key, clock
        self.binding_id, self.laptop_sha256, self.admitted = binding_id, laptop_sha256, admitted
        if type(live_until_ns) is not int or live_until_ns <= now_ns():
            raise BrokerDenied('bounded live file authority required')
        self.now_ns, self.live_until_ns = now_ns, live_until_ns
        self.epoch = clock.challenge()
        self.observed_lock = threading.Lock()
        self.last_revision = -1
        self.last_state_id = None

    def _state(self):
        self.clock.check(self.epoch, self.live_until_ns)
        state = FilePolicyStore.observe(self.path)
        if state['scope_id'] != digest(self.scope) or set(state) != STATE_FIELDS:
            raise BrokerDenied('read policy scope differs')
        if state['last_request'] is None:
            if state != dict(scope_id=digest(self.scope), revision=0, allowed=False,
                             phase='ungranted', last_request=None, issuer_epoch=None, access_until_ns=0):
                raise BrokerDenied('unsigned initial read policy differs')
        else:
            receipt = FilePolicyStore.receipt_at(self.path, state['last_request'])
            written = check(receipt, self.keys['writer'], RECEIPT, RECEIPT_FIELDS)
            envelope = policy_dispatch(self.path, state['last_request'])
            ticket, grant = verify_ticket(envelope, self.keys, self.scope, written['completed_ns'])
            expected = dict(scope_id=digest(self.scope), revision=grant['expected_revision'] + 1,
                            allowed=grant['action'] != REVOKE,
                            phase='revoked' if grant['action'] == REVOKE else 'granted',
                            last_request=ticket['request_id'], issuer_epoch=grant['issuer_epoch'],
                            access_until_ns=grant['access_until_ns'])
            if (written['state'] != state or state != expected or written['scope_id'] != state['scope_id']
                    or written['ticket_id'] != digest(envelope) or written['request_id'] != ticket['request_id']
                    or written['before_revision'] != grant['expected_revision']):
                raise BrokerDenied('read policy lacks matching owner and operator authority')
        if not self.admitted(self.scope, self.now_ns()):
            raise BrokerDenied('file installation enrollment unavailable')
        # This is an anti-rollback high-water mark, never an authorization cache.
        # All signatures, enrollment and current policy are verified on every call.
        state_id = digest(state)
        with self.observed_lock:
            if (type(state['revision']) is not int or state['revision'] < self.last_revision
                    or (state['revision'] == self.last_revision and state_id != self.last_state_id)):
                raise BrokerDenied('file policy rollback or revision collision')
            self.last_revision, self.last_state_id = state['revision'], state_id
        return state

    def _signature(self, domain, body):
        import base64
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        return base64.b64encode(self.key.sign(domain + body.encode('ascii'), ec.ECDSA(hashes.SHA256()))).decode()

    def respond(self, frame, channel):
        import re
        if not isinstance(frame, str) or len(frame) > 768 or not identifier(channel):
            raise BrokerDenied('bounded handset policy frame required')
        parts = frame.split('|')
        if len(parts) == 4 and parts[0] == 'PULSE':
            _, session, peer_channel, nonce = parts
            if not identifier(session) or peer_channel != channel or not identifier(nonce, 64):
                raise BrokerDenied('policy pulse binding differs')
            revision = str(self._state()['revision'])
            body = '|'.join((self.binding_id, session, channel, nonce, revision))
            body += '|' + self.epoch
            return revision + '|' + self.epoch + '|' + self._signature(b'CHAKRAVYUH-ANDROID-FILE-POLICY-PULSE-v1\0', body)
        if len(parts) != 8 or parts[0] != 'READ':
            raise BrokerDenied('unknown file authority operation')
        _, session, peer_channel, request, client, fingerprint, path, nonce = parts
        if (not identifier(session) or peer_channel != channel or not identifier(request)
                or not identifier(nonce, 64) or not re.fullmatch('/probe/[a-f0-9]{32}', path)
                or client not in ('main-laptop', 'iphone')):
            raise BrokerDenied('handset read challenge differs')
        expected = self.laptop_sha256 if client == 'main-laptop' else self.scope['client_sha256']
        if fingerprint != expected:
            raise BrokerDenied('handset TLS caller does not match enrolled identity')
        state = self._state()
        allowed = client == 'main-laptop'
        revision = 0
        if client == 'iphone':
            revision = state['revision']
            if state['allowed']:
                try:
                    self.clock.check(state['issuer_epoch'], state['access_until_ns'])
                    allowed = True
                except BrokerDenied:
                    allowed = False
        grant_id = state['last_request'] if client == 'iphone' and allowed else '0' * 64
        body = '|'.join((self.binding_id, *parts[1:], str(revision), '1' if allowed else '0', grant_id, self.epoch))
        signature = self._signature(b'CHAKRAVYUH-ANDROID-FILE-POLICY-READ-v1\0', body)
        # A decision cannot survive a policy change between its read and signing.
        if client == 'iphone' and FilePolicyStore.observe(self.path) != state:
            raise BrokerDenied('file policy changed while read decision was signed')
        return f"{revision}|{int(allowed)}|{grant_id}|{self.epoch}|{signature}"
