"""Finite owner-authorized Paperless document policy for a disposable workspace."""

from hashlib import sha256
import json
import time

from chakravyuh.adapters.credential_response import fresh
from chakravyuh.adapters.workload import check, distinct_keys, sign
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import Broker, BrokerDenied, identifier


RESTRICT = 'restrict_document_view'
RESTORE = 'restore_document_view'
POLICY = {'version': 1, 'application': 'paperless', 'actions': [RESTRICT, RESTORE], 'automatic': []}
POLICY_ID = digest(POLICY)
DOMAIN = b'CHAKRAVYUH-PAPERLESS-DOCUMENT-JOURNAL-v1\0'
CHECKPOINT = b'CHAKRAVYUH-PAPERLESS-DOCUMENT-CHECKPOINT-v1\0'
GRANT = b'CHAKRAVYUH-PAPERLESS-DOCUMENT-GRANT-v1\0'
PREFLIGHT = b'CHAKRAVYUH-PAPERLESS-DOCUMENT-PREFLIGHT-v1\0'
APPROVAL = b'CHAKRAVYUH-PAPERLESS-DOCUMENT-APPROVAL-v1\0'
DISPATCH = b'CHAKRAVYUH-PAPERLESS-DOCUMENT-DISPATCH-v1\0'
RECEIPT = b'CHAKRAVYUH-PAPERLESS-DOCUMENT-RECEIPT-v1\0'
PROOF = b'CHAKRAVYUH-PAPERLESS-DOCUMENT-PROOF-v1\0'
NANOSECOND = 1_000_000_000
INTENT_FIELDS = {'action', 'binding_sha256', 'grant_id', 'preflight_id'}
GRANT_FIELDS = {'policy', 'action', 'binding_sha256', 'authority_sha256', 'broker_epoch', 'writer_epoch',
                'starts_ns', 'expires_ns', 'restriction'}
APPROVAL_FIELDS = {'policy', 'request_id', 'expires_ns'}
PREFLIGHT_FIELDS = {'grant_id', 'observed_ns', 'reads'}
TICKET_FIELDS = {'policy', 'request_id', 'intent', 'grant', 'preflight', 'approval', 'expires_ns'}
RECEIPT_FIELDS = {'ticket_id', 'request_id', 'binding_sha256', 'action', 'before_acl', 'after_acl',
                  'patch_status', 'dispatch_ns', 'completed_ns'}
PROOF_FIELDS = {'receipt_id', 'request_id', 'observed_ns', 'reads'}
READ_KEYS = {'subject_target', 'subject_sibling', 'control_target', 'control_sibling'}
DENIALS = {401, 403, 404}


def native_id(value):
    return type(value) is int and 0 < value < 2**63


def acl(value):
    if not isinstance(value, dict) or set(value) != {'view', 'change'}:
        raise BrokerDenied('complete Paperless ACL required')
    result = {}
    for action, grantees in value.items():
        if not isinstance(grantees, dict) or set(grantees) != {'users', 'groups'}:
            raise BrokerDenied('complete Paperless grantees required')
        result[action] = {}
        for kind, rows in grantees.items():
            if (not isinstance(rows, list) or len(rows) > 64 or not all(map(native_id, rows))
                    or len(set(rows)) != len(rows)):
                raise BrokerDenied('finite Paperless grantees required')
            result[action][kind] = sorted(rows)
    return result


def acl_transition(original, subject, action):
    normal = acl(original)
    if (not native_id(subject) or subject not in normal['view']['users']
            or subject in normal['change']['users'] or action not in POLICY['actions']):
        raise BrokerDenied('one direct Paperless reader grant required')
    restricted = acl(normal)
    restricted['view']['users'].remove(subject)
    return (normal, restricted) if action == RESTRICT else (restricted, normal)


def finite_intent(intent):
    return (isinstance(intent, dict) and set(intent) == INTENT_FIELDS and intent['action'] in POLICY['actions']
            and all(identifier(intent[name], 64) for name in INTENT_FIELDS - {'action'}))


def request_identity(intent):
    return sha256(POLICY_ID.encode() + canonical(intent)).hexdigest()


def authority_identity(keys):
    return digest({role: public.public_bytes_raw().hex() for role, public in keys.items()})


def read_grant(envelope, keys, now):
    grant = check(envelope, keys['owner'], GRANT, GRANT_FIELDS)
    if (grant['policy'] != POLICY_ID or grant['action'] not in POLICY['actions']
            or not identifier(grant['binding_sha256'], 64)
            or grant['authority_sha256'] != authority_identity(keys)
            or not all(identifier(grant[field]) for field in ('broker_epoch', 'writer_epoch'))
            or grant['broker_epoch'] == grant['writer_epoch']
            or type(grant['starts_ns']) is not int or type(grant['expires_ns']) is not int
            or not grant['starts_ns'] <= now < grant['expires_ns'] <= grant['starts_ns'] + 120 * NANOSECOND
            or (grant['restriction'] is not None if grant['action'] == RESTRICT
                else not identifier(grant['restriction'], 64))):
        raise BrokerDenied('Paperless owner grant differs or expired')
    return grant


def reads_match(reads, binding, *, restricted):
    if not isinstance(reads, dict) or set(reads) != READ_KEYS:
        return False
    for role in READ_KEYS:
        row = reads[role]
        if (not isinstance(row, dict)
                or set(row) != {'metadata_status', 'original_status', 'metadata_exact', 'file_sha256', 'target_bytes'}):
            return False
        if role == 'subject_target' and restricted:
            if (row['metadata_status'] not in DENIALS or row['original_status'] not in DENIALS
                    or row['metadata_exact'] is not False or row['file_sha256'] is not None
                    or type(row['target_bytes']) is not int or row['target_bytes'] != 0):
                return False
        else:
            expected = binding[role.split('_')[1]]
            if (row['metadata_status'] != 200 or row['original_status'] != 200 or row['metadata_exact'] is not True
                    or row['file_sha256'] != expected['original_sha256']
                    or not native_id(row['target_bytes']) or row['target_bytes'] != expected['original_bytes']):
                return False
    return True


def authority(intent, grant_envelope, preflight, keys, binding, now):
    if (not finite_intent(intent) or digest(binding) != intent['binding_sha256']
            or digest(grant_envelope) != intent['grant_id'] or digest(preflight) != intent['preflight_id']):
        raise BrokerDenied('Paperless request binding differs')
    grant = read_grant(grant_envelope, keys, now)
    probe = check(preflight, keys['verifier'], PREFLIGHT, PREFLIGHT_FIELDS)
    if (grant['action'] != intent['action'] or grant['binding_sha256'] != intent['binding_sha256']
            or probe['grant_id'] != intent['grant_id'] or not fresh(probe['observed_ns'], now, 30 * NANOSECOND)
            or probe['observed_ns'] < grant['starts_ns']
            or not reads_match(probe['reads'], binding, restricted=intent['action'] == RESTORE)):
        raise BrokerDenied('current Paperless precondition or positive controls differ')
    return grant


def checked_approval(envelope, key, request_id, now):
    approval = check(envelope, key, APPROVAL, APPROVAL_FIELDS, 1024)
    if (approval['policy'] != POLICY_ID or approval['request_id'] != request_id
            or type(approval['expires_ns']) is not int or not 0 < approval['expires_ns'] - now <= 60 * NANOSECOND):
        raise BrokerDenied('Paperless operator approval differs or expired')
    return approval


def verify_ticket(envelope, keys, binding, now):
    ticket = check(envelope, keys['broker'], DISPATCH, TICKET_FIELDS)
    if (ticket['policy'] != POLICY_ID or not finite_intent(ticket['intent'])
            or ticket['request_id'] != request_identity(ticket['intent'])
            or type(ticket['expires_ns']) is not int or not 0 < ticket['expires_ns'] - now <= 30 * NANOSECOND):
        raise BrokerDenied('Paperless dispatch differs or expired')
    grant = authority(ticket['intent'], ticket['grant'], ticket['preflight'], keys, binding, now)
    approval = checked_approval(ticket['approval'], keys['operator'], ticket['request_id'], now)
    if ticket['expires_ns'] > min(grant['expires_ns'], approval['expires_ns']):
        raise BrokerDenied('Paperless dispatch extends signed authority')
    return ticket, grant


def verify_receipt(envelope, ticket_envelope, keys, binding):
    receipt = check(envelope, keys['writer'], RECEIPT, RECEIPT_FIELDS)
    dispatch = receipt['dispatch_ns']
    completed = receipt['completed_ns']
    if type(dispatch) is not int or type(completed) is not int or not dispatch <= completed <= dispatch + 15 * NANOSECOND:
        raise BrokerDenied('Paperless writer timing differs')
    ticket, grant = verify_ticket(ticket_envelope, keys, binding, dispatch)
    before, after = acl_transition(binding['original_acl'], binding['subject'], grant['action'])
    expected = {'ticket_id': digest(ticket_envelope), 'request_id': ticket['request_id'],
                'binding_sha256': digest(binding), 'action': grant['action'], 'before_acl': digest(before),
                'after_acl': digest(after), 'patch_status': 200}
    if any(receipt[key] != value for key, value in expected.items()):
        raise BrokerDenied('Paperless writer receipt differs')
    return receipt


def verify_proof(envelope, signed_receipt, receipt, verifier, binding, now):
    proof = check(envelope, verifier, PROOF, PROOF_FIELDS)
    if (proof['receipt_id'] != digest(signed_receipt) or proof['request_id'] != receipt['request_id']
            or not fresh(proof['observed_ns'], now, 30 * NANOSECOND)
            or proof['observed_ns'] < receipt['completed_ns']
            or not reads_match(proof['reads'], binding, restricted=receipt['action'] == RESTRICT)):
        raise BrokerDenied('Paperless effect or unaffected controls unverified')
    return proof


class DocumentBroker(Broker):
    policy, policy_id = POLICY, POLICY_ID
    journal_domain, checkpoint_domain, approval_domain = DOMAIN, CHECKPOINT, APPROVAL

    def __init__(self, path, *, binding, key, keys, transport, clock, now_ns=time.time_ns):
        if set(keys) != {'owner', 'operator', 'broker', 'writer', 'verifier'}:
            raise BrokerDenied('finite Paperless authority required')
        if keys['broker'].public_bytes_raw() != key.public_key().public_bytes_raw():
            raise BrokerDenied('Paperless broker key differs')
        distinct_keys(list(keys.values()))
        self.binding, self.keys = json.loads(canonical(binding)), dict(keys)
        self.transport, self.clock = transport, clock
        super().__init__(path, key=key, evidence_key=keys['verifier'], operator_key=keys['operator'], registry=None,
                         targets={}, verify_revocation=None, now_ns=now_ns)
        self.db.execute('CREATE TABLE IF NOT EXISTS document_claims (action TEXT PRIMARY KEY, request TEXT UNIQUE, ticket TEXT)')
        self.db.execute('CREATE TABLE IF NOT EXISTS document_authority (id INTEGER PRIMARY KEY CHECK(id=1), binding TEXT)')
        identity = digest({'binding': self.binding, 'keys': authority_identity(self.keys)})
        self.db.execute('INSERT OR IGNORE INTO document_authority VALUES (1,?)', (identity,))
        if self.db.execute('SELECT binding FROM document_authority WHERE id=1').fetchone()[0] != identity:
            self.db.close()
            raise BrokerDenied('stored Paperless authority differs')

    def register_target(self, *_args, **_kwargs):
        raise BrokerDenied('session targets unavailable in Paperless policy')

    advance_target = register_target

    def _safe_payload(self, intent):
        return intent if finite_intent(intent) else {}

    def _automatic(self, _intent, _event):
        return False

    def ingest(self, envelope):
        value = envelope.get('value', {}) if isinstance(envelope, dict) else {}
        if isinstance(value, dict) and 'policy' in value:
            read_grant(envelope, self.keys, self.now_ns())
        else:
            check(envelope, self.keys['verifier'], PREFLIGHT, PREFLIGHT_FIELDS)
        identity = digest(envelope)
        with self.lock:
            self.db.execute('INSERT OR IGNORE INTO evidence VALUES (?,?)', (identity, canonical(envelope).decode()))
        return identity

    def _envelope(self, identity):
        row = self.db.execute('SELECT value FROM evidence WHERE id=?', (identity,)).fetchone()
        if row:
            envelope = json.loads(row[0])
            if digest(envelope) == identity:
                return envelope
        raise BrokerDenied('Paperless evidence absent or changed')

    def _context(self, intent):
        if not finite_intent(intent):
            raise BrokerDenied('finite Paperless request required')
        envelope, preflight = (self._envelope(intent[field]) for field in ('grant_id', 'preflight_id'))
        grant = authority(intent, envelope, preflight, self.keys, self.binding, self.now_ns())
        if grant['restriction'] is not None:
            prior = self.db.execute('SELECT requests.state FROM document_claims JOIN requests ON requests.id=document_claims.request '
                                    'WHERE document_claims.action=? AND document_claims.request=?',
                                    (RESTRICT, grant['restriction'])).fetchone()
            if not prior or prior['state'] != 'verified':
                raise BrokerDenied('independently verified Paperless restriction required before restoration')
        self.clock.check(grant['broker_epoch'], grant['expires_ns'])
        return grant, envelope, preflight

    def _record_if(self, request, previous, state, result):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            changed = self.db.execute('UPDATE requests SET state=?,result=? WHERE id=? AND state=?',
                                      (state, canonical(result).decode(), request, previous)).rowcount
            if changed:
                self._event(request, state, result)
            self.db.execute('COMMIT')
        except Exception:
            self.db.execute('ROLLBACK')
            raise
        return self.get(request)

    def execute(self, request_id):
        with self.lock:
            row = self.db.execute('SELECT * FROM requests WHERE id=?', (request_id,)).fetchone()
            if not row or row['state'] != 'approved':
                return self.get(request_id)
            try:
                intent = self._bound_payload(row, request_id)
                grant, envelope, preflight = self._context(intent)
                approval = json.loads(row['approval'])
                allowed = checked_approval(approval, self.operator_key, request_id, self.now_ns())
                expiry = min(grant['expires_ns'], allowed['expires_ns'], self.now_ns() + 30 * NANOSECOND)
                self.clock.check(grant['broker_epoch'], expiry)
            except (BrokerDenied, KeyError, OSError, TypeError, ValueError):
                return self._record_if(request_id, 'approved', 'stale', {'dispatched': False})
            ticket = sign({'policy': POLICY_ID, 'request_id': request_id, 'intent': intent, 'grant': envelope,
                           'preflight': preflight, 'approval': approval, 'expires_ns': expiry}, self.key, DISPATCH)
            self.db.execute('BEGIN IMMEDIATE')
            try:
                available = self.db.execute('SELECT state FROM requests WHERE id=?', (request_id,)).fetchone()
                if available['state'] != 'approved':
                    self.db.execute('COMMIT')
                    return self.get(request_id)
                claimed = self.db.execute('INSERT OR IGNORE INTO document_claims VALUES (?,?,?)',
                                          (intent['action'], request_id, canonical(ticket).decode())).rowcount
                state = 'executing' if claimed else 'stale'
                result = {'ticket_id': digest(ticket)} if claimed else {'dispatched': False}
                self.db.execute('UPDATE requests SET state=?,result=? WHERE id=?', (state, canonical(result).decode(), request_id))
                self._event(request_id, state, result)
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
            if not claimed:
                return self.get(request_id)
            try:
                self.clock.check(grant['broker_epoch'], expiry)
            except (BrokerDenied, OSError):
                return self._record_if(request_id, 'executing', 'stale', {'dispatched': False})
            try:
                receipt = self.transport.dispatch(ticket)
                verify_receipt(receipt, ticket, self.keys, self.binding)
            except (BrokerDenied, KeyError, OSError, RuntimeError, TypeError, ValueError):
                return self.get(request_id)
            return self._record_if(request_id, 'executing', 'executed', {'receipt_id': digest(receipt)})

    def reconcile(self, request_id, proof):
        with self.lock:
            result = self.get(request_id)
            if result['state'] not in {'executing', 'executed'}:
                return result
            row = self.db.execute('SELECT ticket FROM document_claims WHERE request=?', (request_id,)).fetchone()
            try:
                ticket = json.loads(row['ticket'])
                receipt_envelope = self.transport.status(request_id)
                receipt = verify_receipt(receipt_envelope, ticket, self.keys, self.binding)
                if receipt['request_id'] != request_id:
                    raise BrokerDenied('Paperless claimed request differs')
                verify_proof(proof, receipt_envelope, receipt, self.keys['verifier'], self.binding, self.now_ns())
            except (BrokerDenied, KeyError, OSError, RuntimeError, TypeError, ValueError):
                return result
            effect = {'action': receipt['action'], 'receipt_id': digest(receipt_envelope), 'proof_id': digest(proof)}
            return self._record_if(request_id, result['state'], 'verified', effect)
