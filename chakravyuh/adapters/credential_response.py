"""Opt-in exact-key response. Legacy families and workload outcomes keep their domains."""

from hashlib import sha256
import json
import sqlite3
import time

from chakravyuh.adapters import application_ingress as ingress
from chakravyuh.adapters.workload import check, distinct_keys, sign
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import Broker, BrokerDenied

SITE_SELECTION_DOMAIN = b'CHAKRAVYUH-TWENTY-SITE-ENROLLMENT-v1\0'
SITE_ACTIVATION_DOMAIN = b'CHAKRAVYUH-TWENTY-SITE-ACTIVATION-v1\0'

POLICY = {
    'version': 'owned-application-credential-v2',
    'actions': ['revoke_registered_credential'],
    'automatic': [],
    'max_evidence_age_seconds': 120,
    'max_approval_seconds': 60,
}
POLICY_ID = digest(POLICY)
DOMAIN = b'CHAKRAVYUH-APP-CREDENTIAL-JOURNAL-v1\0'
APPROVAL_DOMAIN = b'CHAKRAVYUH-APP-CREDENTIAL-APPROVAL-v1\0'
CHECKPOINT_DOMAIN = b'CHAKRAVYUH-APP-CREDENTIAL-CHECKPOINT-v1\0'
GRANT_DOMAIN = b'CHAKRAVYUH-APP-CREDENTIAL-GRANT-v1\0'
PREFLIGHT_DOMAIN = b'CHAKRAVYUH-APP-CREDENTIAL-PREFLIGHT-v1\0'
TICKET_DOMAIN = b'CHAKRAVYUH-APP-CREDENTIAL-DISPATCH-v1\0'
RECEIPT_DOMAIN = b'CHAKRAVYUH-APP-CREDENTIAL-RECEIPT-v1\0'
PROOF_DOMAIN = b'CHAKRAVYUH-APP-CREDENTIAL-PROOF-v1\0'
GRANT_FIELDS = {
    'schema', 'policy', 'deployment', 'workspace', 'incident', 'revision',
    'credential', 'sibling', 'resource', 'writer', 'starts_ns', 'expires_ns', 'origin_sha256',
}
INTENT_FIELDS = {'action', 'grant_id', 'event_id', 'preflight_id'}
PREFLIGHT_FIELDS = {
    'schema', 'grant_id', 'event_id', 'recorded_ns', 'credential',
    'expires_at', 'target_ok', 'sibling_ok', 'origin_sha256',
}
APPROVAL_FIELDS = {'request_id', 'policy', 'expires_ns'}
TICKET_FIELDS = {
    'schema', 'request_id', 'policy', 'audience', 'expires_ns',
    'intent', 'grant', 'event', 'preflight', 'approval',
}
RECEIPT_FIELDS = {
    'schema', 'request_id', 'grant_id', 'policy', 'credential', 'workspace',
    'claimed_ns', 'dispatch_ns', 'completed_ns', 'revoked_at', 'expires_at', 'origin_sha256',
}
PROOF_FIELDS = {
    'schema', 'request_id', 'grant_id', 'receipt_id', 'credential', 'workspace',
    'revoked_at', 'expires_at', 'samples', 'business_continued', 'origin_sha256',
}
SAMPLE_FIELDS = {'recorded_ns', 'target_status', 'target_record_bytes', 'sibling_ok'}


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


ELAPSED_SCHEMA = 'application-credential-grant-elapsed-v1'


def authenticated_grant(envelope, owner):
    value = envelope.get('value') if isinstance(envelope, dict) else None
    strict = isinstance(value, dict) and value.get('schema') == ELAPSED_SCHEMA
    fields = GRANT_FIELDS | {'broker_epoch', 'writer_epoch'} if strict else GRANT_FIELDS
    grant = check(envelope, owner, GRANT_DOMAIN, fields)
    if strict:
        check_epochs(grant)
    return grant


def check_epochs(grant):
    if (not all(matches(ingress.REF, grant[k]) for k in ('broker_epoch', 'writer_epoch'))
            or grant['broker_epoch'] == grant['writer_epoch']):
        raise BrokerDenied('independent process challenges required')


def live_deadline(grant, clock, role, expires):
    strict = grant['schema'] == ELAPSED_SCHEMA
    if strict != (clock is not None):
        raise BrokerDenied('live deadline profile differs')
    if strict:
        clock.check(grant[role + '_epoch'], min(grant['expires_ns'], expires))


def read_grant(envelope, owner, now):
    return validate_grant(authenticated_grant(envelope, owner), now)


def validate_grant(grant, now):
    if (grant['schema'] not in ('application-credential-grant-v1', ELAPSED_SCHEMA) or grant['policy'] != POLICY_ID
            or not all(matches(ingress.REF, grant[k]) for k in ('deployment', 'incident', 'writer'))
            or not all(matches(ingress.UUID, grant[k]) for k in
                       ('credential', 'sibling', 'resource', 'workspace'))
            or grant['credential'] == grant['sibling']
            or not all(matches(ingress.HEX, grant[name]) for name in ('revision', 'origin_sha256'))
            or type(grant['starts_ns']) is not int or type(grant['expires_ns']) is not int
            or not grant['starts_ns'] <= now < grant['expires_ns']
            or grant['expires_ns'] - grant['starts_ns'] > 600_000_000_000):
        raise BrokerDenied('owner credential grant is unavailable')
    return grant


def finite_intent(intent):
    return (isinstance(intent, dict)
            and (set(intent) == INTENT_FIELDS or (
                set(intent) == INTENT_FIELDS | {'activation_sha256'}
                and matches(ingress.HEX, intent['activation_sha256'])))
            and intent['action'] in POLICY['actions']
            and all(matches(ingress.HEX, intent[k]) for k in INTENT_FIELDS - {'action'}))


def request_identity(intent):
    return sha256(POLICY_ID.encode() + canonical(intent)).hexdigest()


def read_event(envelope, public):
    value = check(envelope, public, ingress.DECISION_DOMAIN, {'sequence', 'previous', 'decision'})
    if (type(value['sequence']) is not int or value['sequence'] < 1
            or not matches(ingress.HEX, value['previous'])
            or not ingress.validate_decision(value)
            or value['decision']['verdict'] != 'workload_mismatch'):
        raise BrokerDenied('eligible ingress violation required')
    return value['decision']


def fresh(stamp, now, maximum=120_000_000_000):
    return type(stamp) is int and 0 <= now - stamp <= maximum


def context(intent, grant_envelope, event_envelope, preflight_envelope, keys, now):
    if not finite_intent(intent) or any(intent[name] != digest(envelope) for name, envelope in (
        ('grant_id', grant_envelope), ('event_id', event_envelope), ('preflight_id', preflight_envelope),
    )):
        raise BrokerDenied('credential action binding differs')
    grant = read_grant(grant_envelope, keys['owner'], now)
    event = read_event(event_envelope, keys['witness'])
    if (any(event[k] != grant[k] for k in (
            'deployment', 'incident', 'revision', 'resource', 'workspace', 'credential'))
            or event['recorded_ns'] < grant['starts_ns'] or not fresh(event['recorded_ns'], now)):
        raise BrokerDenied('violation outside active grant')
    preflight = check(preflight_envelope, keys['verifier'], PREFLIGHT_DOMAIN, PREFLIGHT_FIELDS)
    if (preflight['schema'] != 'application-credential-preflight-v1'
            or any(preflight[k] != intent[k] for k in ('grant_id', 'event_id'))
            or any(preflight[k] != grant[k] for k in ('credential', 'origin_sha256'))
            or preflight['target_ok'] is not True or preflight['sibling_ok'] is not True
            or not fresh(preflight['recorded_ns'], now)
            or preflight['recorded_ns'] < event['recorded_ns']
            or ingress.expiry_ns(preflight['expires_at']) <= now):
        raise BrokerDenied('current native positive controls required')
    return grant, preflight


def verify_approval(envelope, operator, request_id, now):
    value = check(envelope, operator, APPROVAL_DOMAIN, APPROVAL_FIELDS)
    if (value['request_id'] != request_id or value['policy'] != POLICY_ID
            or type(value['expires_ns']) is not int
            or not 0 < value['expires_ns'] - now <= 60_000_000_000):
        raise BrokerDenied('credential operator approval expired or mismatched')
    return value


def verify_ticket(envelope, keys, active_grant, audience, now):
    value = check(envelope, keys['broker'], TICKET_DOMAIN, TICKET_FIELDS)
    if (value['schema'] != 'application-credential-dispatch-v1' or value['policy'] != POLICY_ID
            or value['audience'] != audience or value['grant'] != active_grant
            or not finite_intent(value['intent'])
            or value['request_id'] != request_identity(value['intent'])
            or type(value['expires_ns']) is not int
            or not 0 < value['expires_ns'] - now <= 30_000_000_000):
        raise BrokerDenied('invalid credential dispatch')
    grant, preflight = context(value['intent'], value['grant'], value['event'],
                               value['preflight'], keys, now)
    approval = verify_approval(value['approval'], keys['operator'], value['request_id'], now)
    if (grant['writer'] != audience
            or value['expires_ns'] > min(approval['expires_ns'], grant['expires_ns'])):
        raise BrokerDenied('credential dispatch audience or expiry differs')
    return value, grant, preflight


def verify_receipt(envelope, public, intent, grant, request_id, expires_at):
    result = check(envelope, public, RECEIPT_DOMAIN, RECEIPT_FIELDS)
    if (result['schema'] != 'application-credential-receipt-v1' or result['request_id'] != request_id
            or result['policy'] != POLICY_ID or result['grant_id'] != intent['grant_id']
            or any(result[k] != grant[k] for k in ('credential', 'workspace', 'origin_sha256'))
            or not all(type(result[k]) is int for k in ('claimed_ns', 'dispatch_ns', 'completed_ns'))
            or not grant['starts_ns'] <= result['claimed_ns'] <= result['dispatch_ns'] <= result['completed_ns']
            or result['dispatch_ns'] >= grant['expires_ns']
            or result['expires_at'] != expires_at
            or not result['dispatch_ns'] - 1_000_000_000 <= ingress.expiry_ns(result['revoked_at'])
            <= result['completed_ns'] + 1_000_000_000):
        raise BrokerDenied('native credential receipt disagrees')
    return result


def verify_proof(envelope, public, signed_receipt, receipt):
    proof = check(envelope, public, PROOF_DOMAIN, PROOF_FIELDS)
    if (proof['schema'] != 'application-credential-proof-v1'
            or any(proof[k] != receipt[k] for k in (
                'request_id', 'grant_id', 'credential', 'workspace', 'revoked_at', 'expires_at',
                'origin_sha256'))
            or proof['receipt_id'] != digest(signed_receipt) or proof['business_continued'] is not True
            or not isinstance(proof['samples'], list) or len(proof['samples']) != 3):
        raise BrokerDenied('independent credential proof disagrees')
    previous = receipt['completed_ns']
    for sample in proof['samples']:
        if (set(sample) != SAMPLE_FIELDS
                or sample['target_status'] not in {401, 403}
                or type(sample['target_record_bytes']) is not int or sample['target_record_bytes'] != 0
                or sample['sibling_ok'] is not True or type(sample['recorded_ns']) is not int
                or not previous <= sample['recorded_ns'] < ingress.expiry_ns(receipt['expires_at'])):
            raise BrokerDenied('native denial or positive control unverified')
        previous = sample['recorded_ns']
    if previous - proof['samples'][0]['recorded_ns'] < 2_000_000_000:
        raise BrokerDenied('verification interval too short')
    return proof


class DispatchNotSent(OSError):
    """The transport failed its local prerequisite before initiating a writer request."""


class CredentialBroker(Broker):
    policy, policy_id = POLICY, POLICY_ID
    journal_domain, approval_domain = DOMAIN, APPROVAL_DOMAIN
    checkpoint_domain, source_domain = CHECKPOINT_DOMAIN, ingress.DECISION_DOMAIN

    def __init__(self, path, *, active_grant, key, keys, transport, now_ns=time.time_ns, deadline_clock=None,
                 activation_sha256=None, journal_root=None, require_existing=False):
        if set(keys) != {'owner', 'witness', 'operator', 'receipt', 'verifier'}:
            raise BrokerDenied('finite credential authority required')
        distinct_keys([key.public_key(), *keys.values()])
        if activation_sha256 is not None and (
            not matches(ingress.HEX, activation_sha256) or deadline_clock is None
        ):
            raise BrokerDenied('site activation requires a pinned elapsed credential authority')
        self.active_grant = active_grant
        self.activation_sha256 = activation_sha256
        self.keys = keys
        self.deadline_clock = deadline_clock
        self.transport = transport
        super().__init__(path, key=key, evidence_key=keys['witness'], operator_key=keys['operator'],
                         registry=None, targets={}, verify_revocation=None, now_ns=now_ns, journal_root=journal_root,
                         require_existing=require_existing)
        self.db.execute('CREATE TABLE IF NOT EXISTS credential_claims ('
                        'deployment TEXT, workspace TEXT, credential TEXT, request TEXT UNIQUE, '
                        'grant TEXT NOT NULL, PRIMARY KEY(deployment, workspace, credential))')
        self.db.execute('CREATE TABLE IF NOT EXISTS credential_authority '
                        '(id INTEGER PRIMARY KEY CHECK(id=1), binding TEXT)')
        binding_fields = {name: public.public_bytes_raw().hex() for name, public in
                          (keys | {'broker': key.public_key()}).items()}
        if activation_sha256 is not None:
            binding_fields['activation_sha256'] = activation_sha256
        binding = digest(binding_fields)
        self.db.execute('INSERT OR IGNORE INTO credential_authority VALUES(1,?)', (binding,))
        if self.db.execute('SELECT binding FROM credential_authority WHERE id=1').fetchone()[0] != binding:
            self.db.close()
            raise BrokerDenied('stored credential authority differs')

    def register_target(self, *args, **kwargs):
        raise BrokerDenied('fixture session targets are outside the credential profile')

    advance_target = register_target

    def _automatic(self, intent, event):
        return False

    def _safe_payload(self, intent):
        return intent if finite_intent(intent) else {}

    def ingest(self, envelope):
        decision = envelope.get('value', {})
        if 'decision' in decision:
            read_event(envelope, self.keys['witness'])
        else:
            check(envelope, self.keys['verifier'], PREFLIGHT_DOMAIN, PREFLIGHT_FIELDS)
        identity = digest(envelope)
        with self.lock:
            self.db.execute('INSERT OR IGNORE INTO evidence VALUES (?,?)',
                            (identity, canonical(envelope).decode()))
        return identity

    def envelope(self, identity):
        row = self.db.execute('SELECT value FROM evidence WHERE id=?', (identity,)).fetchone()
        if not row:
            raise BrokerDenied('referenced credential evidence is absent')
        value = json.loads(row['value'])
        if digest(value) != identity:
            raise BrokerDenied('stored credential evidence differs')
        return value

    def material(self, intent):
        if not finite_intent(intent) or intent.get('activation_sha256') != self.activation_sha256:
            raise BrokerDenied('credential intent differs from broker activation')
        return (self.active_grant(), self.envelope(intent['event_id']),
                self.envelope(intent['preflight_id']))

    def _context(self, intent):
        try:
            return context(intent, *self.material(intent), self.keys, self.now_ns())
        except (OSError, KeyError, TypeError, ValueError, RecursionError) as error:
            raise BrokerDenied('credential context unavailable') from error

    def describe(self, request_id):
        with self.lock:
            row = self.db.execute('SELECT * FROM requests WHERE id=?', (request_id,)).fetchone()
            if not row or row['state'] == 'denied':
                raise BrokerDenied('credential intent unavailable')
            intent = self._bound_payload(row, request_id)
            if not finite_intent(intent):
                raise BrokerDenied('stored credential intent invalid')
            claim = self.db.execute('SELECT grant FROM credential_claims WHERE request=?',
                                    (request_id,)).fetchone()
            envelope = json.loads(claim['grant']) if claim else self.active_grant()
            if digest(envelope) != intent['grant_id']:
                raise BrokerDenied('credential issuer authority differs')
            grant = authenticated_grant(envelope, self.keys['owner'])
            return self.get(request_id) | {'intent': intent | {
                name: grant[name] for name in ('deployment', 'workspace', 'credential',
                                               'incident', 'revision', 'origin_sha256')
            }}

    def record_result(self, request_id, permitted_states, state, result):
        with self.lock:
            self.db.execute('BEGIN IMMEDIATE')
            try:
                placeholders = ','.join('?' for _ in permitted_states)
                changed = self.db.execute(
                    f'UPDATE requests SET state=?,result=? WHERE id=? AND state IN ({placeholders})',
                    (state, canonical(result).decode(), request_id, *permitted_states),
                ).rowcount
                if changed:
                    self._event(request_id, state, result)
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
            return self.get(request_id)

    def execute(self, request_id):
        with self.lock:
            row = self.db.execute('SELECT * FROM requests WHERE id=?', (request_id,)).fetchone()
            if not row or row['state'] != 'approved':
                return self.get(request_id)
            try:
                intent = self._bound_payload(row, request_id)
                approval = json.loads(row['approval'])
                approval_value = verify_approval(approval, self.operator_key, request_id, self.now_ns())
                grant_envelope, event, preflight_envelope = self.material(intent)
                grant, preflight = context(intent, grant_envelope, event, preflight_envelope,
                                           self.keys, self.now_ns())
                live_deadline(grant, self.deadline_clock, 'broker', approval_value['expires_ns'])
            except (BrokerDenied, OSError, KeyError, TypeError, ValueError):
                return self.record_result(request_id, ('approved',), 'stale', {'dispatched': False})
            self.db.execute('BEGIN IMMEDIATE')
            try:
                claimed = self.db.execute(
                    "UPDATE requests SET state='executing' WHERE id=? AND state='approved'",
                    (request_id,),
                ).rowcount
                if not claimed:
                    self.db.execute('ROLLBACK')
                    return self.get(request_id)
                self.db.execute('INSERT INTO credential_claims VALUES(?,?,?,?,?)',
                                (grant['deployment'], grant['workspace'], grant['credential'],
                                 request_id, canonical(grant_envelope).decode()))
                claim = {'target': grant['credential'], 'grant_id': intent['grant_id']}
                if self.activation_sha256 is not None:
                    claim['activation_sha256'] = self.activation_sha256
                self._event(request_id, 'executing', claim)
                self.db.execute('COMMIT')
            except sqlite3.IntegrityError:
                self.db.execute('ROLLBACK')
                return self.record_result(request_id, ('approved',), 'stale', {'dispatched': False})
            except Exception:
                self.db.execute('ROLLBACK')
                raise

            ticket = sign({
                'schema': 'application-credential-dispatch-v1', 'policy': POLICY_ID,
                'request_id': request_id, 'audience': grant['writer'], 'intent': intent,
                'expires_ns': min(grant['expires_ns'], approval_value['expires_ns'],
                                  self.now_ns() + 30_000_000_000),
                'grant': grant_envelope, 'event': event, 'preflight': preflight_envelope,
                'approval': approval,
            }, self.key, TICKET_DOMAIN)
            try:
                if self.deadline_clock is not None and self.active_grant() != grant_envelope:
                    raise BrokerDenied('owner retired the claimed grant')
                live_deadline(grant, self.deadline_clock, 'broker', ticket['value']['expires_ns'])
            except (BrokerDenied, OSError, ValueError):
                return self.record_result(request_id, ('executing',), 'stale', {'dispatched': False})
            try:
                receipt = self.transport.dispatch(ticket)
                verify_receipt(receipt, self.keys['receipt'], intent, grant, request_id,
                               preflight['expires_at'])
            except DispatchNotSent:
                return self.record_result(request_id, ('executing',), 'stale', {'dispatched': False})
            except Exception:
                return self.record_result(request_id, ('executing',), 'executing',
                                          {'effect': 'unknown', 'dispatched': True})
            return self.record_result(request_id, ('executing',), 'executed',
                                      {'receipt_id': digest(receipt), 'effect': 'awaiting_verification'})

    def reconcile(self, request_id, proof=None):
        with self.lock:
            row = self.db.execute('SELECT * FROM requests WHERE id=?', (request_id,)).fetchone()
            if not row or row['state'] not in {'executing', 'executed'}:
                return self.get(request_id)
            intent = self._bound_payload(row, request_id)
            try:
                claim = self.db.execute('SELECT grant FROM credential_claims WHERE request=?',
                                        (request_id,)).fetchone()
                grant_envelope = json.loads(claim['grant'])
                if digest(grant_envelope) != intent['grant_id']:
                    raise BrokerDenied('stored credential claim differs')
                grant = authenticated_grant(grant_envelope, self.keys['owner'])
                preflight = check(self.envelope(intent['preflight_id']), self.keys['verifier'],
                                  PREFLIGHT_DOMAIN, PREFLIGHT_FIELDS)
                receipt = self.transport.status(request_id)
                native = verify_receipt(receipt, self.keys['receipt'], intent, grant, request_id,
                                        preflight['expires_at'])
                # Validate the original authority when the native action ran.
                # A current expiry must not invalidate correctly archived proof.
                event = self.envelope(intent['event_id'])
                context(intent, grant_envelope, event, self.envelope(intent['preflight_id']),
                        self.keys, native['dispatch_ns'])
                verify_approval(json.loads(row['approval']), self.operator_key, request_id,
                                native['dispatch_ns'])
                verify_proof(proof, self.keys['verifier'], receipt, native)
            except (BrokerDenied, OSError, KeyError, TypeError, ValueError):
                return self.record_result(request_id, (row['state'],), row['state'],
                                          {'effect': 'unknown', 'dispatched': True})
            return self.record_result(request_id, ('executing', 'executed'), 'verified', {
                'effect': 'native_credential_revocation_verified',
                'receipt_id': digest(receipt), 'proof_id': digest(proof),
                'scope': 'exact_key_and_verified_reads',
            })
