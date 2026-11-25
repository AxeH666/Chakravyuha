"""Opt-in owned-lab workload policy. No session-family or intrusion semantics.

Owner window, operator approval, broker ticket and verifier proof have separate
keys/domains. All endpoints, keys and storage paths are owner configuration.
"""

import http.client
from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
import socket
import time
import urllib.parse

from cryptography.exceptions import InvalidSignature

from chakravyuh.adapters.docker import binding, verify_observation
from chakravyuh.adapters.registry import (
    RegistrationDenied, identifier, lifecycle, name, read_current,
)
from chakravyuh.decision_log import _private
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import Broker, BrokerDenied
from chakravyuh.transport_budget import Deadline, Response, addresses, Exhausted

POLICY = {'version': 'owned-docker-workload-v1', 'actions': ['stop_registered_workload'],
          'automatic': [], 'max_evidence_age_seconds': 120, 'max_approval_seconds': 60,
          'outcome': 'WORKLOAD_INSTANCE_STOPPED', 'scope': 'authorized_lab_suspension'}
POLICY_ID = digest(POLICY)
DOMAIN = b'CHAKRAVYUH-WORKLOAD-BROKER-v1\0'
APPROVAL_DOMAIN = b'CHAKRAVYUH-WORKLOAD-APPROVAL-v1\0'
CHECKPOINT_DOMAIN = b'CHAKRAVYUH-WORKLOAD-CHECKPOINT-v1\0'
WINDOW_DOMAIN = b'CHAKRAVYUH-WORKLOAD-WINDOW-v1\0'
TICKET_DOMAIN = b'CHAKRAVYUH-WORKLOAD-DISPATCH-v1\0'
RECEIPT_DOMAIN = b'CHAKRAVYUH-WORKLOAD-RECEIPT-v1\0'
PROBE_DOMAIN = b'CHAKRAVYUH-WORKLOAD-PROBE-v1\0'


def sign(value, key, domain):
    return {'value': value, 'signature': key.sign(domain + canonical(value)).hex()}


def check(envelope, public, domain, fields, limit=16384):
    try:
        if (not isinstance(envelope, dict) or set(envelope) != {'value', 'signature'}
                or len(canonical(envelope)) > limit or not isinstance(envelope['value'], dict)
                or set(envelope['value']) != fields):
            raise ValueError('finite signed object required')
        public.verify(bytes.fromhex(envelope['signature']), domain + canonical(envelope['value']))
        return envelope['value']
    except (InvalidSignature, KeyError, TypeError, ValueError, RecursionError) as error:
        raise BrokerDenied('signed workload object unverified') from error


WINDOW_FIELDS = {'schema', 'window_id', 'system_id', 'revision', 'registration_sha256',
                 'component_id', 'native_id', 'binding_sha256', 'starts_ns', 'expires_ns',
                 'grace_seconds', 'probe_config_sha256', 'exclusive_lifecycle', 'policy'}
PAYLOAD_FIELDS = {'action', 'system_id', 'revision', 'registration_sha256', 'component_id',
                  'native_id', 'binding_sha256', 'window_id', 'evidence_id', 'preflight_id'}
PRE_FIELDS = {'schema', 'window_id', 'registration_sha256', 'native_id', 'evidence_id',
              'probe_config_sha256', 'recorded_ns', 'target_ok', 'control_ok'}
RECEIPT_FIELDS = {'schema', 'request_id', 'policy', 'payload_sha256', 'window_sha256',
                  'claimed_ns', 'dispatch_ns', 'completed_ns', 'effect', 'native_id', 'before_started_at'}


def component_for(config, payload):
    try:
        row = next(c for c in config['components'] if c['id'] == payload['component_id'])
        if (config['system_id'] != payload['system_id'] or config['revision'] != payload['revision']
                or row['kind'] != 'workload' or row['native_id'] != payload['native_id']
                or row['binding_sha256'] != payload['binding_sha256']
                or row['binding']['restart']['Name'] != 'no'):
            raise ValueError('workload binding')
        return row
    except (KeyError, StopIteration, TypeError, ValueError) as error:
        raise BrokerDenied('workload is not eligible') from error


def valid_window(envelope, public):
    value = check(envelope, public, WINDOW_DOMAIN, WINDOW_FIELDS)
    if (value['schema'] != 'workload-window-v1' or value['policy'] != POLICY_ID
            or not identifier(value['window_id']) or not identifier(value['system_id'])
            or type(value['revision']) is not int or value['revision'] < 1
            or any(not identifier(value[k], 64) for k in
                   ('registration_sha256', 'binding_sha256', 'native_id', 'probe_config_sha256'))
            or not name(value['component_id']) or value['exclusive_lifecycle'] is not True
            or type(value['starts_ns']) is not int or type(value['expires_ns']) is not int
            or not 0 < value['expires_ns'] - value['starts_ns'] <= 3_600_000_000_000
            or type(value['grace_seconds']) is not int or not 1 <= value['grace_seconds'] <= 120):
        raise BrokerDenied('owner window invalid')
    return value


class Windows:
    """Separate local owner registration. Helper/broker have read-only access."""
    def __init__(self, registry):
        self.registry = registry
        with registry.connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS workload_windows '
                       '(id TEXT PRIMARY KEY, envelope TEXT NOT NULL, active INTEGER NOT NULL)')

    def enroll(self, envelope):
        value = valid_window(envelope, self.registry.owner_public)
        with lifecycle(self.registry.path), self.registry.connect() as db:
            current = self.registry.current(value['system_id'])
            if digest(current) != value['registration_sha256']:
                raise BrokerDenied('window registration differs')
            component_for(current['value'], value)
            db.execute('INSERT INTO workload_windows VALUES (?,?,1)',
                       (value['window_id'], canonical(envelope).decode()))

    def retire(self, window_id):
        with lifecycle(self.registry.path), self.registry.connect() as db:
            if db.execute('UPDATE workload_windows SET active=0 WHERE id=? AND active=1',
                          (window_id,)).rowcount != 1:
                raise BrokerDenied('window not active')


def read_window(path, public, window_id, *, historical=False):
    if not identifier(window_id):
        raise BrokerDenied('window identity')
    _private(Path(path))
    db = sqlite3.connect(Path(path).absolute().as_uri() + '?mode=ro', uri=True, timeout=2)
    try:
        row = db.execute('SELECT envelope FROM workload_windows WHERE id=?' + ('' if historical else ' AND active=1'),
                         (window_id,)).fetchone()
    finally:
        db.close()
    if not row:
        raise BrokerDenied('owner window inactive')
    envelope = json.loads(row[0])
    valid_window(envelope, public)
    return envelope


def finite_payload(payload):
    return (isinstance(payload, dict) and set(payload) == PAYLOAD_FIELDS
            and payload['action'] == 'stop_registered_workload'
            and identifier(payload['system_id']) and identifier(payload['window_id'])
            and name(payload['component_id']) and type(payload['revision']) is int
            and 1 <= payload['revision'] < 2**31
            and all(identifier(payload[k], 64) for k in
                    ('registration_sha256', 'binding_sha256', 'native_id', 'evidence_id', 'preflight_id')))


def context(path, owner_public, observation_public, verifier_public, payload, evidence, preflight, now):
    if not finite_payload(payload):
        raise BrokerDenied('finite workload request required')
    registration = read_current(path, owner_public, payload['system_id'])
    if digest(registration) != payload['registration_sha256']:
        raise BrokerDenied('registration moved')
    component = component_for(registration['value'], payload)
    window = read_window(path, owner_public, payload['window_id'])
    rule = window['value']
    if (any(rule[k] != payload[k] for k in ('system_id', 'revision', 'registration_sha256',
                                             'component_id', 'native_id', 'binding_sha256'))
            or not rule['starts_ns'] <= now < rule['expires_ns']):
        raise BrokerDenied('window context or time differs')
    observation = verify_observation(evidence, observation_public, registration, now_ns=now)
    if (digest(evidence) != payload['evidence_id'] or observation['component_id'] != component['id']
            or observation['identity'] != 'matched' or observation['state'] != 'running'
            or not rule['starts_ns'] <= observation['recorded_ns'] < rule['expires_ns']):
        raise BrokerDenied('no fresh running policy mismatch inside window')
    probe = check(preflight, verifier_public, PROBE_DOMAIN, PRE_FIELDS)
    if (digest(preflight) != payload['preflight_id'] or probe['schema'] != 'workload-preflight-v1'
            or any(probe[k] != payload[k] for k in
                   ('window_id', 'registration_sha256', 'native_id', 'evidence_id'))
            or probe['probe_config_sha256'] != rule['probe_config_sha256']
            or type(probe['recorded_ns']) is not int
            or not observation['received_ns'] <= probe['recorded_ns'] <= now
            or not 0 <= now - probe['recorded_ns'] <= 120_000_000_000
            or probe['target_ok'] is not True or probe['control_ok'] is not True):
        raise BrokerDenied('reachable precondition unverified')
    return registration, window, component


def approval_verified(envelope, public, request_id, now):
    value = check(envelope, public, APPROVAL_DOMAIN, {'request_id', 'policy', 'expires_ns'}, 1024)
    if (value['request_id'] != request_id or value['policy'] != POLICY_ID
            or type(value['expires_ns']) is not int
            or not 0 < value['expires_ns'] - now <= 60_000_000_000):
        raise BrokerDenied('operator approval stale or wrong intent')


class WorkloadBroker(Broker):
    policy, policy_id = POLICY, POLICY_ID
    journal_domain, approval_domain, checkpoint_domain = DOMAIN, APPROVAL_DOMAIN, CHECKPOINT_DOMAIN

    def __init__(self, path, *, key, evidence_key, operator_key, registry, verifier_key,
                 transport, receipt_key, now_ns=time.time_ns):
        self.verifier_key, self.transport, self.receipt_key = verifier_key, transport, receipt_key
        distinct_keys([key.public_key(), evidence_key, operator_key, registry.owner_public, verifier_key, receipt_key])
        super().__init__(path, key=key, evidence_key=evidence_key, operator_key=operator_key,
                         registry=registry, targets={}, verify_revocation=None, now_ns=now_ns)
        self.db.execute('CREATE TABLE IF NOT EXISTS reservations '
                        '(engine TEXT, native TEXT, request TEXT UNIQUE, window TEXT UNIQUE, '
                        'PRIMARY KEY(engine,native))')
        self.db.execute('CREATE TABLE IF NOT EXISTS workload_authority '
                        '(id INTEGER PRIMARY KEY CHECK(id=1),value TEXT)')
        authority = digest({'policy': POLICY_ID, **{name: public.public_bytes_raw().hex()
            for name,public in {'broker':key.public_key(),'observation':evidence_key,'operator':operator_key,
                                'owner':registry.owner_public,'verifier':verifier_key,'receipt':receipt_key}.items()}})
        self.db.execute('INSERT OR IGNORE INTO workload_authority VALUES(1,?)', (authority,))
        if self.db.execute('SELECT value FROM workload_authority WHERE id=1').fetchone()[0] != authority:
            self.db.close()
            raise BrokerDenied('broker stored authority differs')

    def _safe_payload(self, payload):
        return payload if finite_payload(payload) else {}

    def ingest(self, envelope):
        try:
            if not isinstance(envelope, dict) or len(canonical(envelope)) > 16384:
                raise BrokerDenied('bounded evidence required')
            value = envelope.get('value', {}).get('decision')
            if value:
                registration = self.registry.current(value['system_id'])
                verify_observation(envelope, self.evidence_key, registration, now_ns=self.now_ns())
            else:
                probe = check(envelope, self.verifier_key, PROBE_DOMAIN, PRE_FIELDS)
                if (type(probe['recorded_ns']) is not int
                        or not 0 <= self.now_ns() - probe['recorded_ns'] <= 120_000_000_000):
                    raise BrokerDenied('preflight stale')
            identity = digest(envelope)
            with self.lock:
                self.db.execute('INSERT OR IGNORE INTO evidence VALUES (?,?)',
                                (identity, canonical(envelope).decode()))
            return identity
        except (RegistrationDenied, KeyError, TypeError, ValueError) as error:
            raise BrokerDenied('workload evidence unverified') from error

    def _envelope(self, identity):
        row = self.db.execute('SELECT value FROM evidence WHERE id=?', (identity,)).fetchone()
        if not row or digest(json.loads(row[0])) != identity:
            raise BrokerDenied('stored workload evidence missing or changed')
        return json.loads(row[0])

    def _context(self, payload):
        try:
            if not finite_payload(payload):
                raise BrokerDenied('finite workload request required')
            return context(self.registry.path, self.registry.owner_public, self.evidence_key,
                           self.verifier_key, payload, self._envelope(payload['evidence_id']),
                           self._envelope(payload['preflight_id']), self.now_ns())
        except (RegistrationDenied, KeyError, TypeError, ValueError) as error:
            raise BrokerDenied('workload context invalid') from error

    def _automatic(self, payload, event):
        return False

    def register_target(self, *args, **kwargs):
        raise BrokerDenied('session targets unavailable in workload profile')

    advance_target = register_target

    def _stale_approved(self, request_id, reason):
        """Only an undispatched approved request can become stale here.

        Another broker connection may have consumed the same request since
        this caller read it. Preserve executing/executed/verified state.
        """
        result = {'reason':reason, 'dispatched':False}
        self.db.execute('BEGIN IMMEDIATE')
        try:
            changed = self.db.execute("UPDATE requests SET state='stale',result=? WHERE id=? AND state='approved'",
                (canonical(result).decode(),request_id)).rowcount
            if changed:
                self._event(request_id,'stale',result)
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
                payload = self._bound_payload(row, request_id)
                registration, window, _ = self._context(payload)
                approval_verified(json.loads(row['approval']), self.operator_key, request_id, self.now_ns())
            except (RegistrationDenied, BrokerDenied, TypeError, ValueError):
                return self._stale_approved(request_id, 'context_or_approval_invalid')
            self.db.execute('BEGIN IMMEDIATE')
            try:
                live = self.db.execute('SELECT state FROM requests WHERE id=?',(request_id,)).fetchone()
                if not live or live['state'] != 'approved':
                    self.db.execute('COMMIT')
                    return self.get(request_id)
                self.db.execute('INSERT INTO reservations VALUES (?,?,?,?)',
                    (registration['value']['engine']['id'], payload['native_id'], request_id, payload['window_id']))
                changed = self.db.execute("UPDATE requests SET state='executing' WHERE id=? AND state='approved'", (request_id,)).rowcount
                if changed != 1:
                    raise BrokerDenied('request claim moved')
                self._event(request_id, 'executing', {'action': payload['action'], 'native_id': payload['native_id'],
                    'window_id': payload['window_id'], 'window_sha256': digest(window)})
                self.db.execute('COMMIT')
            except (sqlite3.IntegrityError, BrokerDenied):
                self.db.execute('ROLLBACK')
                return self._stale_approved(request_id, 'target_or_window_already_reserved')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
            ticket = sign({'schema': 'workload-dispatch-v1', 'request_id': request_id,
                'policy': POLICY_ID, 'audience': registration['value']['adapter_id'],
                'expires_ns': min(self.now_ns()+30_000_000_000, window['value']['expires_ns'],
                                  json.loads(row['approval'])['value']['expires_ns']),
                'payload': payload, 'approval': json.loads(row['approval']),
                'evidence': self._envelope(payload['evidence_id']),
                'preflight': self._envelope(payload['preflight_id'])}, self.key, TICKET_DOMAIN)
            try:
                receipt = self.transport.dispatch(ticket)
                self._receipt(receipt, payload, request_id)
                self._transition(request_id, 'executed', {'receipt_sha256': digest(receipt), 'effect': 'awaiting_independent_verification'})
            except Exception:
                self._transition(request_id, 'executing', {'reason': 'dispatch_result_unverified', 'effect': 'unknown', 'dispatched': True})
            return self.get(request_id)

    def _receipt(self, envelope, payload, request_id):
        value = check(envelope, self.receipt_key, RECEIPT_DOMAIN, RECEIPT_FIELDS)
        if (value['schema'] != 'workload-receipt-v1' or value['policy'] != POLICY_ID
                or value['request_id'] != request_id or value['payload_sha256'] != digest(payload)
                or value['native_id'] != payload['native_id'] or value['effect'] != 'stop_api_completed'
                or any(type(value[k]) is not int for k in ('claimed_ns','dispatch_ns','completed_ns'))
                or not 0 < value['claimed_ns'] <= value['dispatch_ns'] <= value['completed_ns'] <= self.now_ns()):
            raise BrokerDenied('native receipt context invalid')
        return value

    def reconcile(self, request_id, proof=None):
        with self.lock:
            row = self.db.execute('SELECT * FROM requests WHERE id=?', (request_id,)).fetchone()
            if not row or row['state'] not in {'executing', 'executed', 'verified'}:
                return self.get(request_id)
            try:
                payload = self._bound_payload(row, request_id)
                registration = self.registry.current(payload['system_id'])
                if digest(registration) != payload['registration_sha256']:
                    raise BrokerDenied('registration moved after dispatch')
                receipt = self.transport.status(request_id)
                native = self._receipt(receipt, payload, request_id)
                window = read_window(self.registry.path, self.registry.owner_public, payload['window_id'], historical=True)
                rule = window['value']
                preflight = self._envelope(payload['preflight_id'])['value']
                approval = json.loads(row['approval'])['value']
                claimed = self.db.execute("SELECT json_extract(envelope,'$.value.recorded_ns') FROM journal "
                    "WHERE json_extract(envelope,'$.value.request_id')=? AND json_extract(envelope,'$.value.state')='executing' "
                    'ORDER BY sequence LIMIT 1', (request_id,)).fetchone()
                if (not claimed or not claimed[0] <= native['claimed_ns']
                        or native['window_sha256'] != digest(window)
                        or not rule['starts_ns'] <= native['dispatch_ns'] < min(rule['expires_ns'], approval['expires_ns'])
                        or preflight['recorded_ns'] > native['claimed_ns']
                        or preflight['probe_config_sha256'] != rule['probe_config_sha256']
                        or proof['value']['probe_config_sha256'] != rule['probe_config_sha256']):
                    raise BrokerDenied('dispatch/probe chronology or owner context invalid')
                verify_effect(proof, self.verifier_key, self.evidence_key, registration,
                              payload, request_id, receipt, native, self.now_ns())
                self._transition(request_id, 'verified', {'outcome': 'WORKLOAD_INSTANCE_STOPPED',
                    'scope': 'authorized_lab_suspension', 'native_id': payload['native_id'],
                    'receipt_sha256': digest(receipt), 'verification_sha256': digest(proof),
                    'intrusion_detection': 'not_established', 'credential_revocation': 'not_asserted'})
            except Exception:
                self._transition(request_id, 'executed' if row['state'] == 'verified' else row['state'],
                                 {'reason': 'fresh_independent_verification_unavailable', 'effect': 'unknown'})
            return self.get(request_id)

    def describe(self, request_id):
        with self.lock:
            row = self.db.execute('SELECT * FROM requests WHERE id=?', (request_id,)).fetchone()
            if not row:
                raise BrokerDenied('unknown request')
            payload = self._bound_payload(row, request_id)
            if not finite_payload(payload):
                raise BrokerDenied('historical workload intent invalid')
            return dict(self.get(request_id), intent=payload)


class StopController:
    """Trusted fixed-ID mutator. Explicit construction enables stop support.

    The persistent claim store and lifecycle lock must survive helper restarts.
    A consumed native target is never automatically made writable again.
    """
    def __init__(self, *, registry_path, owner_public, system, engine, path, broker_public,
                 operator_public, observation_public, verifier_public, receipt_key, now_ns=time.time_ns):
        self.registry_path, self.owner_public, self.system = registry_path, owner_public, system
        self.engine, self.broker_public, self.operator_public = engine, broker_public, operator_public
        self.observation_public, self.verifier_public = observation_public, verifier_public
        self.receipt_key, self.now_ns = receipt_key, now_ns
        distinct_keys([owner_public, broker_public, operator_public, observation_public,
                       verifier_public, receipt_key.public_key()])
        self.path = Path(path)
        _private(self.path.parent, directory=True)
        if not self.path.exists():
            self.path.touch(mode=0o600, exist_ok=False)
        _private(self.path)
        with self.connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS claims(engine TEXT,native TEXT,request TEXT UNIQUE,'
                       'window TEXT UNIQUE,receipt TEXT,PRIMARY KEY(engine,native))')
            db.execute('CREATE TABLE IF NOT EXISTS authority(id INTEGER PRIMARY KEY CHECK(id=1),value TEXT)')
            authority = digest({'policy': POLICY_ID, 'system': system, **{k: v.public_bytes_raw().hex()
                for k,v in {'owner':owner_public,'broker':broker_public,'operator':operator_public,
                            'observation':observation_public,'verifier':verifier_public,
                            'receipt':receipt_key.public_key()}.items()}})
            db.execute('INSERT OR IGNORE INTO authority VALUES(1,?)', (authority,))
            if db.execute('SELECT value FROM authority WHERE id=1').fetchone()[0] != authority:
                raise BrokerDenied('helper stored authority differs')

    @contextmanager
    def connect(self):
        _private(self.path)
        if self.path.stat().st_size > 32*1024*1024:
            raise BrokerDenied('claim store capacity')
        db = sqlite3.connect(self.path, timeout=2, isolation_level=None)
        try:
            db.execute('PRAGMA synchronous=FULL')
            yield db
        finally:
            db.close()

    def dispatch(self, role, body):
        if role != 'adapter-broker' or not isinstance(body, dict):
            raise BrokerDenied('broker role required')
        if set(body) == {'operation', 'request_id'} and body['operation'] == 'status':
            if not identifier(body['request_id'], 64):
                raise BrokerDenied('request identity')
            with self.connect() as db:
                row = db.execute('SELECT receipt FROM claims WHERE request=?', (body['request_id'],)).fetchone()
            if not row or not row[0]:
                raise BrokerDenied('dispatch result unknown')
            return json.loads(row[0])
        if set(body) != {'operation', 'ticket'} or body['operation'] != 'stop':
            raise BrokerDenied('finite mutation required')
        ticket = check(body['ticket'], self.broker_public, TICKET_DOMAIN,
            {'schema','request_id','policy','audience','expires_ns','payload','approval','evidence','preflight'})
        payload = ticket['payload']
        with lifecycle(self.registry_path):
            registration, window, component = context(self.registry_path, self.owner_public,
                self.observation_public, self.verifier_public, payload, ticket['evidence'], ticket['preflight'], self.now_ns())
            request_id = digest_bytes(POLICY_ID.encode() + canonical(payload))
            if (payload['system_id'] != self.system or ticket['schema'] != 'workload-dispatch-v1'
                    or ticket['policy'] != POLICY_ID or ticket['request_id'] != request_id
                    or ticket['audience'] != registration['value']['adapter_id']
                    or type(ticket['expires_ns']) is not int
                    or not 0 < ticket['expires_ns'] - self.now_ns() <= 30_000_000_000
                    or ticket['expires_ns'] > window['value']['expires_ns']):
                raise BrokerDenied('ticket context invalid')
            approval_verified(ticket['approval'], self.operator_public, request_id, self.now_ns())
            if ticket['expires_ns'] > ticket['approval']['value']['expires_ns']:
                raise BrokerDenied('ticket exceeds approval')
            # Fresh check immediately before durable claim and native dispatch.
            current = self.engine.inspect('workload', component['native_id'])
            if (self.engine.identity() != registration['value']['engine']
                    or digest(binding('workload', current, registration['value']['scope'])) != component['binding_sha256']
                    or self.engine.instances(registration['value']['scope'], component['binding']['service']) != [component['native_id']]
                    or current['State']['Status'] != 'running' or current['State']['Running'] is not True
                    or current['State']['Pid'] <= 0 or current['HostConfig']['RestartPolicy']['Name'] != 'no'
                    or current['Config']['Labels'].get('com.docker.swarm.service.id')):
                raise BrokerDenied('native action precondition changed')
            claimed = self.now_ns()
            # Native reads can take time. Expiry is checked again at the claim.
            if (not window['value']['starts_ns'] <= claimed < window['value']['expires_ns']
                    or not 0 < ticket['expires_ns']-claimed <= 30_000_000_000):
                raise BrokerDenied('dispatch expired during native inspection')
            approval_verified(ticket['approval'], self.operator_public, request_id, claimed)
            context(self.registry_path, self.owner_public, self.observation_public,
                    self.verifier_public, payload, ticket['evidence'], ticket['preflight'], claimed)
            with self.connect() as db:
                # Autocommit FULL synchronous persists before the API call.
                try:
                    db.execute('INSERT INTO claims VALUES(?,?,?,?,NULL)',
                        (registration['value']['engine']['id'], component['native_id'], request_id, payload['window_id']))
                except sqlite3.IntegrityError as error:
                    raise BrokerDenied('native target or window already consumed') from error
            # Storage can block. Recheck actual time AFTER the durable claim.
            # No blocking I/O occurs between this final gate and the API call.
            dispatch_ns = self.now_ns()
            observation_ns = ticket['evidence']['value']['decision']['recorded_ns']
            preflight_ns = ticket['preflight']['value']['recorded_ns']
            if (not window['value']['starts_ns'] <= dispatch_ns < window['value']['expires_ns']
                    or not 0 < ticket['expires_ns']-dispatch_ns <= 30_000_000_000
                    or not 0 < ticket['approval']['value']['expires_ns']-dispatch_ns <= 60_000_000_000
                    or not 0 <= dispatch_ns-observation_ns <= 120_000_000_000
                    or not 0 <= dispatch_ns-preflight_ns <= 120_000_000_000):
                raise BrokerDenied('dispatch expired after durable claim; target remains consumed')
            # Never retry a timed-out call. Status/reconciliation is read-only.
            self.engine.stop(component['native_id'], window['value']['grace_seconds'])
            receipt = sign({'schema': 'workload-receipt-v1', 'request_id': request_id, 'policy': POLICY_ID,
                'payload_sha256': digest(payload), 'window_sha256': digest(window), 'claimed_ns': claimed,
                'dispatch_ns': dispatch_ns, 'completed_ns': self.now_ns(), 'effect': 'stop_api_completed', 'native_id': component['native_id'],
                'before_started_at': current['State']['StartedAt']}, self.receipt_key, RECEIPT_DOMAIN)
            with self.connect() as db:
                db.execute('UPDATE claims SET receipt=? WHERE request=?', (canonical(receipt).decode(), request_id))
            return receipt


def digest_bytes(raw):
    import hashlib
    return hashlib.sha256(raw).hexdigest()


def distinct_keys(keys):
    if len({key.public_bytes_raw() for key in keys}) != len(keys):
        raise BrokerDenied('owner, observer, operator, broker, helper and verifier keys must differ')


class _ProbeConnection(http.client.HTTPConnection):
    """Plain owned-lab HTTP with the existing bounded resolver/deadline."""
    response_class = Response

    def __init__(self, *args, deadline, **kwargs):
        super().__init__(*args, **kwargs)
        self.deadline = deadline

    def connect(self):
        last = None
        try:
            choices=addresses(self.host,self.port,self.deadline)
        except OSError as error:
            # Resolver loss is telemetry uncertainty, not a failed connection
            # to the registered direct workload endpoint.
            raise Exhausted('lab endpoint resolution unavailable') from error
        for family,kind,protocol,_,address in choices:
            raw = socket.socket(family,kind,protocol)
            try:
                self.deadline.bind(raw)
                raw.connect(address)
                self.sock = raw
                return
            except OSError as error:
                raw.close()
                last = error
        raise last or OSError('no resolved lab endpoint')


class Probe:
    """Owner-configured direct HTTP read oracle, never model/request supplied.

    URLs must be owned lab endpoints. No redirects, environment proxy or cookies.
    Credentials can reside in the private owner config but are never returned.
    """
    def __init__(self, config):
        if set(config) != {'target', 'control'}:
            raise BrokerDenied('probe targets required')
        for row in config.values():
            if (set(row) != {'url', 'headers', 'expected_sha256'} or not identifier(row['expected_sha256'],64)
                    or not isinstance(row['headers'],dict)):
                raise BrokerDenied('finite probe configuration')
            url = urllib.parse.urlsplit(row['url'])
            if url.scheme != 'http' or not url.hostname or url.username or url.password or url.fragment:
                raise BrokerDenied('direct lab HTTP endpoint required')
        if config['target']['url'] == config['control']['url']:
            raise BrokerDenied('independent positive control required')
        self.config = config
        self.identity = digest(config)

    def read(self, which):
        row = self.config[which]
        url = urllib.parse.urlsplit(row['url'])
        connection = None
        connected, deadline = False, None
        try:
            deadline = Deadline(2)
            connection = _ProbeConnection(url.hostname,url.port or 80,timeout=2,deadline=deadline)
            connection.connect()
            connected = True
            connection.request('GET', urllib.parse.urlunsplit(('', '', url.path or '/', url.query, '')), headers=row['headers'])
            response = connection.getresponse()
            raw = response.read(1048577)
            if response.length not in (None, 0):
                return 'http_error'
            if response.status == 200:
                return 'correct' if len(raw) <= 1048576 and digest_bytes(raw) == row['expected_sha256'] else 'wrong_content'
            return 'http_error'
        except Exhausted:
            return 'http_error'
        except (OSError, http.client.HTTPException):
            # A listener/substitute is reachable even if its HTTP response is
            # truncated, reset, malformed or stalled. It cannot prove a stop.
            return 'http_error' if connected else 'unreachable'
        finally:
            if deadline is not None:
                deadline.close()
            if connection is not None:
                connection.close()


class WorkloadVerifier:
    def __init__(self, *, key, observation_public, registration, observer, probe):
        self.key, self.observation_public, self.registration = key, observation_public, registration
        self.observer, self.probe = observer, probe

    def preflight(self, window, observation):
        rule = window['value']
        value = verify_observation(observation, self.observation_public, self.registration)
        if value['component_id'] != rule['component_id'] or self.probe.identity != rule['probe_config_sha256']:
            raise BrokerDenied('preflight oracle context')
        target, control = self.probe.read('target'), self.probe.read('control')
        return sign({'schema':'workload-preflight-v1', 'window_id':rule['window_id'],
            'registration_sha256':digest(self.registration), 'native_id':rule['native_id'],
            'evidence_id':digest(observation), 'probe_config_sha256':self.probe.identity,
            'recorded_ns':time.time_ns(), 'target_ok':target=='correct', 'control_ok':control=='correct'}, self.key, PROBE_DOMAIN)

    def verify(self, payload, request_id, receipt):
        samples = []
        for index in range(3):
            if index:
                time.sleep(1)
            target = self.probe.read('target')
            control = self.probe.read('control')
            native = self.observer(payload['component_id'])
            siblings = [self.observer(c['id']) for c in self.registration['value']['components']
                        if c['kind']=='workload' and c['id'] != payload['component_id']]
            samples.append({'recorded_ns':time.time_ns(), 'target':target, 'control':control,
                            'native':native, 'siblings':siblings})
        return sign({'schema':'workload-verification-v1', 'request_id':request_id,
            'registration_sha256':digest(self.registration), 'preflight_id':payload['preflight_id'],
            'receipt_sha256':digest(receipt), 'probe_config_sha256':self.probe.identity,
            'samples':samples, 'recorded_ns':time.time_ns()}, self.key, PROBE_DOMAIN)


def verify_effect(proof, verifier_public, observation_public, registration, payload, request_id, receipt, native, now):
    value = check(proof, verifier_public, PROBE_DOMAIN,
        {'schema','request_id','registration_sha256','preflight_id','receipt_sha256','probe_config_sha256','samples','recorded_ns'}, 65536)
    pre = next(c for c in registration['value']['components'] if c['id']==payload['component_id'])
    if (value['schema'] != 'workload-verification-v1' or value['request_id'] != request_id
            or value['registration_sha256'] != digest(registration) or value['preflight_id'] != payload['preflight_id']
            or value['receipt_sha256'] != digest(receipt) or type(value['recorded_ns']) is not int
            or not 0 <= now-value['recorded_ns'] <= 120_000_000_000
            or not isinstance(value['samples'],list) or len(value['samples'])!=3
            or native['before_started_at'] != pre['binding']['started_at']):
        raise BrokerDenied('verification context invalid')
    expected = {c['id'] for c in registration['value']['components'] if c['kind']=='workload' and c['id'] != payload['component_id']}
    previous = None
    seen_envelopes = set()
    for sample in value['samples']:
        if (set(sample) != {'recorded_ns','target','control','native','siblings'}
                or type(sample['recorded_ns']) is not int
                or not native['completed_ns'] <= sample['recorded_ns'] <= value['recorded_ns']
                or (previous is not None and sample['recorded_ns']-previous < 1_000_000_000)
                or sample['target'] != 'unreachable' or sample['control'] != 'correct'
                or not isinstance(sample['siblings'], list)):
            raise BrokerDenied('application/control readback invalid')
        lower = native['completed_ns'] if previous is None else previous
        observed = verify_observation(sample['native'], observation_public, registration, now_ns=now)
        if (observed['component_id'] != payload['component_id'] or observed['identity']!='matched'
                or observed['state']!='exited' or observed['facts']['running'] or observed['facts']['pid']!=0
                or digest(sample['native']) in seen_envelopes
                or not lower <= observed['recorded_ns'] <= sample['recorded_ns']):
            raise BrokerDenied('native stopped readback invalid')
        seen_envelopes.add(digest(sample['native']))
        # Engine reports the lifecycle finish on this same enrolled generation.
        import datetime
        finished = datetime.datetime.fromisoformat(observed['facts']['finished_at'].replace('Z','+00:00')).timestamp()
        if finished < native['dispatch_ns']/1e9 - 0.001 or finished > native['completed_ns']/1e9 + 0.001:
            raise BrokerDenied('native finish chronology invalid')
        seen = set()
        for envelope in sample['siblings']:
            sibling = verify_observation(envelope, observation_public, registration, now_ns=now)
            if (sibling['component_id'] in seen or sibling['component_id'] not in expected
                    or sibling['identity']!='matched' or sibling['state']!='running'
                    or digest(envelope) in seen_envelopes
                    or not lower <= sibling['recorded_ns'] <= sample['recorded_ns']):
                raise BrokerDenied('sibling continuity invalid')
            seen.add(sibling['component_id'])
            seen_envelopes.add(digest(envelope))
        if seen != expected:
            raise BrokerDenied('sibling coverage incomplete')
        previous = sample['recorded_ns']


class HostTransport:
    def __init__(self, host, port, context):
        self.host, self.port, self.context = host, port, context

    def _request(self, body):
        connection = http.client.HTTPSConnection(self.host, self.port, context=self.context, timeout=140)
        try:
            connection.request('POST','/dispatch',canonical(body),{'Content-Type':'application/json'})
            response = connection.getresponse()
            raw = response.read(16385)
            if response.status != 200 or len(raw)>16384:
                raise BrokerDenied('dispatch unavailable or refused')
            return json.loads(raw)
        finally:
            connection.close()

    def dispatch(self, ticket):
        return self._request({'operation':'stop','ticket':ticket})

    def status(self, request_id):
        return self._request({'operation':'status','request_id':request_id})
