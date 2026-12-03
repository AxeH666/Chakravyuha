"""Finite response to native task evidence; legacy broker policy is unchanged.

An API task denial is not Treasury evidence, proof of hostile intent or proof
of resource-handle fencing. The owner registers the supported native source
and task. A separate operator authorizes an exact response; a separate native
verifier must establish its declared effect.
"""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import stat
import tempfile
import threading
import time

from chakravyuh import agent_authority as authority
from chakravyuh.agent_authority_runtime import DOMAIN as TASK_SOURCE_DOMAIN, read_private
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.decision_log import _decode, _private, _sync_directory
from chakravyuh.demo_proof import public
from chakravyuh.evidence import authentic, canonical, digest, signed
from chakravyuh.response_broker import Broker, BrokerDenied, identifier

POLICY = dict(version='agent-task-family-response-v1', actions=['revoke_family'], automatic=[],
              max_evidence_age_seconds=120, max_approval_seconds=60,
              scope='registered-native-api-session-family',
              outcome='AGENT_TASK_AUTHORITY_RESTRICTED', resource_handle_fencing='NOT CLAIMED')
POLICY_ID = digest(POLICY)
DOMAIN = b'CHAKRAVYUH-AGENT-FAMILY-BROKER-v1\0'
APPROVAL_DOMAIN = b'CHAKRAVYUH-AGENT-FAMILY-APPROVAL-v1\0'
CHECKPOINT_DOMAIN = b'CHAKRAVYUH-AGENT-FAMILY-CHECKPOINT-v1\0'
PROOF_DOMAIN = b'CHAKRAVYUH-AGENT-FAMILY-NATIVE-PROOF-v1\0'
SCOPE_DOMAIN = b'CHAKRAVYUH-AGENT-FAMILY-INCIDENT-SCOPE-v1\0'

EVENT_FIELDS = {'schema', 'event_id', 'recorded_ns', 'deployment', 'correlation',
                'principal', 'family', 'epoch', 'session', 'stage', 'workload',
                'resource', 'action', 'policy_revision', 'task_revision',
                'role_allowed', 'task_allowed', 'verdict', 'reason', 'context'}
CONTEXT_FIELDS = {'agent', 'task', 'execution', 'root_task', 'binding', 'request', 'delegated'}


def native_event(event):
    """Versioned finite producer schema; v1 historical evidence stays valid."""
    if not isinstance(event, dict):
        return False
    if event.get('schema') == 'agent-task-decision-v1':
        return set(event) == EVENT_FIELDS
    if event.get('schema') == 'agent-task-decision-v2':
        return (set(event) == EVENT_FIELDS | {'decision_ns'}
                and type(event['decision_ns']) is int and 0 <= event['decision_ns'] <= 60_000_000_000)
    return False


PROOF_FIELDS = {'schema', 'request_id', 'policy', 'scope_id', 'observed_ns',
                'registry_state', 'registry_epoch', 'active_operations', 'native_registry_sha256',
                'target_status', 'target_protected_bytes', 'target_http_sha256',
                'delegate_status', 'delegate_protected_bytes', 'delegate_http_sha256',
                'sibling_task', 'sibling_family', 'sibling_status', 'sibling_record_sha256',
                'sibling_http_sha256'}


def native_denial(envelope, witness, roots, policy_revision, now):
    """Authenticate the finite root-agent incident supported by this profile.

    Delegated-trigger incidents are unsupported here. Restricting the parent
    family still fences its inherited delegations; no agent is relabelled.
    This validates a source signature, not the source journal's entire tail.
    """
    try:
        if len(canonical(envelope)) > 8192:
            raise ValueError('bounded native task decision required')
        entry = authentic(envelope, witness, domain=TASK_SOURCE_DOMAIN)
        if (set(entry) != {'sequence', 'previous', 'decision'}
                or type(entry['sequence']) is not int or not 1 <= entry['sequence'] <= 16384
                or not identifier(entry['previous'], 64)):
            raise ValueError('native task journal envelope differs')
        event = entry['decision']
        context = event['context']
        if (not native_event(event) or not isinstance(context, dict)
                or set(context) != CONTEXT_FIELDS or context['delegated'] is not False
                or event['deployment'] != roots['deployment']
                or event['policy_revision'] != policy_revision
                or event['task_revision'] != digest(roots)
                or event['role_allowed'] is not True or event['task_allowed'] is not False
                or event['verdict'] != 'denied' or event['reason'] != 'outside_task'
                or event['stage'] != 'edge' or event['action'] != 'read'
                or not identifier(event['event_id']) or not identifier(event['correlation'])
                or not identifier(context['request'], 64)
                or type(event['recorded_ns']) is not int
                or not 0 <= now-event['recorded_ns'] <= 120_000_000_000):
            raise ValueError('unsupported or stale native task incident')
        root = roots['roots'][context['root_task']]
        expected = dict(agent=root['agent'], task=root['task'], execution=root['execution'],
                        root_task=root['task'], binding=digest(root), delegated=False)
        if (any(context[name] != value for name, value in expected.items())
                or any(event[name] != root[native] for name, native in (
                    ('principal', 'principal'), ('family', 'family'), ('epoch', 'epoch'),
                    ('session', 'session'), ('workload', 'principal')))
                or type(event['epoch']) is not int
                or not root['issued_ns'] <= event['recorded_ns'] <= now < root['expires_ns']
                or event['resource'] not in authority.RESOURCES
                or event['resource'] == root['resource']):
            raise ValueError('native incident differs from owner task authority')
        return event
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError) as error:
        raise BrokerDenied('native task incident unverified or unsupported') from error


class TaskStore:
    """Owner-controlled atomic task replacement; native readers remain read-only.

    This lock is shared by the scoped responder and recovery issuer. Manual
    out-of-band owner-file editing is not a supported concurrent writer.
    """
    def __init__(self, directory, owner, deployment):
        self.directory, self.owner, self.deployment = Path(directory), owner, deployment
        _private(self.directory, directory=True)
        self.lock = threading.RLock()
        self.local = threading.local()
        self.read()

    def read(self):
        if read_private(self.directory/'agent-owner.pub', 32) != self.owner.public_bytes_raw():
            raise BrokerDenied('task owner identity changed')
        envelope = _decode(read_private(self.directory/'agent-grants.json', 16384))
        authority.roots(envelope, self.owner, self.deployment)
        return envelope

    @contextmanager
    def guard(self):
        if not self.lock.acquire(timeout=1):
            raise BrokerDenied('task writer busy')
        try:
            if getattr(self.local, 'held', False):
                yield
                return
            _private(self.directory, directory=True)
            fd = os.open(self.directory/'agent-response.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            try:
                info = os.fstat(fd)
                if info.st_uid != os.getuid() or info.st_mode & 0o077 or not stat.S_ISREG(info.st_mode):
                    raise BrokerDenied('private task writer lock required')
                until = time.monotonic()+1
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= until:
                            raise BrokerDenied('task writer busy')
                        time.sleep(.01)
                self.local.held = True
                try:
                    yield
                finally:
                    self.local.held = False
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
        finally:
            self.lock.release()

    def replace(self, expected, envelope):
        if not getattr(self.local, 'held', False):
            raise BrokerDenied('task replacement requires the actual writer guard')
        if digest(self.read()) != expected:
            raise BrokerDenied('task registry revision changed')
        authority.roots(envelope, self.owner, self.deployment)
        raw = canonical(envelope)
        if len(raw) > 16384:
            raise BrokerDenied('task registry grew beyond native input bound')
        fd, name = tempfile.mkstemp(prefix='.agent-task-', dir=self.directory)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.directory/'agent-grants.json')
            _sync_directory(self.directory)
        finally:
            Path(name).unlink(missing_ok=True)


class AgentBroker(Broker):
    """Manual exact-family response; never asserts generic resource fencing."""
    policy, policy_id = POLICY, POLICY_ID
    journal_domain, approval_domain = DOMAIN, APPROVAL_DOMAIN
    checkpoint_domain, source_domain = CHECKPOINT_DOMAIN, TASK_SOURCE_DOMAIN

    def __init__(self, path, *, key, witness, operator, verifier, store, registry,
                 policy_revision, record_digests, delegations, verify_effect):
        self.store, self.verifier, self.verify_effect = store, verifier, verify_effect
        self.policy_revision, self.record_digests = policy_revision, dict(record_digests)
        self.delegations = dict(delegations)
        signer_keys = [key.public_key(), witness, operator, verifier, store.owner]
        self.control_role_keys = [k.public_bytes_raw().hex() for k in signer_keys]
        roots = self._roots()
        if (not identifier(policy_revision, 64)
                or set(record_digests) != authority.RESOURCES
                or not all(identifier(v, 64) for v in record_digests.values())):
            raise BrokerDenied('distinct scoped authority and exact record commitments required')
        self.clock = DeadlineEpoch()
        self.challenge = self.clock.challenge()
        targets = {root['family']:dict(principal=root['principal'], epoch=root['epoch'], instance=None)
                   for root in roots['roots'].values()}
        try:
            super().__init__(path, key=key, evidence_key=witness, operator_key=operator,
                registry=registry, targets=targets, verify_revocation=None, now_ns=self.now)
            self.db.execute('CREATE TABLE IF NOT EXISTS agent_incident_scopes '
                            '(evidence TEXT PRIMARY KEY, scope TEXT NOT NULL)')
            self.db.execute('CREATE TABLE IF NOT EXISTS agent_response_binding '
                            '(id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)')
            binding = digest(dict(keys=self.control_role_keys, deployment=store.deployment,
                policy_revision=policy_revision, record_digests=record_digests))
            self.db.execute('INSERT OR IGNORE INTO agent_response_binding VALUES (1,?)', (binding,))
            if self.db.execute('SELECT value FROM agent_response_binding WHERE id=1').fetchone()[0] != binding:
                raise BrokerDenied('stored agent response authority differs')
        except BaseException:
            if hasattr(self, 'db'):
                self.db.close()
            self.clock.close()
            raise

    def _roots(self, envelope=None):
        roots = authority.roots(self.store.read() if envelope is None else envelope,
                                self.store.owner, self.store.deployment)
        values = list(roots['roots'].values())
        roles = self.control_role_keys + list(roots['agents'].values())
        if (len(values) != 2 or len({r['agent'] for r in values}) != 2
                or len({r['family'] for r in values}) != 2 or len(set(roles)) != len(roles)):
            raise BrokerDenied('two independently scoped root agents required')
        return roots

    def now(self):
        stamp = time.time_ns()
        self.clock.check(self.challenge, stamp+30_000_000_000)
        return stamp

    def agent_public_keys(self):
        """Current and signed incident-archived agent keys remain untrusted roles."""
        with self.store.guard(), self.lock:
            keys=set(self._roots()['agents'].values())
            rows=self.db.execute('SELECT scope FROM agent_incident_scopes LIMIT 257').fetchall()
            if len(rows)>256:
                raise BrokerDenied('bounded agent-key history required')
            for row in rows:
                if len(row['scope'])>32768:
                    raise BrokerDenied('bounded archived agent scope required')
                scope=authentic(_decode(row['scope']),self.key.public_key(),domain=SCOPE_DOMAIN)
                roots=self._roots(scope['registry'])
                keys.update(roots['agents'].values())
            return keys

    def _automatic(self, payload, event):
        return False

    def ingest(self, envelope):
        with self.store.guard(), self.lock:
            registry_envelope = self.store.read()
            roots = self._roots(registry_envelope)
            event = native_denial(envelope, self.evidence_key, roots, self.policy_revision, self.now())
            root = roots['roots'][event['context']['root_task']]
            sibling = next(r for r in roots['roots'].values() if r['family'] != root['family'])
            delegation = self.delegations.get(root['task'])
            if delegation is not None:
                claim = authentic(delegation, public(root['key']), domain=authority.DELEGATION_DOMAIN)
                if claim['schema'] != 'agent-task-delegation-v1' or claim['root'] != digest(root):
                    raise BrokerDenied('registered delegation parent differs')
                authority.validate_child(root, claim['child'])
                if roots['agents'].get(claim['child']['agent']) != claim['child']['key']:
                    raise BrokerDenied('registered child is not enrolled')
            scope = dict(registry=registry_envelope, root_task=root['task'], sibling_task=sibling['task'],
                         delegation=delegation, record_digests=self.record_digests)
            scope_envelope = signed(scope, self.key, domain=SCOPE_DOMAIN)
            if len(canonical(scope_envelope)) > 32768:
                raise BrokerDenied('bounded agent incident scope required')
            evidence_id = digest(envelope)
            self.db.execute('BEGIN IMMEDIATE')
            try:
                if self.db.execute('SELECT count(*) FROM agent_incident_scopes').fetchone()[0] >= 256:
                    raise BrokerDenied('agent incident storage capacity reached')
                self.db.execute('INSERT OR IGNORE INTO evidence VALUES (?,?)',
                                (evidence_id, canonical(envelope).decode()))
                self.db.execute('INSERT OR IGNORE INTO agent_incident_scopes VALUES (?,?)',
                                (evidence_id, canonical(scope_envelope).decode()))
                if self.db.execute('SELECT scope FROM agent_incident_scopes WHERE evidence=?',
                                   (evidence_id,)).fetchone()[0] != canonical(scope_envelope).decode():
                    raise BrokerDenied('stored agent incident scope differs')
                self.db.execute('COMMIT')
            except BaseException:
                self.db.execute('ROLLBACK')
                raise
            return evidence_id

    def material(self, evidence_id, *, historical=False):
        if not identifier(evidence_id, 64):
            raise BrokerDenied('exact native task evidence required')
        row = self.db.execute('SELECT e.value,s.scope FROM evidence e JOIN agent_incident_scopes s '
                              'ON e.id=s.evidence WHERE e.id=?', (evidence_id,)).fetchone()
        if not row or len(row['value']) > 8192 or len(row['scope']) > 32768:
            raise BrokerDenied('bounded registered task evidence absent')
        envelope = _decode(row['value'])
        scope = authentic(_decode(row['scope']), self.key.public_key(), domain=SCOPE_DOMAIN)
        if digest(envelope) != evidence_id or set(scope) != {'registry','root_task','sibling_task',
                                                          'delegation','record_digests'}:
            raise BrokerDenied('stored task evidence changed')
        roots = self._roots(scope['registry'])
        stamp = envelope['value']['decision']['recorded_ns'] if historical else self.now()
        event = native_denial(envelope, self.evidence_key, roots, self.policy_revision, stamp)
        if scope['root_task'] != event['context']['root_task'] or scope['record_digests'] != self.record_digests:
            raise BrokerDenied('stored incident capability changed')
        if not historical and digest(self.store.read()) != digest(scope['registry']):
            raise BrokerDenied('owner task registry changed since native incident')
        return event, scope, roots

    def _stored_event(self, evidence_id):
        return self.material(evidence_id)[0]

    def _context(self, payload):
        if not isinstance(payload, dict) or payload.get('instance') is not None:
            raise BrokerDenied('runtime termination is outside the task-family profile')
        return super()._context(payload)

    def approval(self, request_id, envelope):
        try:
            value = authentic(envelope, self.operator_key, domain=self.approval_domain)
        except ValueError as error:
            raise BrokerDenied('operator approval unverified') from error
        if (set(value) != {'request_id','policy','expires_ns','challenge'}
                or value['request_id'] != request_id or value['policy'] != self.policy_id
                or value['challenge'] != self.challenge or type(value['expires_ns']) is not int
                or not 0 < value['expires_ns']-self.now() <= 60_000_000_000):
            raise BrokerDenied('fresh process-bound operator approval required')
        return value

    def approve(self, request_id, envelope):
        with self.store.guard(), self.lock:
            self.approval(request_id, envelope)
            row = self.db.execute('SELECT * FROM requests WHERE id=?', (request_id,)).fetchone()
            if not row or row['state'] != 'awaiting_approval':
                raise BrokerDenied('agent request is not awaiting approval')
            self._context(self._bound_payload(row, request_id))
            self.db.execute('BEGIN IMMEDIATE')
            try:
                changed = self.db.execute("UPDATE requests SET state='approved',approval=? "
                    "WHERE id=? AND state='awaiting_approval'", (canonical(envelope).decode(),request_id)).rowcount
                if changed != 1:
                    raise BrokerDenied('agent approval state changed')
                self._event(request_id, 'approved', dict(authority='operator-signature', challenge=self.challenge))
                self.db.execute('COMMIT')
            except BaseException:
                self.db.execute('ROLLBACK')
                raise
            return self.get(request_id)

    def _verify_stored_approval(self, request_id, raw):
        self.approval(request_id, _decode(raw))

    def execute(self, request_id):
        with self.store.guard(), self.lock:
            self.now()
            return super().execute(request_id)

    def reconcile(self, request_id):
        with self.store.guard(), self.lock:
            row = self.db.execute('SELECT * FROM requests WHERE id=?', (request_id,)).fetchone()
            if not row or row['state'] not in {'executing','executed','verified'}:
                return self.get(request_id)
            try:
                intent = self._bound_payload(row, request_id)
                event, scope, roots = self.material(intent['evidence_id'], historical=True)
                root, sibling = roots['roots'][scope['root_task']], roots['roots'][scope['sibling_task']]
                if intent != dict(action='revoke_family', family=root['family'], instance=None,
                                  evidence_id=intent['evidence_id']):
                    raise BrokerDenied('stored restriction target differs')
                envelope = self.verify_effect(request_id, intent, scope)
                if len(canonical(envelope)) > 8192:
                    raise BrokerDenied('bounded native restriction proof required')
                proof = authentic(envelope, self.verifier, domain=PROOF_DOMAIN)
                now = self.now()
                if (set(proof) != PROOF_FIELDS or proof['schema'] != 'agent-family-restriction-proof-v1'
                        or proof['request_id'] != request_id or proof['policy'] != self.policy_id
                        or proof['scope_id'] != digest(scope) or type(proof['observed_ns']) is not int
                        or not 0 <= now-proof['observed_ns'] <= 5_000_000_000
                        or proof['registry_state'] != 'revoked'
                        or type(proof['registry_epoch']) is not int or proof['registry_epoch'] != root['epoch']+1
                        or type(proof['active_operations']) is not int or proof['active_operations'] != 0
                        or type(proof['target_status']) is not int or proof['target_status'] != 403
                        or type(proof['target_protected_bytes']) is not int or proof['target_protected_bytes'] != 0
                        or proof['sibling_task'] != sibling['task'] or proof['sibling_family'] != sibling['family']
                        or type(proof['sibling_status']) is not int or proof['sibling_status'] != 200
                        or proof['sibling_record_sha256'] != self.record_digests[sibling['resource']]
                        or not all(identifier(proof[k],64) for k in (
                            'native_registry_sha256','target_http_sha256','sibling_http_sha256'))):
                    raise BrokerDenied('native restriction effect incomplete')
                if scope['delegation'] is None:
                    if any(proof[k] is not None for k in ('delegate_status','delegate_protected_bytes','delegate_http_sha256')):
                        raise BrokerDenied('unregistered delegation effect')
                elif (type(proof['delegate_status']) is not int or proof['delegate_status'] != 403
                        or type(proof['delegate_protected_bytes']) is not int or proof['delegate_protected_bytes'] != 0
                        or not identifier(proof['delegate_http_sha256'],64)):
                    raise BrokerDenied('inherited delegated authority remains unverified')
                result = dict(outcome=self.policy['outcome'], scope=self.policy['scope'], family=root['family'],
                    epoch=root['epoch']+1, proof=envelope, resource_handle_fencing='NOT CLAIMED',
                    remote_process='potentially running; no termination claim')
                self._transition(request_id, 'verified', result)
            except Exception:
                if row['state'] == 'verified':
                    self._transition(request_id, 'executed', dict(reason='fresh_scoped_verification_unavailable'))
            return self.get(request_id)

    def close(self):
        self.db.close()
        self.clock.close()
