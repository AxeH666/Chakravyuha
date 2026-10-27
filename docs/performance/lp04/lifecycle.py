"""Isolated LP-04 research code. Not imported or enabled by product runtime."""

import contextlib
import fcntl
import json
import threading
import time
import uuid

from chakravyuh.business import SCOPES
from chakravyuh.sessions import Denied
from chakravyuh.vault import KEYS


class Unavailable(RuntimeError):
    pass


class CapacityExceeded(Unavailable):
    """Definitive admission refusal: no ambiguous issuance needs recovery."""


class DrainPending(Unavailable):
    """Registry fence committed, but registered operations remain open."""


def configure(manifest, root):
    """Fresh experimental fixture only; leave every one-use role intact."""
    from pathlib import Path
    path = Path(manifest['state_dir']) / 'vault-policies.json'
    inventory = json.loads(path.read_text())
    for resource in KEYS:
        scope = next(s for s, resources in SCOPES.items() if resource in resources)
        for action in ('encrypt', 'decrypt'):
            name = f'lp04-v1-{action}-{resource}'
            policy = {'path': {f'transit/{action}/{resource}': {
                'capabilities': ['update'],
                'allowed_parameters': {'plaintext' if action == 'encrypt' else 'ciphertext': []}}}}
            root.require('PUT', 'sys/policies/acl/' + name, {'policy': json.dumps(policy)})
            root.require('POST', 'auth/token/roles/' + name, {
                'allowed_policies': [name], 'disallowed_policies': ['root', 'default'],
                'orphan': False, 'renewable': False, 'token_explicit_max_ttl': 30,
                'token_num_uses': 0, 'token_no_default_policy': True, 'token_type': 'service'})
            inventory[name] = policy
            inventory['crypto-issuer-' + scope]['path']['auth/token/create/' + name] = {
                'capabilities': ['update']}
    for scope in SCOPES:
        name = 'crypto-issuer-' + scope
        root.require('PUT', 'sys/policies/acl/' + name, {'policy': json.dumps(inventory[name])})
    path.write_text(json.dumps(inventory, sort_keys=True))


SCHEMA = """
CREATE SCHEMA lp04;
REVOKE ALL ON SCHEMA lp04 FROM PUBLIC;
CREATE TABLE lp04.handles (
 id text PRIMARY KEY, family text NOT NULL REFERENCES sessions.families(id),
 epoch bigint NOT NULL, resource text NOT NULL, action text NOT NULL,
 parent text NOT NULL, accessor text, phase text NOT NULL
 CHECK(phase IN ('intent','active','retiring','closed')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), closed_at timestamptz,
 CHECK ((phase='closed') = (closed_at IS NOT NULL))
);
GRANT USAGE ON SCHEMA lp04 TO session_service;
GRANT SELECT,INSERT,UPDATE ON lp04.handles TO session_service;
"""


class Lifecycle:
    """Single-host, finite prototype; caller consumes result within operation().

    The OS lease prevents a second process after a DB disconnect. This is NOT a
    multi-host failover protocol. No caller-provided identity is trusted.
    """
    def __init__(self, registry, issuers, policy, lease_path, *, hook=None):
        self.registry, self.issuers, self.policy = registry, issuers, policy
        self.hook = hook or (lambda phase, details: None)
        self.lock = threading.Lock()
        self.admission = threading.BoundedSemaphore(8)
        self.cache, self.events, self.ready = {}, [], False
        self.lease = open(lease_path, 'a+b')
        try:
            fcntl.flock(self.lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.recover()
        except BaseException:
            self.lease.close()
            raise

    @contextlib.contextmanager
    def bounded(self):
        if not self.admission.acquire(blocking=False):
            raise Unavailable('finite admission exceeded')
        acquired = False
        try:
            acquired = self.lock.acquire(timeout=.5)
            if not acquired:
                raise Unavailable('lifecycle wait deadline exceeded')
            yield
        finally:
            if acquired:
                self.lock.release()
            self.admission.release()

    def rows(self, family=None):
        with self.registry.connect() as db:
            return db.execute("SELECT * FROM lp04.handles WHERE phase<>'closed' "
                              "AND (%s::text IS NULL OR family=%s) ORDER BY created_at,id",
                              (family, family)).fetchall()

    def retire(self, row):
        started = time.monotonic_ns()
        with self.registry.connect() as db:
            db.execute("UPDATE lp04.handles SET phase='retiring' WHERE id=%s AND phase<>'closed'", (row['id'],))
        # An intent with an unknown child requires parent-tree revocation.
        # Issuer.revoke proves its own lookup authority before and after absence.
        self.issuers.for_resource(row['resource']).revoke(row['accessor'] or row['parent'])
        self.hook('after_revoke', row)
        with self.registry.connect() as db:
            db.execute("UPDATE lp04.handles SET phase='closed',closed_at=clock_timestamp() "
                       "WHERE id=%s AND phase='retiring'", (row['id'],))
        self.events.append({'kind': 'retire', 'ambiguous_parent': row['accessor'] is None,
                            'elapsed_ms': (time.monotonic_ns() - started) / 1e6})

    def recover(self):
        with self.bounded():
            self.ready = False
            self.cache.clear()
            for row in self.rows():
                self.retire(row)
            if self.rows():
                raise Unavailable('authority still unresolved')
            self.ready = True

    def _credential(self, identity, resource, action):
        key = (identity['family'], identity['epoch'], resource, action)
        cached = self.cache.get(key)
        if cached and time.monotonic() < cached['deadline']:
            return cached['token'], 'warm'
        # Retire expired slots and obsolete epochs before new issuance. Never
        # evict a live handle to satisfy capacity. Every closed row is retained.
        for old_key, old in list(self.cache.items()):
            if (time.monotonic() >= old['deadline'] or
                    (old_key[0] == key[0] and old_key[1] != key[1])):
                self.retire(old['row'])
                del self.cache[old_key]
        rows = self.rows()
        families = {r['family'] for r in rows}
        if len(rows) >= 32 or (key[0] not in families and len(families) >= 8):
            raise CapacityExceeded('live inventory capacity exceeded')
        issuer = self.issuers.for_resource(resource)
        controller = issuer.controller()
        handle = uuid.uuid4().hex
        with self.registry.connect() as db:
            db.execute("INSERT INTO lp04.handles(id,family,epoch,resource,action,parent,phase) "
                       "VALUES (%s,%s,%s,%s,%s,%s,'intent')",
                       (handle, *key, controller.accessor))
        self.hook('after_intent', {'id': handle})
        name = f'lp04-v1-{action}-{resource}'
        started = time.monotonic()
        # No retry, including a 403. Recover the durable intent first.
        auth = controller.require('POST', 'auth/token/create/' + name, {
            'policies': [name], 'num_uses': 0, 'ttl': '30s', 'renewable': False,
            'no_default_policy': True,
            'meta': {'family': key[0], 'epoch': str(key[1]), 'inventory': handle}})['auth']
        self.hook('after_create', auth)
        if (auth.get('policies') != [name] or auth.get('token_policies') != [name]
                or auth.get('orphan') is not False or auth.get('token_type') != 'service'
                or auth.get('num_uses') != 0 or auth.get('renewable') is not False
                or not 0 < auth.get('lease_duration', 0) <= 30
                or not auth.get('accessor') or not auth.get('client_token')):
            raise Unavailable('unexpected reusable credential')
        with self.registry.connect() as db:
            row = db.execute("UPDATE lp04.handles SET accessor=%s,phase='active' "
                             "WHERE id=%s AND phase='intent' RETURNING *",
                             (auth['accessor'], handle)).fetchone()
            if row is None:
                raise Unavailable('issuance inventory transition missing')
        self.hook('after_inventory', row)
        deadline = started + auth['lease_duration'] - .1
        if time.monotonic() >= deadline:
            raise Unavailable('credential expired before eligibility')
        self.cache[key] = {'row': row, 'token': auth['client_token'], 'deadline': deadline}
        self.events.append({'kind': 'issue', 'family': key[0], 'action': action, 'resource': resource})
        return auth['client_token'], 'first_or_refresh'

    @contextlib.contextmanager
    def operation(self, token, resource, action, payload):
        if resource not in KEYS or action not in ('encrypt', 'decrypt'):
            raise Denied('invalid scope')
        with self.bounded():
            if not self.ready or self.lease.closed:
                raise Unavailable('recovery required')
            with self.registry.guard(token) as identity:
                subject = identity['principal']
                workload = subject if subject.startswith('service-') else 'browser'
                allowed = self.policy.decide(subject, workload, resource,
                                             'read' if action == 'decrypt' else 'update')
                with self.registry.connect() as db:
                    self.registry.audit(db, subject, 'allowed' if allowed else 'denied',
                                        200 if allowed else 403, 'lp04-policy',
                                        {'schema': 'lp04-credential-experiment-v1', 'resource': resource, 'action': action})
                if not allowed:
                    raise Denied('fresh policy denied')
                try:
                    credential_start = time.monotonic_ns()
                    bearer, temperature = self._credential(identity, resource, action)
                    credential_ms = (time.monotonic_ns() - credential_start) / 1e6
                    self.hook('before_transit', {'family': identity['family']})
                    started = time.monotonic_ns()
                    result = self.issuers.client(bearer).require('POST', f'transit/{action}/{resource}', payload)['data']
                    transit_ms = (time.monotonic_ns() - started) / 1e6
                    self.hook('after_transit', {'family': identity['family']})
                    # Prototype evidence does not claim business effects or
                    # credential closure. The held guard covers caller output.
                    with self.registry.connect() as db:
                        self.registry.audit(db, subject, 'completed', 200, 'lp04-transit',
                            {'schema': 'lp04-credential-experiment-v1', 'credential_state': 'active'})
                    yield result, {'temperature': temperature, 'transit_ms': transit_ms,
                                   'credential_and_transit_ms': credential_ms + transit_ms}
                except CapacityExceeded:
                    # A ninth family must not disable the eight admitted
                    # families or trigger collateral credential revocation.
                    with self.registry.connect() as db:
                        self.registry.audit(db, subject, 'capacity-denied', 503, 'lp04-capacity',
                            {'schema': 'lp04-credential-experiment-v1', 'family': identity['family'],
                             'resource': resource, 'action': action})
                    raise
                except BaseException:
                    self.ready = False
                    raise

    def revoke(self, family):
        # First fence the registry; live operation scopes drain before it can
        # commit. This result alone is explicitly NOT Vault containment.
        result = self.registry.revoke(family=family)
        if result['active_operations'] != 0:
            raise DrainPending('registered operations not drained')
        with self.bounded():
            try:
                for row in self.rows(family):
                    self.retire(row)
                self.cache = {k: v for k, v in self.cache.items() if k[0] != family}
            except BaseException:
                self.ready = False
                raise
        return {'schema': 'lp04-credential-experiment-v1', 'registry': result,
                'inventory_closed': not self.rows(family), 'product_containment': 'NOT TESTED'}

    def renew(self, token, csrf):
        # Registry renewal invalidates the old epoch. Return the new credential
        # only after native retirement of every inventoried old-epoch handle.
        credential = self.registry.renew(token, csrf)
        with self.bounded():
            try:
                for row in self.rows(credential['family']):
                    if row['epoch'] != credential['epoch']:
                        self.retire(row)
                self.cache = {k: v for k, v in self.cache.items()
                              if k[0] != credential['family'] or k[1] == credential['epoch']}
            except BaseException:
                self.ready = False
                raise
        return credential

    def close(self):
        """Release process lease only: intentionally NOT a revocation claim."""
        with self.bounded():
            self.ready = False
            self.cache.clear()
            self.lease.close()
