"""Bounded family credential inventory. No bearer token is persisted here.

Normal operation completion and native credential closure are separate claims.
This module is not enabled merely by constructing an ordinary ResourceAccess.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import threading
import time
import uuid
from pathlib import Path

from chakravyuh.credential_archive import Archive, ArchiveFull, BATCH
from chakravyuh.evidence import canonical
from chakravyuh.runtime import RuntimeFailure
from chakravyuh.sessions import Denied
import psycopg
from chakravyuh.vault import KEYS

PROTOCOL = 'family-transit-v1'
# The isolated prototype's eight-family inventory was too small for the
# integrated five-principal regression workload with overlapping sessions.
# These are finite retained-context limits, distinct from eight active leases.
MAX_FAMILIES = 32
MAX_HANDLES = 128
MAX_HISTORY = 4096
MAX_WAITERS = 8
REMAINING_BUDGET = 3.2


class CapacityExceeded(RuntimeFailure):
    """Definitive refusal; existing admitted families are not disabled."""


class IssuanceDenied(RuntimeFailure):
    """Definitive denial before any child token exists; never latches readiness."""


def metadata_failures(status, metadata, expected_policy):
    """Return only fixed predicate names; never return Vault values or identifiers."""
    data = metadata.get('data') if isinstance(metadata, dict) else None
    data = data if isinstance(data, dict) else {}
    ttl = data.get('ttl', 0)
    try:
        ttl_valid = 0 < ttl <= 30
    except TypeError:
        ttl_valid = False
    checks = {
        'lookup_status': status == 200,
        'policies': data.get('policies') == [expected_policy],
        'num_uses': data.get('num_uses') == 0,
        'renewable': data.get('renewable') is False,
        'explicit_max_ttl': data.get('explicit_max_ttl') == 30,
        'ttl': ttl_valid,
    }
    return [name for name, valid in checks.items() if not valid]


class Inventory:
    def __init__(self, registry, issuers):
        self.registry, self.issuers = registry, issuers

    def live(self, family=None, epoch=None):
        with self.registry.connect() as db:
            rows = db.execute("SELECT * FROM sessions.crypto_handles WHERE phase<>'closed' "
                "AND (%s::text IS NULL OR family=%s) AND (%s::bigint IS NULL OR epoch=%s) "
                "ORDER BY created_at,id LIMIT %s", (family, family, epoch, epoch, MAX_HANDLES+1)).fetchall()
        if len(rows) > MAX_HANDLES:
            raise RuntimeFailure('credential inventory exceeds recovery bound')
        return rows

    def retire(self, row):
        """Idempotent native close, including an intent whose reply was lost."""
        with self.registry.connect() as db:
            current = db.execute("UPDATE sessions.crypto_handles SET phase='retiring' "
                "WHERE id=%s AND phase<>'closed' RETURNING *", (row['id'],)).fetchone()
            if current is None:
                current = db.execute('SELECT * FROM sessions.crypto_handles WHERE id=%s', (row['id'],)).fetchone()
                if current is None:
                    # A previously closed row may have been reclaimed by the
                    # archive. The exact archived record is durable closure
                    # evidence; a vanished row with no archive record remains
                    # unknown. The digest binds the record bytes.
                    try:
                        archived = db.execute(
                            'SELECT record,digest FROM sessions.crypto_archive WHERE id=%s',
                            (row['id'],)).fetchone()
                    except psycopg.errors.UndefinedTable:
                        archived = None
                    if (archived is not None and archived['record'].get('id') == row['id']
                            and archived['record'].get('phase') == 'closed'
                            and archived['record'].get('closed_at')
                            and hashlib.sha256(canonical(archived['record'])).hexdigest() == archived['digest']):
                        return
                    raise RuntimeFailure('credential inventory state unknown')
                if current['phase'] != 'closed' or not current['closed_at']:
                    raise RuntimeFailure('credential inventory state unknown')
                return
        # Native lookup authority is positively controlled before and after
        # revoke/absence checks by Issuer.revoke. TTL is not closure proof.
        self.issuers.for_resource(current['resource']).revoke(current['accessor'] or current['parent'])
        with self.registry.connect() as db:
            changed = db.execute("UPDATE sessions.crypto_handles SET phase='closed',closed_at=clock_timestamp() "
                "WHERE id=%s AND phase='retiring'", (current['id'],))
            if changed.rowcount != 1:
                terminal = db.execute('SELECT phase,closed_at FROM sessions.crypto_handles WHERE id=%s', (current['id'],)).fetchone()
                if not terminal or terminal['phase'] != 'closed' or not terminal['closed_at']:
                    raise RuntimeFailure('credential closure commit unverified')

    def close_family(self, family, epoch=None):
        # Caller must hold the family-exclusive fence or have committed its
        # revoking state before this call. This method never grants access.
        rows = self.live(family, epoch)
        for row in rows:
            self.retire(row)
        if self.live(family, epoch):
            raise RuntimeFailure('family credential closure incomplete')
        return len(rows)


class CredentialManager(Inventory):
    """One executor per fixture, finite mint/retirement work, concurrent warm use.

    Existing live registry guards order each mint/Transit/output with family
    revocation. The OS lease prevents a second local manager after a database
    disconnect; this is not a multi-host failover protocol.
    """
    def __init__(self, registry, issuers, lease_path):
        super().__init__(registry, issuers)
        self.lock = threading.Lock()
        self.changed = threading.Condition(self.lock)
        self.admission = threading.BoundedSemaphore(MAX_WAITERS)
        self.current, self.entries, self.operations = {}, {}, {}
        self.ready = False
        path = Path(lease_path)
        # R2: the signed archive head and key live beside the executor lease.
        # It is a local record, not independent custody.
        self.archive = Archive(registry, path.parent)
        self.lease = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(self.lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.recover()
        except BaseException:
            os.close(self.lease); self.lease = None
            raise

    @contextlib.contextmanager
    def bounded(self):
        if not self.admission.acquire(blocking=False):
            raise CapacityExceeded('credential waiters exhausted')
        acquired = False
        try:
            acquired = self.lock.acquire(timeout=.5)
            if not acquired:
                raise CapacityExceeded('credential manager deadline exceeded')
            yield
        finally:
            if acquired:
                self.lock.release()
            self.admission.release()

    def recover(self):
        with self.bounded():
            self.ready = False
            # A corrupt chain, missing head or rollback is not a reason to
            # forget live authority or start serving.
            self.archive.verify()
            if self.operations:
                raise RuntimeFailure('registered credential users must drain before recovery')
            self.current.clear(); self.entries.clear()
            for row in self.live():
                self.retire(row)
            if self.live():
                raise RuntimeFailure('credential inventory still unresolved')
            # Closed rows that survive a prior crash are archived only after
            # their native closure is durable.
            try:
                self._drop_archived(self.archive.reclaim())
            except ArchiveFull:
                # A full archive does not invent closure or delete evidence;
                # the hot closed rows remain until an operator expands/archives.
                pass
            self.ready = True

    def close(self):
        # Process shutdown drops memory, not native authority. Startup/operator
        # reconciliation owns verified closure; no false graceful-close claim.
        with self.bounded():
            self.ready = False
            self.current.clear(); self.entries.clear(); self.operations.clear()
            if self.lease is not None:
                os.close(self.lease); self.lease = None

    def _counts(self, family):
        with self.registry.connect() as db:
            return db.execute("SELECT count(*) AS total,count(*) FILTER(WHERE phase<>'closed') AS live,"
                "count(DISTINCT family) FILTER(WHERE phase<>'closed') AS families,"
                "count(*) FILTER(WHERE phase<>'closed' AND family=%s) AS own "
                "FROM sessions.crypto_handles", (family,)).fetchone()

    def _drop_archived(self, identifiers):
        # Reclaimed rows must leave the in-memory cache in the same operation;
        # a later retire on a missing row would otherwise latch readiness.
        for handle in identifiers or ():
            if handle in self.entries:
                self._drop_closed_entry(handle)

    def _drop_closed_entry(self, handle):
        entry = self.entries.pop(handle)
        if self.current.get(entry['key']) == handle:
            del self.current[entry['key']]

    def _retire_idle(self, identity, needed_key, *, pressure=False):
        now = time.monotonic()
        with self.registry.connect() as db:
            states = {row['id']:row['phase'] for row in db.execute(
                'SELECT id,phase FROM sessions.crypto_handles WHERE id=ANY(%s)', (list(self.entries),)).fetchall()}
        retired = 0
        entries = sorted(self.entries.items(), key=lambda item: item[1]['key'] != needed_key)
        for handle, entry in entries:
            # Under pressure, never evict the exact *live* context this request
            # needs. The normal refresh path must still retire a needed entry
            # that is expired/obsolete/closed, or single-context churn would
            # accumulate rows until the 128-handle bound wedges every family.
            if (entry['key'] == needed_key and pressure
                    and now < entry['eligible_until'] and states.get(handle) != 'closed'):
                continue
            obsolete = entry['key'][0] == identity['family'] and entry['key'][1] != identity['epoch']
            # Under family pressure an idle (no active lease) leaf may be
            # retired even inside its TTL: the family remains active and a
            # later request re-mints. Active leases are never evicted.
            eligible = (now >= entry['eligible_until'] or obsolete or states.get(handle) == 'closed'
                        or pressure)
            if not entry['users'] and eligible:
                self.retire(entry['row'])
                self._drop_closed_entry(handle)
                retired += 1
                if retired == 4:
                    break  # Finite foreground retirement, no unbounded refresh sweep.

    def _borrow(self, operation, handle, entry):
        if not self.ready or operation in self.operations:
            raise RuntimeFailure('credential operation cannot be admitted')
        if len(self.operations) >= MAX_WAITERS:
            raise CapacityExceeded('credential operation capacity exceeded')
        entry['users'] += 1
        self.operations[operation] = {'handle':handle,'transit_started':False}
        return entry['token'], handle

    def acquire(self, identity, operation, resource, action):
        identity = self.registry.require_guard(identity)
        if resource not in KEYS or action not in ('encrypt', 'decrypt'):
            raise Denied('invalid crypto scope')
        key = (identity['family'], identity['epoch'], resource, action)
        with self.bounded():
            if not self.ready or self.lease is None:
                raise RuntimeFailure('credential recovery required')
            if operation in self.operations:
                raise RuntimeFailure('operation already has a credential')
            if len(self.operations) >= MAX_WAITERS:
                raise CapacityExceeded('credential operation capacity exceeded')
            handle = self.current.get(key)
            # A durable operation created by authenticated registration must
            # match this exact still-held guard and requested crypto scope.
            with self.registry.connect() as db:
                row = db.execute('SELECT family,epoch,instance,closed_at,resources, '
                    '(SELECT phase FROM sessions.crypto_handles WHERE id=%s) AS cached_phase '
                    'FROM sessions.operations WHERE id=%s', (handle,operation)).fetchone()
            expected_action = 'read' if action == 'decrypt' else 'update'
            if (not row or row['family'] != key[0] or row['epoch'] != key[1]
                    or row['instance'] != self.registry.instance or row['closed_at'] is not None
                    or row['resources'].get('target') != resource
                    or row['resources'].get('action') != expected_action):
                raise Denied('credential operation binding invalid')
            handle = self.current.get(key)
            entry = self.entries.get(handle)
            if entry and row['cached_phase'] == 'active' and time.monotonic() < entry['eligible_until']:
                return self._borrow(operation, handle, entry)
            try:
                # Do not overlap two live tokens for the same context. A short
                # bounded wait releases the manager lock so the old caller can
                # finish; delay is part of the new request's measured latency.
                deadline = time.monotonic() + .5
                while entry and entry['users']:
                    remaining = deadline-time.monotonic()
                    if remaining <= 0:
                        raise CapacityExceeded('credential refresh drain deadline exceeded')
                    self.changed.wait(remaining)
                    if not self.ready:
                        raise RuntimeFailure('credential recovery required')
                    # Another waiter can have refreshed this same key while
                    # wait() released the lock. Share its committed token;
                    # never mint a second concurrent leaf for this context.
                    handle = self.current.get(key)
                    replacement = self.entries.get(handle)
                    if replacement is not entry:
                        entry = replacement
                        if entry and time.monotonic() < entry['eligible_until']:
                            return self._borrow(operation, handle, entry)
                if entry and row['cached_phase'] != 'active':
                    entry['eligible_until'] = 0
                self._retire_idle(identity, key)
                counts = self._counts(key[0])
                # R2: only closed, natively verified history may be reclaimed,
                # and only near the lifetime ceiling. The archive is bounded;
                # a full archive refuses new issuance without deleting proof.
                if counts['total'] >= MAX_HISTORY - BATCH:
                    try:
                        self._drop_archived(self.archive.reclaim())
                    except ArchiveFull:
                        raise CapacityExceeded('credential archive capacity reached') from None
                    counts = self._counts(key[0])
                # Under family pressure, retire a bounded number of idle
                # leaves from other contexts (native closure first) and retry
                # the exact counts. The 32/128/8 bounds stay unchanged.
                if counts['families'] >= MAX_FAMILIES and not counts['own']:
                    self._retire_idle(identity, key, pressure=True)
                    counts = self._counts(key[0])
                if (len(self.operations) >= MAX_WAITERS or len(self.entries) >= MAX_HANDLES or counts['total'] >= MAX_HISTORY or counts['live'] >= MAX_HANDLES
                        or not counts['own'] and counts['families'] >= MAX_FAMILIES):
                    raise CapacityExceeded('credential inventory capacity exceeded')
                issuer = self.issuers.for_resource(resource)
                try:
                    controller = issuer.controller()
                except RuntimeFailure:
                    # No child token can exist yet. Do not latch readiness.
                    raise IssuanceDenied('credential issuer login unavailable') from None
                handle = uuid.uuid4().hex
                with self.registry.connect() as db:
                    db.execute("INSERT INTO sessions.crypto_handles(id,family,epoch,resource,action,parent,phase) "
                        "VALUES(%s,%s,%s,%s,%s,%s,'intent')", (handle,*key,controller.accessor))
                # A definitive 403 means no child token was created (the intent
                # row is the durable record). Parent-tree revocation can
                # invalidate this executor's cached controller, so refresh it
                # and retry exactly once, as the one-use path already does.
                # Any ambiguous error or lost reply is never retried.
                name = 'family-v1-'+action+'-'+resource
                started = time.monotonic()
                # The role caps the token, but Vault did not materialise the
                # role's explicit maximum on this server. Request the absolute
                # bound explicitly as well and verify the native reply, so the
                # reusable token cannot outlive 30 seconds even if renewed.
                body = {'policies':[name],'num_uses':0,'ttl':'30s','explicit_max_ttl':'30s',
                    'renewable':False,'no_default_policy':True,
                    'meta':{'family':key[0],'epoch':str(key[1]),'inventory':handle}}
                status, value, _ = controller.call('POST','auth/token/create/'+name, body)
                if status == 403:
                    try:
                        controller = issuer.controller(refresh=True)
                    except RuntimeFailure:
                        raise IssuanceDenied('credential issuer refresh unavailable') from None
                    with self.registry.connect() as db:
                        db.execute("UPDATE sessions.crypto_handles SET parent=%s "
                            "WHERE id=%s AND phase='intent'", (controller.accessor, handle))
                    status, value, _ = controller.call('POST','auth/token/create/'+name, body)
                    if status == 403:
                        raise IssuanceDenied('credential issuance definitively denied')
                if status != 200:
                    raise RuntimeFailure('credential issuance result unknown')
                auth = value.get('auth') or {}
                if (auth.get('policies') != [name] or auth.get('token_policies') != [name]
                        or auth.get('orphan') is not False or auth.get('token_type') != 'service'
                        or auth.get('num_uses') != 0 or auth.get('renewable') is not False
                        or type(auth.get('lease_duration')) is not int or not 0 < auth['lease_duration'] <= 30
                        or not isinstance(auth.get('accessor'),str) or not auth['accessor']
                        or not isinstance(auth.get('client_token'),str) or not auth['client_token']):
                    raise RuntimeFailure('unexpected reusable credential')
                # The create reply omits explicit_max_ttl, so prove the minted
                # absolute bound and exact policy natively before eligibility.
                looked, metadata, _ = controller.call('POST','auth/token/lookup-accessor',
                    {'accessor':auth['accessor']})
                failures = metadata_failures(looked, metadata, name)
                if failures:
                    print(json.dumps({'event':'credential_metadata_validation_failed',
                                      'failed_predicates':failures}), flush=True)
                    raise RuntimeFailure('unexpected reusable credential metadata')
                with self.registry.connect() as db:
                    row = db.execute("UPDATE sessions.crypto_handles SET accessor=%s,phase='active' "
                        "WHERE id=%s AND phase='intent' RETURNING *", (auth['accessor'],handle)).fetchone()
                    if row is None:
                        raise RuntimeFailure('credential eligibility commit missing')
                eligible_until = started + auth['lease_duration'] - REMAINING_BUDGET
                if time.monotonic() >= eligible_until:
                    raise RuntimeFailure('credential request margin exhausted before eligibility')
                self.entries[handle] = dict(key=key,row=row,token=auth['client_token'],
                                           eligible_until=eligible_until,users=0)
                self.current[key] = handle
                return self._borrow(operation, handle, self.entries[handle])
            except (CapacityExceeded, IssuanceDenied):
                # Definitive refusals create no reusable authority and must not
                # permanently disable service for unrelated families.
                raise
            except BaseException:
                # Only mint/retirement uncertainty latches readiness. Ordinary
                # malformed ciphertext/result handling happens outside manager.
                self.ready = False
                raise

    def release(self, operation):
        try:
            with self.bounded():
                lease = self.operations.pop(operation, None)
                if lease is None:
                    return
                entry = self.entries[lease['handle']]
                entry['users'] -= 1
                self.changed.notify_all()
                if entry['users'] < 0:
                    raise RuntimeFailure('credential lease accounting invalid')
        except BaseException:
            # A failed release is not silently forgotten. The durable inventory
            # remains available to recovery; new work stops until reconciliation.
            self.ready = False
            raise


    def transit(self, identity, operation, resource, action, payload):
        identity = self.registry.require_guard(identity)
        with self.bounded():
            lease = self.operations.get(operation)
            if lease is None or lease['transit_started']:
                raise RuntimeFailure('exactly one Transit attempt per operation required')
            entry = self.entries[lease['handle']]
            if entry['key'] != (identity['family'],identity['epoch'],resource,action):
                raise Denied('Transit operation binding invalid')
            lease['transit_started'] = True
            token = entry['token']
        # Keep independent warm RPCs outside the manager's issuance lock.
        status, value, _ = self.issuers.client(token).call('POST','transit/'+action+'/'+resource,payload)
        if status != 200:
            if status == 403:
                # Definitive rejection invalidates eligibility for a NEW caller;
                # this request is never replayed, including after controller loss.
                with self.bounded():
                    entry['eligible_until'] = 0
            raise RuntimeFailure('Transit result unavailable')
        return value['data']
