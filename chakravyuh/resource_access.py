"""Trusted per-operation credential issuance and native database effect fencing."""

import base64
import hashlib
import json
import secrets
import traceback
from pathlib import Path
from typing import NamedTuple

from psycopg_pool import ConnectionPool

from chakravyuh.business import SCOPES
from chakravyuh.evidence import canonical
from chakravyuh.runtime import RuntimeFailure
from chakravyuh.sessions import fingerprint
from chakravyuh.credential_inventory import PROTOCOL


def failure_metadata(error):
    """Closed diagnostic fields; never exception text or local values."""
    frames = traceback.extract_tb(error.__traceback__)
    frame = frames[-1] if frames else None
    return dict(type=type(error).__name__, source=Path(frame.filename).name if frame else None,
                line=frame.lineno if frame else None)


def log_cleanup_failure(operation, primary, cleanup, stage):
    print(json.dumps(dict(event='operation_cleanup_failed', operation_id=operation,
        stage=stage, primary=failure_metadata(primary), cleanup=failure_metadata(cleanup))), flush=True)


class FenceProof(NamedTuple):
    """Immutable executor-internal proof created only after the fence commit."""
    operation: str
    resource: str
    action: str
    status: int
    payload_digest: str


class ResourceAccess:
    def __init__(self, registry, database, issuer, *, credentials=None, timeout=.5):
        self.registry, self.issuer = registry, issuer
        self.credentials = credentials
        # .5 s is the request-path bound. Offline operator reconciliation may
        # pass a larger bounded deadline; it never serves a request.
        self.pool = ConnectionPool(kwargs=dict(database, connect_timeout=2,
            options="-c statement_timeout=1000 -c lock_timeout=500"),
            min_size=1, max_size=4, timeout=timeout, max_waiting=16, open=True)

    def journal(self, operation, value):
        with self.registry.connect() as db:
            updated = db.execute("UPDATE sessions.operations SET resources=%s::jsonb "
                "WHERE id=%s AND instance=%s AND closed_at IS NULL "
                "AND (COALESCE(resources->>'phase','')<>'closed' OR %s='closed')",
                (json.dumps(value), operation, self.registry.instance, value["phase"]))
            if updated.rowcount != 1:
                raise RuntimeFailure("resource operation no longer active")

    def initial_context(self, target, action):
        context = {"target":target,"action":action,"phase":"preparing"}
        if getattr(self, 'credentials', None) is not None:
            context['credential_protocol'] = PROTOCOL
        return context

    def prepare(self, identity, operation, target, action, body):
        try:
            return self._prepare(identity, operation, target, action, body)
        except BaseException as error:
            self._release(operation, error)
            raise

    def _release(self, operation, primary=None):
        if getattr(self, 'credentials', None) is None:
            return
        try:
            self.credentials.release(operation)
        except BaseException as cleanup:
            if primary is None:
                raise
            # A failed release latches the manager unavailable. Keep that
            # distinct from the original prepare/fence failure; do not retry
            # mint/Transit or invent native closure to hide either failure.
            log_cleanup_failure(operation, primary, cleanup, 'credential_release')

    def _prepare(self, identity, operation, target, action, body):
        scope = next((scope for scope, keys in SCOPES.items() if target in keys), None)
        if scope is None or action not in ("read", "update", "delete"):
            raise RuntimeFailure("invalid resource operation")
        cap = secrets.token_hex(32)
        context = self.initial_context(target, action)
        # The durable row exists before any downstream credential is minted.
        # Its lock serializes preparation/effects with cancellation; absence of
        # a receipt or a backend assertion never means that lock has drained.
        with self.pool.connection() as db:
            db.execute("INSERT INTO business.capabilities(operation,digest,family,app_role,resource,action,expires_at) "
                "VALUES(%s,%s,%s,%s,%s,%s,clock_timestamp()+interval '30 seconds')",
                (operation, fingerprint(cap), identity["family"], "app_" + scope, target, action))
        crypto_token, payload = None, None
        with self.pool.connection() as db:
            row = db.execute("SELECT closed FROM business.capabilities WHERE operation=%s FOR UPDATE", (operation,)).fetchone()
            if row is None or row[0]:
                raise RuntimeFailure("resource preparation fenced")
            if action != "delete":
                crypto_action = "decrypt" if action == "read" else "encrypt"
                if getattr(self, 'credentials', None) is not None:
                    crypto_token, handle = self.credentials.acquire(identity, operation, target, crypto_action)
                    context.update(credential_handle=handle, phase="issued")
                    self.journal(operation, context)
                    if action == "update":
                        encoded = base64.b64encode(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).decode()
                        ciphertext = self.credentials.transit(identity, operation, target, "encrypt",
                            {"plaintext":encoded})["ciphertext"]
                        payload = {"ciphertext":ciphertext}
                        crypto_token = None
                else:
                    def remember_parent(accessor):
                        context.update(parent_accessor=accessor, phase="issuing")
                        self.journal(operation, context)
                    auth = self.issuer.issue(target, "decrypt" if action == "read" else "encrypt", operation,
                        before_issue=remember_parent)
                    context.update(vault_accessor=auth["accessor"], phase="issued")
                    self.journal(operation, context)
                    if action == "read":
                        crypto_token = auth["client_token"]
                    else:
                        encoded = base64.b64encode(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).decode()
                        ciphertext = self.issuer.client(auth["client_token"]).require("POST", "transit/encrypt/" + target,
                            {"plaintext": encoded})["data"]["ciphertext"]
                        payload = {"ciphertext": ciphertext}
                        self.issuer.revoke(auth["accessor"])
                        context["vault_closed"] = True
                        self.journal(operation, context)
            db.execute("UPDATE business.capabilities SET payload=%s::jsonb WHERE operation=%s",
                (json.dumps(payload) if payload is not None else None, operation))
        context["phase"] = "prepared"
        self.journal(operation, context)
        headers = {"X-Chakra-Data-Capability": cap}
        # Keep the decryption credential inside the trusted executor. The app
        # returns ciphertext; a native receipt digest binds what was really read.
        return headers, payload, crypto_token

    def fence(self, operation):
        """Native capability fence; returns an immutable operation-bound proof.

        None means the capability was never used and no receipt exists: no
        protected effect was committed. A contradiction between the used flag
        and the receipt is always an error.
        """
        with self.pool.connection() as db:
            row = db.execute("UPDATE business.capabilities SET closed=true WHERE operation=%s RETURNING used",
                (operation,)).fetchone()
            if row is None:
                raise RuntimeFailure("database capability state unknown")
            receipt = db.execute("SELECT resource,action,status,payload_digest FROM business.receipts WHERE operation=%s",
                (operation,)).fetchone()
            if bool(receipt) != row[0]:
                raise RuntimeFailure("database completion proof contradictory")
        if receipt is None:
            return None
        return FenceProof(operation, receipt[0], receipt[1], receipt[2], receipt[3])

    def close(self, operation, proof=None):
        failure = None
        try:
            return self._close(operation, proof)
        except BaseException as error:
            failure = error
            raise
        finally:
            self._release(operation, failure)

    def decrypt(self, identity, operation, target, ciphertext, token):
        if getattr(self, 'credentials', None) is not None:
            return self.credentials.transit(identity, operation, target, 'decrypt',
                                            {'ciphertext':ciphertext})['plaintext']
        return self.issuer.client(token).require('POST','transit/decrypt/'+target,
                                                {'ciphertext':ciphertext})['data']['plaintext']

    def _close(self, operation, proof=None):
        context = None
        fence_failure = None
        try:
            if proof is None or proof.operation != operation:
                # Any error path, unknown proof or foreign operation fences
                # natively here; a successfully committed fence result is
                # reused only on the same operation's successful path.
                try:
                    proof = self.fence(operation)
                except RuntimeFailure as failure:
                    fence_failure = failure
        finally:
            # Re-read only after the preparation/effect fence: a previous read
            # could miss the credential journaled while preparation held it.
            with self.registry.connect() as db:
                row = db.execute("SELECT resources,closed_at FROM sessions.operations WHERE id=%s AND instance=%s",
                    (operation, self.registry.instance)).fetchone()
            if row is None or not row["resources"]:
                raise RuntimeFailure("resource handles unknown")
            context = row["resources"]
            protocol = context.get('credential_protocol')
            if protocol not in (None, PROTOCOL):
                raise RuntimeFailure('unknown credential evidence schema')
            if protocol == PROTOCOL and any(k in context for k in ('vault_accessor','parent_accessor','vault_closed')):
                raise RuntimeFailure('credential evidence schemas mixed')
            accessor = context.get("vault_accessor") or context.get("parent_accessor")
            if accessor and not context.get("vault_closed"):
                self.issuer.revoke(accessor)
        if proof is None and fence_failure is not None:
            # Crash-table row 1: registration committed but no capability row
            # was ever created ("capability state unknown") and no accessor was
            # journaled — no authority and no effect can exist. Complete the
            # lifecycle so the revocation drain terminates, then report the
            # failure to the caller. Any other fence failure (contradiction,
            # vanished capability after issuance) stays unknown and never
            # closes.
            unused = context.get('phase') == 'preparing' and not row.get('closed_at')
            previously_unused = (context.get('phase') == 'closed' and bool(row.get('closed_at'))
                and context.get('database_capability') == 'not_created')
            if (str(fence_failure) != "database capability state unknown"
                    or not (unused or previously_unused)
                    or context.get("vault_accessor") or context.get("parent_accessor")
                    or context.get('credential_handle')):
                raise fence_failure
            # Durable evidence for repeating this exact no-capability closure.
            # An ordinary closed operation with a vanished capability remains
            # unknown; a terminal flag alone is not a native absence proof.
            context['database_capability'] = 'not_created'
        context['phase'] = 'closed'
        if context.get('credential_protocol') == PROTOCOL:
            # Operator reconciliation has no live CredentialManager. The
            # referenced handle must still be closed and verified through the
            # registry's inventory authority before claiming inventory_managed.
            if getattr(self, 'credentials', None) is None:
                handle = context.get('credential_handle')
                inventory = getattr(self.registry, 'crypto_inventory', None)
                if inventory is None:
                    raise RuntimeFailure('credential inventory authority unavailable')
                if handle:
                    with self.registry.connect() as check:
                        row = check.execute('SELECT * FROM sessions.crypto_handles WHERE id=%s',
                                            (handle,)).fetchone()
                    if row is None:
                        # A previously closed handle may have been reclaimed.
                        # The exact archived closed record (digest-bound) is
                        # durable closure evidence; a missing row without it
                        # remains unknown.
                        with self.registry.connect() as check:
                            archived = check.execute(
                                'SELECT record,digest FROM sessions.crypto_archive WHERE id=%s',
                                (handle,)).fetchone()
                        if (archived is None or archived['record'].get('id') != handle
                                or archived['record'].get('phase') != 'closed'
                                or not archived['record'].get('closed_at')
                                or hashlib.sha256(canonical(archived['record'])).hexdigest() != archived['digest']):
                            raise RuntimeFailure('credential handle unknown')
                    else:
                        if row['phase'] != 'closed':
                            inventory.retire(row)
                        with self.registry.connect() as check:
                            final = check.execute('SELECT phase,closed_at FROM sessions.crypto_handles WHERE id=%s',
                                                  (handle,)).fetchone()
                        if final is None or final['phase'] != 'closed' or not final['closed_at']:
                            raise RuntimeFailure('credential handle closure unverified')
                else:
                    # A crash before the handle was journaled leaves discoverable
                    # inventory for this family/epoch. Close and verify the whole
                    # epoch; this is the conservative operator action.
                    with self.registry.connect() as check:
                        op = check.execute('SELECT family,epoch FROM sessions.operations '
                            'WHERE id=%s AND instance=%s',
                            (operation, self.registry.instance)).fetchone()
                    if op is None:
                        raise RuntimeFailure('credential operation unknown')
                    inventory.close_family(op['family'], op['epoch'])
            context['operation_complete'] = True
            context['credential_state'] = 'inventory_managed'
        else:
            context['vault_closed'] = True
        # LP-02 candidate 3: one checked atomic terminal update sets the
        # closed journal state and closed_at together; revocation drains never
        # see a closed journal with an open drain window.
        with self.registry.connect() as db:
            updated = db.execute("UPDATE sessions.operations SET resources=%s::jsonb, closed_at=clock_timestamp() "
                "WHERE id=%s AND instance=%s AND closed_at IS NULL",
                (json.dumps(context), operation, self.registry.instance))
            if updated.rowcount != 1:
                row = db.execute("SELECT closed_at, resources FROM sessions.operations WHERE id=%s AND instance=%s",
                    (operation, self.registry.instance)).fetchone()
                if row is None:
                    raise RuntimeFailure("resource operation unknown")
                if not row["closed_at"] or (row["resources"] or {}).get("phase") != "closed":
                    raise RuntimeFailure("resource terminal state contradictory")
                # Already terminal (concurrent close or crash-retry): idempotent.
        return proof
