"""Live opaque sessions with database fencing and registered active operations."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time
import threading
import uuid
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool
from chakravyuh.runtime import RuntimeFailure

TOKEN = re.compile(r"[a-f0-9]{64}\Z")
IDENTITIES = {"user-a", "user-b", "service-a", "service-b", "synthetic-admin"}


class Denied(ValueError):
    pass


def fingerprint(token):
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise Denied("invalid credential")
    return hashlib.sha256(token.encode("ascii")).hexdigest()


class Registry:
    def __init__(self, connection: dict, instance: str, *, pool_size=0):
        self.connection, self.instance = connection, instance
        self._held_guards = threading.local()
        self.crypto_inventory = None
        self.pool = ConnectionPool(kwargs=self._connection_options(), min_size=2, max_size=pool_size,
                                   timeout=.5, max_waiting=16, max_lifetime=120, max_idle=30,
                                   reconnect_timeout=5, open=True) if pool_size else None

    def _connection_options(self):
        return dict(self.connection, connect_timeout=2, row_factory=dict_row,
                    options="-c statement_timeout=1000 -c lock_timeout=500")

    def connect(self):
        # Reuse transports only. Each lease remains a new committed/rolled-back
        # transaction, with live row reads and the same principal/family locks.
        return self.pool.connection() if self.pool else psycopg.connect(**self._connection_options())

    @staticmethod
    def audit(connection, principal, outcome, status, action, context=None):
        # This durable outbox contains no credential, cookie, CSRF token or body.
        correlation = uuid.uuid4().hex
        subject = principal if principal in IDENTITIES else "negative_probe"
        if context is None:
            # Session fixtures without the optional authorization metadata keep
            # their original schema and statement (no migration required).
            connection.execute("INSERT INTO sessions.audit (subject, outcome, status, action, correlation_id) VALUES (%s,%s,%s,%s,%s)",
                               (subject, outcome, status, action, correlation))
        else:
            # Closed decision context is written by the same INSERT as the
            # decision row, so there is no committed row whose context is still
            # missing.
            connection.execute("INSERT INTO sessions.audit (subject, outcome, status, action, correlation_id, context) "
                               "VALUES (%s,%s,%s,%s,%s,%s::jsonb)",
                               (subject, outcome, status, action, correlation, json.dumps(context)))
        return correlation

    @staticmethod
    def _new_credential(connection, family, epoch, ttl, parent=None):
        token, csrf, session_id = secrets.token_hex(32), secrets.token_hex(32), uuid.uuid4().hex
        connection.execute("INSERT INTO sessions.credentials (digest, csrf_digest, id, family, epoch, expires_at, parent) "
                           "VALUES (%s,%s,%s,%s,%s,clock_timestamp() + %s * interval '1 second',%s)",
                           (fingerprint(token), fingerprint(csrf), session_id, family, epoch, ttl, parent))
        return {"token": token, "csrf": csrf, "session_id": session_id, "family": family,
                "epoch": epoch, "expires_in_seconds": ttl}

    def login(self, bootstrap_token, ttl=300):
        if type(ttl) is not int or not 1 <= ttl <= 300:
            raise Denied("invalid lifetime")
        hashed = fingerprint(bootstrap_token)
        with self.connect() as connection:
            principal = connection.execute("SELECT * FROM sessions.principals WHERE bootstrap_digest=%s FOR SHARE", (hashed,)).fetchone()
            if not principal or not principal["enabled"]:
                raise Denied("credential denied")
            family = uuid.uuid4().hex
            connection.execute("INSERT INTO sessions.families (id, principal, principal_epoch, epoch, state, expires_at) "
                               "VALUES (%s,%s,%s,1,'active',clock_timestamp()+interval '1 hour')",
                               (family, principal["id"], principal["epoch"]))
            credential = self._new_credential(connection, family, 1, ttl)
            correlation = self.audit(connection, principal["id"], "allowed", 201, "login")
        return dict(credential, principal=principal["id"], role=principal["role"], evidence_correlation_id=correlation)

    def _locked(self, connection, token, *, exclusive=False, csrf=None):
        hashed = fingerprint(token)
        # One server-side function performs the same live principal -> family
        # lock order, re-reads and post-wait expiry checks in the caller's own
        # transaction. It is SECURITY INVOKER, so it adds no privilege; a
        # deniable credential state is its only 28000 error and database
        # failures still propagate as unavailable (fail closed).
        try:
            row = connection.execute("SELECT * FROM sessions.lock_identity(%s,%s)",
                                     (hashed, exclusive)).fetchone()
        except psycopg.errors.InvalidAuthorizationSpecification:
            raise Denied("credential denied") from None
        if row is None:
            raise Denied("credential denied")
        if csrf is not None and not hmac.compare_digest(fingerprint(csrf), row["csrf_digest"]):
            raise Denied("CSRF denied")
        return {"principal": row["principal"], "role": row["role"], "session_id": row["session"],
                "family": row["family"], "epoch": row["epoch"]}

    @contextmanager
    def guard(self, token, csrf=None):
        # Keep shared fences through the bounded sensitive effect/output chunk.
        with self.connect() as connection:
            identity = self._locked(connection, token, csrf=csrf)
            # The fencing transaction must remain open during the effect, so its
            # eventual commit cannot establish evidence durability beforehand.
            # Commit admission in a separate transaction before allowing output.
            # This records permission to attempt the effect, not its completion.
            with self.connect() as audit_connection:
                correlation = self.audit(audit_connection, identity["principal"], "allowed", 200, "admit")
            identity["evidence_correlation_id"] = correlation
            # Executor-internal proof of this exact, still-held native guard.
            # A copied/mutated dictionary or another thread cannot reuse it.
            held = getattr(self._held_guards, "values", None)
            if held is None:
                held = self._held_guards.values = []
            record = (identity, dict(identity))
            held.append(record)
            try:
                yield identity
            finally:
                held[:] = [item for item in held if item is not record]

    def require_guard(self, identity):
        """Validate an internal active guard, never a caller-supplied assertion."""
        for current, snapshot in getattr(self._held_guards, "values", ()):
            if current is identity and current == snapshot:
                return dict(snapshot)
        raise Denied("active native guard required")

    def budget_principal(self, token):
        """Live quota attribution only; never a grant to perform or emit work."""
        with self.connect() as connection:
            return self._locked(connection, token)["principal"]

    def _close_crypto(self, family, epoch=None):
        """No complete rotation/revocation while discoverable authority remains."""
        if self.crypto_inventory is not None:
            count = self.crypto_inventory.close_family(family, epoch)
        else:
            count = 0
        with self.connect() as db:
            # Historical standalone fixtures cannot contain this new inventory.
            exists = db.execute("SELECT to_regclass('sessions.crypto_handles') AS relation").fetchone()
            if exists['relation'] is not None:
                pending = db.execute("SELECT count(*) AS n FROM sessions.crypto_handles "
                    "WHERE family=%s AND phase<>'closed' AND (%s::bigint IS NULL OR epoch=%s)",
                    (family, epoch, epoch)).fetchone()['n']
                if pending:
                    raise RuntimeFailure('family crypto authority remains pending')
        return count

    def renew(self, token, csrf=None):
        with self.connect() as connection:
            identity = self._locked(connection, token, exclusive=True, csrf=csrf)
            # Exclusive family lock has drained active guarded output. Close
            # old crypto authority before publishing a replacement epoch.
            self._close_crypto(identity["family"], identity["epoch"])
            epoch = identity["epoch"] + 1
            connection.execute("UPDATE sessions.families SET epoch=%s WHERE id=%s", (epoch, identity["family"]))
            connection.execute("UPDATE sessions.credentials SET revoked=true WHERE family=%s", (identity["family"],))
            replacement = self._new_credential(connection, identity["family"], epoch, 300, fingerprint(token))
            correlation = self.audit(connection, identity["principal"], "allowed", 200, "renew")
        return dict(replacement, principal=identity["principal"], role=identity["role"], evidence_correlation_id=correlation)

    def begin_operation(self, token, context=None):
        # LP-02 candidate 1: with an initial context, registration and the
        # durable preparing state are one atomic INSERT before any downstream
        # authority exists. Without one, the column default applies.
        with self.connect() as connection:
            identity = self._locked(connection, token)
            operation = uuid.uuid4().hex
            if context is None:
                connection.execute("INSERT INTO sessions.operations (id,family,epoch,instance) "
                                   "VALUES (%s,%s,%s,%s)",
                                   (operation, identity["family"], identity["epoch"], self.instance))
            else:
                connection.execute("INSERT INTO sessions.operations (id,family,epoch,instance,resources) "
                                   "VALUES (%s,%s,%s,%s,%s::jsonb)",
                                   (operation, identity["family"], identity["epoch"], self.instance,
                                    json.dumps(context)))
        return operation

    def finish_operation(self, operation):
        # Standalone terminal update for operations with no resource lifecycle.
        # The resource path uses ResourceAccess.close, which sets the terminal
        # journal state and closed_at in one checked atomic transition.
        with self.connect() as connection:
            connection.execute("UPDATE sessions.operations SET closed_at=clock_timestamp() WHERE id=%s AND instance=%s AND closed_at IS NULL",
                               (operation, self.instance))

    @contextmanager
    def reconciliation_guard(self, operation):
        """Drain and fence live family work for an exact operator reconciliation.

        The family lock stays held until native capability and credential
        closure finish. A missing capability cannot prove absence while a live
        request is still able to create it. Follow the same principal-before-
        family order as admission and revocation, with bounded database waits.
        """
        with self.connect() as connection:
            row = connection.execute(
                "SELECT o.family,f.principal FROM sessions.operations o "
                "JOIN sessions.families f ON f.id=o.family "
                "WHERE o.id=%s AND o.instance=%s", (operation, self.instance)).fetchone()
            if not row:
                raise RuntimeFailure("resource operation unknown")
            principal, family = row['principal'], row['family']
            locked_principal = connection.execute(
                "SELECT id FROM sessions.principals WHERE id=%s FOR SHARE", (principal,)).fetchone()
            locked_family = connection.execute(
                "SELECT id,principal FROM sessions.families WHERE id=%s FOR UPDATE", (family,)).fetchone()
            current = connection.execute(
                "SELECT family FROM sessions.operations WHERE id=%s AND instance=%s",
                (operation, self.instance)).fetchone()
            if (not locked_principal or not locked_family or locked_family['principal'] != principal
                    or not current or current['family'] != family):
                raise RuntimeFailure("resource operation identity changed")
            yield

    def revoke(self, *, family=None, principal=None, expected_epoch=None):
        if (family is None) == (principal is None):
            raise Denied("one revocation target required")
        if expected_epoch is not None and (family is None or type(expected_epoch) is not int or expected_epoch < 1):
            raise Denied("invalid revocation epoch")
        if principal is not None and principal not in IDENTITIES:
            raise Denied("invalid principal")
        if family is not None and (not isinstance(family, str) or not re.fullmatch(r"[a-f0-9]{32}", family)):
            raise Denied("invalid family")
        started = time.monotonic_ns()
        with self.connect() as connection:
            if family:
                row = connection.execute("SELECT principal FROM sessions.families WHERE id=%s", (family,)).fetchone()
                if not row:
                    raise Denied("unknown family")
                subject = row["principal"]
                connection.execute("SELECT id FROM sessions.principals WHERE id=%s FOR SHARE", (subject,))
                if expected_epoch is not None:
                    current = connection.execute("SELECT epoch,state FROM sessions.families WHERE id=%s FOR UPDATE", (family,)).fetchone()
                    if current["epoch"] != expected_epoch or current["state"] != "active":
                        raise Denied("revocation epoch changed")
                families = [family]
            else:
                subject = principal
                connection.execute("UPDATE sessions.principals SET enabled=false,epoch=epoch+1 WHERE id=%s", (principal,))
                families = [row["id"] for row in connection.execute(
                    "SELECT id FROM sessions.families WHERE principal=%s ORDER BY id", (principal,))]
            for target in families:
                connection.execute("UPDATE sessions.families SET state='revoking',epoch=epoch+1 WHERE id=%s", (target,))
            correlation = self.audit(connection, subject, "allowed", 200, "disable" if principal else "revoke")
        # The fence is committed now. Registered streams must actually close.
        fence_committed_ns = time.monotonic_ns()
        deadline = time.monotonic() + .8
        pending = 0
        while True:
            with self.connect() as connection:
                pending = connection.execute("SELECT count(*) AS n FROM sessions.operations WHERE family=ANY(%s) AND closed_at IS NULL", (families,)).fetchone()["n"]
                if pending == 0:
                    break
            if time.monotonic() >= deadline:
                break
            time.sleep(.01)
        crypto_closed = 0
        if not pending:
            # The committed family fence prevents new issuance while closing.
            for target in families:
                crypto_closed += self._close_crypto(target)
            with self.connect() as connection:
                connection.execute("UPDATE sessions.families SET state='revoked' WHERE id=ANY(%s)", (families,))
        return {"registry_state": "revoking" if pending else "revoked",
                "crypto_handles_closed": crypto_closed, "active_operations": pending,
                "families": families, "fence_and_drain_ms": (time.monotonic_ns() - started) / 1e6,
                "fence_committed_ns": fence_committed_ns,
                "evidence_correlation_id": correlation,
                "scope": "registry_and_registered_streams", "end_to_end_revocation": "NOT TESTED"}

    def denied_event(self, status=401):
        with self.connect() as connection:
            return self.audit(connection, "negative_probe", "denied", status, "deny")
