"""Versioned Rotating World router state and decision logic (PR15).

Owner-side durable route state for routing eligible controlled sessions to
pre-validated decoy worlds. Security invariants:

- Only operator-approved finite eligibility may route a family to a decoy.
  An uncertain AI score or any caller input cannot create eligibility.
- Every transition is a signed, hash-chained row; the live pointer per family
  moves only by compare-and-swap on the current route version, so concurrent
  readers observe the complete old or the complete new route, never a mix.
- A healthy successor is committed only after its health check; rollback is a
  pointer CAS to a previous route version and never touches credential state.
- Decision semantics are fail-closed: a family with no route takes the real
  branch (still behind the independent authorizer); a family whose routed
  world is expired, unknown or broken is denied outright — a broken decoy
  route never falls back to the real view.
- Nothing here caches an authorization decision. Every execution re-enters the
  live session Registry guard, and the caller re-checks current state.
"""

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh.evidence import canonical

DOMAIN = b"CHAKRAVYUH-ROUTER-v1\0"
HISTORY_BOUND = 8192
REAL = "real"
DECOY = "decoy"
DENY = "deny"


class RouterFailure(Exception):
    pass


class CheckpointFailure(RouterFailure):
    """The transition IS committed in the route history, but the owner-held
    checkpoint could not be updated. Operators must treat the route as live
    and the anchor as stale (verified reads fail closed until repair)."""

    committed = True


class Eligibility:
    """Operator-approved finite decoy-eligibility set. The set is loaded from
    an operator-signed file; no caller input, load signal or AI suspicion score
    can add a family here — that is asserted by ``check`` ignoring any score."""

    def __init__(self, families):
        self.families = frozenset(f for f in families
                                  if isinstance(f, str) and re.fullmatch(r"[a-f0-9]{32}", f))

    @classmethod
    def load(cls, path, verify_key: Ed25519PublicKey):
        try:
            envelope = json.loads(path.read_text())
            if not isinstance(envelope, dict) or not isinstance(envelope.get("value"), dict):
                raise RouterFailure("invalid eligibility policy")
            value, signature = envelope["value"], envelope["signature"]
            verify_key.verify(bytes.fromhex(signature), DOMAIN + canonical(value))
        except (InvalidSignature, ValueError, KeyError, TypeError) as error:
            raise RouterFailure("eligibility policy signature invalid") from error
        if value.get("kind") != "decoy-eligibility":
            raise RouterFailure("invalid eligibility policy")
        return cls(value.get("families", []))

    def check(self, family: str, *, suspicion_score: float = None) -> bool:
        """Eligibility is membership only. ``suspicion_score`` is accepted and
        deliberately ignored: weak or even high AI suspicion alone never routes
        or unroutes a session (spec §5: changes triggered by uncertain AI
        scores must not disrupt legitimate access)."""
        del suspicion_score
        return family in self.families


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def write_private(path, value):
    """Owner-private atomic replace (umask 077, same-directory temporary file);
    used for the route checkpoint and the decision log."""
    import os
    import tempfile
    old = os.umask(0o077)
    try:
        handle = tempfile.NamedTemporaryFile("w", dir=str(Path(path).parent), delete=False)
        try:
            json.dump(value, handle)
        finally:
            handle.close()
        os.replace(handle.name, str(path))
    finally:
        os.umask(old)


def locked_method(method):
    import functools
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self.lock:
            return method(self, *args, **kwargs)
    return wrapper


class Router:
    """Signed, hash-chained route history with per-family CAS pointers."""

    def __init__(self, path, signing_key: Ed25519PrivateKey, *, verify_key: Ed25519PublicKey = None,
                 now=None, checkpoint_path=None):
        self.key = signing_key
        self.verify_key = verify_key or signing_key.public_key()
        self._now = now or (lambda: time.time())
        # Handler threads share this connection; this reentrant lock serializes
        # every use, including the BEGIN IMMEDIATE CAS sections and nested
        # helper calls between locked methods.
        self.lock = threading.RLock()
        self.checkpoint_path = checkpoint_path
        self.connection = sqlite3.connect(path, isolation_level=None, timeout=5, check_same_thread=False)
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=FULL")
        self.connection.execute("CREATE TABLE IF NOT EXISTS history ("
                                "hash TEXT PRIMARY KEY, previous TEXT NOT NULL, value TEXT NOT NULL, signature TEXT NOT NULL)")
        self.connection.execute("CREATE TABLE IF NOT EXISTS pointer ("
                                "family TEXT PRIMARY KEY, route_version TEXT NOT NULL, hash TEXT NOT NULL)")

    @staticmethod
    def plan(family, principal, world, *, operator_approved, route_version=None, ttl=3600):
        """Build a transition draft; the caller must verify successor health
        before commit. Five binding fields are recorded together and can never
        be mixed across versions."""
        if not isinstance(family, str) or not re.fullmatch(r"[a-f0-9]{32}", family):
            raise RouterFailure("invalid family")
        if not isinstance(principal, str) or not principal or len(principal) > 64:
            raise RouterFailure("invalid principal")
        if not operator_approved:
            raise RouterFailure("operator approval required for decoy routing")
        for field in ("world_version", "credential_version", "decoy_seed", "sandbox_instance_id"):
            value = world.get(field)
            if not isinstance(value, str) or not 1 <= len(value) <= 128:
                raise RouterFailure(f"invalid world binding field {field}")
        return {"kind": "route", "family": family, "principal": principal,
                "state": "transition-planned",
                **{field: world[field] for field in ("world_version", "credential_version",
                                                     "decoy_seed", "sandbox_instance_id")},
                "route_version": route_version or secrets.token_hex(16), "ttl": ttl}

    def _append(self, value: dict) -> tuple[str, int]:
        """Append one row inside the caller's open BEGIN IMMEDIATE transaction.
        The chain link is part of the signed value, so a reordered or spliced
        row cannot carry a valid signature. The caller updates the owner
        checkpoint only after a successful COMMIT."""
        count = self.connection.execute("SELECT count(*) AS n FROM history").fetchone()[0]
        if count >= HISTORY_BOUND:
            raise RouterFailure("route history bound reached; provision a new router state")
        version=value.get("route_version")
        if (not isinstance(version,str) or not 1 <= len(version) <= 128
                or self.connection.execute("SELECT 1 FROM history WHERE json_extract(value,'$.value.route_version')=?",(version,)).fetchone()):
            raise RouterFailure("transition identity is invalid or already committed")
        previous = self._head()
        linked = dict(value, previous=previous)
        signature = self.key.sign(DOMAIN + canonical(linked)).hex()
        envelope = {"value": linked, "signature": signature, "previous": previous}
        encoded = canonical(envelope)
        row_hash = _digest(encoded)
        self.connection.execute("INSERT INTO history (hash, previous, value, signature) VALUES (?,?,?,?)",
                                (row_hash, previous, encoded.decode(), envelope["signature"]))
        return row_hash, count + 1

    def _checkpoint(self, head: str, count: int):
        """External anchor beside the database, written only after a successful
        COMMIT: tail truncation, row drops or a rewound database diverge from
        this owner-held checkpoint and fail verification. A failed anchor write
        is NOT masked: the transition is committed, and the stale anchor makes
        every subsequent verified read fail closed until repair."""
        if self.checkpoint_path is None:
            return
        write_private(self.checkpoint_path, {"count": count, "head": head})

    def _head(self) -> str:
        row = self.connection.execute("SELECT hash FROM history ORDER BY rowid DESC LIMIT 1").fetchone()
        return row[0] if row else "0" * 64

    @locked_method
    def commit_transition(self, draft: dict, *, healthy: bool, expect_version: str = None) -> dict:
        """Append the transition and CAS the family pointer atomically: the
        history row and the pointer move in one transaction, so a rejected CAS
        (stale expect_version, unhealthy successor) leaves no stranded row.
        Health is asserted by the caller from runtime observation, not from the
        decoy's own word."""
        if draft.get("kind") != "route" or draft.get("state") != "transition-planned":
            raise RouterFailure("invalid route draft")
        if not healthy:
            raise RouterFailure("successor health check failed; pointer unchanged")
        family = draft["family"]
        # The ttl stays in the committed row so a rollback restores the route's
        # own lifetime instead of silently resetting it to the default.
        value = dict(draft, state="active", expires_at=round(self._now() + draft.get("ttl", 3600), 3))
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            current = self.connection.execute("SELECT route_version FROM pointer WHERE family=?",
                                              (family,)).fetchone()
            # Strict CAS: the caller must have read exactly this state.
            if (current[0] if current else None) != expect_version:
                raise RouterFailure("family pointer moved since read; CAS rejected")
            prior=self.current(family,verify_chain=True)
            value["rollback_parent"]=(prior["route_version"] if prior.get("state")=="active" else prior.get("rollback_parent")) if prior else None
            row_hash, count = self._append(value)
            self.connection.execute("INSERT INTO pointer (family, route_version, hash) VALUES (?,?,?) "
                                    "ON CONFLICT(family) DO UPDATE SET route_version=excluded.route_version, hash=excluded.hash",
                                    (family, value["route_version"], row_hash))
            self.connection.execute("COMMIT")
        except Exception:
            if self.connection.in_transaction:
                self.connection.execute("ROLLBACK")
            raise
        # The transition IS committed here. A failed anchor write is reported
        # distinctly (never masked as a refused transition): the state advanced,
        # and the stale anchor makes every verified read fail closed until the
        # owner repairs it.
        try:
            self._checkpoint(row_hash, count)
        except Exception as error:
            raise CheckpointFailure(f"transition committed but checkpoint update failed: {error}") from error
        return value

    @locked_method
    def retire(self, family: str, *, expect_version: str) -> dict:
        """Retire the current route (expiry/operator removal); pointer keeps the
        retirement row so the family is explicitly unrouted, not implicitly real."""
        current = self.current(family, verify_chain=True)
        if current is None:
            raise RouterFailure("family is not routed; nothing to retire")
        if current["route_version"] != expect_version:
            raise RouterFailure("family pointer moved since read; retire CAS rejected")
        value = dict(current, state="retired", route_version=secrets.token_hex(16),
                     rollback_parent=current["route_version"] if current["state"]=="active" else current.get("rollback_parent"))
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            current_row = self.connection.execute("SELECT route_version FROM pointer WHERE family=?",
                                                  (family,)).fetchone()
            if current_row[0] != expect_version:
                raise RouterFailure("family pointer moved since read; retire CAS rejected")
            row_hash, count = self._append(value)
            self.connection.execute("INSERT INTO pointer (family, route_version, hash) VALUES (?,?,?) "
                                    "ON CONFLICT(family) DO UPDATE SET route_version=excluded.route_version, hash=excluded.hash",
                                    (family, value["route_version"], row_hash))
            self.connection.execute("COMMIT")
        except Exception:
            if self.connection.in_transaction:
                self.connection.execute("ROLLBACK")
            raise
        try:
            self._checkpoint(row_hash, count)
        except Exception as error:
            raise CheckpointFailure(f"retire committed but checkpoint update failed: {error}") from error
        return value

    @locked_method
    def previous_active(self, family: str, *, expect_version: str) -> dict:
        """Verified explicit rollback parent; never newest-first history search.

        Old rows without a parent do not invent ancestry. Each successful
        rollback consumes one parent and creates a new transition identity.
        """
        current=self.current(family,verify_chain=True)
        if current is None:return None
        if current["route_version"]!=expect_version:
            raise RouterFailure("family pointer moved since read; rollback CAS rejected")
        parent=current.get("rollback_parent")
        if parent is None:return None
        row=self.connection.execute("SELECT value FROM history WHERE json_extract(value,'$.value.route_version')=?",(parent,)).fetchone()
        if not row:raise RouterFailure("rollback parent missing")
        target=json.loads(row[0])["value"]
        if target.get("family")!=family or target.get("state")!="active":
            raise RouterFailure("rollback parent is not an active route of this family")
        return target

    @locked_method
    def rollback(self, family: str, *, expect_version: str, healthy: bool) -> dict:
        """CAS the pointer back to the most recent prior active route for this
        family. ``healthy`` is the caller's runtime health observation of that
        target; refusal leaves the pointer unchanged. Credential state is never
        touched by a rollback (renewal/revocation are registry operations)."""
        if not healthy:
            raise RouterFailure("rollback target health check failed; pointer unchanged")
        current = self.current(family, verify_chain=True)
        if current is None:
            raise RouterFailure("family is not routed; nothing to roll back")
        if current["route_version"] != expect_version:
            raise RouterFailure("family pointer moved since read; rollback CAS rejected")
        target = self.previous_active(family, expect_version=expect_version)
        if target is None:
            raise RouterFailure("no prior healthy route to roll back to")
        restored = dict(target, state="active", route_version=secrets.token_hex(16),
                        rollback_parent=target.get("rollback_parent"), expires_at=round(self._now() + target.get("ttl", 3600), 3))
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            current_row = self.connection.execute("SELECT route_version FROM pointer WHERE family=?",
                                                  (family,)).fetchone()
            if current_row[0] != expect_version:
                raise RouterFailure("family pointer moved since read; rollback CAS rejected")
            row_hash, count = self._append(restored)
            self.connection.execute("INSERT INTO pointer (family, route_version, hash) VALUES (?,?,?) "
                                    "ON CONFLICT(family) DO UPDATE SET route_version=excluded.route_version, hash=excluded.hash",
                                    (family, restored["route_version"], row_hash))
            self.connection.execute("COMMIT")
        except Exception:
            if self.connection.in_transaction:
                self.connection.execute("ROLLBACK")
            raise
        try:
            self._checkpoint(row_hash, count)
        except Exception as error:
            raise CheckpointFailure(f"rollback committed but checkpoint update failed: {error}") from error
        return restored

    @locked_method
    def current(self, family: str, *, verify_chain: bool = False) -> dict:
        """Return the verified current route row for a family, or None when the
        family has never been routed. With ``verify_chain`` the entire history
        is walked (digest, position, link, signature per row), the walk must
        reach genesis, and the tail must match the external checkpoint."""
        pointer = self.connection.execute("SELECT route_version, hash FROM pointer WHERE family=?",
                                          (family,)).fetchone()
        if pointer is None:
            return None
        route_version, row_hash = pointer
        row = self.connection.execute("SELECT value, signature, previous FROM history WHERE hash=?",
                                      (row_hash,)).fetchone()
        if row is None:
            raise RouterFailure("pointer references missing route row")
        encoded, signature, previous = row
        if verify_chain:
            # Full-chain walk, newest first: every row's digest and signature
            # verify independently (the signature covers the embedded link),
            # each row's hash matches the expected head position, each link
            # matches its stored column, and the walk terminates at genesis.
            expected_hash = self._head()
            reached_target = False
            count = 0
            for walk_hash, walk_encoded, walk_signature, walk_previous in self.connection.execute(
                    "SELECT hash, value, signature, previous FROM history ORDER BY rowid DESC"):
                envelope = json.loads(walk_encoded)
                value = envelope["value"]
                if not hmac.compare_digest(_digest(walk_encoded.encode()), walk_hash) \
                        or not hmac.compare_digest(walk_hash, expected_hash) \
                        or not hmac.compare_digest(envelope.get("previous", ""), walk_previous) \
                        or not hmac.compare_digest(value.get("previous", ""), walk_previous):
                    raise RouterFailure("route history chain broken")
                try:
                    self.verify_key.verify(bytes.fromhex(walk_signature),
                                           DOMAIN + canonical(value))
                except (InvalidSignature, ValueError, KeyError) as error:
                    raise RouterFailure("route row signature invalid") from error
                expected_hash = envelope["previous"]
                count += 1
                if walk_hash == row_hash:
                    reached_target = True
                elif not reached_target and envelope["value"].get("family") == family \
                        and envelope["value"].get("kind") == "route":
                    # A NEWER row exists for this family: the pointer is stale
                    # (a downgrade or partial restore). Fail closed.
                    raise RouterFailure("pointer is stale; a newer transition exists for this family")
            if not reached_target or expected_hash != "0" * 64:
                raise RouterFailure("pointer row missing from history walk")
            if self.checkpoint_path is None or not Path(self.checkpoint_path).exists():
                raise RouterFailure("route checkpoint missing; failing closed")
            checkpoint = json.loads(Path(self.checkpoint_path).read_text())
            if checkpoint.get("head") != self._head() or checkpoint.get("count") != count:
                raise RouterFailure("route history diverges from the owner checkpoint")
        envelope = json.loads(encoded)
        value = envelope["value"]
        if value.get("route_version") != route_version:
            raise RouterFailure("pointer and route row disagree")
        if value.get("family") != family:
            # A pointer repointed at another family's (valid) row is a family
            # isolation break: the row may verify, but it is not this family.
            raise RouterFailure("pointer references another family's route")
        return value

    # -- decision logic ----------------------------------------------------

    def decide(self, family: str, *, eligible: bool, world_health: str = None, now=None,
               route=None) -> tuple[str, dict]:
        """Fail-closed branch decision for one request from a live session.

        - not eligible -> (real, None): the default protected view.
        - eligible, no route -> (real, None): operator has not routed this family.
        - eligible, route active and healthy -> (decoy, route).
        - eligible, route expired/retired/broken/dead -> (deny, route): a routed
          family whose decoy is unusable must not fall back to the real view.
        ``world_health`` is the caller's own runtime observation: 'healthy',
        'unreachable' or None (unknown).
        """
        if not eligible:
            return REAL, None
        if route is None:
            route = self.current(family, verify_chain=True)
        if route is None:
            return REAL, None
        if route.get("state") != "active":
            return DENY, route
        if (now or self._now()) >= route["expires_at"]:
            return DENY, route
        if world_health != "healthy":
            return DENY, route
        return DECOY, route

    def close(self):
        self.connection.close()
