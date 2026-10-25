"""Evidence-bound finite response policy and durable execution state.

Untrusted model proposals can reference already-verified evidence; they cannot
provide a policy, target registration, signer, executor or approval authority.
Runtime actions remain pending until the separately scoped PR18 adapter exists.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
import time

from cryptography.exceptions import InvalidSignature

from chakravyuh.evidence import canonical
from chakravyuh import backup_store as files
from chakravyuh.router_lab import DOMAIN as SOURCE_DOMAIN

DOMAIN = b"CHAKRAVYUH-RESPONSE-BROKER-v1\0"
APPROVAL_DOMAIN = b"CHAKRAVYUH-RESPONSE-APPROVAL-v1\0"
POLICY = {"version": 1, "actions": ["revoke_family", "stop_instance", "quarantine_instance"],
          "automatic": ["honeytoken_access"], "max_evidence_age_seconds": 120,
          "runtime_requires_operator_approval": True}
POLICY_ID = hashlib.sha256(canonical(POLICY)).hexdigest()


class BrokerDenied(ValueError):
    pass


def identifier(value, length=32):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{" + str(length) + r"}", value)


class Broker:
    def __init__(self, path, *, key, evidence_key, operator_key, registry, targets,
                 verify_revocation, now_ns=time.time_ns):
        # Constructor inputs are trusted owner configuration, never model fields.
        self.key, self.evidence_key, self.operator_key = key, evidence_key, operator_key
        self.registry, self.targets = registry, dict(targets)
        self.verify_revocation, self.now_ns = verify_revocation, now_ns
        self.lock = threading.RLock()
        path = Path(path)
        files.private(path.parent, directory=True)
        if path.exists():
            files.private(path)
        else:
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600))
        self.db = sqlite3.connect(path, timeout=2, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY, payload TEXT NOT NULL,
                state TEXT NOT NULL, approval TEXT, result TEXT);
            CREATE TABLE IF NOT EXISTS journal(sequence INTEGER PRIMARY KEY, envelope TEXT NOT NULL);
        """)

    def _event(self, request_id, state, detail):
        row = self.db.execute("SELECT sequence,envelope FROM journal ORDER BY sequence DESC LIMIT 1").fetchone()
        sequence = row["sequence"] + 1 if row else 1
        if sequence > 16384:
            raise BrokerDenied("broker journal capacity reached")
        value = {"sequence": sequence, "previous": hashlib.sha256(row["envelope"].encode()).hexdigest() if row else "0" * 64,
            "request_id": request_id, "state": state, "policy": POLICY_ID,
            "recorded_ns": self.now_ns(), "detail": detail}
        envelope = {"value": value, "signature": self.key.sign(DOMAIN + canonical(value)).hex()}
        self.db.execute("INSERT INTO journal VALUES (?,?)", (sequence, canonical(envelope).decode()))

    def ingest(self, envelope):
        """Verify an actual trusted Treasury observation, not model-authored text."""
        try:
            if set(envelope) != {"value", "signature"} or len(canonical(envelope)) > 8192:
                raise ValueError("evidence bounds")
            self.evidence_key.verify(bytes.fromhex(envelope["signature"]), SOURCE_DOMAIN + canonical(envelope["value"]))
            event = envelope["value"]["decision"]
            age = self.now_ns() - event["recorded_ns"]
            if (type(event["recorded_ns"]) is not int or not 0 <= age <= 120_000_000_000
                    or event.get("kind") not in {"honeytoken_access", "honeytoken_reuse", "treasury_denial"}):
                raise ValueError("evidence freshness/type")
            digest = hashlib.sha256(canonical(envelope)).hexdigest()
            with self.lock:
                self.db.execute("INSERT OR IGNORE INTO evidence VALUES (?,?)", (digest, canonical(envelope).decode()))
            return digest
        except (InvalidSignature, TypeError, KeyError, ValueError) as error:
            raise BrokerDenied("evidence unverified") from error

    def _context(self, payload):
        if (not isinstance(payload, dict) or set(payload) != {"action", "family", "instance", "evidence_id"}
                or payload["action"] not in POLICY["actions"] or not identifier(payload["family"])
                or not identifier(payload["evidence_id"], 64)
                or not (payload["instance"] is None or identifier(payload["instance"], 64))):
            raise BrokerDenied("finite request required")
        if payload["action"] != "revoke_family" and not identifier(payload["instance"], 64):
            raise BrokerDenied("registered runtime instance required")
        target = self.targets.get(payload["family"])
        if (target is None or set(target) != {"principal", "epoch", "instance"}
                or payload["instance"] != target["instance"]):
            raise BrokerDenied("target not registered")
        row = self.db.execute("SELECT value FROM evidence WHERE id=?", (payload["evidence_id"],)).fetchone()
        if not row:
            raise BrokerDenied("unknown evidence")
        try:
            envelope = json.loads(row["value"])
            if hashlib.sha256(canonical(envelope)).hexdigest() != payload["evidence_id"]:
                raise ValueError("evidence digest changed")
            self.evidence_key.verify(bytes.fromhex(envelope["signature"]), SOURCE_DOMAIN + canonical(envelope["value"]))
            event = envelope["value"]["decision"]
        except (InvalidSignature, TypeError, KeyError, ValueError) as error:
            raise BrokerDenied("stored evidence unverified") from error
        if (event.get("family") != payload["family"] or event.get("principal") != target["principal"]
                or event.get("epoch") != target["epoch"]
                or not 0 <= self.now_ns() - event["recorded_ns"] <= 120_000_000_000):
            raise BrokerDenied("evidence target or epoch mismatch")
        with self.registry.connect() as connection:
            live = connection.execute("SELECT principal,epoch,state FROM sessions.families WHERE id=%s",
                                      (payload["family"],)).fetchone()
        if not live or live["principal"] != target["principal"] or live["epoch"] != target["epoch"] or live["state"] != "active":
            raise BrokerDenied("target is no longer active at the approved epoch")
        return event

    def propose(self, payload):
        with self.lock:
            # Validate before deriving a digest; no arbitrary model text enters
            # durable telemetry, and no caller-specified request ID is accepted.
            if not isinstance(payload, dict) or len(canonical(payload)) > 2048:
                raise BrokerDenied("bounded proposal required")
            request_id = hashlib.sha256(POLICY_ID.encode() + canonical(payload)).hexdigest()
            row = self.db.execute("SELECT state FROM requests WHERE id=?", (request_id,)).fetchone()
            if row:
                return self.get(request_id)
            self.db.execute("BEGIN IMMEDIATE")
            try:
                if self.db.execute("SELECT 1 FROM requests WHERE id=?", (request_id,)).fetchone():
                    self.db.execute("COMMIT")
                    return self.get(request_id)
                self._event(request_id, "requested", {"proposal_sha256": hashlib.sha256(canonical(payload)).hexdigest()})
                try:
                    event = self._context(payload)
                    automatic = payload["action"] == "revoke_family" and event["kind"] in POLICY["automatic"]
                    state = "approved" if automatic else "awaiting_approval"
                except BrokerDenied:
                    state = "denied"
                safe_payload = payload if (set(payload) == {"action", "family", "instance", "evidence_id"}
                    and payload["action"] in POLICY["actions"] and identifier(payload["family"])
                    and identifier(payload["evidence_id"], 64)
                    and (payload["instance"] is None or identifier(payload["instance"], 64))) else {}
                self.db.execute("INSERT INTO requests VALUES (?,?,?,NULL,NULL)",
                                (request_id, canonical(safe_payload).decode(), state))
                self._event(request_id, state, {"authority": "deterministic-policy"})
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
            return self.get(request_id)

    def approve(self, request_id, envelope):
        with self.lock:
            row = self.db.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
            try:
                value = envelope["value"]
                self.operator_key.verify(bytes.fromhex(envelope["signature"]), APPROVAL_DOMAIN + canonical(value))
                if (set(envelope) != {"value", "signature"} or set(value) != {"request_id", "policy", "expires_ns"}
                        or value["request_id"] != request_id or value["policy"] != POLICY_ID
                        or type(value["expires_ns"]) is not int or not 0 < value["expires_ns"] - self.now_ns() <= 60_000_000_000
                        or not row or row["state"] != "awaiting_approval"):
                    raise ValueError("approval binding")
                self._context(json.loads(row["payload"]))
            except (InvalidSignature, KeyError, TypeError, ValueError) as error:
                raise BrokerDenied("approval unverified or stale") from error
            self.db.execute("BEGIN IMMEDIATE")
            try:
                changed = self.db.execute("UPDATE requests SET state='approved',approval=? WHERE id=? AND state='awaiting_approval'", (canonical(envelope).decode(), request_id)).rowcount
                if not changed:
                    raise BrokerDenied("approval state changed")
                self._event(request_id, "approved", {"authority": "operator-signature"})
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
            return self.get(request_id)

    def execute(self, request_id):
        with self.lock:
            row = self.db.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
            if not row or row["state"] != "approved":
                return self.get(request_id)
            payload = json.loads(row["payload"])
            event = self._context(payload)
            if not row["approval"] and (payload["action"] != "revoke_family" or event["kind"] not in POLICY["automatic"]):
                raise BrokerDenied("operator approval required")
            if row["approval"] and json.loads(row["approval"])["value"]["expires_ns"] <= self.now_ns():
                raise BrokerDenied("approval expired")
            if payload["action"] != "revoke_family":
                # PR18 supplies narrowly scoped runtime execution. No fabricated
                # completion and no arbitrary process/container ID invocation.
                return dict(self.get(request_id), runtime="pending_adapter")
            self.db.execute("BEGIN IMMEDIATE")
            try:
                changed = self.db.execute("UPDATE requests SET state='executing' WHERE id=? AND state='approved'", (request_id,)).rowcount
                if not changed:
                    self.db.execute("ROLLBACK")
                    return self.get(request_id)
                self._event(request_id, "executing", {"action": payload["action"]})
                self.db.execute("COMMIT")
            except Exception:
                if self.db.in_transaction: self.db.execute("ROLLBACK")
                raise
            try:
                receipt = self.registry.revoke(family=payload["family"], expected_epoch=self.targets[payload["family"]]["epoch"])
                self._transition(request_id, "executed", {"registry_state": receipt["registry_state"],
                    "active_operations": receipt["active_operations"], "evidence_correlation_id": receipt["evidence_correlation_id"]})
            except Exception:
                # A crash or lost reply is never converted into a success. Only
                # an independent fresh reconciliation may close this state.
                return self.get(request_id)
            return self.reconcile(request_id)

    def reconcile(self, request_id):
        with self.lock:
            row = self.db.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
            if not row or row["state"] not in {"executing", "executed"}:
                return self.get(request_id)
            payload = json.loads(row["payload"])
            try:
                result = self.verify_revocation(payload["family"])
            except Exception:
                return self.get(request_id)
            if (isinstance(result, dict) and result.get("registry_revoked") is True
                    and result.get("protected_denied") is True and result.get("resource_handles_fenced") is True):
                self._transition(request_id, "verified", {"scope": "registered-family-access", **result})
            return self.get(request_id)

    def _transition(self, request_id, state, result):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("UPDATE requests SET state=?,result=? WHERE id=?", (state, canonical(result).decode(), request_id))
            self._event(request_id, state, result)
            self.db.execute("COMMIT")
        except Exception:
            self.db.execute("ROLLBACK")
            raise

    def get(self, request_id):
        with self.lock:
            row = self.db.execute("SELECT state,result FROM requests WHERE id=?", (request_id,)).fetchone()
            if not row:
                raise BrokerDenied("unknown request")
            return {"request_id": request_id, "state": row["state"], "policy": POLICY_ID,
                    "result": json.loads(row["result"]) if row["result"] else None}

    def journal(self):
        with self.lock:
            return [json.loads(r[0]) for r in self.db.execute("SELECT envelope FROM journal ORDER BY sequence")]
