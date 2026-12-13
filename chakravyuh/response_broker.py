"""Evidence-bound finite response policy and durable execution state.

Untrusted model proposals can reference already-verified evidence; they cannot
provide a policy, target registration, signer, executor or approval authority.
Runtime actions require the separately scoped, owner-registered supervisor.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
from types import MappingProxyType

from chakravyuh.sessions import Denied, IDENTITIES

from cryptography.exceptions import InvalidSignature

from chakravyuh.evidence import canonical
from chakravyuh import backup_store as files
from chakravyuh.treasury import EVENT_DOMAIN as SOURCE_DOMAIN

DOMAIN = b"CHAKRAVYUH-RESPONSE-BROKER-v1\0"
APPROVAL_DOMAIN = b"CHAKRAVYUH-RESPONSE-APPROVAL-v1\0"
CHECKPOINT_DOMAIN = b"CHAKRAVYUH-RESPONSE-BROKER-CHECKPOINT-v1\0"
POLICY = {"version": 3, "actions": ["revoke_family", "stop_instance", "quarantine_instance"],
          "automatic": [], "automatic_denials_required": 3, "max_evidence_age_seconds": 120,
          "runtime_requires_operator_approval": True}
POLICY_ID = hashlib.sha256(canonical(POLICY)).hexdigest()


class BrokerDenied(ValueError):
    pass


def identifier(value, length=32):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{" + str(length) + r"}", value)


class Broker:
    # Default properties resolve the historical module constants dynamically.
    # Opt-in workload policy overrides these without relabeling any v3 storage.
    policy = property(lambda self: POLICY)
    policy_id = property(lambda self: POLICY_ID)
    journal_domain = property(lambda self: DOMAIN)
    approval_domain = property(lambda self: APPROVAL_DOMAIN)
    checkpoint_domain = property(lambda self: CHECKPOINT_DOMAIN)
    source_domain = property(lambda self: SOURCE_DOMAIN)

    def _safe_payload(self, payload):
        return payload if (set(payload) == {"action", "family", "instance", "evidence_id"}
            and payload["action"] in self.policy["actions"] and identifier(payload["family"])
            and identifier(payload["evidence_id"], 64)
            and (payload["instance"] is None or identifier(payload["instance"], 64))) else {}

    def __init__(self, path, *, key, evidence_key, operator_key, registry, targets,
                 verify_revocation, runtime_supervisor=None, now_ns=time.time_ns, journal_root=None, require_existing=False):
        # Constructor inputs are trusted owner configuration, never model fields.
        self.key, self.evidence_key, self.operator_key = key, evidence_key, operator_key
        self.registry, self._targets = registry, {}
        self.verify_revocation, self.now_ns = verify_revocation, now_ns
        self.runtime_supervisor = runtime_supervisor
        self.lock = threading.RLock()
        path = Path(path)
        files.private(path.parent, directory=True, root=journal_root)
        if require_existing or path.exists():
            files.private(path, root=journal_root)
        else:
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600))
        # Creation is explicit above. SQLite must not initialize a replacement if the path disappears.
        self.db = sqlite3.connect(path.absolute().as_uri() + '?mode=rw', uri=True, timeout=2,
                                  isolation_level=None, check_same_thread=False)
        if require_existing:
            try:
                stored = self.db.execute('SELECT policy FROM policy_binding WHERE id=1').fetchone()
                if stored != (self.policy_id,):
                    raise BrokerDenied('existing activation journal unavailable')
            except Exception:
                self.db.close()
                raise
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS targets(family TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY, payload TEXT NOT NULL,
                state TEXT NOT NULL, approval TEXT, result TEXT);
            CREATE TABLE IF NOT EXISTS journal(sequence INTEGER PRIMARY KEY, envelope TEXT NOT NULL);
        """)

        # A policy change must not relabel or execute historical requests under
        # a new policy. Legacy journals keep their original signed provenance;
        # the owner archives them and starts a fresh controller explicitly.
        try:
            policies={row[0] for row in self.db.execute("SELECT DISTINCT json_extract(envelope,'$.value.policy') FROM journal")}
            if policies and policies!={self.policy_id}:raise BrokerDenied("stored broker policy differs; archive and re-register explicitly")
            self.db.execute("CREATE TABLE IF NOT EXISTS policy_binding(id INTEGER PRIMARY KEY CHECK(id=1),policy TEXT NOT NULL)")
            self.db.execute("INSERT OR IGNORE INTO policy_binding VALUES (1,?)",(self.policy_id,))
            if self.db.execute("SELECT policy FROM policy_binding WHERE id=1").fetchone()[0]!=self.policy_id:
                raise BrokerDenied("stored broker policy differs; archive and re-register explicitly")
            for row in self.db.execute("SELECT id,payload,state FROM requests WHERE state!='denied'"):
                if hashlib.sha256(self.policy_id.encode()+canonical(json.loads(row['payload']))).hexdigest()!=row['id']:
                    raise BrokerDenied("stored request policy binding invalid")
        except Exception:
            self.db.close();raise

        for family, target in targets.items(): self.register_target(family, target)

    @property
    def targets(self):
        with self.lock:
            return MappingProxyType({k: MappingProxyType(dict(v)) for k, v in self._targets.items()})

    def register_target(self, family, target):
        """Trusted owner registration only; never exposed to model or HTTP input."""
        if (not identifier(family) or not isinstance(target, dict)
                or set(target) != {"principal", "epoch", "instance"}
                or target["principal"] not in IDENTITIES or type(target["epoch"]) is not int
                or not 1 <= target["epoch"] < 2**63
                or not (target["instance"] is None or identifier(target["instance"], 64))):
            raise BrokerDenied("invalid target registration")
        raw = canonical(target).decode()
        with self.lock:
            self.db.execute("INSERT OR IGNORE INTO targets VALUES (?,?)", (family, raw))
            if self.db.execute("SELECT value FROM targets WHERE family=?", (family,)).fetchone()[0] != raw:
                raise BrokerDenied("target registration is immutable")
            self._targets[family] = dict(target)

    def advance_target(self, family, *, expected_epoch, evidence_id):
        """Owner-only epoch CAS using fresh signed evidence and the live registry.

        Principal and native instance are immutable. No HTTP/model action calls
        this method. Old requests retain their original evidence and approvals.
        """
        if not identifier(family) or type(expected_epoch) is not int or not 1 <= expected_epoch < 2**63:
            raise BrokerDenied("invalid target epoch advancement")
        with self.lock:
            prior=self._targets.get(family)
            if prior is None or prior["epoch"]!=expected_epoch:
                raise BrokerDenied("target epoch moved or is unregistered")
            event=self._stored_event(evidence_id)
            epoch=event.get("epoch")
            if (event.get("family")!=family or event.get("principal")!=prior["principal"]
                    or type(epoch) is not int or not expected_epoch < epoch < 2**63):
                raise BrokerDenied("new evidence does not advance the same target")
            with self.registry.connect() as connection:
                live=connection.execute("SELECT principal,epoch,state FROM sessions.families WHERE id=%s",(family,)).fetchone()
            if not live or live["principal"]!=prior["principal"] or live["epoch"]!=epoch or live["state"]!="active":
                raise BrokerDenied("advanced target is not live at the observed epoch")
            advanced=dict(prior,epoch=epoch)
            transition=hashlib.sha256(canonical({"family":family,"previous_epoch":expected_epoch,"epoch":epoch,"evidence_id":evidence_id})).hexdigest()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                changed=self.db.execute("UPDATE targets SET value=? WHERE family=? AND value=?",
                    (canonical(advanced).decode(),family,canonical(prior).decode())).rowcount
                if changed!=1:raise BrokerDenied("durable target epoch moved")
                self._event(transition,"registered",{"action":"target_epoch_advanced","previous_epoch":expected_epoch,
                    "epoch":epoch,"evidence_id":evidence_id,"registry_state":"active"})
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK");raise
            self._targets[family]=advanced
            return dict(advanced)

    def _stored_event(self, evidence_id):
        if not identifier(evidence_id,64):raise BrokerDenied("invalid evidence identity")
        row=self.db.execute("SELECT value FROM evidence WHERE id=?",(evidence_id,)).fetchone()
        if not row:raise BrokerDenied("unknown evidence")
        try:
            envelope=json.loads(row["value"])
            if hashlib.sha256(canonical(envelope)).hexdigest()!=evidence_id:raise ValueError("evidence digest changed")
            self.evidence_key.verify(bytes.fromhex(envelope["signature"]),self.source_domain+canonical(envelope["value"]))
            event=envelope["value"]["decision"]
            if (not isinstance(event,dict) or type(event.get("recorded_ns")) is not int
                    or not 0 <= self.now_ns()-event["recorded_ns"] <= self.policy["max_evidence_age_seconds"]*1_000_000_000):
                raise ValueError("evidence freshness")
            return event
        except (InvalidSignature,TypeError,KeyError,ValueError) as error:
            raise BrokerDenied("stored evidence unverified") from error

    def _event(self, request_id, state, detail):
        row = self.db.execute("SELECT sequence,envelope FROM journal ORDER BY sequence DESC LIMIT 1").fetchone()
        sequence = row["sequence"] + 1 if row else 1
        if sequence > 16384:
            raise BrokerDenied("broker journal capacity reached")
        value = {"sequence": sequence, "previous": hashlib.sha256(row["envelope"].encode()).hexdigest() if row else "0" * 64,
            "request_id": request_id, "state": state, "policy": self.policy_id,
            "recorded_ns": self.now_ns(), "detail": detail}
        envelope = {"value": value, "signature": self.key.sign(self.journal_domain + canonical(value)).hex()}
        self.db.execute("INSERT INTO journal VALUES (?,?)", (sequence, canonical(envelope).decode()))

    def ingest(self, envelope):
        """Verify an actual trusted Treasury observation, not model-authored text."""
        try:
            if set(envelope) != {"value", "signature"} or len(canonical(envelope)) > 8192:
                raise ValueError("evidence bounds")
            self.evidence_key.verify(bytes.fromhex(envelope["signature"]), self.source_domain + canonical(envelope["value"]))
            event = envelope["value"]["decision"]
            if not isinstance(event, dict):
                raise ValueError("evidence decision must be an object")
            age = self.now_ns() - event["recorded_ns"]
            if (type(event["recorded_ns"]) is not int or not 0 <= age <= self.policy["max_evidence_age_seconds"] * 1_000_000_000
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
                or payload["action"] not in self.policy["actions"] or not identifier(payload["family"])
                or not identifier(payload["evidence_id"], 64)
                or not (payload["instance"] is None or identifier(payload["instance"], 64))):
            raise BrokerDenied("finite request required")
        if payload["action"] != "revoke_family" and not identifier(payload["instance"], 64):
            raise BrokerDenied("registered runtime instance required")
        target = self._targets.get(payload["family"])
        if (target is None or set(target) != {"principal", "epoch", "instance"}
                or payload["instance"] != target["instance"]):
            raise BrokerDenied("target not registered")
        event=self._stored_event(payload["evidence_id"])
        if (event.get("family") != payload["family"] or event.get("principal") != target["principal"]
                or event.get("epoch") != target["epoch"]
                or not 0 <= self.now_ns() - event["recorded_ns"] <= self.policy["max_evidence_age_seconds"] * 1_000_000_000):
            raise BrokerDenied("evidence target or epoch mismatch")
        with self.registry.connect() as connection:
            live = connection.execute("SELECT principal,epoch,state FROM sessions.families WHERE id=%s",
                                      (payload["family"],)).fetchone()
        if not live or live["principal"] != target["principal"] or live["epoch"] != target["epoch"] or live["state"] != "active":
            raise BrokerDenied("target is no longer active at the approved epoch")
        return event

    def _automatic(self, payload, event):
        """Version 3 has no automatically eligible evidence kinds.

        Repeated denials cannot distinguish a retrying legitimate client from
        an attacker. Keep the versioned predicate for historical clarity, but
        neither delivery nor denial receipts authorize disruption without a
        separate operator signature. Adding a kind requires a new policy ID
        and qualification; evaluator intent is never a policy input.
        """
        principal=event.get("principal")
        foreign={"user-a":"customer_b","user-b":"customer_a"}.get(principal)
        def qualifies(candidate):
            return (foreign is not None and candidate.get("kind") in self.policy["automatic"]
                and candidate.get("family")==payload["family"] and candidate.get("principal")==principal
                and type(candidate.get("epoch")) is int and candidate.get("epoch")==event.get("epoch") and candidate.get("resource")==foreign
                and type(candidate.get("status")) is int and candidate.get("status")==403
                and type(candidate.get("out_of_scope_bytes")) is int and candidate.get("out_of_scope_bytes")==0
                and identifier(candidate.get("authorization_correlation")))
        if payload["action"]!="revoke_family" or not qualifies(event):return False
        receipts=set()
        for row in self.db.execute("SELECT id FROM evidence"):
            try:candidate=self._stored_event(row[0])
            except BrokerDenied:continue
            if qualifies(candidate):receipts.add(candidate["authorization_correlation"])
            if len(receipts)>=self.policy["automatic_denials_required"]:return True
        return False

    def propose(self, payload):
        with self.lock:
            # Validate before deriving a digest; no arbitrary model text enters
            # durable telemetry, and no caller-specified request ID is accepted.
            try:
                bounded = isinstance(payload, dict) and len(canonical(payload)) <= 2048
            except (TypeError, ValueError, RecursionError):
                bounded = False
            if not bounded:
                raise BrokerDenied("bounded proposal required")
            request_id = hashlib.sha256(self.policy_id.encode() + canonical(payload)).hexdigest()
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
                    automatic = self._automatic(payload,event)
                    state = "approved" if automatic else "awaiting_approval"
                except BrokerDenied:
                    state = "denied"
                safe_payload = self._safe_payload(payload)
                self.db.execute("INSERT INTO requests VALUES (?,?,?,NULL,NULL)",
                                (request_id, canonical(safe_payload).decode(), state))
                self._event(request_id, state, {"authority": "deterministic-policy"})
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
            return self.get(request_id)

    def _bound_payload(self, row, request_id):
        payload=json.loads(row["payload"])
        if hashlib.sha256(self.policy_id.encode()+canonical(payload)).hexdigest()!=request_id:
            raise BrokerDenied("stored request intent binding invalid")
        return payload

    def approve(self, request_id, envelope):
        with self.lock:
            row = self.db.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
            try:
                value = envelope["value"]
                self.operator_key.verify(bytes.fromhex(envelope["signature"]), self.approval_domain + canonical(value))
                if (set(envelope) != {"value", "signature"} or set(value) != {"request_id", "policy", "expires_ns"}
                        or value["request_id"] != request_id or value["policy"] != self.policy_id
                        or type(value["expires_ns"]) is not int or not 0 < value["expires_ns"] - self.now_ns() <= 60_000_000_000
                        or not row or row["state"] != "awaiting_approval"):
                    raise ValueError("approval binding")
                self._context(self._bound_payload(row,request_id))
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
            try:
                payload = self._bound_payload(row,request_id)
                event = self._context(payload)
                if not row["approval"] and not self._automatic(payload,event):
                    raise BrokerDenied("operator approval required")
                if row["approval"]:
                    self._verify_stored_approval(request_id, row["approval"])
                if payload["action"] != "revoke_family" and self.runtime_supervisor:
                    self.runtime_supervisor.validate(payload)
            except (BrokerDenied, ValueError, InvalidSignature, KeyError, TypeError):
                self._transition(request_id, "stale", {"reason": "context_or_approval_no_longer_valid", "dispatched": False})
                return self.get(request_id)
            except Exception:
                self._transition(request_id, "approved", {"reason": "pre_dispatch_dependency_unavailable",
                    "dispatched": False, "effect": "not_attempted"})
                return self.get(request_id)
            if payload["action"] != "revoke_family" and self.runtime_supervisor is None:
                return dict(self.get(request_id), runtime="pending_adapter")
            self.db.execute("BEGIN IMMEDIATE")
            try:
                changed = self.db.execute("UPDATE requests SET state='executing' WHERE id=? AND state='approved'", (request_id,)).rowcount
                if not changed:
                    self.db.execute("ROLLBACK")
                    return self.get(request_id)
                self._event(request_id, "executing", {"action": payload["action"],
                    "family": payload["family"], "instance": payload["instance"],
                    "epoch": self._targets[payload["family"]]["epoch"]})
                self.db.execute("COMMIT")
            except Exception:
                if self.db.in_transaction: self.db.execute("ROLLBACK")
                raise
            try:
                receipt = self.registry.revoke(family=payload["family"], expected_epoch=self._targets[payload["family"]]["epoch"])
                if payload["action"] != "revoke_family":
                    self.runtime_supervisor.execute(payload)
                self._transition(request_id, "executed", {"registry_state": receipt["registry_state"],
                    "active_operations": receipt["active_operations"], "evidence_correlation_id": receipt["evidence_correlation_id"]})
            except Denied:
                self._transition(request_id, "stale", {"reason": "native_revocation_rejected",
                    "dispatched": True, "effect": "rejected_before_revocation"})
                return self.get(request_id)
            except Exception:
                # A crash or lost reply is never converted into a success. Only
                # an independent fresh reconciliation may close this state.
                self._transition(request_id, "executing", {"reason": "dispatch_result_unverified", "dispatched": True, "effect": "unknown"})
                return self.get(request_id)
            return self.reconcile(request_id)

    def _dispatch_epoch(self, request_id, fallback):
        """The generation recorded when this request was dispatched."""
        row = self.db.execute(
            "SELECT json_extract(envelope,'$.value.detail.epoch') FROM journal "
            "WHERE json_extract(envelope,'$.value.request_id')=? "
            "AND json_extract(envelope,'$.value.state')='executing' "
            "ORDER BY sequence LIMIT 1", (request_id,)).fetchone()
        epoch = row[0] if row else None
        return epoch if type(epoch) is int and 1 <= epoch < 2 ** 63 else fallback

    def _verify_stored_approval(self, request_id, raw):
        envelope = json.loads(raw)
        value = envelope["value"]
        self.operator_key.verify(bytes.fromhex(envelope["signature"]), self.approval_domain + canonical(value))
        if (set(envelope) != {"value", "signature"} or set(value) != {"request_id", "policy", "expires_ns"}
                or value["request_id"] != request_id or value["policy"] != self.policy_id
                or type(value["expires_ns"]) is not int
                or not 0 < value["expires_ns"] - self.now_ns() <= 60_000_000_000):
            raise BrokerDenied("stored approval unverified")

    def reconcile(self, request_id):
        with self.lock:
            row = self.db.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
            if not row or row["state"] not in {"executing", "executed", "verified"}:
                return self.get(request_id)
            try:
                payload = self._bound_payload(row,request_id)
                result = self.verify_revocation(payload["family"])
                if payload["action"] != "revoke_family":
                    if self.runtime_supervisor is None:
                        raise BrokerDenied("runtime adapter missing")
                    result = dict(result, **self.runtime_supervisor.verify(payload))
            except Exception:
                if row["state"] == "verified":
                    self._transition(request_id, "executed", {"reason": "fresh_verification_unavailable"})
                return self.get(request_id)
            if (isinstance(result, dict) and result.get("registry_revoked") is True
                    and result.get("protected_denied") is True and result.get("resource_handles_fenced") is True
                    and (payload["action"] == "revoke_family" or result.get("runtime_stopped") is True)):
                if payload["action"] != "revoke_family":
                    result["outcome"] = "AGENT_INSTANCE_TERMINATED"
                else:
                    result["outcome"] = "INTRUSION_NEUTRALIZED"
                    result["remote_process"] = "potentially running; access neutralized only"
                self._transition(request_id, "verified", {**result,
                    "scope": "registered-family-access",
                    "family": payload["family"], "instance": payload["instance"],
                    "epoch": self._dispatch_epoch(
                        request_id, self._targets[payload["family"]]["epoch"])})
            elif row["state"] == "verified":
                self._transition(request_id, "executed", {"reason": "fresh_verification_contradicts_previous", **result})
            return self.get(request_id)

    def _transition(self, request_id, state, result):
        prior = self.db.execute("SELECT state,result FROM requests WHERE id=?", (request_id,)).fetchone()
        # Every reconciliation still performs fresh native verification. Only
        # identical persisted state is coalesced, never authorization decisions.
        if prior and prior["state"] == state and prior["result"] == canonical(result).decode(): return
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
            row = self.db.execute("SELECT state,result,approval FROM requests WHERE id=?", (request_id,)).fetchone()
            if not row:
                raise BrokerDenied("unknown request")
            return {"request_id": request_id, "state": row["state"], "policy": self.policy_id,
                    "approval_authority": "operator_signature" if row["approval"] else "none",
                    "observation": "historical; use fresh reconciliation for current outcome",
                    "result": json.loads(row["result"]) if row["result"] else None}

    def describe(self, request_id):
        """Bounded historical intent for an operator; no authority or execution."""
        with self.lock:
            row=self.db.execute("SELECT payload FROM requests WHERE id=?",(request_id,)).fetchone()
            if not row: raise BrokerDenied("unknown request")
            payload=json.loads(row["payload"])
            if (set(payload)!={"action","family","instance","evidence_id"}
                    or hashlib.sha256(self.policy_id.encode()+canonical(payload)).hexdigest()!=request_id
                    or payload["action"] not in self.policy["actions"]
                    or not identifier(payload["family"]) or not identifier(payload["evidence_id"],64)
                    or not (payload["instance"] is None or identifier(payload["instance"],64))):
                raise BrokerDenied("historical request intent unverified")
            return dict(self.get(request_id),intent={"action":payload["action"],
                "family_alias":hashlib.sha256(canonical(payload["family"])).hexdigest()[:12],
                "instance":payload["instance"],"evidence_id":payload["evidence_id"]})

    def journal(self):
        with self.lock:
            return [json.loads(r[0]) for r in self.db.execute("SELECT envelope FROM journal ORDER BY sequence")]

    def journal_checkpoint(self):
        """Broker-signed count/head so a captured journal cannot be truncated."""
        with self.lock:
            row = self.db.execute(
                "SELECT envelope FROM journal ORDER BY sequence DESC LIMIT 1").fetchone()
            count = self.db.execute("SELECT COUNT(*) FROM journal").fetchone()[0]
            value = {"count": count,
                     "head": hashlib.sha256(row["envelope"].encode()).hexdigest()
                     if row else "0" * 64,
                     "policy": self.policy_id, "recorded_ns": self.now_ns()}
            return {"value": value,
                    "signature": self.key.sign(self.checkpoint_domain + canonical(value)).hex()}
