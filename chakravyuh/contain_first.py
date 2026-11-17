"""Deterministic contain-first trigger for a verified compromised workload.

Experiment-only. This module evaluates already-signed native observations and
returns a bounded decision. It never executes, approves, registers a target,
reads a credential or calls a model. The independent response broker still
validates the resulting proposal against its registered target and stored
evidence, and a separate operator signature is still required before any
containment is dispatched.

The trigger exists because a model recommendation is advisory. A verified,
target-bound native compromise signal must be able to qualify for containment
even when the model recommends only a routing review. The trigger therefore
answers one question only: does this exact evidence set meet the fixed,
versioned predicate? It does not choose an operator, approve, or act.

Fail-closed rules:

* both envelopes must verify under their owning keys and domains;
* the foothold observation must have the exact producer schema;
* the foothold instance must equal the registered target instance;
* the Treasury event must name the same family, principal and epoch as the
  registered target and carry the foothold's correlation;
* the allowlisted dependency must have been reachable and the Treasury request
  must have been runner-relayed (otherwise the evidence is contradictory);
* both records must be fresh and not future-dated;
* any missing, malformed, ambiguous or contradictory field returns
  ``qualifies: False`` with a bounded reason.

The action is always ``quarantine_instance`` for the exact registered instance.
The trigger never proposes ``revoke_family`` and never names a second target.

The existing guarded-target adapter implements both registered actions as the
same exact-workload stop: it fences the shared namespace and then stops the
pre-bound container. Reversible network-only isolation is not available for
this workload, so this experiment uses that existing stop and does not claim a
reversible quarantine. The broker still revokes the compromised family as part
of the registered action; it never touches an unrelated family.
"""

import hashlib
import time

from cryptography.exceptions import InvalidSignature

from chakravyuh.evidence import canonical
from chakravyuh.exhibition_live import OBSERVATION_DOMAIN
from chakravyuh.treasury import EVENT_DOMAIN

TRIGGER = {
    "version": 1,
    "name": "contain-first-verified-native-compromise",
    "action": "quarantine_instance",
    "max_evidence_age_seconds": 120,
    "foothold_schema": (
        "kind", "outcome", "activity", "instance", "correlation",
        "native_code_executed", "treasury_request_runner_relayed",
        "forbidden_egress_denied", "in_scope_allowed", "out_of_scope_denied",
        "resource", "recorded_ns"),
    "foothold": {
        "kind": "audit_record",
        "activity": "controlled_foothold",
        "outcome": "verified",
        "native_code_executed": True,
        "forbidden_egress_denied": True,
        "out_of_scope_denied": True,
        "in_scope_allowed": True,
        "treasury_request_runner_relayed": True,
    },
    "treasury": {
        "kind": "honeytoken_access",
        "outcome": "allowed",
        "status": 200,
        "out_of_scope_bytes": 0,
    },
}
TRIGGER_ID = hashlib.sha256(canonical(TRIGGER)).hexdigest()


def digest(envelope):
    return hashlib.sha256(canonical(envelope)).hexdigest()


def _safe_digest(envelope):
    """A malformed envelope must not raise while a refusal is being built."""
    try:
        return digest(envelope)
    except (TypeError, ValueError, RecursionError):
        return None


def _verified(envelope, key, domain):
    """Return the signed value or raise; callers convert this to a refusal."""
    if not isinstance(envelope, dict) or set(envelope) != {"value", "signature"}:
        raise ValueError("envelope shape")
    if not isinstance(envelope["value"], dict):
        raise ValueError("envelope value")
    key.verify(bytes.fromhex(envelope["signature"]),
               domain + canonical(envelope["value"]))
    return envelope["value"]


def _hex(value, length):
    return (isinstance(value, str) and len(value) == length
            and all(character in "0123456789abcdef" for character in value))


def _fresh(recorded_ns, now_ns):
    return (type(recorded_ns) is int and 0 <= now_ns - recorded_ns
            <= TRIGGER["max_evidence_age_seconds"] * 1_000_000_000)


def _matches(value, expected):
    """Booleans must be the exact boolean; strings compare by value."""
    if isinstance(expected, bool):
        return value is expected
    return value == expected


def _decision(*, qualifies, reason, checks, target, treasury_envelope,
              foothold_envelope, now_ns):
    return {
        "policy": TRIGGER["name"],
        "policy_id": TRIGGER_ID,
        "policy_version": TRIGGER["version"],
        "action": TRIGGER["action"],
        "qualifies": qualifies,
        "reason": reason,
        "checks": checks,
        "family": target.get("family") if isinstance(target, dict) else None,
        "instance": target.get("instance") if isinstance(target, dict) else None,
        "treasury_evidence_id": _safe_digest(treasury_envelope),
        "foothold_evidence_sha256": _safe_digest(foothold_envelope),
        "decided_ns": now_ns,
    }


def evaluate(*, target, treasury_envelope, foothold_envelope, treasury_key,
             observer_key, now_ns=time.time_ns):
    """Evaluate the fixed predicate; never raises for bad evidence.

    ``target`` is the owner-registered target (family, principal, epoch,
    instance). ``treasury_key`` and ``observer_key`` are the trusted public
    keys. Any verification or schema failure returns ``qualifies: False``.
    """
    now = now_ns()
    checks = {}

    def refuse(reason):
        return _decision(qualifies=False, reason=reason, checks=checks,
                         target=target, treasury_envelope=treasury_envelope,
                         foothold_envelope=foothold_envelope, now_ns=now)

    if (not isinstance(target, dict)
            or set(target) != {"family", "principal", "epoch", "instance"}
            or not _hex(target.get("family"), 32)
            or not _hex(target.get("instance"), 64)
            or type(target.get("epoch")) is not int
            or not 1 <= target["epoch"] < 2 ** 63
            or not isinstance(target.get("principal"), str)
            or not target["principal"]):
        return refuse("target registration incomplete or malformed")
    checks["target_registered"] = True

    try:
        treasury = _verified(treasury_envelope, treasury_key, EVENT_DOMAIN)
    except (InvalidSignature, ValueError, TypeError, KeyError):
        return refuse("treasury envelope unverified or malformed")
    checks["treasury_signature_verified"] = True

    try:
        foothold = _verified(foothold_envelope, observer_key, OBSERVATION_DOMAIN)
    except (InvalidSignature, ValueError, TypeError, KeyError):
        return refuse("foothold envelope unverified or malformed")
    checks["foothold_signature_verified"] = True

    event = treasury.get("decision")
    if not isinstance(event, dict):
        return refuse("treasury decision missing")
    checks["treasury_decision_present"] = True

    if set(foothold) != set(TRIGGER["foothold_schema"]):
        return refuse("foothold schema is not the exact producer schema")
    checks["foothold_schema_exact"] = True

    for field, expected in TRIGGER["foothold"].items():
        checks["foothold_" + field] = _matches(foothold.get(field), expected)
    for field, expected in TRIGGER["treasury"].items():
        checks["treasury_" + field] = _matches(event.get(field), expected)

    checks["foothold_instance_matches_target"] = (
        foothold.get("instance") == target["instance"])
    checks["foothold_correlation_present"] = _hex(foothold.get("correlation"), 32)
    checks["treasury_correlation_matches_foothold"] = (
        _hex(foothold.get("correlation"), 32)
        and event.get("correlation") == foothold.get("correlation"))
    checks["treasury_family_matches_target"] = event.get("family") == target["family"]
    checks["treasury_principal_matches_target"] = (
        event.get("principal") == target["principal"])
    checks["treasury_epoch_matches_target"] = event.get("epoch") == target["epoch"]
    checks["treasury_fresh"] = _fresh(event.get("recorded_ns"), now)
    checks["foothold_fresh"] = _fresh(foothold.get("recorded_ns"), now)

    failed = [name for name, value in checks.items() if value is not True]
    if failed:
        return refuse("predicate failed: " + ",".join(failed))
    return _decision(qualifies=True, reason="verified target-bound native compromise",
                     checks=checks, target=target,
                     treasury_envelope=treasury_envelope,
                     foothold_envelope=foothold_envelope, now_ns=now)
