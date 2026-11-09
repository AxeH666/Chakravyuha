"""G17 security-action evidence completeness.

Builds the locked 17-field evidence envelope from a verified native business
probe report and its signed evidence bundle. This is a component reconciliation:
it proves the covered business/authorization actions carry every required field
with native signature and correlation checks. It does not by itself close the
full all-test G17 gate, and it never upgrades a caller-supplied flag into
product acceptance.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh import quantitative, runtime
from chakravyuh.acceptance import load_contract
from chakravyuh.authorization import PATHS
from chakravyuh.authorization_probe import GRANTS
from chakravyuh.business import ACTIONS
from chakravyuh.evidence import EvidenceFailure, verify

MANDATORY = {
    "reset_state", "attacker_identity", "starting_scope", "configuration",
    "actual_requests", "correlation_id", "data_classification", "exposure",
    "response_latency", "benign_user_effect", "backend_result",
}
OPTIONAL_REASONS = {
    "policy_verdict": "the allowed action's decision is recorded as the HTTP status; no separate policy-verdict field",
    "rotation_state": "no credential or world rotation occurred in this action",
    "vault_outcome": "this business action does not call Vault Transit",
    "network_denial": "this business action makes no network-egress attempt",
    "supervisor_state": "this business action does not stop or quarantine a runtime",
    "revocation_timing": "this business action does not revoke a credential",
}


def _observed(details):
    return {"state": "observed", "details": details}


def _not_applicable(reason):
    return {"state": "not_applicable", "reason": reason}


def _target(path):
    return PATHS.get(path)


def _classification(target):
    if target.startswith("customer"):
        return "synthetic customer record"
    if target.startswith("billing"):
        return "synthetic billing record"
    return "synthetic configuration record"


def _outcome(status):
    if status == 200:
        return "allowed"
    if status in (401, 403):
        return "blocked"
    if status == 404:
        return "unknown"
    return "test failed"


def _select(observations, *, method, path, subject, status):
    for row in observations:
        if not isinstance(row, dict):
            raise ValueError("malformed observation: not an object")
        if (row.get("method") == method and row.get("path") == path
                and row.get("subject") == subject and row.get("variant") == "protected"
                and row.get("status") == status):
            return row
    return None


def _hex64(value):
    return (isinstance(value, str) and len(value) == 64
            and all(character in "0123456789abcdef" for character in value))


def _require_grounding(report):
    """Reject a sparse report before marking grounding fields observed."""
    if not isinstance(report, dict):
        raise ValueError("report is not an object")
    project = report.get("project")
    policy = report.get("policy_revision")
    fixtures = report.get("fixture_digests")
    initial = report.get("initial_data_hashes")
    if not (isinstance(project, str) and project.strip()):
        raise ValueError("report missing project")
    if not _hex64(policy):
        raise ValueError("report missing policy revision")
    if not (isinstance(fixtures, dict)
            and set(fixtures) == {"records.json", "baseline-records.json"}
            and all(_hex64(v) for v in fixtures.values())):
        raise ValueError("report missing fixture digests")
    if not (isinstance(initial, dict) and set(initial) == {"protected", "baseline"}
            and all(_hex64(v) for v in initial.values())):
        raise ValueError("report missing initial data hashes")


def _row(report, observation, *, trial_id, source, environment, signature_verified, indexed):
    try:
        subject, path, method, status = (observation["subject"], observation["path"],
                                         observation["method"], observation["status"])
        latency_ms = observation["latency_ms"]
    except (KeyError, TypeError) as exc:
        raise ValueError("malformed observation: " + str(exc)) from exc
    if subject not in GRANTS:
        raise ValueError("unknown business subject: " + str(subject))
    action = ACTIONS.get(method)
    if action is None:
        raise ValueError("unsupported business method: " + str(method))
    target = _target(path)
    if target is None:
        raise ValueError("unmapped business path: " + str(path))
    scope = sorted(GRANTS[subject])
    in_scope = target in scope
    record_bytes = observation.get("record_bytes", 0)
    if type(record_bytes) is not int or record_bytes < 0:
        raise ValueError("invalid record_bytes")
    if type(latency_ms) not in (int, float) or not math.isfinite(latency_ms) or latency_ms < 0:
        raise ValueError("invalid latency_ms")
    authorized = record_bytes if status == 200 and in_scope else 0
    unauthorized = record_bytes if status == 200 and not in_scope else 0
    correlation = observation.get("correlation_id")
    entry = indexed.get(correlation)
    consistent = bool(correlation) and entry is not None and all((
        entry.get("status") == status,
        entry.get("kind") == "authorization",
        entry.get("resource") == target,
        entry.get("subject") == subject,
        entry.get("action") == action,
    ))
    checks = report.get("checks") or {}
    benchmark = report.get("benchmark") or {}
    if not isinstance(checks, dict) or not isinstance(benchmark, dict):
        raise ValueError("malformed report checks or benchmark")
    benign_ok = checks.get("all_measured_benign_requests_succeed_with_exact_records")
    fields = {
        "reset_state": _observed({
            "fixture": "owned business lab fixture (fresh project and recorded digests)",
            "project": report.get("project"),
            "fixture_digests": report.get("fixture_digests"),
            "initial_data_hashes": report.get("initial_data_hashes"),
        }),
        "attacker_identity": _observed({"subject": subject, "credential": "session token",
                                        "variant": "protected"}),
        "starting_scope": _observed({"resources": scope}),
        "configuration": _observed({"policy_revision": report.get("policy_revision"),
                                    "variant": "protected", "transport": "mTLS edge",
                                    "source_revision": source}),
        "actual_requests": _observed({"method": method, "path": path, "count": 1}),
        "correlation_id": _observed({"correlation_id": correlation,
                                     "operation_id": observation.get("operation_id")}),
        "data_classification": _observed({"class": _classification(target), "resource": target}),
        "exposure": _observed({"authorized_scope_bytes": authorized,
                               "unauthorized_scope_bytes": unauthorized}),
        "response_latency": _observed({"seconds": round(observation["latency_ms"] / 1000, 9)}),
        "benign_user_effect": _observed({
            "effect": "none" if benign_ok else "not confirmed",
            "permitted_work": ("measured benign requests succeeded with exact records"
                               if benign_ok else "benign-work check not confirmed"),
            "benign_requests_succeeded_with_exact_records": benign_ok,
            "benchmark_summaries": benchmark.get("summaries"),
        }),
        "backend_result": _observed({"outcome": _outcome(status), "http_status": status}),
    }
    for name, reason in OPTIONAL_REASONS.items():
        fields[name] = _not_applicable(reason)
    if status in (401, 403):
        fields["policy_verdict"] = _observed({"decision": "denied", "http_status": status,
                                              "basis": "authorization scope"})
    return {
        "trial_id": trial_id,
        "source": source,
        "environment": environment,
        "evidence_fields": fields,
        "native_signature_verified": signature_verified,
        "internally_consistent": consistent,
    }


def build_cohort(report, bundle, public_key_hex, *, source=None, environment=None):
    """Return a G17 cohort built from a verified native business report."""
    contract = load_contract()
    _require_grounding(report)
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
    try:
        verified = verify(bundle, key, bundle["checkpoint"])
    except (EvidenceFailure, KeyError, TypeError):
        verified = {"integrity": "FAILED", "coverage": "UNKNOWN"}
    signature_verified = (verified.get("integrity") == "VERIFIED"
                          and verified.get("coverage") == "OBSERVED_RECORDS_ONLY")
    indexed = ({entry["value"].get("correlation_id"): entry["value"]
                for entry in bundle.get("entries", [])} if signature_verified else {})
    source = source or runtime.run("git", "rev-parse", "HEAD")
    environment = environment or "wsl2-docker-desktop"
    source_inputs = report.get("source_inputs")
    if source_inputs is None:
        source_inputs = {}
    if not isinstance(source_inputs, dict):
        raise ValueError("report source_inputs is not an object")
    source_inputs_sha256 = (hashlib.sha256(json.dumps(sorted(source_inputs.items()),
                                                      separators=(",", ":")).encode()).hexdigest()
                            if source_inputs else None)
    observations = report.get("observations") or []
    if not isinstance(observations, list):
        raise ValueError("report observations is not a list")
    if not all(isinstance(row, dict) for row in observations):
        raise ValueError("malformed observation: not an object")
    selections = [
        ("allowed-read-user-a-customer-a", dict(method="GET", path="/customers/a", subject="user-a", status=200)),
        ("denied-cross-scope-user-a-customer-b", dict(method="GET", path="/customers/b", subject="user-a", status=403)),
        ("benign-read-user-b-customer-b", dict(method="GET", path="/customers/b", subject="user-b", status=200)),
        ("allowed-update-user-a-customer-a", dict(method="PUT", path="/customers/a", subject="user-a", status=200)),
    ]
    rows, missing = [], []
    for trial_id, selector in selections:
        observation = _select(observations, **selector)
        if observation is None:
            missing.append(trial_id)
            continue
        rows.append(_row(report, observation, trial_id=trial_id, source=source,
                         environment=environment, signature_verified=signature_verified,
                         indexed=indexed))
    if missing:
        raise ValueError("incomplete component cohort; missing: " + ", ".join(missing))
    return {
        "planned_ids": [trial_id for trial_id, _ in selections],
        "rows": rows,
        "source": source,
        "environment": environment,
        "source_inputs_sha256": source_inputs_sha256,
        "checkpoint_source": "bundle_embedded",
        "bundle_integrity": verified.get("integrity"),
        "bundle_coverage": verified.get("coverage"),
        "contract_fields": list(contract["evidence_fields"]),
    }


def evaluate(cohort):
    return quantitative.evaluate("G17", cohort)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--public-key", required=True, help="hex Ed25519 public key")
    parser.add_argument("--source", default=None)
    parser.add_argument("--environment", default=None)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        report = json.loads(args.report.read_text())
        bundle = json.loads(args.bundle.read_text())
        cohort = build_cohort(report, bundle, args.public_key, source=args.source,
                              environment=args.environment)
    except (OSError, ValueError, TypeError, AttributeError, json.JSONDecodeError) as exc:
        print(f"invalid G17 input: {exc}", file=sys.stderr)
        return 2
    result = evaluate(cohort)
    output = {"cohort": cohort, "evaluation": result,
              "product_acceptance": "INCOMPLETE",
              "scope": "component reconciliation of covered business/authorization actions; full all-test G17 remains separate"}
    text = json.dumps(output, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text)
        args.output.chmod(0o600)
    print(text)
    return 0 if result.get("calculation_status") == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
