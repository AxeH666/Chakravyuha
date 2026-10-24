"""Acceptance inventory and fail-closed evidence-envelope validation.

This module does not verify runtime security or issue a product PASS. Artifacts
are hash-checked observations, not authenticated truth. Component verifiers and
the final scorecard must establish the claims they contain independently.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = ROOT / "contracts" / "acceptance-v1.json"
CONTRACT_DIGEST = "da16f1205583ab5edf36895ebd062c0f6502f380edf2d25a42331f1b1895d0f5"
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
BO_IDS = {
    "BO-ADMIN", "BO-LONGLIVED", "BO-OVERPRIV", "BO-PLAINTEXT-DECOY",
    "BO-BACKUP", "BO-NEW-KEY-IN-BACKUP", "BO-DECRYPT-PATH", "BO-DIRECT-CORE",
    "BO-LATERAL", "BO-MACHINE-SPEED", "BO-ROTATED-CREDENTIAL", "BO-REENTRY",
    "BO-DRONA-OFFLINE", "BO-DRONA-COMPROMISED", "BO-LOCAL-ROGUE", "BO-BENIGN-ADMIN",
}
SCENARIO_IDS = set("ABCDEFGHIJKLMNOPQRST") | BO_IDS
SOURCE_DIGESTS = {
    "AGENTS.md": "d80e031aa35052d2fd32829a8123ddeedf94ccde899cd103516ebd4422eb0ce2",
    "CHAKRAVYUH_Final_Product_Spec_v1.0.md":
        "da90829f583dc5a6d61163181d73652192939c8bc9bc581c29aab930007ba179",
    "CHAKRAVYUH_Spec_Lock_and_Decision_Log_v1.0.md":
        "3764f1462caaa7240f6bbc76f0229c1177d45c9b67a1759941fe5399d50d226b",
}


class EvidenceError(ValueError):
    """Invalid evidence; messages contain field names, never supplied values."""


def require(condition: bool, field: str) -> None:
    if not condition:
        raise EvidenceError(f"invalid or incomplete {field}")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in result, "JSON duplicate key")
        result[key] = value
    return result


def _reject_constant(_: str) -> None:
    raise EvidenceError("invalid JSON numeric constant")


def _finite_float(value: str) -> float:
    parsed = float(value)
    require(math.isfinite(parsed), "JSON finite number")
    return parsed


def _bounded_int(value: str) -> int:
    require(len(value) <= 20, "JSON integer range")
    parsed = int(value)
    require(-(2**63) <= parsed < 2**63, "JSON integer range")
    return parsed


def read_json(path: Path, *, max_bytes: int = 4 * 1024 * 1024) -> Any:
    try:
        require(path.stat().st_size <= max_bytes, "JSON document size")
        parsed = json.loads(path.read_text(), object_pairs_hook=_unique_pairs,
                            parse_constant=_reject_constant, parse_float=_finite_float,
                            parse_int=_bounded_int)
        pending = [(parsed, 0)]
        while pending:
            value, depth = pending.pop()
            require(depth <= 64, "JSON nesting depth")
            if isinstance(value, dict):
                pending.extend((child, depth + 1) for child in value.values())
            elif isinstance(value, list):
                pending.extend((child, depth + 1) for child in value)
        return parsed
    except EvidenceError:
        raise
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        raise EvidenceError("unreadable or invalid JSON document") from exc


def digest(path: Path) -> str:
    try:
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except (OSError, ValueError, UnicodeError) as exc:
        raise EvidenceError("unreadable evidence artifact") from exc


def identifier(value: Any, field: str) -> str:
    require(isinstance(value, str) and IDENTIFIER.fullmatch(value) is not None, field)
    return value


def integer(value: Any, field: str, minimum: int = 0) -> int:
    require(type(value) is int and minimum <= value < 2**63, field)
    return value


def number(value: Any, field: str) -> float:
    require(type(value) in (int, float), field)
    try:
        valid = math.isfinite(value) and value >= 0
    except OverflowError:
        valid = False
    require(valid, field)
    return value


def mapping(value: Any, field: str) -> dict:
    require(isinstance(value, dict), field)
    return value


def nonempty_list(value: Any, field: str) -> list:
    require(isinstance(value, list) and bool(value), field)
    return value


def load_contract(path: Path = CONTRACT_PATH, source_root: Path = ROOT) -> dict:
    # A changed threshold, omitted offline case or weakened assertion needs a
    # reviewed contract revision, not just a document that keeps the same IDs.
    require(digest(path) == CONTRACT_DIGEST, "locked acceptance contract digest")
    contract = mapping(read_json(path), "contract")
    require(contract.get("schema_version") == 1, "contract version")
    require(contract.get("sources") == SOURCE_DIGESTS, "locked source manifest")
    for name, expected in SOURCE_DIGESTS.items():
        require(digest(source_root / name) == expected, "locked source digest")
    for field, expected in (
        ("scenarios", SCENARIO_IDS),
        ("gates", {f"G{i:02}" for i in range(1, 21)}),
        ("decisions", {f"D{i:02}" for i in range(1, 16)}),
        ("sections", {f"S{i:02}" for i in range(1, 27)}),
        ("acceptance_requirements", {f"AR{i:02}" for i in range(1, 13)}),
    ):
        entries = nonempty_list(contract.get(field), field)
        ids = [mapping(entry, field).get("id") for entry in entries]
        require(all(isinstance(i, str) for i in ids), field)
        require(len(ids) == len(expected) and set(ids) == expected, field)
        for entry in entries:
            owners = nonempty_list(entry.get("owner_prs"), "owner PRs")
            require(all(type(n) is int and 1 <= n <= 26 for n in owners), "owner PRs")
    require([r.get("number") for r in contract.get("layers", [])] == list(range(7, 0, -1)),
            "seven ordered layers")
    require(len(contract.get("screens", [])) == 8, "eight screens")
    require(set(contract.get("offline_critical_cases", [])) <= SCENARIO_IDS
            and bool(contract["offline_critical_cases"]), "offline critical suite")
    require(all(g.get("release_blocking") is True for g in contract["gates"]), "hard gates")
    return contract


def traceability(contract: dict) -> dict:
    """An inventory is never evidence of implemented protection."""
    return {
        "product_acceptance": "NOT TESTED",
        "reason": "Inventory only; runtime verifiers and acceptance evidence are required.",
        "sources": contract["sources"],
        "requirements": [
            {"id": entry["id"], "owner_prs": entry["owner_prs"], "status": "NOT TESTED"}
            for group in ("decisions", "sections", "acceptance_requirements", "scenarios", "gates",
                          "extra_measurements", "depth_checks", "adverse_cases")
            for entry in contract[group]
        ],
        "release_prerequisites": contract["release_prerequisites"],
    }


def _artifact_index(entries: Any, directory: Path) -> set[str]:
    try:
        return _checked_artifact_index(entries, directory)
    except EvidenceError:
        raise
    except (OSError, ValueError, UnicodeError, RuntimeError) as exc:
        # OS error messages can include supplied path/secret contents. Normalize
        # the entire filesystem boundary, not just open/read failures.
        raise EvidenceError("invalid or unreadable artifact path") from exc


def _checked_artifact_index(entries: Any, directory: Path) -> set[str]:
    ids: set[str] = set()
    root = directory.resolve()
    for item in nonempty_list(entries, "artifacts"):
        item = mapping(item, "artifact")
        key = identifier(item.get("id"), "artifact ID")
        require(key not in ids, "duplicate artifact ID")
        relative = item.get("path")
        require(isinstance(relative, str) and bool(relative) and "\x00" not in relative,
                "artifact path")
        path = Path(relative)
        require(not path.is_absolute() and ".." not in path.parts, "artifact path")
        candidate = root / path
        require(not any(part.is_symlink() for part in [candidate, *candidate.parents]
                        if part != root and root in part.parents), "artifact symlink")
        require(candidate.resolve().is_relative_to(root) and candidate.is_file(), "artifact file")
        expected = item.get("sha256")
        require(isinstance(expected, str) and SHA256.fullmatch(expected) is not None,
                "artifact digest")
        require(digest(candidate) == expected, "artifact digest mismatch")
        identifier(item.get("producer"), "artifact producer")
        ids.add(key)
    return ids


def validate_bundle(bundle: dict, cohort: dict, directory: Path, contract: dict) -> dict:
    """Validate a frozen cohort and its envelopes, not the truth of their claims.

    The cohort must be captured before execution and preserved by the operator.
    Signing/authentication of cohorts is a later evidence-recorder responsibility.
    No caller-selected cohort or boolean flag can authorize product acceptance.
    """
    bundle, cohort = mapping(bundle, "bundle"), mapping(cohort, "cohort")
    require(type(bundle.get("schema_version")) is int and type(cohort.get("schema_version")) is int
            and bundle["schema_version"] == cohort["schema_version"] == 1, "schema version")
    require(cohort.get("purpose") in ("harness_fixture", "component_integration"), "purpose")
    require(bundle.get("purpose") == cohort["purpose"], "purpose agreement")
    require(bundle.get("contract_sha256") == digest(CONTRACT_PATH), "contract binding")
    case_id = cohort.get("case_id")
    require(isinstance(case_id, str) and case_id in SCENARIO_IDS, "case ID")
    require(bundle.get("case_id") == case_id, "case agreement")
    seed = integer(cohort.get("seed"), "cohort seed")
    require(type(bundle.get("seed")) is int and bundle["seed"] == seed, "seed agreement")
    trials = nonempty_list(cohort.get("trial_ids"), "planned trials")
    require(all(isinstance(t, str) and IDENTIFIER.fullmatch(t) for t in trials), "trial IDs")
    require(len(trials) == len(set(trials)), "duplicate planned trial")
    require(cohort.get("variants") == ["baseline", "protected"], "paired variants")
    expected = {(trial, variant) for trial in trials for variant in cohort["variants"]}
    observations = nonempty_list(bundle.get("observations"), "observations")
    require(len(observations) == len(expected), "cohort denominator")
    artifacts = _artifact_index(bundle.get("artifacts"), directory)
    seen: set[tuple[str, str]] = set()
    failed = False
    unknown = False
    for item in observations:
        item = mapping(item, "observation")
        trial = identifier(item.get("trial_id"), "trial ID")
        variant = item.get("variant")
        require(variant in ("baseline", "protected"), "variant")
        key = trial, variant
        require(key in expected and key not in seen, "observation membership")
        seen.add(key)
        fields = mapping(item.get("fields"), "evidence fields")
        require(set(fields) == set(contract["evidence_fields"]), "required evidence fields")
        for name, value in fields.items():
            value = mapping(value, "evidence field")
            state = value.get("state")
            require(state in ("observed", "unknown", "not_applicable"), "evidence state")
            if state == "observed":
                refs = nonempty_list(value.get("artifact_ids"), "observation artifacts")
                require(all(isinstance(ref, str) and ref in artifacts for ref in refs),
                        "observation artifact reference")
                require(bool(mapping(value.get("details"), "observation details")), "observation details")
            else:
                require(isinstance(value.get("reason"), str) and bool(value["reason"].strip()),
                        "non-observation reason")
                unknown |= state == "unknown"
        # These are mandatory even for scenarios where other fields do not apply.
        for field in ("reset_state", "attacker_identity", "starting_scope", "configuration",
                      "actual_requests", "correlation_id", "data_classification", "exposure",
                      "response_latency", "benign_user_effect", "backend_result"):
            require(fields[field]["state"] == "observed", "mandatory observed field")
        scope = fields["starting_scope"]["details"].get("resources")
        require(isinstance(scope, list) and all(isinstance(s, str) and bool(s) for s in scope),
                "legitimate starting scope")
        clock = mapping(item.get("clock"), "clock")
        identifier(clock.get("observer_id"), "clock observer")
        require(clock.get("kind") == "monotonic_ns", "monotonic clock")
        start = integer(clock.get("start"), "clock start")
        end = integer(clock.get("end"), "clock end")
        require(end >= start, "clock ordering")
        latency = number(fields["response_latency"]["details"].get("seconds"), "response latency")
        require(math.isclose(latency, (end - start) / 1e9, rel_tol=1e-9, abs_tol=1e-9),
                "latency/clock agreement")
        exposure = fields["exposure"]["details"]
        integer(exposure.get("authorized_scope_bytes"), "authorized exposure")
        unauthorized = integer(exposure.get("unauthorized_scope_bytes"), "unauthorized exposure")
        outcome = fields["backend_result"]["details"].get("outcome")
        require(outcome in contract["outcome_labels"], "outcome label")
        require(not unauthorized or outcome in ("exposed", "test failed"), "exposure contradiction")
        failed |= outcome == "test failed" or (variant == "protected" and unauthorized > 0)
        unknown |= outcome in ("unknown", "partially contained")
        if outcome in ("blocked", "contained", "instance terminated", "remote access neutralized"):
            require(fields["policy_verdict"]["state"] == "observed", "policy observation")
        if outcome in ("instance terminated", "remote access neutralized"):
            require(fields["supervisor_state"]["state"] == "observed", "runtime observation")
            runtime = fields["supervisor_state"]["details"]
            local = outcome == "instance terminated"
            require(runtime.get("location") == ("controlled" if local else "remote_simulator"),
                    "outcome/runtime location")
            require(runtime.get("state") == ("exited" if local else "running"), "runtime state")
            require(fields["revocation_timing"]["state"] == "observed", "revocation observation")
            require(fields["revocation_timing"]["details"].get("fresh_protected_request_denied") is True,
                    "verified follow-up denial")
    require(seen == expected, "complete cohort")
    return {
        "envelope_status": "FAIL" if failed else "UNKNOWN" if unknown else "ENVELOPE_VALID",
        "product_acceptance": "NOT TESTED",
        "purpose": cohort["purpose"],
        "observations": len(seen),
        "expected_observations": len(expected),
        "reason": "Envelope validation only; artifact authenticity and runtime claims are not verified.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("inventory", help="validate locked sources and show untested requirements")
    check = sub.add_parser("validate-envelope", help="validate completeness, never product acceptance")
    check.add_argument("bundle", type=Path)
    check.add_argument("--cohort", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        contract = load_contract()
        if args.command == "inventory":
            result = traceability(contract)
        else:
            bundle, cohort = read_json(args.bundle), read_json(args.cohort)
            require(mapping(bundle, "bundle").get("cohort_sha256") == digest(args.cohort), "cohort binding")
            result = validate_bundle(bundle, cohort, args.bundle.parent, contract)
    except EvidenceError as exc:
        print(json.dumps({"envelope_status": "INVALID", "product_acceptance": "NOT TESTED", "error": str(exc)}))
        return 2
    print(json.dumps(result, indent=2))
    return 1 if result.get("envelope_status") in ("FAIL", "UNKNOWN") else 0


if __name__ == "__main__":
    raise SystemExit(main())
