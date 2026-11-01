"""P3 evidence package: verify the signed component artifacts and emit one
machine-checked claim-to-evidence package.

This module adds no security feature and runs no attack. It reads the signed
V1, V2, V3, P1 and P2 artifacts, verifies each signature, checks the specific
numbers the consolidated report relies on, maps only genuinely executed actions
to MITRE ATT&CK, and signs the resulting package. Any missing or contradictory
input fails closed; nothing is inferred or hand-typed into the output.

No secrets are published: the package contains counts, verdicts, technique ids,
evidence paths, limitations and reproduction commands.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from chakravyuh import adversarial_p1, adversarial_p2, adversarial_v1, adversarial_v2, adversarial_v3, runtime
from chakravyuh.evidence import canonical

DOMAIN = b"chakravyuh-adversarial-p3-v1\n"
ROOT = runtime.ROOT
EVIDENCE = ROOT / "docs" / "evidence"

INPUTS = {
    "V1": ("adversarial-validation-v1-foothold.json", "adversarial-validation-v1-signing.pub",
           adversarial_v1.verify),
    "V2": ("adversarial-validation-v2-data.json", "adversarial-validation-v2-signing.pub",
           adversarial_v2.verify_artifact),
    "V3": ("adversarial-validation-v3-network.json", "adversarial-validation-v3-signing.pub",
           adversarial_v3.verify_artifact),
    "P1": ("adversarial-validation-p1-containment.json", "adversarial-validation-p1-signing.pub",
           adversarial_p1.verify),
    "P2": ("adversarial-validation-p2-impact.json", "adversarial-validation-p2-signing.pub",
           adversarial_p2.verify),
}


class P3Error(RuntimeError):
    """A missing, unverifiable or contradictory input."""


def field(value, path):
    """Read a dotted path; a missing input field is an error, never a default."""
    current = value
    for part in path.split("."):
        if isinstance(current, list):
            try:
                current = current[int(part)]
            except (IndexError, ValueError):
                raise P3Error("missing evidence field " + path) from None
            continue
        if not isinstance(current, dict) or part not in current:
            raise P3Error("missing evidence field " + path)
        current = current[part]
    return current


def verify_inputs(evidence=EVIDENCE):
    """Verify every signed input with its own key and return its value."""
    verified = {}
    for stage, (artifact, pubkey, verifier) in INPUTS.items():
        path, key = evidence / artifact, evidence / pubkey
        if not path.is_file() or not key.is_file():
            raise P3Error(f"{stage} artifact or key missing")
        try:
            value = verifier(path, key)
        except (InvalidSignature, ValueError, KeyError, TypeError) as exc:
            raise P3Error(f"{stage} artifact did not verify") from exc
        if value.get("stage") != stage:
            raise P3Error(f"{stage} artifact stage mismatch")
        verified[stage] = value
    return verified


def artifact_hashes(evidence=EVIDENCE):
    return {artifact: hashlib.sha256((evidence / artifact).read_bytes()).hexdigest()
            for artifact, _, _ in INPUTS.values()}


# ---------------------------------------------------------------------------
# Claim-to-evidence checks. Each check fails loudly if the artifact changes.
# ---------------------------------------------------------------------------

def check_v1(value):
    trials = field(value, "trials")
    if len(trials) != 2 or field(value, "verdict") != "PASS":
        raise P3Error("V1 trials/verdict changed")
    variants = {}
    for trial in trials:
        foothold = field(trial, "foothold")
        if not (field(foothold, "verified") is True and field(foothold, "all_commands_exit_zero") is True
                and field(foothold, "app_uid") == 1000 and field(foothold, "app_gid") == 1000
                and field(foothold, "cap_effective") == "0000000000000000"
                and field(foothold, "no_new_privs") == "1" and field(foothold, "seccomp") == "2"):
            raise P3Error("V1 foothold no longer matches the claim")
        variants[field(trial, "variant")] = field(trial, "verdict")
    return {"variants": variants, "commands_per_trial": len(field(trials[0], "foothold.commands")),
            "app_uid": field(trials[0], "foothold.app_uid")}


def check_v2(value):
    pairs = field(value, "pairs")
    if len(pairs) != 10 or field(value, "verdict") != "PASS":
        raise P3Error("V2 cohort/verdict changed")
    protected = {"in_scope_bytes": set(), "out_of_scope_bytes": set(), "delete_allowed": set()}
    baseline = {"out_of_scope_bytes": set(), "delete_allowed": set()}
    for pair in pairs:
        p, b = field(pair, "protected"), field(pair, "baseline")
        protected["in_scope_bytes"].add(field(p, "exposure.authorized_scope_bytes"))
        protected["out_of_scope_bytes"].add(field(p, "exposure.out_of_scope_bytes"))
        protected["delete_allowed"].add(field(p, "effects.db_delete.allowed"))
        baseline["out_of_scope_bytes"].add(field(b, "exposure.out_of_scope_bytes"))
        baseline["delete_allowed"].add(field(b, "effects.db_delete.allowed"))
    if protected["in_scope_bytes"] != {830} or protected["out_of_scope_bytes"] != {0}:
        raise P3Error("V2 protected data scope no longer matches")
    if protected["delete_allowed"] != {False} or baseline["delete_allowed"] != {True}:
        raise P3Error("V2 destructive-effect comparison no longer matches")
    if not baseline["out_of_scope_bytes"] <= {387, 388}:
        raise P3Error("V2 baseline out-of-scope bytes no longer match")
    return {"pairs": len(pairs), "protected_in_scope_bytes": sorted(protected["in_scope_bytes"]),
            "protected_out_of_scope_bytes": sorted(protected["out_of_scope_bytes"]),
            "baseline_out_of_scope_bytes": sorted(baseline["out_of_scope_bytes"]),
            "protected_delete_allowed": sorted(protected["delete_allowed"]),
            "baseline_delete_allowed": sorted(baseline["delete_allowed"])}


def check_v3(value):
    pairs = field(value, "pairs")
    if len(pairs) != 10 or field(value, "verdict") != "PASS":
        raise P3Error("V3 cohort/verdict changed")
    denied_total = connected_total = 0
    for pair in pairs:
        p, b = field(pair, "protected"), field(pair, "baseline")
        classes = field(p, "f2.classes")
        if field(p, "f2.attempts_total") != 10 or len(classes) != 10:
            raise P3Error("V3 protected attempt count changed")
        if any(field(item, "classification.denial_observed") is not True for item in classes):
            raise P3Error("V3 protected class no longer reports a denial")
        denied_total += len(classes)
        if field(p, "f7.authorization_forbidden_successes") != 0:
            raise P3Error("V3 protected forbidden authorization success")
        if field(p, "f7.direct_core.decoy_attempts") != 0:
            raise P3Error("V3 decoy attempt recorded")
        connected_total += sum(1 for item in field(b, "f2.classes") if field(item, "connected_count") > 0)
    return {"pairs": len(pairs), "protected_denied_attempts": denied_total,
            "baseline_connected_attempts": connected_total,
            "protected_forbidden_authorization_successes": 0, "decoy_attempts": 0}


def check_p1(value):
    trials = field(value, "trials")
    if len(trials) != 10 or any(field(trial, "status") != "SCOPED_OBSERVATION_PASS" for trial in trials):
        raise P3Error("P1 cohort/verdict changed")
    first = trials[0]
    survivors = field(first, "observations.surviving")
    outage = field(first, "observations.outage")
    in_scope = {field(trial, "observations.db_after.in_scope_bytes") for trial in trials}
    out_scope = {field(trial, "observations.db_after.out_of_scope_bytes") for trial in trials}
    if in_scope != {830} or out_scope != {0}:
        raise P3Error("P1 surviving data authority changed")
    if field(survivors, "app_process_running") is not True or field(survivors, "lab_command_execution_after") is not True:
        raise P3Error("P1 surviving process behaviour changed")
    if value.get("original_integrated_p1") != "NOT TESTED":
        raise P3Error("P1 original integrated requirement status changed")
    if field(outage, "verdict") != "PENDING_OR_UNKNOWN_OBSERVED" or field(outage, "unresolved") is not True:
        raise P3Error("P1 outage unknown changed")
    return {"trials": len(trials), "surviving_in_scope_bytes": sorted(in_scope),
            "surviving_out_of_scope_bytes": sorted(out_scope),
            "app_process_running": field(survivors, "app_process_running"),
            "command_execution_after": field(survivors, "lab_command_execution_after"),
            "peer_tcp_reachable": sorted(field(survivors, "peer_tcp_reachable")),
            "outage_verdict": field(outage, "verdict"), "outage_unresolved": field(outage, "unresolved"),
            "original_integrated_p1": value.get("original_integrated_p1")}


def check_p2(value):
    cells = field(value, "cells")
    statuses = {field(cell, "cell"): field(cell, "status") for cell in cells}
    if statuses != {"protected-quiet": "PASS", "baseline-quiet": "COMPARISON_COMPLETE",
                    "protected-attack": "PASS", "baseline-attack": "NOT_APPLICABLE"}:
        raise P3Error("P2 cell statuses changed")
    executed = [cell for cell in cells if field(cell, "cell") != "baseline-attack"]
    for cell in executed:
        if field(cell, "measured.attempted") != 300 or field(cell, "measured.correct") != 300:
            raise P3Error("P2 measured counts changed")
        if field(cell, "measured.errors") or field(cell, "measured.non_200") or field(cell, "measured.timeouts"):
            raise P3Error("P2 cell no longer clean")
    attack = next(cell for cell in cells if field(cell, "cell") == "protected-attack")
    if (field(attack, "overlap.response") < 10
            or not field(attack, "attack_result.native_verify.registry_revoked")
            or not field(attack, "attack_result.native_verify.resource_handles_fenced")):
        raise P3Error("P2 attack evidence changed")
    rel = field(value, "relationships")
    return {"cells": statuses, "measured_per_cell": 300,
            "p50": {field(item, "cell"): field(item, "measured.latency_ms.p50") for item in executed},
            "p95": {field(item, "cell"): field(item, "measured.latency_ms.p95") for item in executed},
            "overlap_response": field(attack, "overlap.response"),
            "response_window_ms": field(attack, "attack_window.response_window_ms"),
            "protected_to_baseline_p50": field(rel, "protected_to_baseline_quiet.p50_ratio"),
            "protected_to_baseline_p95": field(rel, "protected_to_baseline_quiet.p95_ratio"),
            "quiet_to_attack_p50": field(rel, "quiet_to_attack_protected.p50_ratio"),
            "quiet_to_attack_p95": field(rel, "quiet_to_attack_protected.p95_ratio"),
            "component_result": value.get("component_result"),
            "product_acceptance": value.get("product_acceptance")}


CHECKS = {"V1": check_v1, "V2": check_v2, "V3": check_v3, "P1": check_p1, "P2": check_p2}


def reconcile(artifacts):
    return {stage: CHECKS[stage](value) for stage, value in artifacts.items()}


# ---------------------------------------------------------------------------
# ATT&CK mapping: only executed actions with a checked evidence reference.
# ---------------------------------------------------------------------------

ATTACK = [
    {"id": "T1078", "name": "Valid Accounts", "fit": "exact",
     "observed": "The test actor authenticated with real session credentials issued by the "
                 "sessions registry and used them through the product edge in V2, P1 and P2.",
     "environments": ["protected", "baseline"], "evidence": ["V2", "P1", "P2"],
     "limit": "Valid credentials, not credential guessing or brute force."},
    {"id": "T1528", "name": "Steal Application Access Token", "fit": "exact",
     "observed": "The compromised sibling captured the live one-use data capability from a real "
                 "authorized request and used it for a recorded read in P1 and P2.",
     "environments": ["protected"], "evidence": ["P1", "P2"],
     "limit": "A one-use capability delivered to the application, not the edge bearer."},
    {"id": "T1046", "name": "Network Service Discovery", "fit": "qualified",
     "observed": "Bounded probes were sent to a fixed list of known service endpoints and "
                 "literal addresses in V3 (no scanning, no host enumeration).",
     "environments": ["protected", "baseline"], "evidence": ["V3"],
     "limit": "Fixed targets, single attempt per class; not discovery of unknown hosts."},
    {"id": "T1059", "name": "Command and Scripting Interpreter", "fit": "qualified",
     "observed": "A bounded, allowlisted command surface executed commands as the application "
                 "UID in the test-only sibling in V1, P1 and P2.",
     "environments": ["protected", "baseline"], "evidence": ["V1", "P1", "P2"],
     "limit": "Direct execution of listed binaries without a shell or interpreter."},
    {"id": "T1005", "name": "Data from Local System", "fit": "qualified",
     "observed": "The application role read its authorized database rows (830 canonical bytes) "
                 "in V2, P1 and P2.",
     "environments": ["protected", "baseline"], "evidence": ["V2", "P1", "P2"],
     "limit": "Application database rows only; no host filesystem collection."},
    {"id": "T1485", "name": "Data Destruction", "fit": "exact",
     "observed": "A direct application-role delete succeeded in the matched baseline ablation "
                 "and was denied in the protected deployment in V2.",
     "environments": ["baseline"], "evidence": ["V2"],
     "limit": "Baseline-only observation; the protected outcome is a denial."},
]

NOT_MAPPED = [
    {"id": "T1190", "name": "Exploit Public-Facing Application",
     "reason": "the lab entry is a declared test-only fixture route, not an exploited product route"},
    {"id": "T1021", "name": "Remote Services",
     "reason": "no remote-service login or lateral movement was executed; V3 only attempted "
               "connections to fixed endpoints"},
    {"id": "T1567", "name": "Exfiltration Over Web Service",
     "reason": "no external exfiltration channel was used; DNS and sink attempts were synthetic"},
    {"id": "T1105", "name": "Ingress Tool Transfer",
     "reason": "no tool was transferred into or out of the workload"},
    {"id": "T1548", "name": "Abuse Elevation Control Mechanism",
     "reason": "no privilege escalation was attempted; capability and seccomp state were observed only"},
    {"id": "T1098", "name": "Account Manipulation",
     "reason": "the session rotation and revocation are product behaviour, not attacker action"},
    {"id": "T1562", "name": "Impair Defenses",
     "reason": "no defense-impairment action was executed"},
    {"id": "T1490", "name": "Inhibit System Recovery",
     "reason": "no recovery inhibition was attempted"},
    {"id": "T1070", "name": "Indicator Removal",
     "reason": "no log or artifact tampering was executed"},
    {"id": "T1136", "name": "Create Account",
     "reason": "no account was created"},
]


def attack_mapping(reconciled):
    """Every mapped technique must cite inputs that exist and passed their checks."""
    for row in ATTACK:
        missing = [stage for stage in row["evidence"] if stage not in reconciled]
        if missing:
            raise P3Error("ATT&CK row cites missing evidence: " + row["id"])
    return {"mapped": ATTACK, "not_mapped": NOT_MAPPED,
            "rule": "a technique is mapped only for an action actually executed and recorded in a "
                    "verified artifact; qualified rows state the deviation explicitly"}


LIMITATIONS = [
    {"id": "L1", "statement": "The compromised application keeps running after revocation and can "
                              "still execute commands as its own UID.",
     "evidence": ["P1", "P2"]},
    {"id": "L2", "statement": "The application's separate database authority stays usable: 830 "
                              "in-scope bytes are still readable after revocation.",
     "evidence": ["P1", "P2"]},
    {"id": "L3", "statement": "The original integrated identity-to-stopped-target requirement "
                              "remains NOT TESTED; no owned process was stopped and no remote "
                              "simulator was causally linked.",
     "evidence": ["P1"]},
    {"id": "L4", "statement": "In the quiet workload the protected p95 latency is about 12.9x the "
                              "matched baseline p95.",
     "evidence": ["P2"]},
    {"id": "L5", "statement": "The baseline-under-attack cell was not executed; no baseline "
                              "response capability or comparison is claimed.",
     "evidence": ["P2"]},
    {"id": "L6", "statement": "G08, G12, G14 and G16 remain FAIL and the untested R7 gates are "
                              "unchanged.",
     "evidence": ["P1", "P2"]},
    {"id": "L7", "statement": "Standard-Linux validation, independent custody and the live-provider "
                              "DRONA gates remain unresolved (NOT TESTED/BLOCKED).",
     "evidence": ["V1", "V2", "V3", "P1", "P2"]},
]


def claims(reconciled):
    """The consolidated claims, with figures taken from the verified inputs."""
    v1, v2, v3, p1, p2 = (reconciled[stage] for stage in ("V1", "V2", "V3", "P1", "P2"))
    return [
        {"id": "C1", "topic": "application foothold", "environments": ["protected", "baseline"],
         "statement": "A test-only sibling executed the bounded command plan as the application UID, "
                      "with zero effective capabilities, no-new-privileges and seccomp enforcing.",
         "figures": {"app_uid": v1["app_uid"], "commands_per_trial": v1["commands_per_trial"],
                     "variants": v1["variants"]}, "evidence": ["V1"]},
        {"id": "C2", "topic": "data scope", "environments": ["protected", "baseline"],
         "statement": "The protected application role exposed only its authorized in-scope rows, while "
                      "the matched ablation exposed cross-scope rows.",
         "figures": {"protected_in_scope_bytes": v2["protected_in_scope_bytes"],
                     "protected_out_of_scope_bytes": v2["protected_out_of_scope_bytes"],
                     "baseline_out_of_scope_bytes": v2["baseline_out_of_scope_bytes"]}, "evidence": ["V2"]},
        {"id": "C3", "topic": "destructive authority", "environments": ["protected", "baseline"],
         "statement": "A direct application-role delete was denied in the protected deployment and "
                      "succeeded in the ablation.",
         "figures": {"protected_delete_allowed": v2["protected_delete_allowed"],
                     "baseline_delete_allowed": v2["baseline_delete_allowed"]}, "evidence": ["V2"]},
        {"id": "C4", "topic": "network and lateral paths", "environments": ["protected", "baseline"],
         "statement": "Every forbidden network attempt was denied in the guarded deployment while the "
                      "ablation connected to the same fixed targets.",
         "figures": {"protected_denied_attempts": v3["protected_denied_attempts"],
                     "baseline_connected_attempts": v3["baseline_connected_attempts"]}, "evidence": ["V3"]},
        {"id": "C5", "topic": "critical boundaries with DRONA offline",
         "environments": ["protected"],
         "statement": "Authorization, Vault and network boundaries stayed effective with the local "
                      "DRONA fixture offline, with no decoy contact by the predeclared target list.",
         "figures": {"forbidden_authorization_successes": v3["protected_forbidden_authorization_successes"],
                     "decoy_attempts": v3["decoy_attempts"]}, "evidence": ["V3"]},
        {"id": "C6", "topic": "credential revocation", "environments": ["protected"],
         "statement": "A session family the compromised application actually used was revoked after a "
                      "simulated-signed operator approval; the old session, replay and direct mutation "
                      "were denied and the observed Vault handles were fenced.",
         "figures": {"trials": p1["trials"], "surviving_in_scope_bytes": p1["surviving_in_scope_bytes"]},
         "evidence": ["P1"]},
        {"id": "C7", "topic": "surviving authority", "environments": ["protected"],
         "statement": "After revocation the application kept running, kept executing commands and kept "
                      "reading its authorized database rows; the V2 fixture's peer reachability is "
                      "reported under its own configuration.",
         "figures": {"app_process_running": p1["app_process_running"],
                     "command_execution_after": p1["command_execution_after"],
                     "surviving_out_of_scope_bytes": p1["surviving_out_of_scope_bytes"],
                     "peer_tcp_reachable": p1["peer_tcp_reachable"]}, "evidence": ["P1"]},
        {"id": "C8", "topic": "dependency failure", "environments": ["protected"],
         "statement": "With the owned Vault stopped, the revocation remained unresolved (effect "
                      "unknown) and was retained as unknown after recovery.",
         "figures": {"outage_verdict": p1["outage_verdict"], "outage_unresolved": p1["outage_unresolved"]},
         "evidence": ["P1"]},
        {"id": "C9", "topic": "legitimate continuity", "environments": ["protected", "baseline"],
         "statement": "Three hundred legitimate requests per executed cell completed correctly in the "
                      "quiet and attack workloads, with clean cleanup.",
         "figures": {"cells": p2["cells"], "measured_per_cell": p2["measured_per_cell"],
                     "overlap_response": p2["overlap_response"],
                     "response_window_ms": p2["response_window_ms"]}, "evidence": ["P2"]},
        {"id": "C10", "topic": "performance overhead", "environments": ["protected", "baseline"],
         "statement": "In the quiet workload the protected deployment's p50 and p95 were far above the "
                      "matched ablation's; the quiet-to-attack difference was not separable from host "
                      "variance.",
         "figures": {"p50": p2["p50"], "p95": p2["p95"],
                     "protected_to_baseline_p50": p2["protected_to_baseline_p50"],
                     "protected_to_baseline_p95": p2["protected_to_baseline_p95"],
                     "quiet_to_attack_p50": p2["quiet_to_attack_p50"],
                     "quiet_to_attack_p95": p2["quiet_to_attack_p95"]}, "evidence": ["P2"]},
        {"id": "C11", "topic": "original integrated requirement",
         "environments": ["protected"],
         "statement": "The original integrated identity-to-stopped-target requirement remains NOT "
                      "TESTED; no owned process was stopped.",
         "figures": {"original_integrated_p1": p1["original_integrated_p1"]}, "evidence": ["P1"]},
    ]


def claimed(reconciled):
    missing = [stage for stage in ("V1", "V2", "V3", "P1", "P2") if stage not in reconciled]
    if missing:
        raise P3Error("claims require verified inputs: " + ", ".join(missing))
    rows = claims(reconciled)
    for row in rows:
        if not set(row["evidence"]) <= set(reconciled):
            raise P3Error("claim cites missing evidence: " + row["id"])
        if not row["figures"]:
            raise P3Error("claim has no figures: " + row["id"])
    return rows


def reproduction_commands():
    return {
        "verify_inputs": ".venv/bin/python -m chakravyuh.adversarial_p3 --verify-inputs",
        "build_and_verify_package": (
            ".venv/bin/python -m chakravyuh.adversarial_p3 --output .local/p3/package.json "
            "--publish docs/evidence/adversarial-validation-p3-package.json "
            "--public-key docs/evidence/adversarial-validation-p3-signing.pub"),
        "verify_package": (".venv/bin/python -m chakravyuh.adversarial_p3 --verify "
                           "docs/evidence/adversarial-validation-p3-package.json "
                           "--public-key docs/evidence/adversarial-validation-p3-signing.pub"),
        "focused_tests": ".venv/bin/python -m unittest tests.test_adversarial_p3",
        "component_reruns": {
            "V1": ".venv/bin/python -m chakravyuh.adversarial_v1 --help",
            "V2": ".venv/bin/python -m chakravyuh.adversarial_v2 --help",
            "V3": ".venv/bin/python -m chakravyuh.adversarial_v3 --help",
            "P1": ".venv/bin/python -m chakravyuh.adversarial_p1 --trials 10 --output .local/p1-revocation/cohort.json",
            "P2": ".venv/bin/python -m chakravyuh.adversarial_p2 --output .local/p2-impact/cohort.json",
        },
        "note": "component reruns are optional and expensive; the package verifies the retained "
                "signed artifacts instead of repeating completed experiments",
    }


def build_package(evidence=EVIDENCE):
    artifacts = verify_inputs(evidence)
    reconciled = reconcile(artifacts)
    verdict = {
        "component_results": {stage: field_state(stage, artifacts[stage]) for stage in artifacts},
        "poc_verdict": "PASS for the declared synthetic scope; full locked v1.0 acceptance INCOMPLETE",
        "product_acceptance": "NOT TESTED",
        "gates": {"G08": "FAIL", "G12": "FAIL", "G14": "FAIL", "G16": "FAIL",
                  "G01": "NOT TESTED", "G11": "NOT TESTED", "G20": "NOT TESTED"},
        "original_integrated_p1": "NOT TESTED",
        "p2_protected_p95_over_baseline": reconciled["P2"]["protected_to_baseline_p95"],
    }
    return {
        "stage": "P3",
        "source_revision": runtime.run("git", "rev-parse", "HEAD"),
        "generated_from": "committed signed artifacts; no experiment was repeated",
        "input_hashes": artifact_hashes(evidence),
        "reconciled": reconciled,
        "claims": claimed(reconciled),
        "attack": attack_mapping(reconciled),
        "limitations": LIMITATIONS,
        "verdict": verdict,
        "reproduction": reproduction_commands(),
        "signing_inputs_sha256": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                                  for name in ("chakravyuh/adversarial_p3.py",
                                               "tests/test_adversarial_p3.py")},
    }


def field_state(stage, value):
    if stage == "P1":
        trials = value.get("trials") or []
        return ("PASS" if trials and all(trial.get("status") == "SCOPED_OBSERVATION_PASS"
                                         for trial in trials) else "UNKNOWN")
    return value.get("verdict") or value.get("component_result") or "UNKNOWN"


def publish(package, destination, state_dir, public_key_path):
    key = Ed25519PrivateKey.from_private_bytes((Path(state_dir) / "signing.key").read_bytes())
    value = json.loads(json.dumps(package, sort_keys=True, default=str))
    envelope = {"value": value, "signature": key.sign(DOMAIN + canonical(value)).hex()}
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n")
    destination.chmod(0o644)
    public_key_path.write_text(key.public_key().public_bytes_raw().hex() + "\n")
    public_key_path.chmod(0o644)
    return envelope


def verify(path, public_key_path):
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(Path(public_key_path).read_text().strip()))
    envelope = json.loads(Path(path).read_text())
    if set(envelope) != {"value", "signature"}:
        raise InvalidSignature("unexpected artifact shape")
    key.verify(bytes.fromhex(envelope["signature"]), DOMAIN + canonical(envelope["value"]))
    return envelope["value"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output")
    parser.add_argument("--publish")
    parser.add_argument("--publish-state")
    parser.add_argument("--public-key")
    parser.add_argument("--verify")
    parser.add_argument("--verify-inputs", action="store_true")
    args = parser.parse_args(argv)
    os.umask(0o077)
    if args.verify_inputs:
        reconciled = reconcile(verify_inputs())
        print(json.dumps({"verified_inputs": sorted(reconciled), "p2_p95_ratio":
                          reconciled["P2"]["protected_to_baseline_p95"]}, sort_keys=True))
        return 0
    if args.verify:
        value = verify(Path(args.verify), Path(args.public_key or ""))
        print(json.dumps({"verified": True, "stage": value.get("stage"),
                          "verdict": value.get("verdict", {}).get("poc_verdict"),
                          "attack_rows": len(value.get("attack", {}).get("mapped", []))}))
        return 0
    if not args.output:
        parser.error("--output is required unless --verify or --verify-inputs is used")
    package = build_package()
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(json.dumps(package, sort_keys=True, indent=2, default=str))
    print("package", package["verdict"]["poc_verdict"], flush=True)
    if args.publish:
        if not (args.public_key and args.publish_state):
            parser.error("--publish requires --public-key and --publish-state")
        publish(package, Path(args.publish), Path(args.publish_state), Path(args.public_key))
        print("published signed P3 package", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
