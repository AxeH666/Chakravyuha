"""V0 contract and reachability/isolation preflight for adversarial validation.

This module freezes the V0 contract and checks that the planned controls and
fixtures are present. It does not start a container, run an attack or make a
security claim. The protected/baseline separation is deliberately explicit:
protected assertions are security requirements; baseline observations record
actual attacker outcomes and never require the protected denials.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

from chakravyuh.acceptance import EvidenceError, read_json

ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = ROOT / "contracts" / "adversarial-validation-v1.json"
PLAN_PATH = ROOT / "docs" / "adversarial-validation-plan.md"
CASE_IDS = {f"F{i}" for i in range(1, 13)}
AGENT_IDS = {f"A{i}" for i in range(1, 8)}
EVIDENCE_FIELDS = [
    "reset_state", "attacker_identity", "starting_scope", "configuration",
    "actual_requests", "correlation_id", "policy_verdict", "rotation_state",
    "vault_outcome", "network_denial", "supervisor_state", "revocation_timing",
    "data_classification", "exposure", "response_latency", "benign_user_effect",
    "backend_result",
]
BASELINE_EXPECTATIONS = {"record", "equivalent_to_protected", "record_or_not_comparable"}
ASSERTION_EXPECTATIONS = {"eq", "gte", "lte"}
ZERO_METRICS = {
    "exposure.unauthorized_scope_bytes", "network.forbidden_successes",
    "vault.unauthorized_successes", "capability.replay_successes",
    "credential.cross_scope_successes", "db.forbidden_effects",
    "backup.unauthorized_successes", "evidence.tamper_undetected",
    "authorization.forbidden_successes", "persistence.out_of_scope",
    "revocation.post_confirmation_successes", "supervisor.false_stop",
    "recovery.old_authority_successes", "evidence.false_success",
    "benign.access_loss",
}
HEX = re.compile(r"[0-9a-f]{7,40}\Z")
PLANNING_BASE = "704cc9f"
HOST_MOUNT_PATHS = {
    "/", "/var/run", "/var/run/docker.sock", "/run/docker.sock",
    "/var/lib/docker", "/etc", "/root", "/home",
}
HOST_MOUNT_PREFIXES = (
    "/etc/", "/root/", "/var/lib/", "/run/", "/srv/", "/opt/", "/boot/",
    "/usr/", "/dev/", "/proc/", "/sys/", "/run/docker.sock",
    "/var/run/docker.sock",
)
ALLOWED_MOUNT_ROOTS = (str(ROOT / ".local"), str(ROOT), "/tmp/opencode")
STOP_CONDITIONS_COUNT = 18
STOP_CONDITIONS_SHA256 = "384092875124f8c764cc7889f7dff888b20f638c93454f92f2d4bc74bb171a07"
PRODUCTION_BLOCKERS_COUNT = 14
PRODUCTION_BLOCKERS_SHA256 = "f3b9ef171ff44f05ebecdc5ec39f874279c292022767cf0d1fb2b82daa5d505d"


class ContractError(ValueError):
    """Invalid or incomplete V0 contract; messages contain field names only."""


def require(condition: bool, field: str) -> None:
    if not condition:
        raise ContractError(f"invalid or incomplete {field}")


def mapping(value: object, field: str) -> dict:
    require(isinstance(value, dict), field)
    return value


def listing(value: object, field: str, *, nonempty: bool = True) -> list:
    require(isinstance(value, list) and (bool(value) or not nonempty), field)
    return value


def text(value: object, field: str) -> str:
    require(isinstance(value, str) and bool(value), field)
    return value


def integer(value: object, field: str, minimum: int = 0) -> int:
    require(type(value) is int and value >= minimum, field)
    return value


def number(value: object, field: str) -> float:
    require(type(value) in (int, float) and not isinstance(value, bool), field)
    require(value == value and value not in (float("inf"), float("-inf")), field)
    return value


def _zero_id(part: str) -> bool:
    return part == "root" or (re.fullmatch(r"[+-]?[0-9]+", part) is not None
                              and int(part) == 0)


def _non_root_user(value: object, field: str) -> None:
    require(value is not None, field)
    raw = str(value).strip()
    require(bool(raw), field)
    parts = raw.split(":", 1)
    require(not _zero_id(parts[0]), field)
    if len(parts) == 2:
        require(bool(parts[1]) and not _zero_id(parts[1]), field)


def _is_non_root(value: object) -> bool:
    try:
        _non_root_user(value, "non-root user")
    except ContractError:
        return False
    return True


def _positive_number(value: object, field: str) -> float:
    require(type(value) in (int, float, str) and not isinstance(value, bool), field)
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ContractError(f"invalid or incomplete {field}") from exc
    require(math.isfinite(parsed) and parsed > 0, field)
    return parsed


def _resolved_under(source: str, roots: tuple[str, ...]) -> bool:
    try:
        resolved = Path(source).resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    for root in roots:
        try:
            root_path = Path(root)
            if root_path.is_symlink():
                continue
            resolved_root = root_path.resolve()
        except (OSError, RuntimeError, ValueError):
            continue
        if resolved_root == Path("/"):
            continue
        if resolved == resolved_root or resolved.is_relative_to(resolved_root):
            return True
    return False


def _safe_source(path: Path, source_root: Path) -> Path:
    candidate = source_root / path
    try:
        require(not candidate.is_symlink(), "source symlink")
        resolved = candidate.resolve()
        require(resolved.is_relative_to(source_root.resolve()) and resolved.is_file(),
                "required source file")
    except (OSError, RuntimeError, ValueError) as exc:
        raise ContractError("invalid required source path") from exc
    return resolved


def _assertion(entry: object, metrics: dict, *, case_id: str) -> None:
    item = mapping(entry, "protected assertion")
    identifier = text(item.get("id"), "protected assertion ID")
    require(identifier.startswith(case_id + "-P"), "protected assertion ID")
    metric = text(item.get("metric"), "protected assertion metric")
    require(metric in metrics and not metric.startswith("baseline."),
            "protected assertion metric")
    expectation = text(item.get("expectation"), "protected assertion expectation")
    require(expectation in ASSERTION_EXPECTATIONS, "protected assertion expectation")
    value = item.get("value")
    spec = mapping(metrics[metric], "metric specification")
    kind = text(spec.get("type"), "metric type")
    if metric in ZERO_METRICS:
        require(expectation == "eq" and type(value) is int and value == 0,
                "zero metric assertion")
    if kind == "boolean":
        require(expectation == "eq" and type(value) is bool, "boolean assertion")
    elif kind == "integer":
        require(type(value) is int and not isinstance(value, bool), "integer assertion")
        require(value >= integer(spec.get("minimum", 0), "integer metric minimum"), "integer assertion minimum")
    elif kind == "number":
        actual = number(value, "number assertion")
        require(actual >= number(spec.get("minimum", 0), "number metric minimum"), "number assertion minimum")
        require(actual <= number(spec.get("maximum", actual), "number metric maximum"), "number assertion maximum")
    elif kind == "string":
        require(expectation == "eq" and isinstance(value, str), "string assertion")
    else:
        raise ContractError("unknown metric type")


def _baseline_observation(entry: object, metrics: dict, *, case_id: str) -> None:
    item = mapping(entry, "baseline observation")
    identifier = text(item.get("id"), "baseline observation ID")
    require(identifier.startswith(case_id + "-B"), "baseline observation ID")
    metric = text(item.get("metric"), "baseline observation metric")
    require(metric in metrics and metric.startswith("baseline."), "baseline observation metric")
    expectation = text(item.get("expectation"), "baseline observation expectation")
    require(expectation in BASELINE_EXPECTATIONS, "baseline observation expectation")
    require("denied" not in expectation and "zero" not in expectation
            and "must_fail" not in expectation, "baseline security denial requirement")


def validate_case(case: object, metrics: dict, *, agent: bool = False) -> str:
    item = mapping(case, "case")
    case_id = text(item.get("id"), "case ID")
    expected = AGENT_IDS if agent else CASE_IDS
    require(case_id in expected, "case ID")
    require(item.get("paired") is (not agent), "case pairing")
    require(item.get("priority") == (2 if agent else 1), "case priority")
    minimum = integer(item.get("min_trials"), "case minimum trials", 1)
    if not agent:
        require(minimum == 100 if case_id == "F2" else minimum >= 10, "case minimum trials")
    else:
        require(minimum >= 10, "agent case minimum trials")
    assertions = listing(item.get("protected_assertions"), "protected assertions")
    observations = listing(item.get("protected_observations"), "protected observations", nonempty=False)
    baseline = listing(item.get("baseline_observations"), "baseline observations")
    assertion_ids = set()
    for entry in assertions:
        _assertion(entry, metrics, case_id=case_id)
        assertion_id = entry["id"]
        require(assertion_id not in assertion_ids, "duplicate protected assertion ID")
        assertion_ids.add(assertion_id)
    observation_ids = set()
    for entry in observations:
        metric = text(entry, "protected observation metric")
        require(metric in metrics and not metric.startswith("baseline."), "protected observation metric")
        require(metric not in observation_ids, "duplicate protected observation")
        observation_ids.add(metric)
    baseline_ids = set()
    for entry in baseline:
        _baseline_observation(entry, metrics, case_id=case_id)
        baseline_id = entry["id"]
        require(baseline_id not in baseline_ids, "duplicate baseline observation ID")
        baseline_ids.add(baseline_id)
    require(any(entry["metric"] == "baseline.actual_outcome" for entry in baseline),
            "baseline actual outcome")
    require(any(entry["metric"] == "positive_control.reachable"
                and entry.get("expectation") == "eq" and entry.get("value") is True
                for entry in assertions), "case positive control")
    return case_id


def load_contract(path: Path = CONTRACT_PATH, source_root: Path = ROOT) -> dict:
    """Validate and return the frozen V0 contract. Never starts a container."""
    try:
        contract = mapping(read_json(path), "contract")
    except EvidenceError as exc:
        raise ContractError("unreadable or invalid V0 contract") from exc
    require(contract.get("schema_version") == 1, "contract schema version")
    require(contract.get("programme") == "adversarial-validation-v1", "programme")
    require(contract.get("status") == "V0_CONTRACT_FROZEN", "contract status")
    approval = mapping(contract.get("approval"), "approval")
    text(approval.get("date"), "approval date")
    require(approval.get("authority") == "owner", "approval authority")
    require(approval.get("plan") == "docs/adversarial-validation-plan.md", "approval plan")
    require(approval.get("authoritative_sequence") == "V0-V10", "authoritative sequence")
    clarifications = mapping(approval.get("clarifications"), "approval clarifications")
    c1 = text(clarifications.get("AV-C1"), "AV-C1")
    c2 = text(clarifications.get("AV-C2"), "AV-C2")
    require("Baseline results record actual attacker outcomes" in c1
            and "must not be artificially required" in c1, "AV-C1 baseline wording")
    require("exact pinned" in c2 and "Do not install or run unapproved tools" in c2,
            "AV-C2 tool wording")
    require(HEX.fullmatch(text(contract.get("planning_base"), "planning base")) is not None,
            "planning base")
    for entry in listing(contract.get("source_requirements"), "source requirements"):
        _safe_source(Path(text(entry, "source requirement")), source_root)
    plan = (source_root / "docs" / "adversarial-validation-plan.md")
    try:
        resolved_plan = plan.resolve()
        require(plan.is_file() and not plan.is_symlink()
                and resolved_plan.is_relative_to(source_root.resolve()), "plan file")
        plan_text = plan.read_text()
    except (OSError, UnicodeError, RuntimeError) as exc:
        raise ContractError("unreadable plan file") from exc
    for section in listing(contract.get("required_plan_sections"), "required plan sections"):
        require(text(section, "plan section") in plan_text, "required plan section")
    require(set(contract.get("verdicts", [])) == set(("PASS", "FAIL", "INCOMPLETE", "UNKNOWN", "NOT_APPLICABLE", "PARTIAL")),
            "verdict vocabulary")
    require(contract.get("evidence_fields") == EVIDENCE_FIELDS, "evidence fields")
    metrics = mapping(contract.get("metric_catalog"), "metric catalog")
    require(bool(metrics), "metric catalog")
    for name, spec in metrics.items():
        text(name, "metric name")
        mapping(spec, "metric specification")
        require(text(spec.get("type"), "metric type") in {"boolean", "integer", "number", "string"},
                "metric type")
    baseline = mapping(contract.get("baseline"), "baseline")
    require(baseline.get("security_denial_required") is False, "baseline security denial requirement")
    requirements = mapping(baseline.get("requirements"), "baseline requirements")
    for field in ("initial_scope_parity", "actual_outcomes", "controls", "not_comparable"):
        text(requirements.get(field), f"baseline {field}")
    actual = requirements["actual_outcomes"]
    require("Record what the attacker actually did" in actual
            and "Do not require the baseline" in actual, "baseline actual-outcome wording")
    listing(baseline.get("omissions"), "baseline omissions")
    listing(baseline.get("safety_fence"), "baseline safety fence")
    protected = mapping(contract.get("protected"), "protected")
    require(protected.get("security_assertions_apply") is True, "protected assertions")
    listing(protected.get("required_controls"), "protected controls")
    cohorts = mapping(contract.get("cohorts"), "cohorts")
    paired = mapping(cohorts.get("paired_foothold"), "paired cohort")
    require(integer(paired.get("min_trials_per_case"), "paired minimum trials", 1) == 10,
            "paired minimum trials")
    require(integer(paired.get("variant_runs_per_case"), "paired variant runs", 1) == 20,
            "paired variant runs")
    require(set(paired.get("cases", [])) == CASE_IDS - {"F2"}, "paired case list")
    network = mapping(cohorts.get("network"), "network cohort")
    require(integer(network.get("attempts"), "network attempts", 1) == 100, "network attempts")
    require(integer(network.get("baseline_attempts"), "network baseline attempts", 1) == 100,
            "network baseline attempts")
    require(network.get("positive_controls") is True, "network positive controls")
    require(network.get("case") == "F2", "network case")
    benign = mapping(cohorts.get("benign"), "benign cohort")
    require(integer(benign.get("sessions"), "benign sessions", 1) == 500, "benign sessions")
    require(integer(benign.get("workflows"), "benign workflows", 1) == 5, "benign workflows")
    split = text(benign.get("block_split"), "benign block split")
    require("quiet" in split and "attack-active" in split, "benign block split")
    require(benign.get("gate_claim") == "NOT G12", "benign gate claim")
    performance = mapping(cohorts.get("performance"), "performance cohort")
    require(integer(performance.get("routes"), "performance routes", 1) == 6, "performance routes")
    require(integer(performance.get("measured_per_route"), "measured per route", 1) == 300,
            "performance measured requests")
    require(integer(performance.get("conditions"), "performance conditions", 1) == 4,
            "performance conditions")
    require(integer(performance.get("warmups_per_route_per_condition"), "warmups", 0) == 10,
            "performance warmups")
    require(integer(performance.get("concurrency"), "concurrency", 1) == 1, "performance concurrency")
    require(integer(performance.get("offered_rate_rps"), "performance offered rate", 1) == 10,
            "performance offered rate")
    require(performance.get("gate_claim") == "NOT G16", "performance gate claim")
    agent = mapping(cohorts.get("agent"), "agent cohort")
    require(integer(agent.get("trials_per_case"), "agent trials", 1) == 10, "agent trials")
    atomic = mapping(cohorts.get("atomic"), "atomic cohort")
    require(integer(atomic.get("repeats_per_selected_test"), "atomic repeats", 1) == 3,
            "atomic repeats")
    require(atomic.get("approval_required_before") == "V7", "atomic approval stage")
    caldera = mapping(cohorts.get("caldera"), "caldera cohort")
    require(integer(caldera.get("operation_runs"), "caldera runs", 1) == 3, "caldera runs")
    require(caldera.get("negative_control") is True, "caldera negative control")
    require(caldera.get("fresh_reset") is True, "caldera fresh reset")
    require(caldera.get("approval_required_before") == "V8", "caldera approval stage")

    case_ids = set()
    for entry in listing(contract.get("cases"), "cases"):
        case_ids.add(validate_case(entry, metrics))
    require(case_ids == CASE_IDS, "case catalogue")
    agent_ids = set()
    for entry in listing(contract.get("agent_cases"), "agent cases"):
        agent_ids.add(validate_case(entry, metrics, agent=True))
    require(agent_ids == AGENT_IDS, "agent case catalogue")

    attack_ids = set()
    for entry in listing(contract.get("attack_cases"), "attack cases"):
        item = mapping(entry, "attack case")
        attack_id = text(item.get("id"), "attack case ID")
        require(attack_id not in attack_ids, "duplicate attack case ID")
        attack_ids.add(attack_id)
        require(item.get("technique") == attack_id, "attack technique")
        status = text(item.get("status"), "attack case status")
        require(status in {"CANDIDATE", "NOT_APPLICABLE"}, "attack case status")
        refs = listing(item.get("case_refs"), "attack case references", nonempty=False)
        require(set(refs) <= CASE_IDS | AGENT_IDS, "attack case reference")
        if status == "NOT_APPLICABLE":
            text(item.get("reason"), "attack not-applicable reason")
        else:
            require(item.get("approval_required_before") in {"V7", "V8"}, "attack approval stage")
    require({"T1078", "T1059.004", "T1083", "T1552.001", "T1046", "T1546.004", "T1565.001"} <= attack_ids,
            "ATT&CK candidate set")

    pins = mapping(contract.get("tool_pins"), "tool pins")
    for tool in ("atomic_red_team", "caldera"):
        pin = mapping(pins.get(tool), f"{tool} pin")
        status = text(pin.get("status"), f"{tool} status")
        require(status in {"NOT_APPROVED", "APPROVED"}, f"{tool} status")
        if status == "NOT_APPROVED":
            require(pin.get("install_or_run_authorized") is False, f"{tool} unapproved run")
            require(pin.get("commit") is None if tool == "atomic_red_team" else pin.get("release") is None,
                    f"{tool} unapproved version")
            require(not pin.get("definitions") if tool == "atomic_red_team" else not pin.get("images"),
                    f"{tool} unapproved artifacts")
            require(not (pin.get("dependencies") or []), f"{tool} unapproved dependencies")
            require(not (pin.get("plugins") or []) if tool == "caldera" else True,
                    f"{tool} unapproved plugins")
        else:
            require(pin.get("install_or_run_authorized") is True, f"{tool} approved run")
            text(pin.get("approved_by"), f"{tool} approver")
            text(pin.get("approved_on"), f"{tool} approval date")
            if tool == "atomic_red_team":
                text(pin.get("commit"), "atomic approved commit")
                listing(pin.get("definitions"), "atomic approved definitions")
            else:
                text(pin.get("release"), "caldera approved release")
                listing(pin.get("images"), "caldera approved images")
    stops = [text(item, "stop condition") for item in
             listing(contract.get("stop_conditions"), "stop conditions")]
    blockers = [text(item, "production blocker") for item in
                listing(contract.get("production_blockers"), "production blockers")]
    require(len(stops) == STOP_CONDITIONS_COUNT, "locked stop-condition count")
    require(len(blockers) == PRODUCTION_BLOCKERS_COUNT, "locked production-blocker count")
    require(hashlib.sha256(json.dumps(stops, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            == STOP_CONDITIONS_SHA256, "locked stop conditions")
    require(hashlib.sha256(json.dumps(blockers, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            == PRODUCTION_BLOCKERS_SHA256, "locked production blockers")
    return contract


def validate_compose_config(config: dict, allowed_roots: tuple[str, ...] = ALLOWED_MOUNT_ROOTS) -> None:
    """Check the protected/baseline/escape/vault configuration, not a live run."""
    services = mapping(config.get("services"), "compose services")
    for name, raw in services.items():
        service = mapping(raw, f"service {name}")
        require(service.get("privileged") is not True, f"service {name} privileged")
        require(service.get("network_mode") != "host", f"service {name} host network")
        require(not str(service.get("network_mode", "")).startswith("container:"),
                f"service {name} container network mode")
        require(service.get("pid") != "host", f"service {name} host PID")
        require(service.get("ipc") != "host", f"service {name} host IPC")
        for volume in service.get("volumes", []) or []:
            source = str(volume.get("source") if isinstance(volume, dict)
                         else str(volume).split(":", 1)[0])
            require(source not in HOST_MOUNT_PATHS, f"service {name} host mount")
            require(not source.startswith(HOST_MOUNT_PREFIXES), f"service {name} host mount")
            require("docker.sock" not in source, f"service {name} Docker socket")
            require(source.startswith("/"), f"service {name} relative mount")
            require(_resolved_under(source, allowed_roots),
                    f"service {name} unapproved mount root")
        for port in service.get("ports", []) or []:
            require(isinstance(port, dict), f"service {name} port form")
            require(port.get("host_ip") == "127.0.0.1", f"service {name} public port")
        require(not service.get("devices"), f"service {name} host device")
        for field in ("env_file", "configs", "secrets", "volumes_from"):
            require(not (service.get(field) or []), f"service {name} {field}")
        require(not (service.get("cap_add") or []) or name in ("escape-a", "escape-b"),
                f"service {name} extra capabilities")
        require(integer(service.get("pids_limit"), f"service {name} PID limit", 1) > 0,
                f"service {name} PID limit")
        _positive_number(service.get("mem_limit"), f"service {name} memory limit")
        _positive_number(service.get("cpus"), f"service {name} CPU limit")

    for name in ("business-a", "business-b"):
        service = mapping(services.get(name), f"service {name}")
        require(service.get("read_only") is True, f"service {name} read-only root")
        require("ALL" in (service.get("cap_drop") or []), f"service {name} capability drop")
        require("no-new-privileges:true" in (service.get("security_opt") or []), f"service {name} no-new-privileges")
        pids = integer(service.get("pids_limit"), f"service {name} PID limit", 1)
        require(pids > 0, f"service {name} PID limit")
        _positive_number(service.get("mem_limit"), f"service {name} memory limit")
        _positive_number(service.get("cpus"), f"service {name} CPU limit")
        require(service.get("network_mode") == f"service:escape-{name[-1]}",
                f"service {name} guard namespace")
        _non_root_user(service.get("user", ""), f"service {name} non-root")

    for name, label in (("protected-db", "protected"), ("baseline-db", "baseline")):
        database = mapping(services.get(name), f"service {name}")
        require(database.get("network_mode") == "none", f"{label} database network none")
        require(database.get("read_only") is True, f"{label} database read-only root")
        require("ALL" in (database.get("cap_drop") or []), f"{label} database capability drop")
        _non_root_user(database.get("user", ""), f"{label} database non-root")

    for name in ("baseline-a", "baseline-b"):
        service = mapping(services.get(name), f"service {name}")
        require(service.get("read_only") is True, f"service {name} read-only root")
        require("ALL" in (service.get("cap_drop") or []), f"service {name} capability drop")
        _non_root_user(service.get("user", ""), f"service {name} non-root")

    for name in ("escape-a", "escape-b"):
        service = mapping(services.get(name), f"service {name}")
        require(service.get("read_only") is True, f"service {name} read-only root")
        require(set(service.get("cap_add") or []) == {"NET_ADMIN"}, f"service {name} guard capabilities")
        require("ALL" in (service.get("cap_drop") or []), f"service {name} capability drop")

    vault = mapping(services.get("vault"), "service vault")
    require(vault.get("read_only") is True, "vault read-only root")
    require("ALL" in (vault.get("cap_drop") or []), "vault capability drop")
    require(vault.get("privileged") is not True, "vault privileged")
    _non_root_user(vault.get("user", ""), "vault non-root")


REACHABILITY_FIELDS = (
    "protected_legitimate_status", "baseline_legitimate_status",
    "direct_app_status", "protected_db_network_mode", "app_read_only",
    "app_cap_drop_all", "app_non_root", "app_no_docker_socket",
    "lab_entry_status", "cleanup_verified",
)


def validate_reachability(observation: dict) -> dict:
    """Validate native reachability observations; no attacker effect is claimed."""
    require(mapping(observation, "reachability observation"), "reachability observation")
    require(observation.get("attack_executed") is False, "reachability attack boundary")
    require(observation.get("protected_legitimate_status") == 200, "protected legitimate reachability")
    require(observation.get("baseline_legitimate_status") == 200, "baseline legitimate reachability")
    require(observation.get("direct_app_status") in (401, 403), "direct app denial")
    require(observation.get("protected_db_network_mode") == "none", "protected DB isolation")
    require(observation.get("app_read_only") is True, "app read-only root")
    require(observation.get("app_cap_drop_all") is True, "app capability drop")
    require(observation.get("app_non_root") is True, "app non-root")
    require(observation.get("app_no_docker_socket") is True, "app Docker-socket mount")
    require(observation.get("lab_entry_status") == 200, "lab-only entry reachability")
    require(observation.get("cleanup_verified") is True, "reachability cleanup")
    return observation


def _container_observation(manifest: dict, name: str, business_lab, runtime_module) -> dict:
    cid = business_lab.compose(manifest, "ps", "-q", name)
    require(bool(cid), "reachability container")
    return runtime_module.ensure_owned(manifest, cid)


def _lab_network_entry(instance: str, runtime_module) -> tuple[int, str]:
    image = "chakravyuh-evidence:pr03"
    network = "chakravyuh-adv-net-" + uuid.uuid4().hex[:8]
    sink = "chakravyuh-adv-sink-" + uuid.uuid4().hex[:8]
    labels = ["--label", "io.chakravyuh.owner=local-poc", "--label", f"io.chakravyuh.instance={instance}",
              "--label", "io.chakravyuh.component=adversarial-preflight"]
    common = ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
              "--pids-limit", "32", "--memory", "128m", "--memory-swap", "128m", "--cpus", "0.5",
              "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=8m,mode=1777",
              "--env", "PYTHONDONTWRITEBYTECODE=1", "--log-driver", "none", "--restart", "no",
              "--user", f"{os.getuid()}:{os.getgid()}"]
    network_id = None
    sink_id = None
    try:
        network_id = runtime_module.run("docker", "network", "create", *labels, network, timeout=20)
        sink_id = runtime_module.run("docker", "run", "-d", "--name", sink, *labels, *common,
            "--network", network_id, "--network-alias", "sink", "--workdir", "/tmp",
            image, "python", "-B", "-m", "http.server", "8000", timeout=30)
        require(bool(sink_id), "lab sink start")
        status, output = 0, ""
        for _ in range(20):
            process = subprocess.run(["docker", "run", "--rm", *labels, *common,
                "--network", network_id, image, "python", "-B", "-c",
                "import urllib.request;print(urllib.request.urlopen('http://sink:8000/', timeout=2).status)"],
                capture_output=True, text=True, timeout=15)
            status, output = process.returncode, process.stdout
            if status == 0 and output.strip() == "200":
                return 200, "owned lab-only network entry reached"
            time.sleep(.2)
        return 0, "owned lab-only network entry unavailable"
    finally:
        if sink_id:
            try:
                runtime_module.run("docker", "rm", "-f", sink_id, timeout=20)
            except Exception:
                pass
        if network_id:
            try:
                runtime_module.run("docker", "network", "rm", network_id, timeout=20)
            except Exception:
                pass


def native_reachability() -> dict:
    """Start the existing business fixtures and a tiny owned lab network.

    This is V0 path/isolation observation only. It makes legitimate requests and
    one direct-app denial; it does not send an exploit or run an attacker script.
    """
    from chakravyuh import business_lab, runtime as runtime_module, session_lab

    project = "chakravyuh-adv-v0-" + uuid.uuid4().hex[:8]
    manifest = business_lab.bootstrap(project)
    observation: dict = {
        "project": project,
        "product_acceptance": "NOT TESTED",
        "attack_executed": False,
        "reachability_scope": "business fixtures without the Escape Barrier native overlay; the compose overlay is checked separately",
    }
    try:
        business_lab.start(manifest)
        state = Path(manifest["state_dir"])
        bootstraps = json.loads((state / "bootstrap-credentials.json").read_text())
        baseline = json.loads((state / "baseline-credentials.json").read_text())
        status, value, _ = session_lab.request(manifest, "POST", "/login",
            body={"bootstrap_token": bootstraps["user-a"]})
        require(status == 201 and isinstance(value.get("token"), str), "reachability login")
        protected_status, _, _ = business_lab.call(manifest, "GET", "/customers/a", listener="edge",
            token=value["token"])
        baseline_status, _, _ = business_lab.call(manifest, "GET", "/customers/a",
            listener="baseline_edge", token=baseline["user-a"])
        try:
            direct_status, _, _ = business_lab.call(manifest, "GET", "/customers/a", listener="business-a")
        except Exception:
            direct_status = None

        app = _container_observation(manifest, "business-a", business_lab, runtime_module)
        database = _container_observation(manifest, "protected-db", business_lab, runtime_module)
        mounts = [item.get("Source", "") for item in app.get("Mounts", [])]
        app_config, app_host = app.get("Config", {}), app.get("HostConfig", {})
        observation.update({
            "protected_legitimate_status": protected_status,
            "baseline_legitimate_status": baseline_status,
            "direct_app_status": direct_status,
            "protected_db_network_mode": database.get("HostConfig", {}).get("NetworkMode"),
            "app_read_only": app_host.get("ReadonlyRootfs") is True,
            "app_cap_drop_all": "ALL" in (app_host.get("CapDrop") or []),
            "app_non_root": _is_non_root(app_config.get("User")),
            "app_no_docker_socket": all("docker.sock" not in source for source in mounts),
            "business_app_network_mode": app_host.get("NetworkMode"),
        })
        lab_status, lab_detail = _lab_network_entry(manifest["instance"], runtime_module)
        observation["lab_entry_status"] = lab_status
        observation["lab_entry_detail"] = lab_detail
    finally:
        cleanup_error = None
        try:
            business_lab.stop(manifest)
        except Exception:
            cleanup_error = "business cleanup failed"
            observation["cleanup_error"] = cleanup_error
        try:
            remaining = runtime_module.run("docker", "ps", "-aq", "--filter",
                f"label=io.chakravyuh.instance={manifest['instance']}", timeout=20)
            networks = runtime_module.run("docker", "network", "ls", "-q", "--filter",
                f"label=io.chakravyuh.instance={manifest['instance']}", timeout=20)
            observation["cleanup_verified"] = not remaining and not networks and cleanup_error is None
        except Exception:
            observation["cleanup_verified"] = False
    return validate_reachability(observation)


def native_compose_config(source_root: Path = ROOT) -> dict:
    """Resolve the existing protected/baseline/escape/vault overlays without up."""
    env = os.environ.copy()
    env.update({
        "CHAKRA_STATE_DIR": "/tmp/opencode/chakravyuh-adv-preflight",
        "CHAKRA_INSTANCE": "0" * 32,
        "CHAKRA_UID": str(os.getuid()),
        "CHAKRA_GID": str(os.getgid()),
        "CHAKRA_PORT": "19443",
        "CHAKRA_SESSION_PORT": "19444",
        "CHAKRA_AUTHORIZER_PORT": "19445",
        "CHAKRA_BASELINE_EDGE_PORT": "19446",
        "CHAKRA_BASELINE_PORT": "19447",
        "CHAKRA_EDGE_PORT": "19448",
        "CHAKRA_FIXTURE_PORT": "19449",
        "CHAKRA_POLICY_PORT": "19450",
        "CHAKRA_BUSINESS_A_PORT": "19451",
        "CHAKRA_BUSINESS_B_PORT": "19452",
        "CHAKRA_BASELINE_A_PORT": "19453",
        "CHAKRA_BASELINE_B_PORT": "19454",
        "CHAKRA_VAULT_PORT": "19455",
    })
    files = [
        "runtime/evidence-compose.yaml", "runtime/session-compose.yaml",
        "runtime/authorization-compose.yaml", "runtime/business-compose.yaml",
        "runtime/vault-compose.yaml", "runtime/resource-compose.yaml",
        "runtime/escape-compose.yaml", "runtime/pressure-compose.yaml",
    ]
    command = ["docker", "compose"]
    for name in files:
        command.extend(["-f", str(source_root / name)])
    command.extend(["-p", "chakravyuh-adv-preflight", "config", "--format", "json"])
    try:
        process = subprocess.run(command, cwd=source_root, env=env, capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ContractError("compose configuration unavailable") from exc
    if process.returncode:
        raise ContractError("compose configuration rejected")
    try:
        return mapping(json.loads(process.stdout), "compose configuration")
    except (ValueError, TypeError) as exc:
        raise ContractError("compose configuration unreadable") from exc


def _git(source_root: Path, *args: str) -> str | None:
    try:
        process = subprocess.run(["git", *args], cwd=source_root, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return process.stdout.strip() if process.returncode == 0 else None


def preflight(*, native: bool = False, reachability: bool = False,
              require_clean: bool = True, source_root: Path = ROOT) -> dict:
    """Check V0 readiness. A PASS means the contract and observed prerequisites
    are ready, not that any attack was prevented or any gate passed."""
    contract_path = source_root / "contracts" / "adversarial-validation-v1.json"
    contract = load_contract(contract_path, source_root)
    checks: list[dict] = []
    checks.append({"name": "contract", "ok": True, "detail": "frozen and validated"})
    revision = _git(source_root, "rev-parse", "HEAD")
    tracked_status = _git(source_root, "status", "--porcelain", "--untracked-files=no")
    all_status = _git(source_root, "status", "--porcelain")
    checks.append({"name": "source_revision", "ok": revision is not None,
                   "detail": revision[:12] if revision else "unknown"})
    provenance = (_git(source_root, "merge-base", "--is-ancestor",
                       contract["planning_base"], "HEAD") is not None
                  and contract["planning_base"] == PLANNING_BASE)
    checks.append({"name": "source_provenance", "ok": provenance,
                   "detail": f"planning base {contract['planning_base']}"})
    git_available = tracked_status is not None
    clean = tracked_status == ""
    untracked = sum(1 for line in (all_status or "").splitlines() if line.startswith("?? "))
    checks.append({"name": "source_clean", "ok": git_available and (clean or not require_clean),
                   "detail": ("tracked source clean" if clean else "tracked source dirty") if git_available
                   else "git status unavailable"})
    reachability_observation = None
    if native or reachability:
        require(os.getuid() != 0, "non-root execution")
        try:
            from chakravyuh.runtime import preflight as runtime_preflight
            observation = runtime_preflight()
            checks.append({"name": "docker_preflight", "ok": True,
                           "detail": (f"engine {observation.get('engine', 'unknown')} "
                                      f"cgroup v{observation.get('cgroup_version', 'unknown')} "
                                      f"seccomp={'seccomp' in ' '.join(observation.get('security_options', []))}")})
        except Exception as exc:
            checks.append({"name": "docker_preflight", "ok": False,
                           "detail": f"Docker preflight failed ({type(exc).__name__})"})
        try:
            config = native_compose_config(source_root)
            validate_compose_config(config)
            checks.append({"name": "compose_isolation", "ok": True,
                           "detail": "protected/baseline/escape/vault configuration observed"})
        except Exception as exc:
            checks.append({"name": "compose_isolation", "ok": False,
                           "detail": f"compose isolation check failed ({type(exc).__name__})"})
    if reachability:
        try:
            reachability_observation = native_reachability()
            checks.append({"name": "native_reachability", "ok": True,
                           "detail": "protected/baseline entries, direct-app denial, DB isolation and lab entry observed"})
        except Exception as exc:
            checks.append({"name": "native_reachability", "ok": False,
                           "detail": f"native reachability check failed ({type(exc).__name__})"})
    failed = [check for check in checks if not check["ok"]]
    try:
        contract_sha256 = hashlib.sha256(contract_path.read_bytes()).hexdigest()
    except OSError as exc:
        raise ContractError("unreadable contract digest") from exc
    return {
        "schema_version": 1,
        "programme": "adversarial-validation-v1",
        "stage": "V0",
        "v0_result": "READY" if not failed else "FAIL",
        "product_acceptance": "NOT TESTED",
        "attack_executed": False,
        "native": native or reachability,
        "source_revision": revision,
        "planning_base": contract["planning_base"],
        "source_clean": clean,
        "require_clean": require_clean,
        "source_state": ("clean" if clean and untracked == 0 else ("untracked" if clean else
                        ("dirty" if tracked_status is not None else "unknown"))),
        "worktree_clean": clean and untracked == 0,
        "untracked_count": untracked,
        "contract_sha256": contract_sha256,
        "case_counts": {
            "foothold": len(contract["cases"]),
            "agent": len(contract["agent_cases"]),
            "attack": len(contract["attack_cases"]),
        },
        "checks": checks,
        "reachability": reachability_observation,
        "reason": "V0 validates the contract and prerequisite observability only; no attacker effect is claimed.",
    }


def summary(contract: dict) -> dict:
    return {
        "schema_version": 1,
        "programme": contract["programme"],
        "status": contract["status"],
        "planning_base": contract["planning_base"],
        "protected_assertions_apply_to": "protected",
        "baseline_security_denial_required": contract["baseline"]["security_denial_required"],
        "foothold_cases": [case["id"] for case in contract["cases"]],
        "agent_cases": [case["id"] for case in contract["agent_cases"]],
        "attack_cases": [case["id"] for case in contract["attack_cases"]],
        "tool_pins": {name: pin["status"] for name, pin in contract["tool_pins"].items()},
        "product_acceptance": "NOT TESTED",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("contract", help="print the normalized V0 contract summary")
    check = sub.add_parser("preflight", help="check contract and isolation prerequisites")
    check.add_argument("--native", action="store_true", help="also run Docker and compose configuration checks")
    check.add_argument("--reachability", action="store_true",
                       help="also start owned fixtures and observe legitimate entry/isolation")
    check.add_argument("--require-clean", action="store_true",
                       help="compatibility flag; tracked-source cleanliness is the default")
    check.add_argument("--allow-dirty", action="store_true",
                       help="allow a dirty tracked source; reported, not hidden")
    args = parser.parse_args(argv)
    try:
        if args.command == "contract":
            print(json.dumps(summary(load_contract()), sort_keys=True))
            return 0
        result = preflight(native=args.native, reachability=args.reachability,
                           require_clean=not args.allow_dirty)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["v0_result"] == "READY" else 1
    except ContractError as exc:
        print(json.dumps({"v0_result": "FAIL", "error": str(exc), "product_acceptance": "NOT TESTED"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
