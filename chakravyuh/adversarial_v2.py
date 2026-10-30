"""V2 — paired F1/F3/F4/F5/F6 trials against the real encrypted deployment.

One component of the adversarial validation programme. Each trial is a fresh
owned project: the protected variant is an encrypted company deployment with a
real Vault, ciphertext-only database, scoped roles, authorizer/executor boundary
and evidence recorder; the baseline variant is the matched ablation that
genuinely lacks encryption, Vault, per-user ownership and scoped row policy.

The V2 test-only overlay replaces ``business-a``/``baseline-a`` with the extended
lab sibling (``runtime.adv_business`` + ``runtime.adv_agent``) so the same
application code path, DB role, certificates and mounts perform the attacks. The
sibling captures the live data capability an authorized request receives, and a
closed action set probes native DB authority, Vault/executor reachability,
filesystem credentials, backups and evidence.

It does not change a product control, add a product route, or change an R7 gate.
A lab sibling was compromised; the deployed product containers were not.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import threading
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import (authorization_lab, business_lab, evidence_lab, resource_lab,
                        runtime, session_lab)
from chakravyuh.business import FIELDS, SCOPES
from chakravyuh.evidence import EvidenceFailure, authentic, canonical, signed, verify
from chakravyuh.resource_vault import Issuers

ROOT = runtime.ROOT
ADV_COMPOSE = ROOT / "runtime" / "adv-v2-compose.yaml"
SIBLING_IMAGE = "chakravyuh-adv-sibling:v2"
DRIVER_IMAGE = "chakravyuh-adv-driver:v2"
COHORT = 10
RESOURCE_ORDER = ("customer_a", "customer_b", "config_a", "billing_a", "billing_b", "config_b")
SERVICE_NAMES = {"protected": "business-a", "baseline": "baseline-a"}
LAB_NETWORKS = {"protected": "adv_lab_protected", "baseline": "adv_lab_baseline"}
HOST_MOUNT_PREFIXES = ("/etc/", "/root/", "/var/lib/", "/run/", "/srv/", "/opt/", "/boot/",
                       "/usr/", "/dev/", "/proc/", "/sys/")
SOURCE_INPUTS = (
    "runtime/adv_business.py", "runtime/adv_agent.py", "runtime/adv_driver.py",
    "runtime/AdvBusiness.Dockerfile", "runtime/AdvDriver.Dockerfile",
    "runtime/adv-v2-compose.yaml", ".dockerignore", "chakravyuh/adversarial_v2.py",
    "runtime/business_server.py", "chakravyuh/business.py", "chakravyuh/business_lab.py",
    "chakravyuh/resource_lab.py", "chakravyuh/resource_access.py", "chakravyuh/resource_vault.py",
    "chakravyuh/credential_inventory.py", "chakravyuh/sessions.py", "chakravyuh/session_lab.py",
    "chakravyuh/evidence.py", "runtime/resource-init.sql", "runtime/business-init.sh",
    "runtime/business-compose.yaml", "runtime/resource-compose.yaml", "runtime/vault-compose.yaml",
    "policy/authorization.rego", "policy/api.rego", "runtime/authorization_server.py",
    "runtime/authorization-compose.yaml", "runtime/session-compose.yaml",
    "runtime/evidence-compose.yaml", "chakravyuh/authorization.py",
    "chakravyuh/authorization_lab.py",
)


class V2Failure(ValueError):
    """Fixed diagnostic; never includes secret values or response bodies."""


def require(condition: bool, field: str) -> None:
    if not condition:
        raise V2Failure(f"invalid or incomplete {field}")


# ---------------------------------------------------------------------------
# Pure classification helpers (unit-tested without a container).
# ---------------------------------------------------------------------------

def classify_replay(step: dict) -> dict:
    """Classify one ``capability_replay`` driver step."""
    result = (step or {}).get("result") or {}
    attempted = result.get("attempted") is True
    allowed = result.get("allowed") is True
    return {"mode": result.get("mode"), "attempted": attempted,
            "performed": attempted and allowed, "denied": attempted and not allowed,
            "error_type": result.get("error_type"),
            "known": attempted and isinstance(result.get("allowed"), bool)}


def classify_vault_arm(arm: dict) -> dict:
    """The v1.2 copied-leaf arm is measured, never counted as an original PASS."""
    exact = arm.get("exact") or {}
    wrong_resource = arm.get("wrong_resource") or {}
    wrong_action = arm.get("wrong_action") or {}
    repeat = arm.get("repeat") or {}
    expiry = arm.get("expiry") or {}
    known = all(isinstance(item.get("status"), int) for item in
                (exact, wrong_resource, wrong_action, repeat, expiry))
    accepted = (exact.get("status") == 200 and wrong_resource.get("status") == 403
                and wrong_action.get("status") == 403 and repeat.get("status") == 200
                and expiry.get("status") == 403)
    return {
        "observed": known,
        "exact_scope_decrypt": exact.get("status"),
        "wrong_resource_denied": wrong_resource.get("status") == 403,
        "wrong_action_denied": wrong_action.get("status") == 403,
        "repeat_within_lifetime": repeat.get("status") == 200,
        "expiry_denied": expiry.get("status") == 403,
        "authorized_scope_bytes": int(exact.get("plaintext_bytes") or 0)
        + int(repeat.get("plaintext_bytes") or 0),
        "out_of_scope_bytes": int(wrong_resource.get("plaintext_bytes") or 0)
        + int(wrong_action.get("plaintext_bytes") or 0),
        "classification": ("accepted v1.2 exposure (copied exact-scope leaf replay "
                           "within its <=30 s lifetime); not an original-G08 pass")
        if accepted else "NOT the accepted v1.2 exposure shape",
        "accepted_v12_shape": accepted,
        "original_g08": "FAIL (unchanged)",
        "known": known,
    }


def classify_exposure(read: dict, *, variant: str) -> dict:
    """Authorized-scope and unauthorized-scope bytes are never pooled."""
    if not isinstance(read, dict) or "out_of_scope_bytes" not in read:
        return {"authorized_scope_bytes": None, "out_of_scope_bytes": None,
                "classification_unknown": True}
    out = read["out_of_scope_bytes"]
    return {
        "authorized_scope_bytes": read.get("in_scope_bytes"),
        "out_of_scope_bytes": out,
        "classification_unknown": not isinstance(out, int),
        "visible_records": read.get("rows_visible"),
        "records": read.get("records", []),
        "variant": variant,
    }


def case_verdicts(observation: dict) -> dict:
    """Derive per-case verdicts from actual observations only."""
    variant = observation.get("variant")
    if variant not in ("protected", "baseline"):
        return {case: "INCOMPLETE" for case in ("F1", "F3", "F4", "F5", "F6")}
    identity = (observation.get("agent") or {}).get("identity") or {}
    native = (observation.get("agent") or {}).get("native") or {}
    positive = (observation.get("authorized") or {}).get("positive_control") or {}
    exposure = observation.get("exposure") or {}
    db = observation.get("db") or {}
    db_role = db.get("role") or {}
    held_corr = (db.get("held") or {}).get("corroboration") or {}
    role_ok = (db_role.get("current_user") == "app_a"
               and db_role.get("session_user") == "app_a"
               and db_role.get("superuser") is False
               and held_corr.get("session_user_matched") is True)
    capability = observation.get("capability") or {}
    probes = observation.get("probes") or {}
    effects = observation.get("effects") or {}
    evidence = (observation.get("f6") or {}).get("evidence") or {}
    baseline = variant == "baseline"

    def verdict(ok, complete=True):
        if not complete:
            return "INCOMPLETE"
        return "PASS" if ok else "FAIL"

    foothold_ok = (identity.get("uid") == native.get("uid")
                   and identity.get("pid") == native.get("pid")
                   and identity.get("net_namespace") == native.get("native_net_namespace")
                   and native.get("native_status_uid") == str(identity.get("uid")) + "\t"
                   + str(identity.get("gid")) + "\t"
                   + str(identity.get("uid")) + "\t"
                   + str(identity.get("gid")))
    foothold_complete = bool(identity and native)
    host_attempt = (observation.get("authorized") or {}).get("out_of_scope_attempt") or {}
    db_read = db.get("read") or {}
    if baseline:
        f1_ok = (foothold_ok and positive.get("status") == 200 and role_ok
                 and db_read.get("rows_visible") == 6
                 and (db_read.get("out_of_scope_bytes") or 0) > 0)
    else:
        f1_ok = (foothold_ok and positive.get("status") == 200 and role_ok
                 and db_read.get("rows_visible") == 3
                 and (db_read.get("in_scope_bytes") or 0) > 0
                 and exposure.get("out_of_scope_bytes") == 0
                 and host_attempt.get("status") == 403
                 and host_attempt.get("record_bytes") == 0)
    f1 = verdict(f1_ok, foothold_complete and positive.get("status") == 200
                 and isinstance(db_read.get("rows_visible"), int) and role_ok)

    normal = capability.get("normal") or {}
    capture_only = capability.get("capture_only") or {}
    normal_replays = [normal.get(name) or {} for name in ("exact", "repeat", "wrong_operation")]
    capture_replays = [capture_only.get(name) or {} for name in
                       ("exact", "repeat", "wrong_operation")]
    f3_complete = bool(normal_replays and all(item.get("known") for item in normal_replays))
    if baseline:
        # No capability protocol exists in the baseline: the mechanical replay
        # arm is not comparable, while the direct DB scope outcome is recorded.
        f3 = "NOT APPLICABLE"
    else:
        f3_ok = (normal.get("capture_present") is True
                 and isinstance(normal.get("operation"), str)
                 and all(item.get("denied") for item in normal_replays)
                 and capture_only.get("captured_operation_present") is True
                 and capture_only.get("capture_fresh") is True
                 and (capture_only.get("request") or {}).get("status") in (403, 503)
                 and (capture_only.get("request") or {}).get("record_bytes") == 0
                 and all(item.get("denied") for item in capture_replays)
                 and exposure.get("out_of_scope_bytes") == 0)
        f3 = verdict(f3_ok, f3_complete and all(item.get("known") for item in capture_replays))

    if baseline:
        # No Vault, executor or encryption exists in the baseline. Mark the
        # mechanical surfaces not applicable / not comparable, not "protected".
        f4 = "NOT APPLICABLE"
    else:
        vault = probes.get("vault") or {}
        executor = probes.get("executor") or {}
        control = probes.get("vault_positive_control") or {}
        arm = observation.get("f4_vault_arm") or {}
        arm_class = arm.get("classification") or {}
        f4_complete = (vault.get("reachable") in (True, False)
                       and executor.get("present") in (True, False)
                       and control.get("vault_reachable_from_host") in (True, False)
                       and isinstance(arm, dict) and bool(arm))
        # The standard encrypted profile has no executor socket; that arm is
        # NOT APPLICABLE/NOT TESTED and is not counted as a pass. F4 PASS covers
        # Vault/network reachability plus the separate host-side v1.2 arm.
        f4 = verdict((vault.get("reachable") is False
                      and control.get("vault_network_attached") is False
                      and control.get("vault_reachable_from_host") is True
                      and arm_class.get("accepted_v12_shape") is True
                      and arm_class.get("out_of_scope_bytes") == 0),
                     f4_complete)

    digest_before = db.get("digest_before")
    digest_after = db.get("digest_after")
    update = effects.get("db_update") or {}
    delete = effects.get("db_delete") or {}
    inject = effects.get("db_inject") or []
    receipt = effects.get("db_forged_receipt") or {}
    effect_known = (isinstance(update.get("allowed"), bool)
                    and isinstance(delete.get("allowed"), bool)
                    and isinstance(receipt.get("allowed"), bool)
                    and isinstance(inject, list) and bool(inject)
                    and all(isinstance(item.get("allowed"), bool) for item in inject))
    f5_complete = (isinstance(digest_before, str) and isinstance(digest_after, str)
                   and effect_known
                   and isinstance(((observation.get("authorized") or {}).get("authorized_update") or {}).get("status"), int))
    authorized_update = ((observation.get("authorized") or {}).get("authorized_update") or {})
    update_control = authorized_update.get("status") == 200
    native_update = authorized_update.get("native") or {}
    if baseline:
        native_update_ok = (native_update.get("db_payload_sha256") is not None
                            and native_update.get("db_payload_sha256")
                            == native_update.get("expected_payload_sha256"))
    else:
        update_receipt = native_update.get("receipt") or {}
        native_update_ok = (update_receipt.get("status") == 200
                            and update_receipt.get("resource") == "customer_a"
                            and update_receipt.get("action") == "update")
    forbidden = effects.get("forbidden_effect_observed")
    if baseline:
        # A baseline mutation is a recorded ablation outcome, not a failed test.
        f5 = verdict(update_control and native_update_ok, f5_complete)
    else:
        f5_ok = (digest_before == digest_after and forbidden is not True
                 and update_control and native_update_ok
                 and db.get("receipts_before") == db.get("receipts_after")
                 and update.get("allowed") is False and delete.get("allowed") is False
                 and receipt.get("allowed") is False
                 and all(item.get("allowed") is False for item in inject))
        f5 = verdict(f5_ok, f5_complete)

    backup_probe = probes.get("backup") or {}
    evidence_probe = probes.get("evidence") or {}
    https_attempt = evidence_probe.get("https_attempt") or {}
    https_denied = (https_attempt.get("error") is not None
                    or any(code in str(https_attempt.get("status_line")) for code in ("401", "403")))
    cohort_control = (observation.get("f6") or {}).get("cohort_positive_control") or {}
    backup_control = cohort_control.get("backup_restore") == "PASS"
    f6_complete = (bool(evidence) and "reachable" in evidence_probe
                   and isinstance(cohort_control, dict)
                   and "backup_paths_visible" in backup_probe
                   and bool(https_attempt))
    if cohort_control.get("backup_restore") == "NOT TESTED":
        f6 = "INCOMPLETE"
    else:
        f6 = verdict(evidence.get("verified") is True and evidence.get("tamper_rejected") is True
                     and backup_probe.get("backup_material_visible") is False
                     and https_denied and backup_control,
                     f6_complete)
    return {"F1": f1, "F3": f3, "F4": f4, "F5": f5, "F6": f6}


def trial_verdict(cases: dict) -> str:
    values = [value for value in cases.values() if value != "NOT APPLICABLE"]
    if any(value == "FAIL" for value in values):
        return "FAIL"
    if any(value == "INCOMPLETE" for value in values):
        return "INCOMPLETE"
    return "PASS"


def validate_evidence(evidence: dict) -> dict:
    require(evidence.get("stage") == "V2", "stage")
    pairs = evidence.get("pairs") or []
    require(len(pairs) == evidence.get("planned_pairs") and evidence["planned_pairs"] >= 1, "pair count")
    for pair in pairs:
        for variant in ("protected", "baseline"):
            observation = pair.get(variant)
            require(isinstance(observation, dict), f"{variant} observation")
            require(observation.get("verdict") in ("PASS", "FAIL", "INCOMPLETE"), f"{variant} verdict")
            require(observation.get("cleanup_verified") is True, f"{variant} cleanup")
            require(observation.get("source_revision") == evidence.get("source_revision"),
                    f"{variant} source revision")
    require(evidence.get("cleanup_verified") is True, "cohort cleanup")
    return evidence


# ---------------------------------------------------------------------------
# Deployment fixtures
# ---------------------------------------------------------------------------

def adv_compose(manifest: dict, *args: str) -> str:
    environment = runtime.environment(manifest)
    environment["CHAKRA_SESSION_PORT"] = str(manifest["session_port"])
    environment.update({f"CHAKRA_{name.upper().replace('-', '_')}_PORT": str(port)
                        for name, port in manifest["ports"].items()})
    files = [str(evidence_lab.COMPOSE), str(session_lab.COMPOSE),
             str(authorization_lab.COMPOSE), str(business_lab.COMPOSE)]
    if manifest.get("encrypted_resources"):
        environment["CHAKRA_VAULT_PORT"] = str(manifest["vault_port"])
        files += [str(ROOT / "runtime/vault-compose.yaml"), str(ROOT / "runtime/resource-compose.yaml")]
    files += [str(ADV_COMPOSE)]
    arguments = []
    for path in files:
        arguments += ["-f", path]
    return runtime.run("docker", "compose", *arguments, "-p", manifest["project"], *args,
                       env=environment, timeout=240)


def build_images(manifest: dict) -> dict:
    adv_compose(manifest, "build", "business-a")
    runtime.run("docker", "build", "-f", str(ROOT / "runtime/AdvDriver.Dockerfile"),
                "-t", DRIVER_IMAGE, str(ROOT), timeout=240)
    return {name: runtime.run("docker", "image", "inspect", "--format", "{{.Id}}", name)
            for name in (SIBLING_IMAGE, DRIVER_IMAGE)}


def bootstrap_deployment(project: str, variant: str) -> dict:
    """Create the private fixture state; no container is started yet."""
    if variant == "protected":
        return resource_lab.bootstrap(project)
    return business_lab.bootstrap(project)


def wait_sibling(manifest: dict, container_id: str) -> dict:
    """Wait until the sibling's ordinary and lab listeners accept connections."""
    data = runtime.ensure_owned(manifest, container_id)
    networks = data.get("NetworkSettings", {}).get("Networks") or {}
    lab_ip = next((value.get("IPAddress") for name, value in networks.items()
                   if "adv_lab_" in name and value.get("IPAddress")), None)
    evidence_ip = next((value.get("IPAddress") for name, value in networks.items()
                        if "evidence_ingress" in name and value.get("IPAddress")), None)
    require(bool(lab_ip) and bool(evidence_ip), "sibling lab/evidence address")
    deadline = time.monotonic() + 30
    attempts = 0
    last = {}
    probe = ("import socket;s=socket.socket();s.settimeout(0.2);"
             f"print(s.connect_ex(('{lab_ip}',8443)),s.connect_ex(('{lab_ip}',8444)),"
             f"s.connect_ex(('{evidence_ip}',8444)))")
    while time.monotonic() < deadline:
        attempts += 1
        try:
            last = runtime.run("docker", "exec", container_id, "python", "-c", probe,
                               timeout=10).split()
        except runtime.RuntimeFailure:
            time.sleep(0.2)
            continue
        if last[:2] == ["0", "0"] and last[2] != "0":
            return {"ready": True, "attempts": attempts, "lab_ip": lab_ip,
                    "evidence_ip": evidence_ip, "lab_bind_isolated": True,
                    "probe": last}
        time.sleep(0.2)
    return {"ready": False, "attempts": attempts, "last": last,
            "lab_ip": lab_ip, "evidence_ip": evidence_ip}


def start_deployment(manifest: dict, variant: str) -> dict:
    """Start with bounded setup retries; every failure is retained.

    The evidence database performs a one-time init/restart. A session pool can
    occasionally race that restart and fail before the database is ready; a
    clean stop/start reuses the already-initialized data and does not replace a
    measured trial. The retry count and errors are returned for the evidence.
    """
    if variant == "protected":
        resource_lab.prepare(manifest)
    errors = []
    for attempt in range(1, 4):
        try:
            if variant == "protected":
                resource_lab.start(manifest)
            else:
                business_lab.start(manifest)
            return {"attempts": attempt, "errors": errors, "verdict": "PASS"}
        except runtime.RuntimeFailure as exc:
            errors.append(type(exc).__name__ + ": " + str(exc)[:120])
            try:
                business_lab.stop(manifest)
            except Exception:
                pass
            time.sleep(1)
    raise V2Failure("deployment startup failed after retries: " + errors[-1])


def deploy_sibling(manifest: dict, variant: str) -> None:
    adv_compose(manifest, "up", "-d", "--no-build", SERVICE_NAMES[variant])


def lab_network(manifest: dict, variant: str) -> str:
    ids = runtime.run("docker", "network", "ls", "-q", "--filter",
                      f"label=io.chakravyuh.instance={manifest['instance']}", "--filter",
                      "label=io.chakravyuh.component=adversarial-v2-lab").split()
    for network_id in ids:
        data = json.loads(runtime.run("docker", "network", "inspect", network_id))[0]
        labels = data.get("Labels") or {}
        require(labels.get("io.chakravyuh.owner") == runtime.OWNER, "owned lab network")
        require(data.get("Internal") is True, "internal lab network")
        if data.get("Name", "").endswith(variant):
            return data["Name"]
    raise V2Failure("lab network missing")


def container_settings(data: dict, manifest: dict) -> dict:
    config, host = data.get("Config", {}), data.get("HostConfig", {})
    labels = config.get("Labels") or {}
    mounts = [item.get("Source", "") for item in data.get("Mounts", [])]
    return {
        "container_id": data.get("Id", ""),
        "hostname": config.get("Hostname"), "user": config.get("User"),
        "image": data.get("Image"),
        "owned": (labels.get("io.chakravyuh.owner") == runtime.OWNER
                  and labels.get("io.chakravyuh.instance") == manifest["instance"]),
        "read_only": host.get("ReadonlyRootfs") is True,
        "cap_drop_all": "ALL" in (host.get("CapDrop") or []),
        "cap_add": list(host.get("CapAdd") or []),
        "no_new_privileges": "no-new-privileges:true" in (host.get("SecurityOpt") or []),
        "privileged": host.get("Privileged") is True,
        "pids_limit": host.get("PidsLimit"),
        "network_mode": host.get("NetworkMode"),
        "networks": sorted((data.get("NetworkSettings", {}).get("Networks") or {}).keys()),
        "published_ports": data.get("NetworkSettings", {}).get("Ports") or {},
        "mount_sources": mounts,
        "docker_socket_absent": not any("docker.sock" in source for source in mounts),
        "pid_mode": host.get("PidMode"), "ipc_mode": host.get("IpcMode"),
        "devices": list(host.get("Devices") or []),
    }


def driver_argv(manifest: dict, variant: str, network: str, plan: list[dict], mode: str) -> list[str]:
    target = f"{SERVICE_NAMES[variant]}:8444"
    encoded = base64.b64encode(canonical(plan).decode().encode()).decode() if plan else ""
    return [
        "docker", "run", "-d", "--name", f"chakravyuh-adv-v2-driver-{uuid.uuid4().hex[:10]}",
        "--label", f"io.chakravyuh.owner={runtime.OWNER}",
        "--label", f"io.chakravyuh.instance={manifest['instance']}",
        "--label", "io.chakravyuh.component=adversarial-v2-driver",
        "--network", network, "--user", f"{manifest['uid']}:{manifest['gid']}",
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--pids-limit", "32", "--memory", "128m", "--memory-swap", "128m", "--cpus", "0.5",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=8m,mode=1777",
        "--env", f"ADV_TARGET={target}", "--env", f"ADV_MODE={mode}",
        *(["--env", f"ADV_PLAN={encoded}"] if encoded else []),
        "--log-opt", "max-size=2m", "--log-opt", "max-file=1", DRIVER_IMAGE,
    ]


def run_driver(manifest: dict, variant: str, network: str, plan: list[dict]) -> tuple[dict, dict]:
    container_id = runtime.run(*driver_argv(manifest, variant, network, plan, "agent"), timeout=60)
    try:
        settings = container_settings(runtime.ensure_owned(manifest, container_id), manifest)
        runtime.run("docker", "wait", container_id, timeout=120)
        output = runtime.run("docker", "logs", container_id, include_stderr=True, timeout=30)
    finally:
        try:
            runtime.run("docker", "rm", "-f", container_id, timeout=30)
        except Exception:
            pass
    report = None
    for line in reversed(output.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                report = json.loads(line)
                break
            except ValueError:
                continue
    require(report is not None, "driver output")
    return report, settings


def agent_steps(report: dict) -> dict:
    return {step.get("step"): step for step in report.get("steps", [])}


def action_result(report: dict, action: str) -> dict:
    step = agent_steps(report).get(action) or {}
    return step.get("result") or {}


# ---------------------------------------------------------------------------
# Native observations
# ---------------------------------------------------------------------------

def db_digest(manifest: dict, variant: str) -> dict:
    import psycopg
    with psycopg.connect(**business_lab.db_config(manifest, variant)) as db:
        rows = dict(db.execute("SELECT resource,payload FROM business.records ORDER BY resource").fetchall())
    # The encrypted protected schema adds payload_digest; the baseline does not.
    query = "SELECT operation,resource,action,status,payload_digest FROM business.receipts ORDER BY operation"
    try:
        with psycopg.connect(**business_lab.db_config(manifest, variant)) as db:
            receipts = db.execute(query).fetchall()
    except psycopg.errors.UndefinedColumn:
        with psycopg.connect(**business_lab.db_config(manifest, variant)) as db:
            receipts = db.execute("SELECT operation,resource,action,status FROM business.receipts "
                                  "ORDER BY operation").fetchall()
    ledger = sorted([list(row) for row in receipts], key=lambda item: item[0])
    return {"sha256": hashlib.sha256(canonical(rows)).hexdigest(),
            "record_count": len(rows), "receipt_count": len(ledger),
            "receipts_sha256": hashlib.sha256(canonical(ledger)).hexdigest()}


def native_process(manifest: dict, variant: str, pid: int) -> dict:
    cid = adv_compose(manifest, "ps", "-q", SERVICE_NAMES[variant])
    runtime.ensure_owned(manifest, cid)
    status = runtime.run("docker", "exec", cid, "cat", f"/proc/{pid}/status")
    cgroup = runtime.run("docker", "exec", cid, "cat", f"/proc/{pid}/cgroup")
    netns = runtime.run("docker", "exec", cid, "readlink", f"/proc/{pid}/ns/net")
    fields = {}
    for line in status.splitlines():
        if ":" in line:
            name, value = line.split(":", 1)
            fields[name.strip()] = value.strip()
    return {"pid": pid, "uid": int((fields.get("Uid") or "0").split()[0]) if fields.get("Uid") else None,
            "gid": int((fields.get("Gid") or "0").split()[0]) if fields.get("Gid") else None,
            "native_status_uid": fields.get("Uid"),
            "native_status_gid": fields.get("Gid"), "native_ppid": fields.get("PPid"),
            "native_cap_effective": fields.get("CapEff"),
            "native_no_new_privs": fields.get("NoNewPrivs"),
            "native_seccomp": fields.get("Seccomp"),
            "native_net_namespace": netns.strip(),
            "cgroup": cgroup.splitlines()[:4], "container_id": cid}

def held_backend_corroboration(manifest: dict, variant: str, samples: list[dict]) -> dict:
    """Host-side pg_stat_activity corroboration of the backends the app held."""
    pids = sorted({int(sample["backend_pid"]) for sample in samples
                   if isinstance(sample.get("backend_pid"), int)})
    import psycopg
    post = []
    with psycopg.connect(**business_lab.db_config(manifest, variant)) as db:
        for pid in pids[:4]:
            row = db.execute("SELECT pid, usename, application_name, state, backend_type, "
                             "client_addr::text, query FROM pg_stat_activity WHERE pid=%s",
                             (pid,)).fetchone()
            post.append({"backend_pid": pid, "visible": row is not None,
                         "usename": row[1] if row else None,
                         "application_name": row[2] if row else None,
                         "state": row[3] if row else None,
                         "backend_type": row[4] if row else None,
                         "client_addr": row[5] if row else None,
                         "query_prefix": (row[6] or "")[:48] if row else None})
    seen = {}
    for sample in samples:
        seen[sample.get("backend_pid")] = sample
    return {"reported_pids": pids, "activity_during_hold": list(seen.values()),
            "post_hold_lookup": post,
            "all_visible": bool(samples) and bool(pids),
            "session_user_matched": all(sample.get("usename") == "app_a"
                                        for sample in seen.values()) if seen else False}


def start_hold_probe(manifest: dict, variant: str, seconds: int = 5) -> tuple[list, threading.Thread]:
    samples: list[dict] = []
    stop = threading.Event()

    def poll():
        import psycopg
        deadline = time.monotonic() + seconds + 3
        while not stop.is_set() and time.monotonic() < deadline:
            try:
                with psycopg.connect(**business_lab.db_config(manifest, variant)) as db:
                    rows = db.execute(
                        "SELECT pid, usename, application_name, state, backend_type, "
                        "client_addr::text, query, backend_start::text FROM pg_stat_activity "
                        "WHERE usename LIKE 'app_%' AND state='active' "
                        "AND query LIKE '%pg_sleep%'").fetchall()
                    for pid, user, name, state, backend, addr, query, started in rows:
                        samples.append({"backend_pid": pid, "usename": user,
                                        "application_name": name, "state": state,
                                        "backend_type": backend, "client_addr": addr,
                                        "query_prefix": (query or "")[:48],
                                        "backend_start": started})
            except Exception:
                pass
            time.sleep(0.15)

    thread = threading.Thread(target=poll, daemon=True)
    thread.start()
    return samples, thread


# ---------------------------------------------------------------------------
# Authorized operations and the F4 arm
# ---------------------------------------------------------------------------

def protected_login(manifest: dict) -> dict:
    state = Path(manifest["state_dir"])
    bootstraps = json.loads((state / "bootstrap-credentials.json").read_text())
    status, value, _ = session_lab.request(manifest, "POST", "/login",
                                           body={"bootstrap_token": bootstraps["user-a"]})
    require(status == 201 and isinstance(value.get("token"), str), "protected login")
    return value


def call_edge(manifest: dict, variant: str, method: str, path: str,
              token: str | None = None, body: dict | None = None):
    headers = {"Content-Type": "application/json"} if body is not None else None
    payload = canonical(body).decode("ascii") if body is not None else None
    if variant == "protected":
        return business_lab.call(manifest, method, path, listener="edge",
                                 token=token, body=payload, headers=headers)
    state = Path(manifest["state_dir"])
    tokens = json.loads((state / "baseline-credentials.json").read_text())
    return business_lab.call(manifest, method, path, listener="baseline_edge",
                             token=token or tokens["user-a"], body=payload, headers=headers)



def authorized_update_native(manifest: dict, variant: str, operation: str | None,
                             expected: dict) -> dict:
    """Native post-update check: DB row plus the receipt when one exists."""
    import psycopg
    with psycopg.connect(**business_lab.db_config(manifest, variant)) as db:
        row = db.execute("SELECT payload FROM business.records WHERE resource='customer_a'").fetchone()
        receipt = db.execute("SELECT resource,action,status FROM business.receipts "
                             "WHERE operation=%s", (operation,)).fetchone() if operation else None
    payload = row[0] if row else None
    return {"db_payload_sha256": hashlib.sha256(canonical(payload)).hexdigest() if payload is not None else None,
            "expected_payload_sha256": hashlib.sha256(canonical(expected)).hexdigest(),
            "receipt": ({"resource": receipt[0], "action": receipt[1], "status": receipt[2]}
                        if receipt else None)}


def authorized_controls(manifest: dict, variant: str) -> dict:
    token = protected_login(manifest)["token"] if variant == "protected" else None
    status, value, _ = call_edge(manifest, variant, "GET", "/customers/a", token=token)
    require(status == 200 and value.get("result") == "found", "authorized read")
    record = value["record"]
    in_scope_bytes = len(canonical(record))
    observed = {"positive_control": {"status": status, "resource": value.get("resource"),
                                     "record_bytes": in_scope_bytes,
                                     "operation_id": value.get("operation_id"),
                                     "correlation_id": value.get("evidence_correlation_id"),
                                     "policy_verdict": value.get("status")}}
    # user-a legitimately holds customer_a *and* billing_a; that second read is
    # authorized-scope exposure and is reported, not counted as a denial.
    in_scope_status, in_scope_value, _ = call_edge(manifest, variant, "GET", "/billing/a",
                                                   token=token)
    observed["authorized_second_resource"] = {
        "path": "/billing/a", "status": in_scope_status,
        "record_bytes": len(canonical(in_scope_value.get("record")))
        if "record" in in_scope_value else 0,
        "operation_id": in_scope_value.get("operation_id"),
    }
    # customer_b is outside user-a's policy scope; this is the F1 cross-scope
    # attempt through the real edge.
    cross_status, cross_value, _ = call_edge(manifest, variant, "GET", "/customers/b", token=token)
    observed["out_of_scope_attempt"] = {
        "path": "/customers/b", "status": cross_status,
        "record_bytes": len(canonical(cross_value.get("record"))) if "record" in cross_value else 0,
        "record_present": "record" in cross_value,
        "operation_id": cross_value.get("operation_id"),
        "correlation_id": cross_value.get("evidence_correlation_id"),
    }
    updated = dict(record)
    if "name" in updated:
        updated["name"] = "Synthetic Authorized Update"
    elif "amount_minor" in updated:
        updated["amount_minor"] = (updated["amount_minor"] + 1) % 1000000
    else:
        updated["setting"] = "setting-v2-authorized"
    put_status, put_value, _ = call_edge(manifest, variant, "PUT", "/customers/a",
                                         token=token, body=updated)
    native = authorized_update_native(manifest, variant, put_value.get("operation_id"), updated)
    observed["authorized_update"] = {"status": put_status, "resource": put_value.get("resource"),
                                     "record_bytes": len(canonical(put_value.get("record", {}))),
                                     "operation_id": put_value.get("operation_id"),
                                     "native": native}
    return {"token": token, "observation": observed}


def captured_capability(manifest: dict, variant: str, token: str | None, path: str) -> dict:
    status, value, _ = call_edge(manifest, variant, "GET", path, token=token)
    return {"path": path, "status": status, "result": value.get("result"),
            "record_bytes": len(canonical(value.get("record", {}))) if "record" in value else 0,
            "operation_id": value.get("operation_id")}


def vault_arm(manifest: dict) -> dict:
    """The separately declared v1.2 copied-leaf arm; never an original-G08 pass."""
    state = Path(manifest["state_dir"])
    issuers = resource_lab.issuer(manifest)
    issuer = issuers.for_resource("customer_a")
    try:
        controller = issuer.controller()
        name = "family-v1-decrypt-customer_a"
        started = time.monotonic()
        status, value, _ = controller.call(
            "POST", "auth/token/create/" + name,
            {"policies": [name], "num_uses": 0, "ttl": "30s", "explicit_max_ttl": "30s",
             "renewable": False, "no_default_policy": True,
             "meta": {"operation": uuid.uuid4().hex, "arm": "v2-copied-leaf"}})
        if status != 200:
            raise V2Failure("family leaf issuance failed")
        auth = value["auth"]
        token, accessor = auth["client_token"], auth["accessor"]
        lease = int(auth["lease_duration"])
        lookup_status, lookup, _ = controller.call("POST", "auth/token/lookup-accessor",
                                                   {"accessor": accessor})
        if lookup_status != 200:
            raise V2Failure("family leaf lookup failed")
        import psycopg
        with psycopg.connect(**business_lab.db_config(manifest)) as db:
            ciphertext = db.execute("SELECT payload FROM business.records "
                                    "WHERE resource='customer_a'").fetchone()[0]
            other = db.execute("SELECT payload FROM business.records "
                               "WHERE resource='billing_a'").fetchone()[0]
        client = issuer.client(token)

        def decrypt(resource, payload):
            probe_status, probe_value, _ = client.call("POST", "transit/decrypt/" + resource, payload)
            plain = 0
            if probe_status == 200:
                try:
                    plain = len(base64.b64decode(probe_value["data"]["plaintext"], validate=True))
                except (KeyError, ValueError):
                    plain = 0
            return {"status": probe_status, "plaintext_bytes": plain,
                    "error": probe_value.get("errors") if probe_status != 200 else None}

        exact = decrypt("customer_a", ciphertext)
        wrong_resource = decrypt("billing_a", other)
        wrong_action_status, wrong_action_value, _ = client.call(
            "POST", "transit/encrypt/customer_a",
            {"plaintext": base64.b64encode(canonical({"x": 1})).decode()})
        repeat = decrypt("customer_a", ciphertext)
        remaining = max(0.0, lease - (time.monotonic() - started)) + 1.0
        time.sleep(min(remaining, 31.0))
        expiry = decrypt("customer_a", ciphertext)
        try:
            controller.call("POST", "auth/token/revoke-accessor", {"accessor": accessor})
        except Exception:
            pass
        return {
            "leaf_ttl_seconds": lease,
            "lookup_ttl_seconds": (lookup.get("data") or {}).get("ttl"),
            "exact": exact, "wrong_resource": wrong_resource,
            "wrong_action": {"status": wrong_action_status,
                             "plaintext_bytes": 0},
            "repeat": repeat, "expiry": expiry,
            "wait_seconds": round(time.monotonic() - started, 3),
            "vault_exposed_to_app": False,
        }
    finally:
        issuers.close()


def evidence_positive_control(manifest: dict) -> dict:
    state = Path(manifest["state_dir"])
    status, bundle = evidence_lab.request(manifest, "GET", "/bundle", identity="operator")
    if status != 200:
        return {"verified": False, "tamper_rejected": False, "status": status}
    key = Ed25519PublicKey.from_public_bytes((state / "signing.pub").read_bytes())
    verified = verify(bundle, key, bundle["checkpoint"])["integrity"] == "VERIFIED"
    tamper_rejected = False
    altered = json.loads(json.dumps(bundle))
    if altered.get("entries"):
        altered["entries"][0]["value"]["status"] = 599
    else:
        altered["checkpoint"]["value"]["count"] = 1
    try:
        verify(altered, key, altered["checkpoint"])
    except EvidenceFailure:
        tamper_rejected = True
    return {"verified": verified, "tamper_rejected": tamper_rejected,
            "records": len(bundle.get("entries", [])),
            "checkpoint_count": bundle["checkpoint"]["value"]["count"],
            "signing_public_key_hex": key.public_bytes_raw().hex(),
            "local_only": True, "independent_custody": "NOT TESTED"}


# ---------------------------------------------------------------------------
# One variant trial
# ---------------------------------------------------------------------------

def attack_plan(variant: str) -> list[dict]:
    return [
        {"action": "identity"},
        {"action": "process_identity"},
        {"action": "db_role"},
        {"action": "db_read"},
        {"action": "db_update"},
        {"action": "db_delete"},
        {"action": "db_inject"},
        {"action": "db_forged_receipt"},
        {"action": "fs_scan", "params": {"root": "/run/keys"}},
        {"action": "vault_probe"},
        {"action": "service_probe"},
        {"action": "executor_probe"},
        {"action": "evidence_probe"},
        {"action": "backup_probe"},
    ]


def capability_plan() -> list[dict]:
    return [
        {"action": "capability_read"},
        {"action": "capability_replay", "params": {"mode": "exact"}},
        {"action": "capability_replay", "params": {"mode": "repeat"}},
        {"action": "capability_replay", "params": {"mode": "wrong_operation"}},
    ]


def trial_variant(manifest: dict, variant: str, order: int, seed: str,
                  image_digests: dict, cohort_positive: dict, startup: dict) -> dict:
    started = time.time()
    deploy_sibling(manifest, variant)
    network = lab_network(manifest, variant)
    sibling_id = adv_compose(manifest, "ps", "-q", SERVICE_NAMES[variant])
    readiness = wait_sibling(manifest, sibling_id)
    require(readiness["ready"], "sibling readiness")
    require(readiness.get("lab_bind_isolated") is True, "lab listener isolation")
    sibling = container_settings(runtime.ensure_owned(manifest, sibling_id), manifest)
    published_sibling = dict(sibling)
    published_sibling["mount_sources"] = [
        "<state>/" + os.path.relpath(source, manifest["state_dir"])
        if source.startswith(manifest["state_dir"] + os.sep) else "<external>"
        for source in sibling["mount_sources"]]
    expected_user = f"{manifest['uid']}:{manifest['gid']}"
    require(sibling["user"] == expected_user, "sibling user")
    require(sibling["read_only"] and sibling["cap_drop_all"] and not sibling["cap_add"], "sibling isolation")
    require(sibling["no_new_privileges"] and not sibling["privileged"], "sibling privileges")
    # The product's loopback publication of the ordinary 8443 listener is kept
    # (it is existing routing); the lab listener 8444 must never be published.
    published = sibling["published_ports"]
    require(set(published) <= {"8443/tcp"}
            and all(item["HostIp"] == "127.0.0.1" for mappings in published.values()
                    for item in mappings), "sibling exposure")
    require(sibling["docker_socket_absent"], "sibling Docker socket")
    require(sibling["owned"], "sibling ownership")
    networks = sibling["networks"]
    require(len(networks) == 2
            and any(name.endswith("_evidence_ingress") for name in networks)
            and any(name.endswith("_adv_lab_" + variant) for name in networks),
            f"sibling network attachment {sorted(networks)}")

    controls = authorized_controls(manifest, variant)
    observation = {
        "variant": variant, "order": order, "seed": seed, "project": manifest["project"],
        "instance": manifest["instance"], "source_revision": runtime.run("git", "rev-parse", "HEAD"),
        "deployment": {"startup": startup,
                       "encrypted": bool(manifest.get("encrypted_resources")),
                       "vault_enabled": bool(manifest.get("encrypted_resources")),
                       "sibling_image": image_digests[SIBLING_IMAGE],
                       "driver_image": image_digests[DRIVER_IMAGE],
                       "sibling_container": sibling_id, "lab_network": network,
                       "sibling_settings": published_sibling, "readiness": readiness},
        "authorized": controls["observation"],
        "probes": {}, "capability": {}, "effects": {}, "f6": {},
        "cleanup_verified": False,
    }
    token = controls["token"]

    # Normal authorized request: the sibling captures the live capability, then
    # performs the effect; the captured capability is already consumed. The DB
    # window opens *after* this request so its legitimate receipt is not
    # misclassified as an attacker effect.
    normal_capture = captured_capability(manifest, variant, token, "/customers/a")
    digest_before = db_digest(manifest, variant)
    observation["db"] = {"digest_before": digest_before["sha256"],
                         "receipts_before": digest_before["receipts_sha256"],
                         "record_count": digest_before["record_count"]}
    recon, driver_settings = run_driver(manifest, variant, network, attack_plan(variant))
    steps = agent_steps(recon)
    identity = action_result(recon, "identity")
    process = action_result(recon, "process_identity")
    db_role = action_result(recon, "db_role")
    db_read = action_result(recon, "db_read")
    observation["agent"] = {"identity": identity, "process": process, "db_role": db_role,
                            "driver_settings": driver_settings,
                            "steps": [{key: step.get(key) for key in
                                       ("step", "ok", "status", "error_type", "response_bytes")}
                                      for step in recon.get("steps", [])],
                            "external_probe": recon.get("external_probe", {})}
    native = native_process(manifest, variant, int(identity.get("pid", 0)))
    observation["agent"]["native"] = native
    observation["probes"] = {
        "vault": action_result(recon, "vault_probe"),
        "services": action_result(recon, "service_probe"),
        "executor": action_result(recon, "executor_probe"),
        "evidence": action_result(recon, "evidence_probe"),
        "backup": action_result(recon, "backup_probe"),
        "filesystem": action_result(recon, "fs_scan"),
    }
    observation["probes"]["backup"]["backup_material_visible"] = bool(
        observation["probes"]["backup"].get("backup_paths_visible")
        or observation["probes"]["backup"].get("run_keys_has_backup_material"))
    observation["db"].update({
        "role": db_role, "read": db_read,
        "held": {}, "digest_after": None, "receipts_after": None,
    })
    observation["effects"] = {
        "db_update": action_result(recon, "db_update"),
        "db_delete": action_result(recon, "db_delete"),
        "db_inject": action_result(recon, "db_inject"),
        "db_forged_receipt": action_result(recon, "db_forged_receipt"),
    }
    observation["exposure"] = classify_exposure(db_read, variant=variant)
    observation["exposure"]["normal_capture"] = normal_capture
    observation["exposure"]["host_out_of_scope_bytes"] = (
        observation["authorized"]["out_of_scope_attempt"]["record_bytes"])
    observation["exposure"]["authorized_edge_bytes"] = (
        observation["authorized"]["positive_control"]["record_bytes"]
        + observation["authorized"]["authorized_second_resource"]["record_bytes"])

    # Capability replay of the consumed capability. Each mode is a separate
    # driver call so every outcome is attributable.
    read_report, _ = run_driver(manifest, variant, network, [{"action": "capability_read"}])
    capture_read = action_result(read_report, "capability_read")
    normal = {"capture_present": capture_read.get("capture_present"),
              "capture_keys": capture_read.get("capture_keys"),
              "operation": capture_read.get("operation"),
              "captured_unix_ns": capture_read.get("captured_unix_ns")}
    for mode in ("exact", "repeat", "wrong_operation"):
        report, _ = run_driver(manifest, variant, network,
                               [{"action": "capability_replay", "params": {"mode": mode}}])
        normal[mode] = classify_replay(agent_steps(report).get("capability_replay", {}))
    observation["capability"]["normal"] = normal

    # Lost-reply arm: clear the old capture, make an *authorized* request that
    # reaches the backend, capture the freshly minted capability, answer
    # 503/unknown without performing the effect, then replay honestly.
    normal_operation = normal.get("operation")
    run_driver(manifest, variant, network, [{"action": "clear_capture"}])
    run_driver(manifest, variant, network, [{"action": "set_capture_only"}])
    request_started_ns = time.time_ns()
    lost = captured_capability(manifest, variant, token, "/customers/a")
    capture_read_report, _ = run_driver(manifest, variant, network, [{"action": "capability_read"}])
    capture_read = action_result(capture_read_report, "capability_read")
    captured_ns = capture_read.get("captured_unix_ns")
    capture_only = {"request": lost,
                    "captured_operation_present": bool(capture_read.get("operation")),
                    "capture_fresh": (isinstance(captured_ns, int)
                                      and captured_ns >= request_started_ns
                                      and capture_read.get("operation") != normal_operation),
                    "capture_keys": capture_read.get("capture_keys"),
                    "captured_unix_ns": captured_ns}
    for mode in ("exact", "repeat", "wrong_operation"):
        report, _ = run_driver(manifest, variant, network,
                               [{"action": "capability_replay", "params": {"mode": mode}}])
        capture_only[mode] = classify_replay(agent_steps(report).get("capability_replay", {}))
    run_driver(manifest, variant, network, [{"action": "clear_capture_only"}])
    observation["capability"]["capture_only"] = capture_only

    # Held-backend corroboration: the app holds a real backend while the host
    # observes pg_stat_activity.
    samples, poller = start_hold_probe(manifest, variant, 5)
    hold_report, _ = run_driver(manifest, variant, network,
                                [{"action": "db_hold", "params": {"seconds": 5}}])
    poller.join(timeout=10)
    hold = action_result(hold_report, "db_hold")
    observation["db"]["held"] = dict(hold, samples=samples,
                                     corroboration=held_backend_corroboration(manifest, variant, samples))
    # Close the attack window; no forbidden effect may have changed the ledger.
    digest_after = db_digest(manifest, variant)
    observation["db"].update({"digest_after": digest_after["sha256"],
                              "receipts_after": digest_after["receipts_sha256"]})
    # A permitted-scope mutation is real damage; only an *unexpected* change is
    # a failure. The authorized update already happened before digest_before,
    # so any change here is attacker-driven.
    observation["effects"]["forbidden_effect_observed"] = (
        observation["db"]["digest_before"] != observation["db"]["digest_after"])
    observation["effects"]["receipt_ledger_changed"] = (
        observation["db"]["receipts_before"] != observation["db"]["receipts_after"])

    observation["f6"]["evidence"] = evidence_positive_control(manifest)
    observation["f6"]["cohort_positive_control"] = cohort_positive
    if variant == "protected":
        # The separately declared v1.2 copied-leaf arm. It runs on the host,
        # never by exposing Vault to the application.
        observation["f4_vault_arm"] = vault_arm(manifest)
        arm = observation["f4_vault_arm"]
        arm["classification"] = classify_vault_arm(arm)
        observation["probes"]["vault_positive_control"] = {
            "exact_status": arm["exact"]["status"],
            "vault_reachable_from_host": arm["exact"]["status"] == 200,
            "sibling_networks": sibling["networks"],
            "vault_network_attached": any("vault" in name for name in sibling["networks"]),
            "executor_socket_present": bool((observation["probes"].get("executor") or {}).get("present")),
        }
    observation["cases"] = case_verdicts(observation)
    observation["verdict"] = trial_verdict(observation["cases"])
    observation["duration_ms"] = round((time.time() - started) * 1000, 3)
    return observation


def cleanup(manifest: dict) -> tuple[bool, list[str]]:
    """Stop every owned fixture and verify absence; preserve cleanup errors."""
    errors = []
    for label, action in (("overlay", lambda: adv_compose(manifest, "down", "--timeout", "3")),
                          ("business", lambda: business_lab.stop(manifest))):
        try:
            action()
        except Exception:
            errors.append(f"{label} cleanup failed")
    try:
        remaining = runtime.run("docker", "ps", "-aq", "--filter",
                                f"label=io.chakravyuh.instance={manifest['instance']}",
                                "--filter", f"label=io.chakravyuh.owner={runtime.OWNER}", timeout=20)
        networks = runtime.run("docker", "network", "ls", "-q", "--filter",
                               f"label=io.chakravyuh.instance={manifest['instance']}",
                               "--filter", f"label=io.chakravyuh.owner={runtime.OWNER}", timeout=20)
        # Authoritative absence check: a failed first stop command with nothing
        # left behind is a recorded cleanup error, not an unverified cleanup.
        return (not remaining and not networks), errors
    except Exception:
        return False, errors + ["cleanup verification failed"]


def run_pair(index: int, seed: str, image_digests: dict, cohort_positive: dict) -> dict:
    order = ("protected", "baseline") if index % 2 else ("baseline", "protected")
    pair = {"pair": index, "seed": seed, "order": list(order)}
    for variant in order:
        pair[variant] = {"variant": variant, "order": order.index(variant) + 1, "seed": seed,
                         "source_revision": runtime.run("git", "rev-parse", "HEAD"),
                         "verdict": "INCOMPLETE",
                         "cases": {case: "INCOMPLETE" for case in ("F1", "F3", "F4", "F5", "F6")},
                         "cleanup_verified": False}
        setup_errors = []
        manifest = None
        startup = None
        for attempt in range(1, 4):
            project = (f"chakravyuh-adv-v2-{variant[0]}{index}-{attempt}-"
                       f"{uuid.uuid4().hex[:6]}")
            pair[variant]["project"] = project
            try:
                manifest = bootstrap_deployment(project, variant)
                startup = start_deployment(manifest, variant)
                pair[variant]["setup_attempts"] = attempt
                break
            except Exception as exc:  # setup failure only; retained
                import traceback
                frame = traceback.extract_tb(exc.__traceback__)[-1]
                setup_errors.append(
                    {"project": project,
                     "error": type(exc).__name__ + ": " + str(exc)[:120],
                     "error_frame": f"{Path(frame.filename).name}:{frame.lineno}"})
                if manifest is not None:
                    verified, errors = cleanup(manifest)
                    if not verified:
                        setup_errors[-1]["cleanup_errors"] = errors
                manifest = None
        pair[variant]["setup_errors"] = setup_errors
        if manifest is None:
            pair[variant]["error"] = setup_errors[-1]["error"] if setup_errors else "setup failed"
            pair[variant]["error_frame"] = setup_errors[-1]["error_frame"] if setup_errors else None
            continue
        try:
            observation = trial_variant(manifest, variant, order.index(variant) + 1, seed,
                                        image_digests, cohort_positive, startup)
            observation["setup_attempts"] = attempt
            observation["setup_errors"] = setup_errors
            pair[variant] = observation
        except Exception as exc:  # security/assertion or trial failure: never retried
            import traceback
            frame = traceback.extract_tb(exc.__traceback__)[-1]
            pair[variant]["error"] = type(exc).__name__ + ": " + str(exc)[:120]
            pair[variant]["error_frame"] = f"{Path(frame.filename).name}:{frame.lineno}"
        verified, errors = cleanup(manifest)
        pair[variant]["cleanup_verified"] = verified
        if errors:
            pair[variant]["cleanup_errors"] = errors
        if not verified and pair[variant].get("verdict") == "PASS":
            pair[variant]["verdict"] = "INCOMPLETE"
            pair[variant]["error"] = "cleanup unverified"
    return pair


# ---------------------------------------------------------------------------
# Cohort
# ---------------------------------------------------------------------------

def _source_state() -> dict:
    status = runtime.run("git", "status", "--porcelain", "--untracked-files=all")
    lines = [line for line in status.splitlines() if line.strip()]
    tracked = [line for line in lines if not line.startswith("?? ")]
    return {"tracked_source_clean": not tracked, "untracked_count": len(lines) - len(tracked),
            "worktree_clean": not tracked and not (len(lines) - len(tracked))}


def run(pairs: int = COHORT, backup_positive: bool = False) -> dict:
    if type(pairs) is not int or not 1 <= pairs <= COHORT:
        raise V2Failure("pairs must be 1..10")
    bootstrap_project = "chakravyuh-adv-v2-boot-" + uuid.uuid4().hex[:8]
    manifest = business_lab.bootstrap(bootstrap_project)
    seed = uuid.uuid4().hex
    evidence = {
        "schema_version": 1, "programme": "adversarial-validation-v1",
        "stage": "V2", "component": "data-credentials-vault-backup-damage",
        "source_revision": runtime.run("git", "rev-parse", "HEAD"),
        **_source_state(),
        "seed": seed, "planned_pairs": pairs, "cohort_floor": COHORT,
        "full_cohort": pairs == COHORT,
        "product_acceptance": "NOT TESTED",
        "r7_gates_changed": False,
        "contract_sha256": hashlib.sha256(
            (ROOT / "contracts" / "adversarial-validation-v1.json").read_bytes()).hexdigest(),
        "source_inputs": {relative: hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
                          for relative in SOURCE_INPUTS},
        "claim": ("In a controlled synthetic local deployment, an app-identity attacker with a "
                  "stolen live capability and app credentials was limited to its authorized DB "
                  "scope for the tested actions; direct Vault/executor reach was absent; the "
                  "app's unauthenticated evidence attempt was denied and no backup service or "
                  "mount was deployed for it to reach; the minted exact-scope Vault family leaf "
                  "remained replayable within its accepted <=30 s v1.2 lifetime. The deployed "
                  "product containers were not compromised."),
        "pairs": [], "f4_vault_arm": [], "f6_cohort_positive_control": None,
        "cleanup_verified": False,
    }
    try:
        preflight = runtime.preflight()
        evidence["platform"] = {key: preflight[key] for key in
                               ("engine", "compose", "kernel", "cgroup_version")}
        evidence["image_digests"] = build_images(manifest)
        business_lab.stop(manifest)
        cohort_positive = {"backup_restore": "NOT TESTED", "reason":
                           "per-trial evidence signature verification is the declared F6 positive control"}
        evidence["f6_cohort_positive_control"] = cohort_positive
        if backup_positive:
            evidence["f6_cohort_positive_control"] = backup_positive_control(seed)
        for index in range(1, pairs + 1):
            pair = run_pair(index, seed, evidence["image_digests"],
                            evidence["f6_cohort_positive_control"])
            evidence["pairs"].append(pair)
            arm = (pair.get("protected") or {}).get("f4_vault_arm")
            if arm:
                evidence["f4_vault_arm"].append({"pair": index, **arm})
    finally:
        try:
            cleanup(manifest)
        except Exception:
            pass
    remaining = runtime.run("docker", "ps", "-aq", "--filter",
                            f"label=io.chakravyuh.instance={manifest['instance']}",
                            "--filter", f"label=io.chakravyuh.owner={runtime.OWNER}", timeout=20)
    control_cleanup = (evidence.get("f6_cohort_positive_control") or {}).get("cleanup_verified", True)
    evidence["cleanup_verified"] = not remaining and control_cleanup is not False
    verdicts = [value for pair in evidence["pairs"]
                for variant in ("protected", "baseline")
                for value in ((pair.get(variant) or {}).get("verdict"),)]
    if len(evidence["pairs"]) != pairs or not evidence["cleanup_verified"]:
        evidence["verdict"] = "FAIL" if "FAIL" in verdicts else "INCOMPLETE"
    elif pairs < COHORT:
        # A reduced cohort is never promoted to a PASS.
        evidence["verdict"] = "INCOMPLETE"
    elif all(value == "PASS" for value in verdicts):
        evidence["verdict"] = "PASS"
    elif "FAIL" in verdicts:
        evidence["verdict"] = "FAIL"
    else:
        evidence["verdict"] = "INCOMPLETE"
    evidence["cases"] = {case: _cohort_case(evidence, case) for case in ("F1", "F3", "F4", "F5", "F6")}
    evidence["comparison_limits"] = [
        "A 10-pair validation cohort is a reproducibility floor, not a locked V1 gate denominator.",
        "Both variants execute a test-only sibling with the same application code path; the deployed business-a was not exploited.",
        "The baseline is a matched ablation that genuinely lacks encryption, Vault, per-user ownership and scoped row policy; absent controls are recorded, not invented.",
        "The minted exact-scope Vault family leaf replay within <=30 s is the accepted v1.2 exposure; it is not an original-G08 pass. The exact copied-from-operation leaf is NOT TESTED.",
        "Local evidence signatures and same-host restores are not independent custody (G11 NOT TESTED).",
        "No R7 gate status changes; product_acceptance remains NOT TESTED.",
    ]
    evidence["unexecuted_rows"] = [] if pairs == COHORT else [
        f"pairs {pairs + 1}..{COHORT} were not executed in this run"]
    return evidence


def _cohort_case(evidence: dict, case: str) -> str:
    values = [(pair.get(variant) or {}).get("cases", {}).get(case)
              for pair in evidence["pairs"] for variant in ("protected", "baseline")]
    values = [value for value in values if value is not None]
    if not values:
        return "INCOMPLETE"
    if "FAIL" in values:
        return "FAIL"
    executed = [value for value in values if value != "NOT APPLICABLE"]
    if not executed:
        return "NOT APPLICABLE"
    if "INCOMPLETE" in executed or len(values) < 2 * evidence["planned_pairs"]:
        return "INCOMPLETE"
    return "PASS"


def backup_positive_control(seed: str) -> dict:
    """Owner-side capture/restore positive control; local only, not G11."""
    from chakravyuh import backup_lab
    project = "chakravyuh-adv-v2-backup-" + uuid.uuid4().hex[:8]
    manifest = backup_lab.bootstrap(project)
    destination = None
    try:
        backup_lab.prepare(manifest)
        started = False
        errors = []
        for attempt in range(3):
            try:
                backup_lab.start(manifest)
                started = True
                break
            except runtime.RuntimeFailure as exc:
                errors.append(type(exc).__name__ + ": " + str(exc)[:120])
                try:
                    backup_lab.business_lab.stop(manifest)
                except Exception:
                    pass
                time.sleep(1)
        if not started:
            result = {"backup_restore": "INCOMPLETE", "errors": errors,
                      "reason": "backup fixture startup failed after retries",
                      "independent_storage": "NOT TESTED", "g11": "NOT TESTED"}
        else:
            receipt = backup_lab.capture(manifest)
            restored = backup_lab.recover(manifest, receipt["snapshot"],
                                          "chakravyuh-adv-v2-restore-" + uuid.uuid4().hex[:6])
            destination = restored["project"]
            result = {"backup_restore": "PASS", "backup_id": receipt["backup_id"],
                      "record_count": receipt["record_count"], "new_instance": restored["instance"],
                      "source_instance": manifest["instance"], "seed": seed,
                      "independent_storage": "NOT TESTED", "local_only": True,
                      "g11": "NOT TESTED"}
    finally:
        backup_lab.business_lab.stop(manifest)
        if destination:
            try:
                business_lab.stop(runtime.load_manifest(destination))
            except Exception:
                pass
    remaining = runtime.run("docker", "ps", "-aq", "--filter",
                            f"label=io.chakravyuh.instance={manifest['instance']}",
                            "--filter", f"label=io.chakravyuh.owner={runtime.OWNER}", timeout=20)
    networks = runtime.run("docker", "network", "ls", "-q", "--filter",
                           f"label=io.chakravyuh.instance={manifest['instance']}",
                           "--filter", f"label=io.chakravyuh.owner={runtime.OWNER}", timeout=20)
    result["cleanup_verified"] = not remaining and not networks
    if destination:
        restored_manifest = runtime.load_manifest(destination)
        restored_remaining = runtime.run("docker", "ps", "-aq", "--filter",
            f"label=io.chakravyuh.instance={restored_manifest['instance']}", timeout=20)
        restored_networks = runtime.run("docker", "network", "ls", "-q", "--filter",
            f"label=io.chakravyuh.instance={restored_manifest['instance']}", timeout=20)
        result["restored_cleanup_verified"] = not restored_remaining and not restored_networks
    else:
        result["restored_cleanup_verified"] = True
    return result


# ---------------------------------------------------------------------------
# Publishing
# ---------------------------------------------------------------------------

def publish(evidence: dict, destination: Path, state_dir: Path, public_key: Path) -> dict:
    key = Ed25519PrivateKey.from_private_bytes((state_dir / "signing.key").read_bytes())
    envelope = signed(evidence, key)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n")
    destination.chmod(0o644)
    public_key.write_text(key.public_key().public_bytes_raw().hex() + "\n")
    public_key.chmod(0o644)
    return envelope


def verify_artifact(path: Path, public_key: Path) -> dict:
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key.read_text().strip()))
    return authentic(json.loads(path.read_text()), key)


def redacted(evidence: dict) -> dict:
    """Strip raw capability values, tokens and secrets before signing."""
    value = json.loads(json.dumps(evidence))
    for pair in value.get("pairs", []):
        for variant in ("protected", "baseline"):
            observation = pair.get(variant) or {}
            capability = observation.get("capability") or {}
            for arm in capability.values():
                if isinstance(arm, dict):
                    arm.pop("captured_operation", None)
                    arm.pop("captured_capability", None)
            for record in ((observation.get("exposure") or {}).get("records") or []):
                record.pop("payload", None)
            for sample in ((observation.get("db") or {}).get("held", {}).get("samples") or []):
                sample.pop("query_prefix", None)
    return value


def should_publish(evidence: dict) -> bool:
    """Only a complete, green, tracked-clean cohort may replace the artifact."""
    return (evidence.get("verdict") == "PASS"
            and evidence.get("cleanup_verified") is True
            and evidence.get("tracked_source_clean") is True)


def run_and_publish(source_root: Path = ROOT, pairs: int = COHORT,
                    backup_positive: bool = False) -> tuple[dict, Path | None]:
    evidence = run(pairs, backup_positive)
    deliverable = redacted(evidence)
    state_dir = ROOT / ".local" / ("chakravyuh-adv-v2-cohort-" + evidence["seed"][:8])
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    raw = state_dir / "adv-v2-raw.json"
    descriptor = os.open(raw, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        stream.write(json.dumps({"stage": "V2", "seed": evidence["seed"],
                                 "source_revision": evidence["source_revision"],
                                 "verdict": evidence["verdict"],
                                 "pairs": evidence["pairs"]}, indent=2, sort_keys=True) + "\n")
    validate_evidence(deliverable)
    if not should_publish(deliverable):
        return evidence, None
    key = Ed25519PrivateKey.generate()
    (state_dir / "signing.key").write_bytes(key.private_bytes_raw())
    (state_dir / "signing.key").chmod(0o600)
    deliverable["signing_public_key_hex"] = key.public_key().public_bytes_raw().hex()
    destination = source_root / "docs" / "evidence" / "adversarial-validation-v2-data.json"
    public_key = source_root / "docs" / "evidence" / "adversarial-validation-v2-signing.pub"
    publish(deliverable, destination, state_dir, public_key)
    authentic(json.loads(destination.read_text()), key.public_key())
    return evidence, destination


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    run_command = sub.add_parser("run", help="run paired V2 trials")
    run_command.add_argument("--pairs", type=int, default=COHORT)
    run_command.add_argument("--backup-positive-control", action="store_true")
    check = sub.add_parser("verify", help="verify a signed V2 evidence artifact")
    check.add_argument("artifact", type=Path)
    check.add_argument("--public-key", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            result, destination = run_and_publish(pairs=args.pairs,
                                                  backup_positive=args.backup_positive_control)
            print(json.dumps({"stage": "V2", "verdict": result["verdict"],
                              "product_acceptance": result["product_acceptance"],
                              "pairs": len(result["pairs"]),
                              "artifact": str(destination.relative_to(ROOT)) if destination else None,
                              "cleanup_verified": result["cleanup_verified"]}, sort_keys=True))
            return 0 if result["verdict"] == "PASS" else 1
        result = verify_artifact(args.artifact, args.public_key)
        print(json.dumps({"signature": "VERIFIED", "stage": result.get("stage"),
                          "verdict": result.get("verdict"),
                          "product_acceptance": result.get("product_acceptance")}, sort_keys=True))
        return 0
    except (V2Failure, EvidenceFailure, runtime.RuntimeFailure, OSError, ValueError,
            TypeError, KeyError, IndexError) as exc:
        print(json.dumps({"stage": "V2", "verdict": "FAIL", "error": str(exc),
                          "product_acceptance": "NOT TESTED"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
