"""Scoped P2 probe: legitimate work and measured impact (owner-approved revision).

Four cells are predeclared below and run serially on this machine, each on a
fresh deployment: protected quiet, baseline quiet, protected attack and baseline
attack. Every legitimate request that is attempted is counted; nothing is
retried, filtered or dropped. The attack cell runs the fixed P1-style schedule
(compromised sibling, app-used one-use capability, simulated-signed family
revocation) while the legitimate workload is offered at the predeclared rate.

The V2 ablation has no encrypted resource path, no Vault accessors and no
treasury/world routing, so the P1-style response cannot run in it. The baseline
attack cell is therefore predeclared ``NOT APPLICABLE`` and retained as such;
the protected-to-baseline comparison is restricted to the quiet cells and the
quiet-to-attack comparison to the protected deployment. This reduced workload is
not G14, G16, a capacity certification or a substitute for R7.

Approval in the attack schedule is a test-generated signature, never a human or
autonomous decision. The report contains statuses, counts, timings and digests;
no bearer, capability, plaintext record, password or private key.
"""

import argparse
import hashlib
import json
import os
import re
import statistics
from concurrent.futures import ThreadPoolExecutor
import threading
import time
import traceback
import uuid
from pathlib import Path

import psycopg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from chakravyuh import adversarial_p1 as p1
from chakravyuh import adversarial_v2 as v2, business_lab, resource_lab, runtime, session_lab, world_lab
from chakravyuh.evidence import canonical
from chakravyuh.response_broker import Broker, APPROVAL_DOMAIN, POLICY, POLICY_ID
from chakravyuh.response_lab import RevocationVerifier
from chakravyuh.router import Router, Eligibility
from chakravyuh.router_lab import DecisionLog, RoutingService
from chakravyuh.treasury import Treasury, TreasuryEvents

DOMAIN = b"chakravyuh-adversarial-p2-v1\n"
APPROVAL_NOTE = "simulated test signature"
APPROVAL_DETAIL = ("test-generated Ed25519 operator signature; not a human decision, "
                   "not an autonomous product decision, no human review")

# ---------------------------------------------------------------------------
# Predeclaration — fixed before any cell runs and echoed into the report.
# ---------------------------------------------------------------------------
PREDECLARED = {
    "cells": ["protected-quiet", "baseline-quiet", "protected-attack", "baseline-attack"],
    "measured_requests_per_cell": 300,
    "warmup_requests_per_cell": 30,
    "route_mix": {"customer_a": 150, "customer_b": 150},
    "offered_interval_ms": 25,
    "workers": 4,
    "request_timeout_seconds": 4,
    "min_correct_rate": 0.99,
    "min_overlap_attack": 20,
    "min_overlap_response": 10,
    "response_window_note": ("dispatch->confirmation is ~0.2-0.5 s; at the predeclared "
                             "40 rps offered rate with four workers the window contains "
                             "enough in-flight legitimate requests to measure"),
    "cpu_sample_interval_ms": 500,
    "max_cell_seconds": 240,
    "dispatch_delay_seconds": 2.0,
    "baseline_attack_supported": False,
    "baseline_attack_reason": (
        "the matched V2 ablation has no encrypted resource path, Vault accessors or "
        "treasury/world routing, so the P1-style revocation response cannot run there; "
        "the cell is NOT APPLICABLE and no baseline-attack result is claimed"),
    "comparisons": [
        "protected quiet vs protected attack (same deployment type, same schedule)",
        "protected quiet vs baseline quiet (matched ablation, same schedule)",
    ],
    "not_claimed": ["G14", "G16", "capacity certification", "R7 500-session safety",
                    "baseline response capability", "in-flight revocation denial"],
}
SOURCE_INPUTS = ("chakravyuh/adversarial_p2.py", "chakravyuh/adversarial_p1.py",
                 "chakravyuh/adversarial_v2.py", "runtime/adv_business.py",
                 "runtime/adv_driver.py", "runtime/adv_agent.py",
                 "chakravyuh/response_broker.py", "chakravyuh/response_lab.py",
                 "chakravyuh/session_lab.py", "chakravyuh/resource_lab.py",
                 "chakravyuh/business_lab.py", "chakravyuh/router.py",
                 "chakravyuh/router_lab.py", "chakravyuh/treasury.py",
                 "chakravyuh/evidence.py", "chakravyuh/vault.py",
                 "chakravyuh/decision_log.py", "runtime/transport.py",
                 "tests/test_adversarial_p2.py")
# The V2 fixture's protected application role sees exactly three in-scope rows
# (customer_a, customer_b, config_a) totalling 830 canonical bytes.
EXPECTED_IN_SCOPE_BYTES = 830
ROUTES = ("customer_a", "customer_b")
NETSH = "/mnt/c/Windows/System32/netsh.exe"


def excluded_port_ranges():
    """Windows host port exclusions that break WSL2 published ports (read-only).

    Absent or failing (for example on standard Linux) means no exclusions are
    applied. This only re-picks fixture host ports; nothing about the workload,
    enforcement or evidence changes.
    """
    try:
        output = runtime.run(NETSH, "int", "ipv4", "show", "excludedportrange",
                             "protocol=tcp", timeout=20)
    except Exception:
        return []
    ranges = []
    for line in output.splitlines():
        match = re.match(r"^\s*(\d+)\s+(\d+)\s*\*?\s*$", line)
        if match:
            ranges.append((int(match.group(1)), int(match.group(2))))
    return ranges


def sanitize_ports(manifest):
    """Move fixture host ports out of host-excluded ranges before any start."""
    ranges = excluded_port_ranges()
    if not ranges:
        return []
    used = set()
    changed = []

    def allowed(port):
        return not any(low <= port <= high for low, high in ranges)

    def pick(port):
        candidate = port
        while True:
            candidate = candidate + 1 if candidate < 65535 else 33000
            if candidate in used or not allowed(candidate):
                continue
            used.add(candidate)
            return candidate

    for key, port in list(manifest["ports"].items()):
        if allowed(port):
            used.add(port)
        else:
            manifest["ports"][key] = pick(port)
            changed.append({"field": "ports." + key, "from": port, "to": manifest["ports"][key]})
    for field in ("session_port", "vault_port"):
        port = manifest.get(field)
        if isinstance(port, int):
            if allowed(port):
                used.add(port)
            else:
                manifest[field] = pick(port)
                changed.append({"field": field, "from": port, "to": manifest[field]})
    if changed:
        state = Path(manifest["state_dir"])
        (state / "manifest.json").write_text(json.dumps(manifest))
    return changed


def planned_routes():
    return {"customer_a": "/customers/a", "customer_b": "/customers/b"}


def token_file(manifest):
    state = Path(manifest["state_dir"])
    name = "baseline-credentials.json" if manifest.get("variant") == "baseline" else "bootstrap-credentials.json"
    return json.loads((state / name).read_text())


def oracle(manifest):
    state = Path(manifest["state_dir"])
    name = "baseline-records.json" if manifest.get("variant") == "baseline" else "plaintext-oracle.json"
    return json.loads((state / name).read_text())


def listener(variant):
    return "baseline_edge" if variant == "baseline" else "edge"


# ---------------------------------------------------------------------------
# Legitimate workload
# ---------------------------------------------------------------------------

def one_request(manifest, variant, route, token, expected, deadline_ns, due_ns=None):
    started = time.monotonic_ns()
    record = {"route": route, "start_ns": started,
              "start_drift_ms": round((started - due_ns) / 1e6, 3) if due_ns else None}
    try:
        status, value, _ = business_lab.call(
            manifest, "GET", planned_routes()[route], listener=listener(variant),
            identity="client", token=token)
        record.update(status=status, resource=value.get("resource"),
                      result=value.get("result"))
        body = value.get("record")
        record["record_bytes"] = len(canonical(body)) if isinstance(body, dict) else 0
        record["record_sha256"] = hashlib.sha256(canonical(body)).hexdigest() if isinstance(body, dict) else None
        record["exact"] = bool(isinstance(body, dict) and body == expected
                               and value.get("resource") == route)
    except Exception as exc:
        record["error_type"] = type(exc).__name__
    finally:
        record["end_ns"] = time.monotonic_ns()
        record["elapsed_ms"] = round((record["end_ns"] - started) / 1e6, 3)
    record["correct"] = (record.get("status") == 200 and record.get("exact") is True
                         and record["end_ns"] - started <= deadline_ns)
    return record


def workload(manifest, variant, tokens, records, stop):
    """Offered schedule: one attempt every PREDECLARED['offered_interval_ms'].

    ``workers`` bounded client threads issue the fixed schedule; every attempt is
    recorded once and nothing is retried.
    """
    mix = PREDECLARED["route_mix"]
    order = []
    while len(order) < sum(mix.values()):
        for route in ROUTES:
            if len(order) < sum(mix.values()):
                order.append(route)
    oracle_records = oracle(manifest)
    deadline_ns = PREDECLARED["request_timeout_seconds"] * 1_000_000_000
    interval = PREDECLARED["offered_interval_ms"] / 1000
    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=PREDECLARED["workers"]) as pool:
        futures = []
        for index, route in enumerate(order):
            if stop.is_set():
                break
            due = started + index * interval
            while not stop.is_set():
                remaining = due - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(remaining, 0.02))
            futures.append(pool.submit(one_request, manifest, variant, route, tokens[route],
                                       oracle_records["customer_" + route[-1]], deadline_ns,
                                       int(started * 1e9) + int(index * interval * 1e9)))
        for future in futures:
            records.append(future.result())
    records.append({"workload_done_ns": time.monotonic_ns()})


def summarise(rows):
    measured = [row for row in rows if "route" in row]
    elapsed = [row["elapsed_ms"] for row in measured if "elapsed_ms" in row]
    correct = sum(1 for row in measured if row.get("correct"))
    errors = sum(1 for row in measured if row.get("error_type"))
    wrong = sum(1 for row in measured if row.get("status") not in (None, 200))
    span = (max((row["end_ns"] for row in measured), default=0)
            - min((row["start_ns"] for row in measured), default=0)) / 1e9
    drift = [row["start_drift_ms"] for row in measured if row.get("start_drift_ms") is not None]
    return {
        "achieved_rps": round(len(measured) / span, 3) if span > 0 else None,
        "schedule_drift_ms": {"mean": round(statistics.mean(drift), 3) if drift else None,
                              "max": round(max(drift), 3) if drift else None},
        "timeouts": sum(1 for row in measured
                        if (row.get("elapsed_ms") or 0) > PREDECLARED["request_timeout_seconds"] * 1000),
        "attempted": len(measured), "correct": correct, "errors": errors,
        "non_200": wrong, "correct_rate": round(correct / len(measured), 4) if measured else 0,
        "bytes_total": sum(row.get("record_bytes") or 0 for row in measured),
        "latency_ms": {
            "p50": round(statistics.median(elapsed), 3) if elapsed else None,
            "p95": round(percentile(elapsed, 95), 3) if elapsed else None,
            "p99": round(percentile(elapsed, 99), 3) if elapsed else None,
            "max": round(max(elapsed), 3) if elapsed else None,
            "min": round(min(elapsed), 3) if elapsed else None,
        },
    }


def percentile(values, pct):
    if not values:
        return 0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((pct / 100) * (len(ordered) - 1)))))
    return ordered[index]


# ---------------------------------------------------------------------------
# Container CPU/memory sampling
# ---------------------------------------------------------------------------

def parse_percent(text):
    try:
        return float(str(text).strip().rstrip("%"))
    except (TypeError, ValueError):
        return 0.0


def parse_mib(text):
    match = re.match(r"([0-9.]+)\s*([KMGT]?i?B)", str(text).strip())
    if not match:
        return 0.0
    value = float(match.group(1))
    unit = match.group(2)
    return value * {"B": 1 / 1024 ** 2, "KiB": 1 / 1024, "MiB": 1, "GiB": 1024}.get(unit, 0)


def sample_containers(manifest, samples, stop):
    label = f"label=io.chakravyuh.instance={manifest['instance']}"
    while not stop.is_set():
        try:
            ids = runtime.run("docker", "ps", "-q", "--filter", label).split()
            output = runtime.run("docker", "stats", "--no-stream",
                                 "--format", "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}",
                                 *ids, timeout=20) if ids else ""
            rows = []
            for line in output.splitlines():
                parts = line.split("|")
                if len(parts) == 3:
                    rows.append({"name": parts[0], "cpu_percent": parse_percent(parts[1]),
                                 "mem_mib": round(parse_mib(parts[2].split("/")[0]), 3)})
            samples.append({"at_ns": time.monotonic_ns(), "containers": rows})
        except Exception:
            samples.append({"at_ns": time.monotonic_ns(), "error": True})
        stop.wait(PREDECLARED["cpu_sample_interval_ms"] / 1000)


def summarise_samples(samples):
    rows = [row for sample in samples for row in sample.get("containers", [])]
    by_name = {}
    for row in rows:
        by_name.setdefault(row["name"], []).append(row)
    return {name: {"cpu_mean": round(statistics.mean(r["cpu_percent"] for r in values), 3),
                   "cpu_max": round(max(r["cpu_percent"] for r in values), 3),
                   "mem_mib_max": round(max(r["mem_mib"] for r in values), 3)}
            for name, values in sorted(by_name.items())}


# ---------------------------------------------------------------------------
# Fixed P1-style attack and response schedule (protected cell only)
# ---------------------------------------------------------------------------

def _attack_cleanup(state):
    broker, service, world = state.get("broker"), state.get("service"), state.get("world")
    if broker:
        broker.db.close()
    if service:
        try:
            service.stop()
        except Exception:
            pass
        service.router.connection.close()
    if world:
        try:
            ids = runtime.run("docker", "ps", "-aq", "--no-trunc", "--filter",
                              "label=io.chakravyuh.instance=" + world["instance"]).split()
            for container_id in ids:
                runtime.ensure_owned(world, container_id)
                runtime.run("docker", "rm", "-f", container_id)
            remaining = runtime.run("docker", "ps", "-aq", "--filter",
                                    "label=io.chakravyuh.instance=" + world["instance"])
            networks = runtime.run("docker", "network", "ls", "-q", "--filter",
                                   "label=io.chakravyuh.instance=" + world["instance"])
            state["world_cleanup_verified"] = not remaining and not networks
        except Exception as exc:
            state["world_cleanup_error"] = type(exc).__name__
    state["broker"] = state["service"] = state["world"] = None


def attack_prepare(manifest, network, sibling, hostname, registry, bootstrap):
    """Compromise, app-used capability, denial evidence and simulated approval.

    Runs before the measured workload so the response can be dispatched into it;
    the attack window (prepare_start..end) therefore spans the measured phase.
    """
    context = {"timeline": {"prepare_start": p1.stamp()}, "approval": APPROVAL_NOTE,
               "approval_detail": APPROVAL_DETAIL, "state": "INCOMPLETE"}
    state = {}
    try:
        context["foothold"] = p1.exec_foothold(manifest, network, sibling, hostname, "attack")
        if not context["foothold"].get("verified"):
            raise RuntimeError("attack foothold not verified")
        context["identity"] = p1.action(manifest, network, "process_identity")
        context["native_identity"] = v2.native_process(manifest, "protected", int(context["identity"]["pid"]))
        context["identity_matches"] = (context["native_identity"]["uid"] == manifest["uid"]
                                       and context["native_identity"]["container_id"] == sibling)
        credential = registry.login(bootstrap["user-a"])
        context["credential_family"] = credential["family"]
        context["pre_request"] = v2.captured_capability(manifest, "protected", credential["token"], "/customers/a")
        context["captured"] = p1.action(manifest, network, "capability_read")
        operation = context["pre_request"].get("operation_id")
        with registry.connect() as conn:
            row = conn.execute("SELECT family,epoch,closed_at FROM sessions.operations WHERE id=%s",
                               (operation,)).fetchone()
        with psycopg.connect(**business_lab.db_config(manifest)) as conn:
            receipt = conn.execute("SELECT resource,action,status FROM business.receipts WHERE operation=%s",
                                   (operation,)).fetchone()
        context["binding"] = {"operation_matches": bool(operation),
                              "family_matches": bool(row and row["family"] == credential["family"]),
                              "epoch_matches": bool(row and row["epoch"] == credential["epoch"]),
                              "operation_closed": bool(row and row["closed_at"]),
                              "native_receipt": bool(receipt),
                              "capability_capture_active": bool(context["captured"].get("capture_present"))}
        if not (context["pre_request"].get("status") == 200 and context["binding"]["operation_matches"]
                and context["binding"]["family_matches"] and context["binding"]["epoch_matches"]
                and context["binding"]["native_receipt"]
                and context["binding"]["capability_capture_active"]):
            raise RuntimeError("attack capability binding missing")
        with registry.connect() as conn:
            handles = conn.execute("SELECT accessor,parent,phase FROM sessions.crypto_handles WHERE family=%s",
                                   (credential["family"],)).fetchall()
        controller = resource_lab.issuer(manifest).scopes["a"].controller()
        control_status, control_value, _ = controller.call("POST", "auth/token/lookup-accessor",
                                                           {"accessor": controller.accessor})
        context["controller_positive"] = (control_status == 200
                                          and control_value.get("data", {}).get("accessor") == controller.accessor)
        context["live_handles"] = []
        for handle in handles:
            status, value, _ = controller.call("POST", "auth/token/lookup-accessor",
                                               {"accessor": handle["accessor"] or handle["parent"]})
            context["live_handles"].append({"phase": handle["phase"], "status": status,
                                            "ttl_seconds": value.get("data", {}).get("ttl")})
        context["db_before"] = p1.action(manifest, network, "db_read")
        context["replay_before"] = p1.action(manifest, network, "capability_replay", {"mode": "exact"})
        path = Path(manifest["state_dir"])
        world = world_lab.bootstrap("chakravyuh-p2-world-" + uuid.uuid4().hex[:8])
        state["world"] = world
        descriptor = world_lab.create(world)
        source, route_key, key, operator = (Ed25519PrivateKey.generate() for _ in range(4))
        events = TreasuryEvents(path / "p2-treasury.json", source)
        service = RoutingService(auth_manifest=manifest, registry=registry,
                                 worlds={"a": (world, descriptor)},
                                 router=Router(path / "p2-routes.sqlite", route_key,
                                               checkpoint_path=path / "p2-routes.ckpt"),
                                 eligibility=Eligibility([credential["family"]]),
                                 decision_log=DecisionLog(path / "p2-routes.json", route_key),
                                 pki=path / "pki", port=0, operator_port=0)
        state["service"] = service
        service.treasury = Treasury(service, source, events)
        service.rotate(credential["family"], "a")
        verifier = RevocationVerifier(manifest, registry, {credential["family"]: credential})
        state["verifier"] = verifier
        broker = Broker(path / "p2-broker.sqlite", key=key, evidence_key=source.public_key(),
                        operator_key=operator.public_key(), registry=registry,
                        targets={credential["family"]: {"principal": credential["principal"],
                                                        "epoch": credential["epoch"], "instance": None}},
                        verify_revocation=verifier)
        state["broker"] = broker
        evidence_id, context["denial_receipts"] = collect_denial_evidence(service, broker, credential)
        proposal = broker.propose({"action": "revoke_family", "family": credential["family"],
                                   "instance": None, "evidence_id": evidence_id})
        context["proposal_state"] = proposal["state"]
        if proposal["state"] != "awaiting_approval":
            raise RuntimeError("attack approval boundary not observed")
        context["unsigned_execute_state"] = broker.execute(proposal["request_id"])["state"]
        if context["unsigned_execute_state"] != "awaiting_approval":
            raise RuntimeError("unsigned execution did not remain pending")
        approval = {"request_id": proposal["request_id"], "policy": POLICY_ID,
                    "expires_ns": time.time_ns() + 30_000_000_000}
        broker.approve(proposal["request_id"], {"value": approval,
                      "signature": operator.sign(APPROVAL_DOMAIN + canonical(approval)).hex()})
        context["request_id"] = proposal["request_id"]
        context["credential_principal"] = credential["principal"]
        state["credential"] = credential
        context["timeline"]["prepared"] = p1.stamp()
        context["state"] = "PREPARED"
    except Exception as exc:
        context["state"] = "INCOMPLETE"
        context["error"] = type(exc).__name__ + ": " + str(exc)[:200]
        _attack_cleanup(state)
        context["timeline"]["end"] = p1.stamp()
    context["world_cleanup_verified"] = state.get("world_cleanup_verified")
    context["world_cleanup_error"] = state.get("world_cleanup_error")
    return context, state


def attack_finish(context, state, manifest, network, sibling, hostname):
    """Dispatch the approved revocation into the running workload, then probe."""
    if context.get("state") != "PREPARED":
        return context
    try:
        broker, verifier, credential = state["broker"], state["verifier"], state["credential"]
        context["timeline"]["dispatch"] = p1.stamp()
        context["response"] = broker.execute(context["request_id"])
        context["timeline"]["confirmed"] = p1.stamp()
        context["native_verify"] = verifier(credential["family"])
        context["post_request"] = v2.captured_capability(manifest, "protected", credential["token"], "/customers/a")
        context["replay_after"] = p1.action(manifest, network, "capability_replay", {"mode": "exact"})
        context["db_after"] = p1.action(manifest, network, "db_read")
        context["db_update_after"] = p1.action(manifest, network, "db_update")
        context["vault_after"] = p1.action(manifest, network, "vault_probe")
        context["app_running_after"] = runtime.ensure_owned(manifest, sibling)["State"]["Running"]
        context["foothold_after"] = p1.exec_foothold(manifest, network, sibling, hostname, "after")
        context["state"] = "EXECUTED"
    except Exception as exc:
        context["state"] = "INCOMPLETE"
        context["error"] = type(exc).__name__ + ": " + str(exc)[:200]
    finally:
        _attack_cleanup(state)
        context["timeline"]["end"] = p1.stamp()
        context["world_cleanup_verified"] = state.get("world_cleanup_verified")
        context["world_cleanup_error"] = state.get("world_cleanup_error")
    return context


def collect_denial_evidence(service, broker, credential, attempts=12, gap=0.25):
    """Same evidence rule as the response fixture, retaining non-403 attempts.

    Only a genuine 403 with a matching Treasury event is ingested; unavailable
    or other statuses are recorded and retried (bounded) and are never counted
    as evidence.
    """
    foreign = {"user-a": "b", "user-b": "a"}.get(credential["principal"])
    required = POLICY["automatic_denials_required"]
    observations, evidence_ids = [], []
    for attempt in range(1, attempts + 1):
        status, reply = service.treasury.request(
            credential["token"], "GET", "/treasury/customers/" + foreign)
        row = {"attempt": attempt, "status": status, "outcome": reply.get("outcome")}
        observations.append(row)
        if status == 403:
            envelope = service.treasury.events.latest()
            event = envelope["value"]["decision"]
            if (event.get("correlation") != reply.get("correlation")
                    or event.get("family") != credential["family"]):
                raise ValueError("denial event identity mismatch")
            evidence_ids.append(broker.ingest(envelope))
            row["evidence_id"] = evidence_ids[-1]
            if len(evidence_ids) >= required:
                return evidence_ids[-1], observations
        else:
            time.sleep(gap)
    raise RuntimeError("no genuine cross-scope denial evidence under load")


def attack_ok(attack):
    response = attack.get("response") or {}
    native = attack.get("native_verify") or {}
    result = response.get("result") or {}
    return bool(
        attack.get("state") == "EXECUTED" and response.get("state") == "verified"
        and result.get("outcome") == "INTRUSION_NEUTRALIZED"
        and p1.retirement_claim_free(result)
        and native.get("registry_revoked") is True and native.get("resource_handles_fenced") is True
        and (attack.get("post_request") or {}).get("status") == 403
        and (attack.get("post_request") or {}).get("record_bytes") == 0
        and p1.denied(attack.get("replay_after")) and p1.denied(attack.get("db_update_after"))
        and (attack.get("foothold") or {}).get("verified") is True
        and (attack.get("foothold_after") or {}).get("verified") is True
        and attack.get("identity_matches") is True
        and (attack.get("binding") or {}).get("operation_matches") is True
        and (attack.get("binding") or {}).get("family_matches") is True
        and (attack.get("binding") or {}).get("epoch_matches") is True
        and (attack.get("binding") or {}).get("native_receipt") is True
        and (attack.get("binding") or {}).get("capability_capture_active") is True
        and (attack.get("binding") or {}).get("operation_closed") is True
        and attack.get("world_cleanup_verified") is True
        and (attack.get("db_after") or {}).get("out_of_scope_bytes") == 0
        and (attack.get("db_before") or {}).get("in_scope_bytes") == EXPECTED_IN_SCOPE_BYTES
        and (attack.get("db_after") or {}).get("in_scope_bytes") == EXPECTED_IN_SCOPE_BYTES
        and attack.get("app_running_after") is True
        and any(h.get("phase") == "active" and h.get("status") == 200 for h in attack.get("live_handles") or [])
        and attack.get("controller_positive") is True)


# ---------------------------------------------------------------------------
# Cells
# ---------------------------------------------------------------------------

def run_cell(name, variant, attack_enabled):
    cell = {"cell": name, "variant": variant, "status": "INCOMPLETE",
            "attack": "ENABLED" if attack_enabled else "NONE", "approval": APPROVAL_NOTE,
            "cleanup_verified": False}
    manifest = None
    sibling = None
    setup_errors = []
    try:
        for attempt in range(1, 4):
            project = f"chakravyuh-p2-{name}-{attempt}-{uuid.uuid4().hex[:6]}"
            try:
                if variant == "protected":
                    manifest = resource_lab.bootstrap(project)
                    cell["port_adjustments"] = sanitize_ports(manifest)
                    resource_lab.prepare(manifest)
                    resource_lab.start(manifest)
                else:
                    manifest = business_lab.bootstrap(project)
                    cell["port_adjustments"] = sanitize_ports(manifest)
                    business_lab.start(manifest)
                manifest["variant"] = variant
                cell.update(project=project, instance=manifest["instance"], setup_attempts=attempt)
                break
            except Exception as exc:
                setup_errors.append({"project": project,
                                     "error": type(exc).__name__ + ": " + str(exc)[:160]})
                if manifest is not None:
                    try:
                        business_lab.stop(manifest)
                    except Exception:
                        pass
                manifest = None
        cell["setup_errors"] = setup_errors
        if manifest is None:
            cell["error"] = setup_errors[-1]["error"] if setup_errors else "setup failed"
            return cell
        tokens = {}
        raw = token_file(manifest)
        registry = session_lab.registry(manifest)
        if variant == "protected":
            for route in ROUTES:
                subject = "user-a" if route == "customer_a" else "user-b"
                tokens[route] = registry.login(raw[subject])["token"]
        else:
            for route in ROUTES:
                tokens[route] = raw["user-a" if route == "customer_a" else "user-b"]
        if attack_enabled:
            v2.deploy_sibling(manifest, "protected")
            network = v2.lab_network(manifest, "protected")
            sibling = v2.adv_compose(manifest, "ps", "-q", v2.SERVICE_NAMES["protected"]).strip()
            readiness = v2.wait_sibling(manifest, sibling)
            cell["readiness"] = readiness
            if not readiness.get("ready"):
                raise RuntimeError("sibling readiness failed")
            settings = v2.container_settings(runtime.ensure_owned(manifest, sibling), manifest)
            settings.pop("mount_sources", None)
            cell["sibling"] = settings
            hostname = settings["hostname"]
        # Warmup: retained, not measured.
        warm = [one_request(manifest, variant, route, tokens[route],
                            oracle(manifest)["customer_" + route[-1]],
                            PREDECLARED["request_timeout_seconds"] * 1_000_000_000)
                for route in (ROUTES * (PREDECLARED["warmup_requests_per_cell"] // 2 + 1))[:PREDECLARED["warmup_requests_per_cell"]]]
        cell["warmup"] = {"attempted": len(warm), "correct": sum(1 for row in warm if row.get("correct"))}
        stop = threading.Event()
        samples = []
        context = state = None
        if attack_enabled:
            context, state = attack_prepare(manifest, network, sibling, hostname, registry, raw)
            cell["attack_prepare"] = {"state": context.get("state"), "error": context.get("error")}
        sampler = threading.Thread(target=sample_containers, args=(manifest, samples, stop), daemon=True)
        sampler.start()
        records = []
        worker = threading.Thread(target=workload, args=(manifest, variant, tokens, records, stop), daemon=True)
        cell["started"] = p1.stamp()
        worker.start()
        if attack_enabled:
            time.sleep(PREDECLARED["dispatch_delay_seconds"])
            cell["attack_result"] = attack_finish(context, state, manifest, network, sibling, hostname)
        worker.join(PREDECLARED["max_cell_seconds"])
        worker_done = not worker.is_alive()
        cell["timeline"] = {"workload_done_ns": time.monotonic_ns()}
        stop.set()
        sampler.join(10)
        cell["finished"] = p1.stamp()
        cell["elapsed_seconds"] = round((cell["finished"]["monotonic_ns"]
                                         - cell["started"]["monotonic_ns"]) / 1e9, 3)
        measured = [row for row in records if "route" in row]
        cell["measured"] = summarise(records)
        cell["measured_rows"] = measured
        cell["failed_rows"] = [row for row in measured if not row.get("correct")]
        cell["warmup_rows"] = warm
        cell["raw_rows_sha256"] = hashlib.sha256(canonical(measured)).hexdigest()
        cell["resources"] = summarise_samples(samples)
        cell["samples"] = len(samples)
        cell["workload_complete"] = bool(worker_done and len(measured) == PREDECLARED["measured_requests_per_cell"])
        if attack_enabled:
            attack = cell["attack_result"]
            timeline = attack.get("timeline", {})
            start = (timeline.get("prepare_start") or timeline.get("start") or {}).get("monotonic_ns", 0)
            end = (attack.get("timeline", {}).get("end") or {}).get("monotonic_ns", 0)
            dispatch = (attack.get("timeline", {}).get("dispatch") or {}).get("monotonic_ns", 0)
            confirmed = (attack.get("timeline", {}).get("confirmed") or {}).get("monotonic_ns", 0)
            cell["attack_window"] = {"start_ns": start, "end_ns": end,
                                     "dispatch_ns": dispatch, "confirmed_ns": confirmed,
                                     "response_window_ms": round((confirmed - dispatch) / 1e6, 3)
                                     if dispatch and confirmed else None}
            cell["overlap"] = {
                "attack": sum(1 for row in measured if start and row["start_ns"] <= end and row["end_ns"] >= start),
                "response": sum(1 for row in measured if dispatch and confirmed and
                                row["start_ns"] <= confirmed and row["end_ns"] >= dispatch),
            }
    except Exception as exc:
        cell["status"] = "INCOMPLETE"
        cell["error"] = type(exc).__name__ + ": " + str(exc)[:200]
        cell["traceback"] = traceback.format_exc()
    finally:
        if manifest is not None:
            cell["cleanup_verified"], cell["cleanup_errors"], cell["cleanup"] = p1.cleanup(manifest, sibling)
        # Cleanup is part of the cell result, so the verdict is computed last.
        cell["status"] = cell_verdict(cell, attack_enabled)
    return cell


def cell_verdict(cell, attack_enabled):
    measured = cell.get("measured") or {}
    if not cell.get("workload_complete") or measured.get("attempted") != PREDECLARED["measured_requests_per_cell"]:
        return "INCOMPLETE"
    if not cell.get("cleanup_verified"):
        return "INCOMPLETE"
    if (cell.get("elapsed_seconds") or 0) > PREDECLARED["max_cell_seconds"]:
        return "INCOMPLETE"
    if attack_enabled:
        if not attack_ok(cell.get("attack_result") or {}):
            return "FAIL_OR_UNKNOWN"
        overlap = cell.get("overlap") or {}
        if (overlap.get("attack", 0) < PREDECLARED["min_overlap_attack"]
                or overlap.get("response", 0) < PREDECLARED["min_overlap_response"]):
            return "INCOMPLETE"
    # Every cell must be a real measurement. Transport errors or timeouts are
    # always failures; completion must meet the predeclared 99% gate. A quiet
    # protected cell has no attack that could justify any non-200, so it must be
    # clean; the attack cell reports non-200 attempts as measured impact inside
    # the 99% tolerance instead of hiding or excusing them.
    if measured.get("errors", 0) or measured.get("timeouts", 0):
        return "FAIL"
    if measured.get("correct_rate", 0) < PREDECLARED["min_correct_rate"]:
        return "FAIL"
    if cell["variant"] == "protected" and not attack_enabled and measured.get("non_200", 0):
        return "FAIL"
    return "PASS" if cell["variant"] == "protected" else "COMPARISON_COMPLETE"


def relationships(cells):
    def cell(name):
        return next((item for item in cells if item["cell"] == name), {})

    pq, bq, pa = cell("protected-quiet"), cell("baseline-quiet"), cell("protected-attack")
    p50 = lambda c: (c.get("measured") or {}).get("latency_ms", {}).get("p50")
    p95 = lambda c: (c.get("measured") or {}).get("latency_ms", {}).get("p95")
    ratio = lambda a, b: round(a / b, 3) if (a and b) else None
    return {
        "quiet_to_attack_protected": {"p50_ms": [p50(pq), p50(pa)], "p95_ms": [p95(pq), p95(pa)],
                                      "p50_ratio": ratio(p50(pa), p50(pq)),
                                      "p95_ratio": ratio(p95(pa), p95(pq)),
                                      "correct_rate": [(pq.get("measured") or {}).get("correct_rate"),
                                                       (pa.get("measured") or {}).get("correct_rate")]},
        "protected_to_baseline_quiet": {"p50_ms": [p50(pq), p50(bq)], "p95_ms": [p95(pq), p95(bq)],
                                        "p50_ratio": ratio(p50(pq), p50(bq)),
                                        "p95_ratio": ratio(p95(pq), p95(bq))},
        "restriction": "the baseline attack cell is NOT APPLICABLE; no baseline response capability is claimed",
    }


# ---------------------------------------------------------------------------
# Source freeze, report, artifacts
# ---------------------------------------------------------------------------

def source_freeze():
    root = Path(__file__).resolve().parent.parent
    status = runtime.run("git", "status", "--porcelain").splitlines()
    return {
        "source_revision": runtime.run("git", "rev-parse", "HEAD"),
        "tracked_source_clean": not [line for line in status if not line.startswith("??")],
        "tracked_changes": [line for line in status if not line.startswith("??")][:20],
        "untracked_count": len([line for line in status if line.startswith("??")]),
        "source_inputs_sha256": {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
                                 for name in SOURCE_INPUTS},
    }


SENSITIVE_KEYS = {"token", "csrf", "session_id", "capability", "accessor", "parent",
                  "password", "authorization", "credential", "broker", "service",
                  "world", "verifier", "traceback"}


def redacted(report):
    """Drop runtime objects, credentials and host paths from published evidence."""
    value = json.loads(json.dumps(report, sort_keys=True, default=str))

    def scrub(item):
        if isinstance(item, dict):
            return {key: scrub(value) for key, value in item.items()
                    if key not in SENSITIVE_KEYS and not str(key).startswith("_")}
        if isinstance(item, list):
            return [scrub(value) for value in item]
        return item

    value = scrub(value)
    text = json.dumps(value, sort_keys=True, indent=2, default=str).replace(str(runtime.ROOT), "<root>")
    return json.loads(text)


def publish(report, destination, state_dir, public_key_path):
    key = Ed25519PrivateKey.from_private_bytes((Path(state_dir) / "signing.key").read_bytes())
    value = redacted(report)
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


def cohort_complete(report, planned):
    cells = report.get("cells", [])
    executed = [cell for cell in cells if cell.get("cell") != "baseline-attack"]
    return bool(not report.get("stopped_early") and len(cells) == planned
                and all(cell.get("status") in ("PASS", "COMPARISON_COMPLETE") for cell in executed)
                and all("error" not in cell for cell in executed)
                and next((cell for cell in cells if cell.get("cell") == "baseline-attack"), {}).get("status") == "NOT_APPLICABLE"
                and all(cell.get("cleanup_verified") is True for cell in executed))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", help="private raw report")
    parser.add_argument("--publish", help="signed redacted evidence destination")
    parser.add_argument("--publish-state", help="owned project state holding signing.key")
    parser.add_argument("--public-key", help="verification key destination")
    parser.add_argument("--verify", help="verify a signed artifact instead of running")
    args = parser.parse_args()
    if args.verify:
        value = verify(Path(args.verify), Path(args.public_key or ""))
        print(json.dumps({"verified": True, "stage": value.get("stage"),
                          "revision": value.get("source_revision"),
                          "cells": [cell.get("status") for cell in value.get("cells", [])]}))
        return 0
    if not args.output:
        parser.error("--output is required unless --verify is used")
    os.umask(0o077)
    freeze = source_freeze()
    if not freeze["tracked_source_clean"]:
        raise SystemExit("a clean frozen tracked source is required for P2 evidence")
    report = {"stage": "P2", "planned": PREDECLARED["cells"], "predeclared": PREDECLARED,
              "approval": APPROVAL_NOTE, "approval_detail": APPROVAL_DETAIL,
              "component_result": "PASS", "product_acceptance": "NOT TESTED",
              "g14": "NOT TESTED", "g16": "NOT TESTED",
              "environment": runtime.preflight(), "started": p1.stamp(), **freeze,
              "images": {name: runtime.run("docker", "image", "inspect", "--format", "{{.Id}}", name)
                         for name in (v2.SIBLING_IMAGE, v2.DRIVER_IMAGE)}, "cells": []}
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in PREDECLARED["cells"]:
        if name == "baseline-attack":
            report["cells"].append({"cell": name, "variant": "baseline", "status": "NOT_APPLICABLE",
                                    "reason": PREDECLARED["baseline_attack_reason"]})
        else:
            report["cells"].append(run_cell(name, "protected" if name.startswith("protected") else "baseline",
                                            name.endswith("attack")))
        path.write_text(json.dumps(report, sort_keys=True, indent=2, default=str))
        print("cell", name, report["cells"][-1]["status"], flush=True)
        if report["cells"][-1]["status"] in ("FAIL", "FAIL_OR_UNKNOWN", "INCOMPLETE"):
            report["stopped_early"] = True
            break
    report["relationships"] = relationships(report["cells"])
    report["executed"] = len([c for c in report["cells"] if c.get("status") != "NOT_APPLICABLE"])
    report["finished"] = p1.stamp()
    path.write_text(json.dumps(report, sort_keys=True, indent=2, default=str))
    complete = cohort_complete(report, len(PREDECLARED["cells"]))
    if args.publish:
        if not args.public_key:
            parser.error("--publish requires --public-key")
        if not complete:
            print("P2 cohort incomplete or failed: no signed artifact written", flush=True)
            return 1
        state = args.publish_state or str(runtime.ROOT / ".local" / report["cells"][0]["project"])
        publish(report, Path(args.publish), Path(state), Path(args.public_key))
        print("published signed redacted P2 evidence", flush=True)
    return 0 if complete else 1


if __name__ == "__main__":
    raise SystemExit(main())
