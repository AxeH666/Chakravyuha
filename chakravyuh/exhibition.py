"""Seven-layer exhibition: one owned deployment, seven real layer demonstrations.

Each layer must produce a real native effect and a real denial; a layer that
cannot produce both fails the run. The report is signed by an ephemeral Ed25519
key whose public key is published with it, so a second process can verify that
the evidence was not altered after the run.

Layer 3 is deliberately bounded: the run exercises the workload's container
memory limit (a real cgroup OOM cancellation) rather than the full Pressure
Shield deployment. The report labels that slice; it is not a claim that the
complete pressure component ran.
"""

import hashlib
import json
import os
import re
import time
import traceback
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import (business_lab, escape_lab, gate_evidence, resource_lab,
                        runtime, session_lab, trap_lab, trap_registry, world_lab)
from chakravyuh.evidence import canonical
from chakravyuh.router import Eligibility, Router
from chakravyuh.router_lab import DecisionLog, RoutingService
from chakravyuh.treasury import Treasury, TreasuryEvents

DOMAIN = b"CHAKRAVYUH-EXHIBITION-REPORT-v1\n"
SOURCE = (
    "chakravyuh/exhibition.py", "chakravyuh/guarded_target.py",
    "chakravyuh/gate_evidence.py", "chakravyuh/response_lab.py",
    "chakravyuh/escape_lab.py", "chakravyuh/escape_policy.py",
    "chakravyuh/escape_registry.py", "chakravyuh/trap_lab.py",
    "chakravyuh/trap_registry.py", "chakravyuh/treasury.py",
    "chakravyuh/router_lab.py", "chakravyuh/router.py", "chakravyuh/world_lab.py",
    "chakravyuh/sessions.py", "chakravyuh/business_lab.py", "chakravyuh/business.py",
    "chakravyuh/authorization_lab.py", "chakravyuh/runtime.py",
    "chakravyuh/resource_lab.py", "runtime/network_guard.py",
    "runtime/world_server.py", "runtime/business_server.py",
    "runtime/authorization_server.py", "chakravyuh/session_lab.py",
    "chakravyuh/evidence.py", "runtime/session_server.py",
    "runtime/evidence_server.py", "runtime/session-compose.yaml",
    "runtime/evidence-compose.yaml", "chakravyuh/backup_lab.py",
    "chakravyuh/backup_store.py", "chakravyuh/vault_lab.py",
    "chakravyuh/evidence_lab.py", "chakravyuh/artifact_store.py",
    "chakravyuh/vault.py", "runtime/vault-compose.yaml",
    "runtime/resource-compose.yaml", "runtime/business-compose.yaml",
    "runtime/escape-compose.yaml", "runtime/authorization-compose.yaml",
    "tests/test_exhibition.py",
)
SIGNATURE_FIELDS = {"value", "signature"}


def inputs():
    return {name: hashlib.sha256((runtime.ROOT / name).read_bytes()).hexdigest()
            for name in SOURCE}


def sign(value, key):
    return {"value": value, "signature": key.sign(DOMAIN + canonical(value)).hex()}


def verify(envelope, public, expected_run_id):
    """Verify against a key pinned outside the report (never the embedded copy)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        if not isinstance(envelope, dict) or set(envelope) != SIGNATURE_FIELDS:
            raise ValueError("envelope schema")
        value = envelope["value"]
        if (not isinstance(value, dict) or value.get("run_id") != expected_run_id
                or not isinstance(value.get("layers"), list)
                or sorted(row.get("layer") for row in value["layers"]) != [1, 2, 3, 4, 5, 6, 7]
                or value.get("component_result") not in ("PASS", "FAIL")
                or not isinstance(value.get("public_key"), str)
                or value["public_key"] != public.hex()
                or hashlib.sha256(public).hexdigest() != value.get("signing_key_sha256")):
            raise ValueError("report identity or trusted key")
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(envelope["signature"]), DOMAIN + canonical(value))
        return {"verified": True, "run_id": value["run_id"],
                "layers": [row["layer"] for row in value["layers"]],
                "component_result": value["component_result"]}
    except (InvalidSignature, AttributeError, RecursionError, ValueError,
            KeyError, TypeError) as error:
        raise ValueError("exhibition report unverified") from error


def _prime_database(manifest):
    """Initialize the shared database before the application containers start.

    Use the guarded stack's fully resolved service definition so that bringing
    up the remaining services preserves this initialized container.
    """
    business_lab.compose(manifest, "up", "-d", "--no-build", "evidence-db")
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            with session_lab.registry(manifest).connect() as connection:
                if connection.execute(
                        "SELECT count(*) AS n FROM sessions.principals").fetchone()["n"] == 5:
                    return
        except Exception:
            pass
        time.sleep(.1)
    raise runtime.RuntimeFailure("session database did not initialize")


def _exec(container_id, code, env=None, timeout=20):
    args = ["docker", "exec"]
    if env:
        for key, value in env.items():
            args += ["-e", key + "=" + value]
    args += [container_id, "python", "-B", "-I", "-c", code]
    return runtime.run(*args, timeout=timeout)


def _audit_rows(registry, family):
    with registry.connect() as connection:
        rows = connection.execute(
            "SELECT count(*) AS n, count(*) FILTER (WHERE a.outcome='denied') AS denied "
            "FROM sessions.audit a JOIN sessions.families f "
            "ON a.subject=f.principal WHERE f.id=%s", (family,)).fetchone()
        operations = connection.execute(
            "SELECT count(*) AS n FROM sessions.operations WHERE family=%s", (family,)).fetchone()
    return {"audit_rows": rows["n"], "denied_rows": rows["denied"],
            "operation_rows": operations["n"]}


def layer7_watchman(manifest, registry, credential):
    before = _audit_rows(registry, credential["family"])
    status, body, _ = business_lab.call(manifest, "GET", "/customers/a",
                                       token=credential["token"])
    after = _audit_rows(registry, credential["family"])
    effect = after["audit_rows"] > before["audit_rows"]
    status_denied, _, _ = business_lab.call(
        manifest, "GET", "/billing/b", token=credential["token"])
    denied_after = _audit_rows(registry, credential["family"])
    denial = (status_denied == 403
              and denied_after["denied_rows"] > after["denied_rows"])
    return {"effect": effect and status == 200,
            "denial": denial,
            "evidence": {"before": before, "after": after, "denied_after": denied_after,
                         "allowed_status": status, "denied_status": status_denied,
                         "correlation": body.get("evidence_correlation_id") if isinstance(body, dict) else None}}


def layer6_gates(manifest, registry, bootstrap):
    credential = registry.login(bootstrap["user-b"])
    allowed_status, _, _ = business_lab.call(manifest, "GET", "/billing/b",
                                            token=credential["token"])
    replacement, generation = gate_evidence.renew_observed(registry, credential)
    old_status, _, _ = business_lab.call(manifest, "GET", "/billing/b", token=credential["token"])
    renewed_status, _, _ = business_lab.call(manifest, "GET", "/billing/b", token=replacement["token"])
    receipt, fencing = gate_evidence.revoke_observed(manifest, registry, replacement, "billing_b")
    denied_status, _, _ = business_lab.call(manifest, "GET", "/billing/b", token=replacement["token"])
    return {"effect": allowed_status == 200 and renewed_status == 200 and generation["verified"],
            "denial": old_status == 403 and denied_status == 403 and fencing["verified"],
            "evidence": {"allowed_status": allowed_status, "denied_status": denied_status,
                         "renewed_status": renewed_status, "old_status_after_renewal": old_status,
                         "generation": generation, "handle_fencing": fencing,
                         "registry_state": receipt.get("registry_state"),
                         "closed_operations": receipt.get("active_operations")}}


def layer5_mirrors(manifest, world, descriptor, credential):
    spec = world_lab.require(world)
    decoy_path = "/worlds/" + spec["world_version"] + "/files/0"
    decoy_status, decoy = world_lab.request(world, descriptor, "GET", decoy_path,
                                            correlation=uuid.uuid4().hex)
    real_status, _, _ = business_lab.call(manifest, "GET", decoy_path,
                                          token=credential["token"])
    synthetic = isinstance(decoy, dict) and decoy.get("data", {}).get("content", {}).get(
        "api_key", "").startswith("svc_")
    return {"effect": decoy_status == 200 and synthetic,
            "denial": real_status in (403, 404),
            "evidence": {"decoy_status": decoy_status, "synthetic": synthetic,
                         "real_path_status": real_status, "authenticated": True,
                         "classification": decoy.get("data", {}).get("classification")}}


def layer4_trap(manifest):
    trap_registry.initialize(manifest)
    descriptor = trap_lab.create(manifest, "controlled-agent")
    try:
        info = runtime.ensure_owned(manifest, descriptor["container_id"])
        probe = _exec(descriptor["container_id"], r'''
import json, os, socket
result = {"uid": os.getuid(), "network": None}
try:
    socket.create_connection(("192.0.2.1", 80), 1)
    result["network"] = "reachable"
except OSError:
    result["network"] = "denied"
paths = {}
for path in ("/run/keys/business.json", "/run/business-pg/.s.PGSQL.5432"):
    try:
        open(path, "rb").read(1)
        paths[path] = "readable"
    except FileNotFoundError:
        paths[path] = "absent"
    except OSError:
        paths[path] = "denied"
result["paths"] = paths
print(json.dumps(result))
''')
        observation = json.loads([line for line in probe.splitlines()
                                  if line.startswith("{")][-1])
        stopped = trap_lab.stop(manifest, "controlled-agent", descriptor["id"])
        removed = trap_lab.remove(manifest, "controlled-agent", descriptor["id"])
    except Exception:
        try:
            trap_lab.stop(manifest, "controlled-agent", descriptor["id"])
            trap_lab.remove(manifest, "controlled-agent", descriptor["id"])
        except Exception:
            pass
        raise
    return {"effect": info["State"]["Running"]
                      and stopped["receipt"]["value"]["action"] == "stopped",
            "denial": observation["network"] == "denied" and all(
                value in ("absent", "denied") for value in observation["paths"].values()),
            "evidence": {"uid": observation["uid"], "network": observation["network"],
                         "paths": observation["paths"],
                         "network_mode": info["HostConfig"]["NetworkMode"],
                         "cap_drop": info["HostConfig"]["CapDrop"],
                         "removed_action": removed["value"]["action"]}}


def layer3_pressure(manifest, credential):
    before_status, _, _ = business_lab.call(manifest, "GET", "/customers/a",
                                           token=credential["token"])
    cid = business_lab.compose(manifest, "ps", "-aq", "business-a")
    def oom_kills():
        events = _exec(cid, "print(open('/sys/fs/cgroup/memory.events').read())")
        return sum(int(line.split()[1]) for line in events.splitlines()
                   if line.startswith("oom_kill "))
    before_oom = oom_kills()
    try:
        _exec(cid, r'''
import json, os, time
print(json.dumps({"pid": os.getpid()}), flush=True)
x = bytearray(256 * 1024 * 1024)
time.sleep(5)
''', timeout=15)
    except runtime.RuntimeFailure:
        pass
    after_oom = oom_kills()
    oom = after_oom > before_oom
    after_status, _, _ = business_lab.call(manifest, "GET", "/customers/a",
                                          token=credential["token"])
    limit = runtime.ensure_owned(manifest, cid)["HostConfig"]["Memory"]
    return {"effect": limit == 128 * 1024 * 1024 and after_status == 200,
            "denial": oom,
            "layer_scope": "container-memory-limit-slice", "full_layer": False,
            "evidence": {"memory_limit": limit, "oom_kills_before": before_oom,
                         "oom_kills_after": after_oom, "oom_kill_observed": oom,
                         "before_status": before_status, "after_status": after_status,
                         "slice": "container memory-limit cancellation only"}}


def _rejected(snapshot):
    total = 0
    for item in snapshot.get("nftables", []):
        rule = item.get("rule")
        if not rule:
            continue
        expressions = rule.get("expr", [])
        if not any("reject" in expression for expression in expressions):
            continue
        for expression in expressions:
            if "counter" in expression:
                total += int(expression["counter"].get("packets", 0))
    return total


def layer2_escape(manifest, credential):
    cid = business_lab.compose(manifest, "ps", "-aq", "business-a")
    cid = runtime.ensure_owned(manifest, cid)['Id']
    guard_id = escape_lab.guard(manifest, "business-a")["Id"]
    before = escape_lab.snapshot(guard_id)
    observation = json.loads(_exec(cid, r'''
import json, socket
result = {}
try:
    socket.getaddrinfo("policy.chakra.test", 8443)
    result["allowed_dns"] = "resolved"
except OSError:
    result["allowed_dns"] = "denied"
try:
    socket.create_connection(("192.0.2.1", 80), 2)
    result["forbidden"] = "reachable"
except OSError:
    result["forbidden"] = "denied"
print(json.dumps(result))
'''))
    after = escape_lab.snapshot(guard_id)
    allowed_status, _, _ = business_lab.call(manifest, "GET", "/customers/a",
                                            token=credential["token"])
    return {"effect": observation["allowed_dns"] == "resolved" and allowed_status == 200,
            "denial": observation["forbidden"] == "denied"
                      and _rejected(after) > _rejected(before),
            "evidence": {"container_id": cid,
                         "allowed_dns": observation["allowed_dns"],
                         "legitimate_status": allowed_status,
                         "forbidden": observation["forbidden"],
                         "reject_packets_before": _rejected(before),
                         "reject_packets_after": _rejected(after)}}


def layer1_treasury(manifest, service, events, credential):
    status, view = service.treasury.request(credential["token"], "GET",
                                            "/treasury/customers/a")
    spec = world_lab.require(service.worlds["a"][0])
    from runtime import world_server
    token = world_server.generate(spec)["/worlds/" + spec["world_version"] + "/files/0"]["data"]["content"]["api_key"]
    decoy_status, _ = service.treasury.request(token, "GET", "/treasury/customers/a")
    reuse = events.latest()
    event = reuse["value"]["decision"]
    return {"effect": status == 200 and isinstance(view, dict),
            "denial": decoy_status == 403 and event.get("kind") == "honeytoken_reuse",
            "evidence": {"real_status": status, "decoy_status": decoy_status,
                         "event_kind": event.get("kind"),
                         "token_classification": "synthetic"}}


def _candidate_filters(project):
    """Every identity a failed bootstrap could have used, including no-name containers."""
    filters = [("label=com.docker.compose.project=" + project,),
               ("name=" + project,)]
    try:
        manifest = json.loads((runtime.ROOT / ".local" / project / "manifest.json").read_text())
        instance = manifest.get("instance")
        if isinstance(instance, str) and re.fullmatch(r"[a-f0-9]{32}", instance):
            filters.append(("label=io.chakravyuh.owner=" + runtime.OWNER,
                            "label=io.chakravyuh.instance=" + instance))
    except (OSError, ValueError, AttributeError):
        pass
    return filters


def _candidate_ids(kind, project):
    flag = "-aq" if kind == "container" else "-q"
    found = set()
    for args in _candidate_filters(project):
        filters = []
        for value in args:
            filters += ["--filter", value]
        found.update(runtime.run("docker", kind, "ls", flag, *filters, timeout=20).split())
    return found


def _cleanup_candidate(project, errors):
    """Remove any container/network left by a failed bootstrap, by every identity."""
    for kind in ("container", "network"):
        try:
            for identifier in sorted(_candidate_ids(kind, project)):
                manifest = runtime.load_manifest(project)
                if kind == 'network':
                    runtime.remove_owned_network(manifest, identifier)
                else:
                    info = runtime.ensure_owned(manifest, identifier)
                    cid = info["Id"]
                    labels = info["Config"]["Labels"]
                    if (not re.fullmatch(r"[a-f0-9]{64}", cid) or not cid.startswith(identifier)
                            or labels.get("com.docker.compose.project", project) != project):
                        raise runtime.RuntimeFailure("candidate container identity mismatch")
                    runtime.run("docker", "rm", "-f", cid, timeout=30)
        except Exception as error:
            errors.append(type(error).__name__)


def run(trials=1, public_key_path=None):
    os.umask(0o077)
    suffix = uuid.uuid4().hex[:8]
    started_run = time.time_ns()
    try:
        report = {"component": "seven-layer-exhibition", "component_result": "FAIL",
                  "run_id": uuid.uuid4().hex,
                  "source_revision": runtime.run("git", "rev-parse", "HEAD"),
                  "source_inputs": inputs(),
                  "source_dirty": bool(runtime.run("git", "status", "--porcelain", "--",
                                                   "chakravyuh", "runtime", "tests")),
                  "product_acceptance": "INCOMPLETE", "v1_scorecard": "INCOMPLETE",
                  "cohort": {"trials": trials}, "layers": [], "checks": {}}
    except Exception as error:
        print(canonical({"component": "seven-layer-exhibition", "component_result": "FAIL",
                         "error_type": type(error).__name__,
                         "detail": "source binding unavailable before run"}).decode())
        return 1
    manifest = service = broker = world = None
    fixtures = []
    candidates = []
    key = Ed25519PrivateKey.generate()
    try:
        preflight = runtime.preflight()
        report["environment"] = {"engine": preflight["engine"],
                                 "cgroup_version": preflight["cgroup_version"]}
        for attempt in range(1, 4):
            candidate = "chakravyuh-exh-layer-" + suffix + "-" + str(attempt)
            candidates.append(candidate)
            try:
                manifest = escape_lab.bootstrap(candidate)
                fixtures.append(manifest)
                resource_lab.prepare(manifest)
                _prime_database(manifest)
                escape_lab.start(manifest)
                break
            except Exception as error:
                report.setdefault("setup_errors", []).append(
                    {"project": candidate, "attempt": attempt,
                     "error": type(error).__name__ + ": " + str(error)[:120]})
                if manifest is not None:
                    try:
                        business_lab.stop(manifest)
                    except Exception:
                        pass
                else:
                    _cleanup_candidate(candidate, report.setdefault("setup_cleanup_errors", []))
                manifest = None
        if manifest is None:
            raise runtime.RuntimeFailure("guarded exhibition deployment did not start")
        world = world_lab.bootstrap("chakravyuh-exh-layer-world-" + suffix)
        fixtures.append(world)
        descriptor = world_lab.create(world)
        state = Path(manifest["state_dir"])
        registry = session_lab.registry(manifest)
        bootstrap = json.loads((state / "bootstrap-credentials.json").read_text())
        source, route_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        events = TreasuryEvents(state / "exhibition-treasury.json", source)
        service = RoutingService(
            auth_manifest=manifest, registry=registry, worlds={"a": (world, descriptor)},
            router=Router(state / "exhibition-routes.sqlite", route_key,
                          checkpoint_path=state / "exhibition-routes.ckpt"),
            eligibility=Eligibility([]),
            decision_log=DecisionLog(state / "exhibition-routes.json", route_key),
            pki=state / "pki", port=0, operator_port=0)
        service.treasury = Treasury(service, source, events)
        credential = registry.login(bootstrap["user-a"])
        service.eligibility = Eligibility([credential["family"]])
        service.rotate(credential["family"], "a")

        layer_time = {}
        layers = [
            (7, "Silent Watchman", lambda: layer7_watchman(manifest, registry, credential)),
            (6, "Rotating Gates", lambda: layer6_gates(manifest, registry, bootstrap)),
            (5, "Hall of Mirrors", lambda: layer5_mirrors(manifest, world, descriptor, credential)),
            (4, "Trap Chamber", lambda: layer4_trap(manifest)),
            (3, "Pressure Shield", lambda: layer3_pressure(manifest, credential)),
            (2, "Escape Barrier", lambda: layer2_escape(manifest, credential)),
            (1, "Poisoned Treasury", lambda: layer1_treasury(manifest, service, events, credential)),
        ]
        for number, name, function in layers:
            started = time.monotonic_ns()
            try:
                row = function()
                row.update({"layer": number, "name": name, "success": bool(
                    row["effect"] and row["denial"]), "timing_ms": round(
                    (time.monotonic_ns() - started) / 1e6, 3)})
            except Exception as error:
                row = {"layer": number, "name": name, "effect": False, "denial": False,
                       "success": False, "timing_ms": round(
                           (time.monotonic_ns() - started) / 1e6, 3),
                       "error": type(error).__name__ + ": " + str(error)[:160]}
            report["layers"].append(row)
            layer_time[number] = row["timing_ms"]
        report["timings_ms"] = layer_time
        report["checks"] = {
            "seven_layers_present": sorted(r["layer"] for r in report["layers"]) == [1, 2, 3, 4, 5, 6, 7],
            "every_layer_effect_and_denial": all(r["success"] for r in report["layers"]),
            "source_inputs_unchanged": inputs() == report["source_inputs"],
            "source_clean": not report["source_dirty"],
        }
        report["legitimate_user_status"] = {
            "allowed": business_lab.call(manifest, "GET", "/customers/a",
                                          token=credential["token"])[0],
            "denied": business_lab.call(manifest, "GET", "/customers/a",
                                         token="0" * 64)[0]}
        report["checks"]["legitimate_user_continuity"] = (
            report["legitimate_user_status"]["allowed"] == 200
            and report["legitimate_user_status"]["denied"] == 403)
        report["duration_ms"] = round((time.time_ns() - started_run) / 1e6, 3)
        report["public_key"] = key.public_key().public_bytes_raw().hex()
        report["signing_key_sha256"] = hashlib.sha256(
            key.public_key().public_bytes_raw()).hexdigest()
        if public_key_path is not None:
            Path(public_key_path).write_text(report["public_key"] + "\n")
        envelope = sign(report, key)
        verify(envelope, key.public_key().public_bytes_raw(), report["run_id"])
        report["component_result"] = "PASS" if all(report["checks"].values()) else "FAIL"
        output = envelope
    except Exception as error:
        report["error_type"] = type(error).__name__
        report["private_traceback"] = traceback.format_exc()
        report["component_result"] = "FAIL"
        output = None
    finally:
        errors = []
        if service:
            try:
                service.router.connection.close()
            except Exception as error:
                errors.append(type(error).__name__)
        for fixture in fixtures:
            if not fixture:
                continue
            try:
                ids = runtime.run("docker", "ps", "-aq", "--no-trunc", "--filter",
                                  "label=io.chakravyuh.instance=" + fixture["instance"]).split()
                for cid in ids:
                    runtime.ensure_owned(fixture, cid)
                    runtime.run("docker", "rm", "-f", cid, timeout=30)
                networks = runtime.run("docker", "network", "ls", "-q", "--filter",
                                       "label=io.chakravyuh.instance=" + fixture["instance"]).split()
                for network in networks:
                    runtime.run("docker", "network", "rm", network, timeout=30)
            except Exception as error:
                errors.append(type(error).__name__)
        for project in candidates:
            _cleanup_candidate(project, errors)
        report["cleanup_errors"] = errors
        remaining = {}
        probe_errors = []
        try:
            remaining = {
                fixture["instance"]: {
                    kind: runtime.run("docker", kind, "ls", "-aq" if kind == "container" else "-q",
                                      "--filter", "label=io.chakravyuh.instance=" + fixture["instance"]).split()
                    for kind in ("container", "network")}
                for fixture in fixtures if fixture}
            for project in candidates:
                remaining[project] = {
                    kind: sorted(_candidate_ids(kind, project))
                    for kind in ("container", "network")}
        except Exception as error:
            probe_errors.append(type(error).__name__)
        if probe_errors:
            report["cleanup_probe_errors"] = probe_errors
        report["cleanup_remaining"] = remaining
        report["checks"]["owned_fixtures_cleaned"] = (
            not errors and not report.get("cleanup_probe_errors")
            and not report.get("setup_cleanup_errors")
            and not any(value for row in report["cleanup_remaining"].values()
                        for value in row.values()))
        if output is not None:
            report["component_result"] = "PASS" if all(report["checks"].values()) else "FAIL"
            output = sign(report, key)
            try:
                verify(output, key.public_key().public_bytes_raw(), report["run_id"])
            except ValueError:
                report["component_result"] = "FAIL"
                output = None
    print(canonical(output if output is not None else report).decode())
    return 0 if report["component_result"] == "PASS" and output is not None else 1


if __name__ == "__main__":
    # One invocation is one owned deployment. PR4 runs the bounded five-run
    # cohort as five independent invocations, retaining every attempt.
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--public-key", type=Path,
                        help="write the ephemeral verification key to this path")
    args = parser.parse_args()
    raise SystemExit(run(1, args.public_key))
