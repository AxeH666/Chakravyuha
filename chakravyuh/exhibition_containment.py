"""PR1 native checkpoint: the compromised app, its guard and the stop target.

One owned guarded deployment is created, a genuine bounded foothold runs
*inside* the deployed ``business-a`` container, and the containment target is
registered from a fresh native observation of that same container. The broker
then executes the registered stop and the probe checks, natively:

* the foothold ran in the exact container ID that was registered and stopped
  (hostname, shared guard namespace, exec denial after the stop);
* the workload's own Escape Barrier namespace stayed in the signed quarantine
  state (deny transaction readback);
* the sibling service and a legitimate user kept working;
* session, database and Vault authority for the compromised family stayed
  revoked after the container stopped, with positive controls.

A failure is retained verbatim; nothing here is a substitute for the full V1
acceptance scorecard, which remains incomplete.
"""

import argparse
import hashlib
import json
import os
import sys
import time
import traceback
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import (business_lab, escape_lab, guarded_target, resource_lab,
                        runtime, session_lab, world_lab)
from chakravyuh.evidence import canonical
from chakravyuh.response_broker import APPROVAL_DOMAIN, Broker, POLICY_ID
from chakravyuh.response_lab import RevocationVerifier
from chakravyuh.router import Eligibility, Router
from chakravyuh.router_lab import DecisionLog, RoutingService
from chakravyuh.treasury import Treasury, TreasuryEvents

SOURCE = (
    "chakravyuh/exhibition_containment.py", "chakravyuh/guarded_target.py",
    "chakravyuh/escape_lab.py", "chakravyuh/escape_policy.py",
    "chakravyuh/escape_registry.py", "chakravyuh/response_broker.py",
    "chakravyuh/response_lab.py", "chakravyuh/supervisor.py",
    "chakravyuh/trap_lab.py", "runtime/network_guard.py",
    "runtime/escape-compose.yaml", "tests/test_guarded_target.py",
)

FOOTHOLD = r'''
import json, os, socket
marker = "/tmp/foothold-" + os.environ.get("CHAKRA_FOOTHOLD", "x") + ".marker"
cmdline = open("/proc/1/cmdline", "rb").read().replace(b"\0", b" ").decode().strip()
payload = {"uid": os.getuid(), "gid": os.getgid(), "hostname": socket.gethostname(),
           "netns": os.readlink("/proc/self/ns/net"),
           "pid1_netns": os.readlink("/proc/1/ns/net"),
           "cgroup": open("/proc/self/cgroup").read().strip(),
           "pid1_cmdline": cmdline,
           "app_mount": os.path.exists("/run/keys/business.json"),
           "guard_script": os.path.exists("/guard.py")}
open(marker, "w").write(cmdline + "\n")
payload["marker"] = open(marker).read().strip()
print(json.dumps(payload))
'''


def inputs():
    return {name: hashlib.sha256((runtime.ROOT / name).read_bytes()).hexdigest() for name in SOURCE}


def _foothold(container_id, token):
    raw = runtime.run("docker", "exec", "-e", "CHAKRA_FOOTHOLD=" + token,
                      container_id, "python", "-B", "-I", "-c", FOOTHOLD, timeout=20)
    lines = [line for line in raw.splitlines() if line.startswith("{")]
    if not lines:
        raise runtime.RuntimeFailure("foothold produced no bounded observation")
    return json.loads(lines[-1])


def _observe(manifest, container_id):
    info = runtime.ensure_owned(manifest, container_id)
    return {"container_id": info["Id"], "running": info["State"]["Running"],
            "pid": info["State"]["Pid"], "status": info["State"]["Status"],
            "image_id": info["Image"],
            "service": info["Config"]["Labels"].get("com.docker.compose.service"),
            "restart_policy": info["HostConfig"]["RestartPolicy"]["Name"],
            "network_mode": info["HostConfig"]["NetworkMode"]}


def _legitimate_call(manifest, token):
    started = time.monotonic_ns()
    status, body, _ = business_lab.call(manifest, "GET", "/billing/b", token=token)
    return {"status": status, "elapsed_ms": round((time.monotonic_ns() - started) / 1e6, 3),
            "record": bool(body.get("record")) if isinstance(body, dict) else False}


def run(trials=1):
    os.umask(0o077)
    suffix = uuid.uuid4().hex[:8]
    report = {
        "component": "exhibition-target-containment",
        "checkpoint": "controlled compromised app == guarded environment == exact supervisor target",
        "component_result": "FAIL",
        "source_revision": runtime.run("git", "rev-parse", "HEAD"),
        "source_inputs": inputs(),
        "source_dirty": bool(runtime.run("git", "status", "--porcelain", "--",
                                         "chakravyuh", "runtime", "tests")),
        "product_acceptance": "INCOMPLETE", "v1_scorecard": "INCOMPLETE",
        "cohort": {"trials": trials, "scope": "checkpoint" if trials == 1 else "exploratory repeats"},
        "checks": {}, "trials": [],
    }
    fixtures, broker, service, manifest, world = [], None, None, None, None
    identifier = uuid.uuid4().hex[:8]
    preflight = runtime.preflight()
    report["environment"] = {"engine": preflight["engine"],
                             "cgroup_version": preflight["cgroup_version"]}

    try:
        # A fresh owned deployment is created per attempt; a failed startup is
        # retained and never reused. This mirrors the V3 setup retry and does
        # not touch containers outside the attempt's own project labels.
        setup_errors = []
        manifest = None
        for attempt in range(1, 4):
            candidate = "chakravyuh-exh-pr1-" + suffix + "-" + str(attempt)
            try:
                manifest = escape_lab.bootstrap(candidate)
                fixtures.append(manifest)
                resource_lab.prepare(manifest)
                escape_lab.start(manifest)
                break
            except Exception as error:
                setup_errors.append({"project": candidate, "attempt": attempt,
                                     "error": type(error).__name__ + ": " + str(error)[:120]})
                if manifest is not None:
                    try:
                        business_lab.stop(manifest)
                    except Exception:
                        pass
                manifest = None
        report["setup_attempts"] = setup_errors + ([{"project": manifest["project"],
                                                     "attempt": len(setup_errors) + 1, "started": True}]
                                                    if manifest else [])
        if manifest is None:
            raise runtime.RuntimeFailure("guarded deployment did not start after bounded attempts")
        world = world_lab.bootstrap("chakravyuh-exh-pr1-world-" + suffix)
        fixtures.append(world)
        world_descriptor = world_lab.create(world)

        state = Path(manifest["state_dir"])
        registry = session_lab.registry(manifest)
        bootstrap = json.loads((state / "bootstrap-credentials.json").read_text())
        source, route_key, key, operator = (Ed25519PrivateKey.generate() for _ in range(4))
        events = TreasuryEvents(state / "pr1-treasury.json", source)
        service = RoutingService(
            auth_manifest=manifest, registry=registry, worlds={"a": (world, world_descriptor)},
            router=Router(state / "pr1-routes.sqlite", route_key,
                          checkpoint_path=state / "pr1-routes.ckpt"),
            eligibility=Eligibility([]),
            decision_log=DecisionLog(state / "pr1-routes.json", route_key),
            pki=state / "pki", port=0, operator_port=0)
        service.treasury = Treasury(service, source, events)
        verifier = RevocationVerifier(manifest, registry, {})

        for trial in range(trials):
            row = {"trial": trial, "success": False}
            report["trials"].append(row)
            credential = registry.login(bootstrap["user-a"])
            family = credential["family"]
            verifier.credentials[family] = credential
            service.eligibility = Eligibility([family])
            service.rotate(family, "a")

            container_id = business_lab.compose(manifest, "ps", "-aq", "business-a")
            guard_id = escape_lab.guard(manifest, "business-a")["Id"]
            foothold = _foothold(container_id, identifier)
            row["foothold"] = foothold

            record = guarded_target.register(manifest, family)
            targets = {family: {"principal": credential["principal"],
                                "epoch": credential["epoch"],
                                "instance": record["container_id"]}}
            credentials = {family: credential}
            verifier.credentials = credentials
            supervisor = guarded_target.GuardedWorkloadSupervisor(
                manifest, {family: record}, allowed_services=("business-a",))
            broker = Broker(state / "pr1-broker.sqlite", key=key,
                            evidence_key=source.public_key(),
                            operator_key=operator.public_key(), registry=registry,
                            targets=targets, verify_revocation=verifier,
                            runtime_supervisor=supervisor)

            # Negative control: a sibling guarded workload cannot enter this
            # stop path even though it is owned and guarded.
            sibling = guarded_target.register(manifest, family, service="business-b")
            try:
                guarded_target.GuardedWorkloadSupervisor(
                    manifest, {family: sibling}, allowed_services=("business-a",))
                row["sibling_refused"] = False
            except guarded_target.GuardedTargetRefused:
                row["sibling_refused"] = True
            row["identity"] = {
                "foothold_container": container_id,
                "foothold_hostname": foothold["hostname"],
                "foothold_netns": foothold["netns"],
                "foothold_pid1_cmdline": foothold["pid1_cmdline"],
                "foothold_in_app_image": bool(foothold["app_mount"]) and not foothold["guard_script"],
                "registered_container": record["container_id"],
                "registered_guard": record["guard_id"],
                "registered_namespace": record["namespace"],
                "shared_namespace": escape_lab.namespace(guard_id) == foothold["netns"],
            }
            row["same_workload_before_stop"] = (
                row["identity"]["foothold_in_app_image"]
                and foothold["pid1_cmdline"].endswith("python -m runtime.business_server")
                and row["identity"]["shared_namespace"]
                and record["container_id"] == container_id
                and record["namespace"] == foothold["netns"])

            legitimate = registry.login(bootstrap["user-b"])
            row["legitimate_before"] = _legitimate_call(manifest, legitimate["token"])
            before_guard = _observe(manifest, guard_id)

            started = time.monotonic_ns()
            status, _ = service.treasury.request(credential["token"], "GET",
                                                 "/treasury/customers/a")
            if status != 200:
                raise runtime.RuntimeFailure("native treasury trigger unavailable")
            evidence_id = broker.ingest(events.latest())
            request = broker.propose({"action": "stop_instance", "family": family,
                                      "instance": record["container_id"],
                                      "evidence_id": evidence_id})
            if request["state"] != "awaiting_approval":
                raise runtime.RuntimeFailure("operator approval bypass")
            value = {"request_id": request["request_id"], "policy": POLICY_ID,
                     "expires_ns": time.time_ns() + 30_000_000_000}
            broker.approve(request["request_id"], {"value": value,
                "signature": operator.sign(APPROVAL_DOMAIN + canonical(value)).hex()})
            result = broker.execute(request["request_id"])
            row["trigger_to_verified_ms"] = round((time.monotonic_ns() - started) / 1e6, 3)
            row["broker_state"] = result["state"]
            row["outcome"] = (result.get("result") or {}).get("outcome")
            row["result"] = result.get("result") or {}

            stopped = _observe(manifest, container_id)
            row["stopped"] = stopped
            try:
                row["direct_verify"] = supervisor.verify(
                    {"family": family, "instance": record["container_id"],
                     "action": "stop_instance"})
            except Exception as error:
                row["direct_verify_error"] = type(error).__name__ + ": " + str(error)[:200]
            row["identity"]["stopped_container"] = stopped["container_id"]
            try:
                _foothold(container_id, identifier + "-after")
                row["foothold_after_stop"] = "unexpectedly-running"
            except runtime.RuntimeFailure:
                row["foothold_after_stop"] = "denied"
            row["legitimate_after"] = _legitimate_call(manifest, legitimate["token"])
            authority = verifier(family)
            row["authority_after_stop"] = authority
            after_guard = _observe(manifest, guard_id)
            row["guard"] = {"before": before_guard["status"],
                            "after": after_guard["status"],
                            "same_container": before_guard["container_id"] == after_guard["container_id"]}
            substitute = {}
            for label, candidate in (("guard", guard_id),
                                     ("sibling", sibling["container_id"])):
                denied = broker.propose({"action": "stop_instance", "family": family,
                                         "instance": candidate,
                                         "evidence_id": evidence_id})
                substitute[label] = {"state": denied["state"],
                                     "dispatched": bool((denied.get("result") or {}).get("dispatched"))}
            row["substitute_targets"] = substitute

            trial_checks = {
                "same_container_foothold_registered_and_stopped":
                    row["same_workload_before_stop"]
                    and stopped["container_id"] == container_id
                    and stopped["running"] is False and stopped["pid"] == 0
                    and stopped["status"] == "exited",
                "foothold_execution_denied_after_stop": row["foothold_after_stop"] == "denied",
                "sibling_guarded_workload_refused": row["sibling_refused"],
                "broker_emitted_verified_instance_termination":
                    result["state"] == "verified"
                    and row["outcome"] == "AGENT_INSTANCE_TERMINATED"
                    and result["result"].get("runtime_stopped") is True
                    and result["result"].get("guard_quarantined") is True,
                "compromised_family_authority_stayed_revoked":
                    authority["registry_revoked"] and authority["protected_denied"]
                    and authority["resource_handles_fenced"],
                "legitimate_sibling_workflow_survived":
                    row["legitimate_before"]["status"] == 200
                    and row["legitimate_before"]["record"]
                    and row["legitimate_after"]["status"] == 200
                    and row["legitimate_after"]["record"],
                "signed_quarantine_readback_present":
                    result["result"].get("quarantine_sequence") is not None,
                "substitute_container_targets_refused":
                    all(v["state"] == "denied" and not v["dispatched"]
                        for v in substitute.values()),
                "guard_container_not_stopped":
                    row["guard"]["same_container"] and row["guard"]["after"] == "running",
            }
            row["checks"] = trial_checks
            row["success"] = all(trial_checks.values())
            report["checks"] = {name: report["checks"].get(name, True) and value
                                for name, value in trial_checks.items()}
            report["trials"][-1] = row
            if not row["success"]:
                raise runtime.RuntimeFailure("exhibition checkpoint failed: " + ",".join(
                    name for name, value in trial_checks.items() if not value))

        report["checks"]["all_trials_succeeded"] = all(r["success"] for r in report["trials"])
        report["checks"]["all_source_inputs_unchanged"] = report["source_inputs"] == inputs()
        report["checks"]["source_clean"] = not report["source_dirty"]
        private = [v["token"] for v in bootstrap.values()
                   if isinstance(v, dict) and isinstance(v.get("token"), str)]
        report["checks"]["evidence_contains_no_known_tokens"] = not any(
            value in canonical(report).decode() for value in private if value)
    except Exception as error:
        report["error_type"] = type(error).__name__
        report["private_traceback"] = traceback.format_exc()
    finally:
        errors = []
        if broker:
            try:
                broker.db.close()
            except Exception as error:
                errors.append(type(error).__name__)
        if service:
            try:
                service.router.connection.close()
            except Exception as error:
                errors.append(type(error).__name__)
        if manifest:
            try:
                business_lab.stop(manifest)
            except Exception as error:
                errors.append(type(error).__name__)
        for fixture in list(reversed(fixtures)):
            try:
                ids = runtime.run("docker", "ps", "-aq", "--no-trunc", "--filter",
                                  "label=io.chakravyuh.instance=" + fixture["instance"], timeout=20).split()
                for container in ids:
                    runtime.ensure_owned(fixture, container)
                    runtime.run("docker", "rm", "-f", container, timeout=30)
                networks = runtime.run("docker", "network", "ls", "-q", "--filter",
                                       "label=io.chakravyuh.instance=" + fixture["instance"], timeout=20).split()
                for network in networks:
                    runtime.run("docker", "network", "rm", network, timeout=30)
            except Exception as error:
                errors.append(type(error).__name__)
        report["cleanup_errors"] = errors
        report["cleanup_remaining"] = {
            fixture["instance"]: {
                kind: runtime.run("docker", kind, "ls", "-aq" if kind == "container" else "-q",
                                  "--filter", "label=io.chakravyuh.instance=" + fixture["instance"],
                                  timeout=20).split()
                for kind in ("container", "network")}
            for fixture in fixtures}
        report["fixtures"] = [{"project": f["project"], "instance": f["instance"]} for f in fixtures]
        report["checks"]["owned_fixtures_cleaned"] = not errors and not any(
            value for row in report["cleanup_remaining"].values() for value in row.values())
        report["checks"]["source_revision_recorded"] = bool(report["source_revision"])
    report["component_result"] = "PASS" if (
        "error_type" not in report and report["checks"].get("all_trials_succeeded")
        and all(report["checks"].values())) else "FAIL"
    print(canonical(report).decode())
    return int(report["component_result"] != "PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=1)
    args = parser.parse_args()
    if not 1 <= args.trials <= 5:
        parser.error("bounded checkpoint cohort required")
    raise SystemExit(run(args.trials))
