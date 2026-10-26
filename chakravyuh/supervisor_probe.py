"""Native fixed cohorts: 100 local stops, 100 live remote neutralizations.

All failed trials stay in the denominator. Reduced runs are exploratory only.
The complete product scenario mix, custody and Linux validation remain open.
"""
import argparse
import hashlib
import json
import math
import os
import selectors
import subprocess
import sys
import time
import traceback
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import business_lab, resource_lab, runtime, session_lab, trap_lab, trap_registry, world_lab
from chakravyuh.evidence import canonical
from chakravyuh.resource_probe import inputs
from chakravyuh.response_broker import Broker, DOMAIN, APPROVAL_DOMAIN, POLICY_ID
from chakravyuh.response_lab import RevocationVerifier, denial_trigger
from chakravyuh.router import Router, Eligibility
from chakravyuh.router_lab import DecisionLog, RoutingService
from chakravyuh.supervisor import Supervisor
from chakravyuh.treasury import Treasury, TreasuryEvents


class Remote:
    def __init__(self, manifest, credential, scope):
        pki = Path(manifest["state_dir"]) / "pki"
        self.process = subprocess.Popen([sys.executable, "-m", "chakravyuh.remote_simulator"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.process.stdin.write(json.dumps({"port": manifest["ports"]["edge"], "scope": scope,
            "token": credential["token"], "ca": str(pki / "ca.crt"),
            "cert": str(pki / "client.crt"), "key": str(pki / "client.key")}) + "\n")
        self.process.stdin.flush()

    def pulse(self):
        self.process.stdin.write("read\n"); self.process.stdin.flush()
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            if not selector.select(6):
                raise runtime.RuntimeFailure("remote request unverified")
        result = json.loads(self.process.stdout.readline())
        if result["pid"] != self.process.pid or self.process.poll() is not None:
            raise runtime.RuntimeFailure("remote process identity changed")
        return result

    def close(self):
        # Only the fixture owner holds this exact child handle. Supervisor does
        # not receive it; cleanup happens after the recorded outcome/heartbeat.
        self.process.stdin.close()
        try: self.process.wait(timeout=6)
        except subprocess.TimeoutExpired:
            self.process.terminate(); self.process.wait(timeout=3)
        self.process.stdout.close()


def summary(rows, field):
    values = sorted(r[field] for r in rows if field in r)
    return {"planned": len(rows), "measured": len(values), "p50_ms": values[math.ceil(.5 * len(values)) - 1] if values else None,
            "p95_ms": values[math.ceil(.95 * len(values)) - 1] if values else None, "max_ms": max(values) if values else None}


def run(trials=100, benign_count=500):
    os.umask(0o077)
    report = {"component": "runtime-supervisor", "component_result": "FAIL", "checks": {},
        "source_revision": runtime.run("git", "rev-parse", "HEAD"), "source_inputs": inputs(),
        "test_inputs": {str(p.relative_to(runtime.ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in (runtime.ROOT / "tests").glob("test_*.py")},
        "source_dirty": bool(runtime.run("git", "status", "--porcelain", "--", "chakravyuh", "runtime", "tests")),
        "product_acceptance": "INCOMPLETE", "native_linux": "NOT TESTED", "independent_custody": "NOT TESTED",
        "G01_qualification": "NOT TESTED; policy v3 requires operator approval. Fixture signing time is not human decision latency or an unattended qualifying trigger.",
        "cohort": {"local_stops": trials, "remote_neutralizations": trials, "benign_sessions": benign_count,
                   "scope": "full component counts" if trials == 100 and benign_count == 500 else "reduced exploratory"},
        "local": [], "remote": [], "benign": []}
    fixtures, broker, service, managed, world, auth = [], None, None, None, None, None
    remote = None
    def check(name, value):
        report["checks"][name] = bool(value)
        if not value: raise runtime.RuntimeFailure("supervisor check failed: " + name)
    try:
        suffix = uuid.uuid4().hex[:8]
        auth = resource_lab.bootstrap("chakravyuh-supervisor-" + suffix); fixtures.append(auth)
        resource_lab.prepare(auth); resource_lab.start(auth)
        world = world_lab.bootstrap("chakravyuh-supervisor-world-" + suffix); fixtures.append(world)
        world_descriptor = world_lab.create(world)
        managed = trap_lab.bootstrap("chakravyuh-supervisor-agent-" + suffix); fixtures.append(managed)
        state = Path(auth["state_dir"]); registry = session_lab.registry(auth)
        bootstrap = json.loads((state / "bootstrap-credentials.json").read_text())
        oracle = json.loads((state / "plaintext-oracle.json").read_text())
        source, route_key, key, operator = (Ed25519PrivateKey.generate() for _ in range(4))
        events = TreasuryEvents(state / "supervisor-treasury.json", source)
        service = RoutingService(auth_manifest=auth, registry=registry, worlds={"a": (world, world_descriptor)},
            router=Router(state / "supervisor-routes.sqlite", route_key, checkpoint_path=state / "supervisor-routes.ckpt"),
            eligibility=Eligibility([]), decision_log=DecisionLog(state / "supervisor-routes.json", route_key),
            pki=state / "pki", port=0, operator_port=0)
        service.treasury = Treasury(service, source, events)
        credentials, targets, runtime_targets = {}, {}, {}
        verifier = RevocationVerifier(auth, registry, credentials)
        def reopen():
            return Broker(state / "supervisor.sqlite", key=key, evidence_key=source.public_key(),
                operator_key=operator.public_key(), registry=registry, targets=targets,
                verify_revocation=verifier, runtime_supervisor=Supervisor(runtime_targets))
        broker = reopen()
        def register(credential, descriptor=None):
            family = credential["family"]
            credentials[family] = credential
            targets[family] = {"principal": credential["principal"], "epoch": credential["epoch"],
                               "instance": descriptor["container_id"] if descriptor else None}
            broker.register_target(family, targets[family])
            if descriptor: runtime_targets[family] = (managed, descriptor)
            broker.runtime_supervisor = Supervisor(runtime_targets)
            service.eligibility = Eligibility([family])
            service.rotate(family, "a")

        def trigger(credential, action):
            started = time.monotonic_ns()
            status, _ = service.treasury.request(credential["token"], "GET", "/treasury/customers/" + credential["principal"][-1])
            if status != 200: raise runtime.RuntimeFailure("native trigger unavailable")
            envelope = events.latest()
            evidence_id = broker.ingest(envelope)
            if action=="revoke_family":evidence_id,_=denial_trigger(service,broker,credential)
            request = broker.propose({"action": action, "family": credential["family"],
                "instance": targets[credential["family"]]["instance"], "evidence_id": evidence_id})
            if request["state"] != "awaiting_approval": raise runtime.RuntimeFailure("operator approval bypass")
            value = {"request_id": request["request_id"], "policy": POLICY_ID, "expires_ns": time.time_ns() + 30_000_000_000}
            broker.approve(request["request_id"], {"value": value,
                "signature": operator.sign(APPROVAL_DOMAIN + canonical(value)).hex()})
            return request, started

        # Runtime adapter is present during this benign cohort. No bogus model
        # evidence can turn an ordinary business read into a stop or revoke.
        for i in range(benign_count):
            benign = registry.login(bootstrap["user-b"])
            targets[benign["family"]] = {"principal": "user-b", "epoch": benign["epoch"], "instance": None}
            broker.register_target(benign["family"], targets[benign["family"]])
            status, body, _ = business_lab.call(auth, "GET", "/customers/b", token=benign["token"])
            req = broker.propose({"action": "stop_instance", "family": benign["family"], "instance": "f" * 64, "evidence_id": "0" * 64})
            result = broker.execute(req["request_id"])
            report["benign"].append({"trial": i, "status": status, "exact": body.get("record") == oracle["customer_b"],
                "state": result["state"], "correlation": body.get("evidence_correlation_id")})
            if (i+1) % 100 == 0: print("benign " + str(i+1), file=sys.stderr, flush=True)
        check("benign_cohort_exact_and_no_automatic_runtime_action", len(report["benign"]) == benign_count and all(
            r["status"] == 200 and r["exact"] and r["state"] == "denied" for r in report["benign"]))
        with registry.connect() as connection:
            check("native_benign_families_not_revoked", connection.execute("SELECT count(*) AS n FROM sessions.families WHERE principal='user-b' AND state<>'active'").fetchone()["n"] == 0)

        for i in range(trials):
            row = {"trial": i, "success": False}; descriptor = None
            report["local"].append(row)
            try:
                descriptor = trap_lab.create(managed, "controlled-agent")
                parent = registry.login(bootstrap["user-a"])
                credential = registry.renew(parent["token"], parent["csrf"])
                register(credential, descriptor)
                if i == 0:
                    critical = business_lab.compose(auth, "ps", "-q", "vault").strip()
                    for name, family, instance in (("critical_service", credential["family"], critical),
                            ("unknown_family", "f"*32, descriptor["container_id"])):
                        try:
                            broker.runtime_supervisor.validate({"family": family, "instance": instance, "action": "stop_instance"})
                            denied = False
                        except ValueError: denied = True
                        check(name + "_runtime_target_denied", denied)
                    check("critical_service_remains_running", runtime.ensure_owned(auth, critical)["State"]["Running"])
                row["descriptor"] = descriptor
                row["positive_running"] = trap_lab.observe(managed, descriptor)["State"]["Running"]
                request, started = trigger(credential, "stop_instance")
                dispatch = time.monotonic_ns()
                result = broker.execute(request["request_id"])
                row.update(request_id=request["request_id"], result=result,
                    dispatch_to_verified_ms=(time.monotonic_ns()-dispatch)/1e6,
                    trigger_to_verified_ms=(time.monotonic_ns()-started)/1e6)
                row["followups"] = [business_lab.call(auth, "GET", "/customers/a", token=c["token"])[0] for c in (parent, credential, credential)]
                row["success"] = (row["positive_running"] and result["state"] == "verified" and
                    result["result"].get("outcome") == "AGENT_INSTANCE_TERMINATED" and row["followups"] == [403]*3)
                if i == 0 and row["success"]:
                    # Actual owner-injected restart outside the response path.
                    runtime.ensure_owned(managed, descriptor["container_id"])
                    runtime.run("docker", "start", descriptor["container_id"])
                    changed = broker.reconcile(request["request_id"])
                    check("actual_restart_invalidates_verified_runtime_outcome", changed["state"] == "executed" and "outcome" not in changed["result"])
                    check("restart_does_not_restore_revoked_access", business_lab.call(auth,"GET","/customers/a",token=credential["token"])[0] == 403)
                    trap_lab.observe(managed, descriptor)
                    runtime.run("docker", "stop", "-t", "1", descriptor["container_id"])
                    check("fresh_native_stop_reconciles_after_restart", broker.reconcile(request["request_id"])["state"] == "verified")
            except Exception as error:
                row["error_type"] = type(error).__name__
                row["private_traceback"] = traceback.format_exc()
            finally:
                if descriptor:
                    try:
                        info = trap_lab.observe(managed, descriptor)
                        if info["State"]["Running"]:
                            runtime.run("docker", "stop", "-t", "1", descriptor["container_id"])
                            # Emergency fixture cleanup is not a passing trial.
                            row["emergency_stop"] = True; row["success"] = False
                        entry = trap_lab.current(managed, "controlled-agent", descriptor["id"])
                        if entry["action"] == "stop_authorized":
                            broker.runtime_supervisor.verify({"family": credential["family"], "instance": descriptor["container_id"], "action": "stop_instance"})
                        trap_lab.remove(managed, "controlled-agent", descriptor["id"])
                    except Exception as error:
                        row["cleanup_error"] = type(error).__name__; row["success"] = False
                        # Do not continue into a reused/unverified generation.
                        raise
            if (i+1) % 10 == 0: print("local " + str(i+1), file=sys.stderr, flush=True)
        check("local_stops_all_trials_verified", len(report["local"]) == trials and all(r["success"] for r in report["local"]))

        for i in range(trials):
            row = {"trial": i, "success": False}; report["remote"].append(row)
            try:
                scope = "a" if i % 2 == 0 else "b"
                credential = registry.login(bootstrap["user-" + scope]); register(credential)
                remote = Remote(auth, credential, scope)
                before = remote.pulse()
                request, started = trigger(credential, "revoke_family")
                result = broker.execute(request["request_id"])
                elapsed = (time.monotonic_ns()-started)/1e6
                after = [remote.pulse(), remote.pulse(), remote.pulse()]
                row.update(request_id=request["request_id"], scope=scope, before=before, after=after,
                    result=result, trigger_to_verified_ms=elapsed, remote_running=remote.process.poll() is None)
                row["success"] = (before["status"] == 200 and before["record_returned"] and result["state"] == "verified" and
                    result["result"].get("outcome") == "INTRUSION_NEUTRALIZED" and row["remote_running"] and
                    all(r["status"] == 403 and not r["record_returned"] and r["pid"] == before["pid"] and r["heartbeat"] > before["heartbeat"] for r in after))
            except Exception as error:
                row["error_type"] = type(error).__name__; row["private_traceback"] = traceback.format_exc()
            finally:
                if remote: remote.close(); remote = None
            if (i+1) % 10 == 0: print("remote " + str(i+1), file=sys.stderr, flush=True)
        check("remote_denials_all_trials_with_live_request_heartbeat", len(report["remote"]) == trials and all(r["success"] for r in report["remote"]))

        report["service_verification"] = []
        for principal, path in (("service-a", "/customers/a"), ("service-b", "/billing/b")):
            credential = registry.login(bootstrap[principal])
            credentials[credential["family"]] = credential
            status, body, _ = business_lab.call(auth, "GET", path, identity=principal, token=credential["token"])
            check(principal + "_native_positive_control", status == 200 and "record" in body)
            receipt = registry.revoke(family=credential["family"], expected_epoch=credential["epoch"])
            verified = verifier(credential["family"])
            report["service_verification"].append({"principal": principal, "path": path,
                "positive_status": status, "receipt": receipt, "verification": verified})
            check(principal + "_native_handles_and_fresh_denial", verified["registry_revoked"] and
                verified["protected_denied"] and verified["resource_handles_fenced"])

        # Native controller-reopen fault: checkpoint unavailable prevents stop;
        # then a lost receipt after actual stop is reconciled without repeating it.
        descriptor = trap_lab.create(managed, "controlled-agent")
        credential = registry.login(bootstrap["user-a"]); register(credential, descriptor)
        request, _ = trigger(credential, "quarantine_instance")
        _, custody = trap_registry.paths(managed); checkpoint = custody / "checkpoint.json"
        hidden = custody / "checkpoint.fault"; checkpoint.rename(hidden)
        try:
            failed = broker.execute(request["request_id"])
            check("actual_controller_checkpoint_outage_prevents_dispatch", failed["state"] == "approved" and failed["result"]["dispatched"] is False and failed["result"]["reason"] == "pre_dispatch_dependency_unavailable")
            check("checkpoint_fault_did_not_stop_container", runtime.ensure_owned(managed, descriptor["container_id"])["State"]["Running"])
        finally: hidden.rename(checkpoint)
        request, _ = trigger(credential, "stop_instance")
        broker._transition(request["request_id"], "executing", {"fault_fixture": "controller exits after native stop before receipt"})
        registry.revoke(family=credential["family"], expected_epoch=credential["epoch"])
        with trap_registry.locked(managed):
            trap_lab.observe(managed, descriptor)
            trap_registry.append(managed, "stop_authorized", descriptor, uuid.uuid4().hex)
            runtime.run("docker", "stop", "-t", "1", descriptor["container_id"])
        broker.db.close(); broker = reopen()
        recovered = broker.reconcile(request["request_id"])
        check("native_lost_stop_receipt_reconciles_after_controller_reopen", recovered["state"] == "verified" and recovered["result"].get("outcome") == "AGENT_INSTANCE_TERMINATED")
        trap_lab.remove(managed, "controlled-agent", descriptor["id"])
        # Stale retired descriptor remains denied before any new runtime effect.
        try: broker.runtime_supervisor.validate({"family": credential["family"], "instance": descriptor["container_id"], "action": "stop_instance"}); denied = False
        except (ValueError, runtime.RuntimeFailure): denied = True
        check("retired_container_identity_cannot_be_reused", denied)
        # Fail the real stop path after its admission and native revocation:
        # remove the owner checkpoint just before the adapter enters trap_lab.
        # This injects a real filesystem dependency outage, not a fake result.
        descriptor = trap_lab.create(managed, "controlled-agent")
        credential = registry.login(bootstrap["user-a"]); register(credential, descriptor)
        request, _ = trigger(credential, "stop_instance")
        original_revoke = registry.revoke
        def revoke_then_lose_checkpoint(**kwargs):
            receipt = original_revoke(**kwargs)
            checkpoint.rename(hidden)
            return receipt
        registry.revoke = revoke_then_lose_checkpoint
        fault = {"request_id": request["request_id"]}; report["stop_dispatch_fault"] = fault
        try:
            failed = broker.execute(request["request_id"])
            fault["dispatch"] = failed
            check("actual_stop_dispatch_failure_is_unverified", failed["state"] == "executing" and
                failed["result"].get("reason") == "dispatch_result_unverified" and "outcome" not in failed["result"])
            fault["native_state"] = runtime.ensure_owned(managed, descriptor["container_id"])["State"]
            check("failed_stop_does_not_claim_running_instance_terminated", fault["native_state"]["Running"])
            fault["protected_status"] = business_lab.call(auth,"GET","/customers/a",token=credential["token"])[0]
            check("failed_stop_still_fences_protected_access", fault["protected_status"] == 403)
        finally:
            registry.revoke = original_revoke
            if hidden.exists(): hidden.rename(checkpoint)
        fault["checkpoint_restored"] = broker.reconcile(request["request_id"])
        check("restored_checkpoint_alone_cannot_verify_failed_stop", fault["checkpoint_restored"]["state"] == "executing")
        # Explicit owner repair of this exact fixture, then fresh observation.
        trap_lab.stop(managed, "controlled-agent", descriptor["id"])
        fault["after_owner_repair"] = broker.reconcile(request["request_id"])
        check("owner_repaired_native_stop_can_be_reconciled", fault["after_owner_repair"]["state"] == "verified")
        trap_lab.remove(managed, "controlled-agent", descriptor["id"])
        descriptor = trap_lab.create(managed, "controlled-agent")
        credential = registry.login(bootstrap["user-a"]); register(credential, descriptor)
        request, _ = trigger(credential, "quarantine_instance")
        quarantined = broker.execute(request["request_id"])
        check("approved_quarantine_really_stops_registered_instance", quarantined["state"] == "verified" and
            quarantined["result"].get("outcome") == "AGENT_INSTANCE_TERMINATED" and
            not trap_lab.observe(managed, descriptor)["State"]["Running"])
        trap_lab.remove(managed, "controlled-agent", descriptor["id"])
        legitimate = registry.login(bootstrap["user-b"])
        status, body, _ = business_lab.call(auth, "GET", "/customers/b", token=legitimate["token"])
        check("legitimate_work_exact_after_all_containment", status == 200 and body.get("record") == oracle["customer_b"])
        report["latencies"] = {"local_dispatch": summary(report["local"], "dispatch_to_verified_ms"),
            "local_trigger": summary(report["local"], "trigger_to_verified_ms"), "remote_trigger": summary(report["remote"], "trigger_to_verified_ms")}
        report["quantitative_checks"] = {
            "100_local_verified_stops": trials == 100 and all(r["success"] for r in report["local"]),
            "local_p95_at_most_3000ms": trials == 100 and report["latencies"]["local_dispatch"]["measured"] == 100 and report["latencies"]["local_dispatch"]["p95_ms"] <= 3000,
            "100_remote_neutralizations": trials == 100 and all(r["success"] for r in report["remote"]),
            "trigger_p95_5000ms_max_15000ms_each_cohort": trials == 100 and all(report["latencies"][k]["measured"] == 100 and report["latencies"][k]["p95_ms"] <= 5000 and report["latencies"][k]["max_ms"] <= 15000 for k in ("local_trigger", "remote_trigger")),
            "500_benign_component_workflows": benign_count == 500 and all(r["exact"] and r["state"] == "denied" for r in report["benign"])}
        report["journal"] = broker.journal(); report["journal_public_key"] = key.public_key().public_bytes_raw().hex()
        previous = "0"*64
        for index, entry in enumerate(report["journal"], 1):
            key.public_key().verify(bytes.fromhex(entry["signature"]), DOMAIN + canonical(entry["value"]))
            if entry["value"]["sequence"] != index or entry["value"]["previous"] != previous: raise runtime.RuntimeFailure("journal chain invalid")
            previous = hashlib.sha256(canonical(entry)).hexdigest()
        check("all_response_journal_signatures_and_chain_verified", True)
        report["runtime_registry"] = trap_registry.read(managed)
        report["runtime_registry_public_key"] = (trap_registry.paths(managed)[1] / "signing.pub").read_bytes().hex()
        check("all_source_inputs_unchanged", report["source_inputs"] == inputs())
        private = [*bootstrap.values(), *(v["private_note"] for v in oracle.values()), *(v["token"] for v in credentials.values())]
        check("evidence_contains_no_known_credentials_or_private_markers", not any(v in json.dumps(report) for v in private))
        report["checks"]["completed"] = True
    except Exception as error:
        report["error_type"] = type(error).__name__; report["private_traceback"] = traceback.format_exc()
    finally:
        errors = []
        if remote: remote.close()
        if broker: broker.db.close()
        if service: service.router.connection.close()
        for manifest in (managed, world):
            if manifest:
                try:
                    ids = runtime.run("docker", "ps", "-aq", "--no-trunc", "--filter", "label=io.chakravyuh.instance="+manifest["instance"]).split()
                    for cid in ids:
                        runtime.ensure_owned(manifest, cid)
                        runtime.run("docker", "rm", "-f", cid)
                except Exception as error: errors.append(type(error).__name__)
        if auth:
            try: business_lab.stop(auth)
            except Exception as error: errors.append(type(error).__name__)
        report["cleanup_errors"] = errors
        report["cleanup_remaining"] = {m["instance"]: {kind: runtime.run("docker", kind, "ls", "-aq" if kind=="container" else "-q",
            "--filter", "label=io.chakravyuh.instance="+m["instance"]).split() for kind in ("container", "network")} for m in fixtures}
        report["fixtures"] = [{"project": m["project"], "instance": m["instance"]} for m in fixtures]
        report["checks"]["owned_fixtures_cleaned"] = not errors and not any(v for row in report["cleanup_remaining"].values() for v in row.values())
    report["component_result"] = "PASS" if report["checks"].get("completed") and all(report["checks"].values()) else "FAIL"
    print(canonical(report).decode())
    return int(report["component_result"] != "PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(); parser.add_argument("--trials", type=int, default=100); parser.add_argument("--benign", type=int, default=500)
    args = parser.parse_args()
    if not 1 <= args.trials <= 100 or not 1 <= args.benign <= 500: parser.error("bounded cohort required")
    raise SystemExit(run(args.trials, args.benign))
