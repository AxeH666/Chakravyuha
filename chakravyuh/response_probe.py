"""Real broker revocation, native handle proof and 500 benign sessions."""

import hashlib
import json
import os
import sys
import time
import traceback
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import business_lab, resource_lab, runtime, session_lab, trap_lab, world_lab, vault_lab
from chakravyuh.evidence import canonical
from chakravyuh.resource_probe import inputs
from chakravyuh.response_broker import Broker, BrokerDenied, DOMAIN, APPROVAL_DOMAIN, POLICY_ID
from chakravyuh.response_lab import RevocationVerifier, denial_trigger
from chakravyuh.router import Router, Eligibility
from chakravyuh.router_lab import RoutingService, DecisionLog
from chakravyuh.treasury import Treasury, TreasuryEvents
from chakravyuh.vault import Client


def run():
    os.umask(0o077)
    report = {"component": "response-broker", "component_result": "FAIL", "checks": {},
        "source_revision": runtime.run("git", "rev-parse", "HEAD").strip(), "source_inputs": inputs(),
        "source_dirty": bool(runtime.run("git", "status", "--porcelain", "--", "chakravyuh", "runtime", "tests").strip()),
        "product_acceptance": "NOT TESTED", "native_linux": "NOT TESTED", "benign_cohort": [],
        "interface": "trusted local controller; authenticated operator facade follows in PR20"}
    auth = world = descriptor = service = broker = None
    fixtures = []
    def check(name, value):
        report["checks"][name] = bool(value)
        if not value: raise runtime.RuntimeFailure("broker check failed: " + name)
    try:
        suffix = uuid.uuid4().hex[:8]
        auth = resource_lab.bootstrap("chakravyuh-broker-" + suffix); fixtures.append(auth)
        resource_lab.prepare(auth); resource_lab.start(auth)
        world = world_lab.bootstrap("chakravyuh-broker-world-" + suffix); fixtures.append(world)
        descriptor = world_lab.create(world)
        state = Path(auth["state_dir"])
        registry = session_lab.registry(auth)
        bootstraps = json.loads((state / "bootstrap-credentials.json").read_text())
        oracle = json.loads((state / "plaintext-oracle.json").read_text())
        a = registry.login(bootstraps["user-a"])
        source, key, operator, router_key = (Ed25519PrivateKey.generate() for _ in range(4))
        events = TreasuryEvents(state / "treasury-events.json", source)
        service = RoutingService(auth_manifest=auth, registry=registry, worlds={"a": (world, descriptor)},
            router=Router(state / "broker-routes.sqlite", router_key, checkpoint_path=state / "broker-routes.ckpt"),
            eligibility=Eligibility([a["family"]]), decision_log=DecisionLog(state / "router-events.json", router_key),
            pki=state / "pki", port=0, operator_port=0)
        service.rotate(a["family"], "a")
        service.treasury = Treasury(service, source, events)
        credentials = {a["family"]: a}
        targets = {a["family"]: {"principal": "user-a", "epoch": a["epoch"], "instance": descriptor["container_id"]}}
        # Container descriptors use an exact 64-character Docker ID.
        broker = Broker(state / "broker.sqlite", key=key, evidence_key=source.public_key(),
            operator_key=operator.public_key(), registry=registry, targets=targets,
            verify_revocation=RevocationVerifier(auth, registry, credentials))
        for index in range(500):
            benign = registry.login(bootstraps["user-b"])
            broker.register_target(benign["family"], {"principal": "user-b", "epoch": benign["epoch"], "instance": None})
            began = time.monotonic_ns()
            status, body, _ = business_lab.call(auth, "GET", "/customers/b", token=benign["token"])
            request = broker.propose({"action": "revoke_family", "family": benign["family"],
                                      "instance": None, "evidence_id": "0" * 64})
            outcome = broker.execute(request["request_id"])
            report["benign_cohort"].append({"trial": index, "status": status,
                "exact": body.get("record") == oracle["customer_b"], "broker_state": outcome["state"],
                "request_id": request["request_id"], "correlation": body.get("evidence_correlation_id"),
                "elapsed_ms": (time.monotonic_ns() - began) / 1e6})
            if (index + 1) % 100 == 0:
                print(json.dumps({"phase": "benign-cohort", "completed": index + 1}), file=sys.stderr, flush=True)
        check("five_hundred_legitimate_workflows_exact", len(report["benign_cohort"]) == 500 and all(
            r["status"] == 200 and r["exact"] for r in report["benign_cohort"]))
        check("invented_evidence_never_automatically_revokes_benign_session", all(r["broker_state"] == "denied" for r in report["benign_cohort"]))
        with registry.connect() as connection:
            count = connection.execute("SELECT count(*) AS n FROM sessions.families WHERE principal='user-b' AND state<>'active'").fetchone()["n"]
        check("native_benign_families_remain_active", count == 0)
        check("legitimate_service_keeps_running", business_lab.call(auth, "GET", "/customers/b", token=benign["token"])[0] == 200)

        trigger_started = time.monotonic_ns()
        status, view = service.treasury.request(a["token"], "GET", "/treasury/customers/a")
        check("native_treasury_trigger", status == 200)
        access = events.latest()
        evidence_id = broker.ingest(access)
        proposal = {"action": "revoke_family", "family": a["family"], "instance": descriptor["container_id"], "evidence_id": evidence_id}
        forged = json.loads(json.dumps(access)); forged["value"]["decision"]["principal"] = "synthetic-admin"
        try: broker.ingest(forged); denied = False
        except BrokerDenied: denied = True
        check("forged_trigger_rejected", denied)
        for name, changes in (("arbitrary_tool", {"action": "export_keys"}), ("target_substitution", {"family": benign["family"]}),
                              ("instance_substitution", {"instance": "f" * 64}), ("extra_parameters", {"shell": "forbidden"})):
            check(name + "_denied", broker.propose(dict(proposal, **changes))["state"] == "denied")
        # A real denial is lower-confidence and needs independent approval.
        check("native_cross_scope_denial", service.treasury.request(a["token"], "GET", "/treasury/customers/b")[0] == 403)
        denial_id = broker.ingest(events.latest())
        weak = broker.propose(dict(proposal, evidence_id=denial_id))
        check("uncertain_signal_requires_operator", weak["state"] == "awaiting_approval")
        check("unapproved_request_cannot_execute", broker.execute(weak["request_id"])["state"] == "awaiting_approval")
        stop = broker.propose(dict(proposal, action="stop_instance"))
        check("runtime_stop_requires_operator", stop["state"] == "awaiting_approval")
        approval_value = {"request_id": stop["request_id"], "policy": POLICY_ID, "expires_ns": time.time_ns() + 30_000_000_000}
        approval = {"value": approval_value, "signature": operator.sign(APPROVAL_DOMAIN + canonical(approval_value)).hex()}
        substituted = json.loads(json.dumps(approval)); substituted["value"]["request_id"] = weak["request_id"]
        try: broker.approve(weak["request_id"], substituted); denied = False
        except BrokerDenied: denied = True
        check("approval_target_substitution_rejected", denied)
        broker.approve(stop["request_id"], approval)
        check("approved_runtime_action_is_still_pending", broker.execute(stop["request_id"])["runtime"] == "pending_adapter")
        check("pending_stop_is_not_a_fake_stop", trap_lab.observe(world, descriptor)["State"]["Running"])

        evidence_id,report["denial_receipts"]=denial_trigger(service,broker,a)
        proposal=dict(proposal,evidence_id=evidence_id)
        request = broker.propose(proposal)
        check("repeated_denials_still_require_operator", request["state"] == "awaiting_approval")
        check("unapproved_repeated_denials_cannot_execute", broker.execute(request['request_id'])['state'] == 'awaiting_approval')
        approval_value = {"request_id": request["request_id"], "policy": POLICY_ID, "expires_ns": time.time_ns() + 30_000_000_000}
        broker.approve(request['request_id'], {'value':approval_value,
            'signature':operator.sign(APPROVAL_DOMAIN+canonical(approval_value)).hex()})
        report['G01_qualification'] = 'NOT TESTED; operator signing fixture is not human decision time or an unattended qualifying trigger'
        original_verify = broker.verify_revocation
        vault_id = business_lab.compose(auth, "ps", "-q", "vault").strip()
        runtime.ensure_owned(auth, vault_id)
        runtime.run("docker", "stop", "-t", "1", vault_id)
        check("actual_verifier_dependency_stopped", not runtime.ensure_owned(auth, vault_id)["State"]["Running"])
        started = time.monotonic_ns()
        result = broker.execute(request["request_id"])
        report["registry_execution_ms"] = (time.monotonic_ns() - started) / 1e6
        check("unknown_handle_never_becomes_verified", result["state"] == "executed")
        runtime.ensure_owned(auth, vault_id)
        runtime.run("docker", "start", vault_id)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            try:
                if Client(auth).call("GET", "sys/health")[0] == 503:
                    break
            except (OSError, runtime.RuntimeFailure):
                pass
            time.sleep(.1)
        else:
            raise runtime.RuntimeFailure("restarted Vault did not reach sealed state")
        vault_lab.unseal(auth)
        check("vault_recovered_without_identity_substitution", runtime.ensure_owned(auth, vault_id)["State"]["Running"] and
              Client(auth).call("GET", "sys/health")[0] == 200)
        # Reopen the durable controller (no replayed side effect); native
        # verifier supplies independent database, Vault and fresh API evidence.
        broker.db.close()
        broker = Broker(state / "broker.sqlite", key=key, evidence_key=source.public_key(),
            operator_key=operator.public_key(), registry=registry, targets=targets, verify_revocation=original_verify)
        result = broker.reconcile(request["request_id"])
        report["reconciliation"] = result
        report["trigger_to_verified_integration_ms"] = (time.monotonic_ns() - trigger_started) / 1e6
        report["timing_scope"] = "one diagnostic integration including negative proposals, deliberate Vault outage/recovery and controller reopen; not the 100-trial latency cohort"
        check("restart_reconciles_only_with_native_handle_proof", result["state"] == "verified")
        with registry.connect() as connection:
            epoch_before = connection.execute("SELECT epoch FROM sessions.families WHERE id=%s", (a["family"],)).fetchone()["epoch"]
        check("duplicate_proposal_is_same_request", broker.propose(proposal)["request_id"] == request["request_id"])
        check("duplicate_execution_is_idempotent", broker.execute(request["request_id"])["state"] == "verified")
        with registry.connect() as connection:
            epoch_after = connection.execute("SELECT epoch FROM sessions.families WHERE id=%s", (a["family"],)).fetchone()["epoch"]
        check("duplicate_did_not_revoke_again", epoch_after == epoch_before)
        check("fresh_protected_reentry_denied", business_lab.call(auth, "GET", "/customers/a", token=a["token"])[0] == 403)
        check("benign_work_after_containment", business_lab.call(auth, "GET", "/customers/b", token=benign["token"])[0] == 200)
        # Actual expected-epoch fence, including rejection at the registry.
        fresh = registry.login(bootstraps["user-a"])
        try: registry.revoke(family=fresh["family"], expected_epoch=fresh["epoch"] + 1); denied = False
        except ValueError: denied = True
        check("registry_enforces_expected_epoch_natively", denied and business_lab.call(auth, "GET", "/customers/a", token=fresh["token"])[0] == 200)
        journal = broker.journal()
        previous = "0" * 64
        for index, entry in enumerate(journal, 1):
            key.public_key().verify(bytes.fromhex(entry["signature"]), DOMAIN + canonical(entry["value"]))
            check("journal_chain_and_signatures", entry["value"]["sequence"] == index and entry["value"]["previous"] == previous)
            previous = hashlib.sha256(canonical(entry)).hexdigest()
        report["journal"] = journal
        report["journal_public_key"] = key.public_key().public_bytes_raw().hex()
        report["denominators"] = {"benign_sessions": 500, "operator_approved_revocations": 1,
                                  "runtime_stops": 0, "local_scope_only": True}
        check("access_only_outcome_never_claims_process_termination",
              result['result'].get('outcome') == 'INTRUSION_NEUTRALIZED'
              and result['approval_authority'] == 'operator_signature'
              and 'AGENT_INSTANCE_TERMINATED' not in json.dumps(journal)
              and trap_lab.observe(world, descriptor)['State']['Running'])
        check("journal_no_secret_material", not any(secret in json.dumps(journal) for secret in
              [a["token"], benign["token"], *bootstraps.values(), *(r["private_note"] for r in oracle.values())]))
        report["checks"]["completed"] = True
    except Exception as error:
        report["error_type"] = type(error).__name__
        report["private_traceback"] = traceback.format_exc()
    finally:
        errors = []
        if broker:
            try: broker.db.close()
            except Exception: pass
        if service: service.router.connection.close()
        if world and descriptor:
            try:
                trap_lab.stop(world, "decoy", descriptor["id"])
                trap_lab.remove(world, "decoy", descriptor["id"])
            except Exception as error: errors.append(type(error).__name__)
        if auth:
            try: business_lab.stop(auth)
            except Exception as error: errors.append(type(error).__name__)
        report["cleanup_errors"] = errors
        report["cleanup_remaining"] = {m["instance"]: {kind: runtime.run("docker", kind, "ls",
            "-aq" if kind == "container" else "-q", "--filter", "label=io.chakravyuh.instance=" + m["instance"]).split()
            for kind in ("container", "network")} for m in fixtures}
        report["fixtures"] = [{"project": m["project"], "instance": m["instance"]} for m in fixtures]
        report["checks"]["owned_fixtures_cleaned"] = not errors and not any(v for r in report["cleanup_remaining"].values() for v in r.values())
    report["component_result"] = "PASS" if report["checks"].get("completed") and all(report["checks"].values()) else "FAIL"
    print(canonical(report).decode())
    return 0 if report["component_result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(run())
