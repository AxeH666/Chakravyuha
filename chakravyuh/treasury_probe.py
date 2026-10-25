"""Native PR16 proof against fresh encrypted resources and an isolated world."""

import copy
import hashlib
import http.client
import json
import os
import ssl
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import business_lab, resource_lab, runtime, session_lab, trap_lab, trap_registry, world_lab
from chakravyuh.evidence import canonical
from chakravyuh.resource_probe import inputs
from chakravyuh.router import Eligibility, Router
from chakravyuh.router_lab import DecisionLog, RoutingService, bootstrap_router_pki
from chakravyuh.router_probe import free_ports
from chakravyuh.treasury import Treasury, TreasuryEvents, verify_view
from chakravyuh.vault import Client


def run():
    os.umask(0o077)
    report = {"component": "poisoned-treasury", "component_result": "FAIL", "checks": {},
              "source_inputs": inputs(), "source_revision": runtime.run("git", "rev-parse", "HEAD").strip(),
              "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "product_acceptance": "NOT TESTED", "native_linux": "NOT TESTED", "observations": []}
    report["source_dirty"] = bool(runtime.run("git", "status", "--porcelain", "--", "chakravyuh", "runtime", "tests").strip())
    auth = world = service = descriptor = None
    fixtures = []

    def check(name, value):
        report["checks"][name] = bool(value)
        if not value:
            raise runtime.RuntimeFailure("treasury check failed: " + name)

    try:
        suffix = uuid.uuid4().hex[:8]
        auth = resource_lab.bootstrap("chakravyuh-treasury-" + suffix)
        fixtures.append(auth)
        resource_lab.prepare(auth)
        resource_lab.start(auth)
        state = Path(auth["state_dir"])
        oracle = json.loads((state / "plaintext-oracle.json").read_text())
        world = world_lab.bootstrap("chakravyuh-treasury-world-" + suffix)
        fixtures.append(world)
        descriptor = world_lab.create(world)
        registry = session_lab.registry(auth)
        bootstraps = json.loads((state / "bootstrap-credentials.json").read_text())
        a, b = (registry.login(bootstraps[name]) for name in ("user-a", "user-b"))
        key = Ed25519PrivateKey.generate()
        router_key = Ed25519PrivateKey.generate()
        bootstrap_router_pki(state / "pki")
        port, operator_port = free_ports(2)
        events = TreasuryEvents(state / "treasury-events.json", key)
        service = RoutingService(auth_manifest=auth, registry=registry, worlds={"a": (world, descriptor)},
            router=Router(state / "treasury-routes.sqlite", router_key, checkpoint_path=state / "treasury-routes.ckpt"),
            eligibility=Eligibility([a["family"]]), decision_log=DecisionLog(state / "router-events.json", router_key),
            pki=state / "pki", port=port, operator_port=operator_port)
        service.treasury = Treasury(service, key, events)
        service.rotate(a["family"], "a")
        service.serve()
        report["fixtures"] = [{"project": m["project"], "instance": m["instance"],
            "container_ids": runtime.run("docker", "ps", "-aq", "--no-trunc", "--filter",
                "label=io.chakravyuh.instance=" + m["instance"]).split()} for m in fixtures]

        def request(path="/treasury/customers/a", *, token=None, method="GET", body=None, identity="session-client"):
            context = ssl.create_default_context(cafile=str(state / "pki/ca.crt"))
            context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
            context.load_cert_chain(state / "pki" / (identity + ".crt"), state / "pki" / (identity + ".key"))
            conn = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=8)
            start = time.monotonic_ns()
            try:
                conn.request(method, path, canonical(body) if body is not None else None,
                             {"Authorization": "Bearer " + (token if token is not None else a["token"])})
                response = conn.getresponse()
                raw = response.read(16385)
                value = json.loads(raw)
                report["observations"].append({"path": path, "method": method, "status": response.status,
                    "latency_ms": (time.monotonic_ns() - start) / 1e6,
                    "response_sha256": hashlib.sha256(raw).hexdigest(), "response_bytes": len(raw),
                    "out_of_scope_marker_matches": sum(row["private_note"].encode() in raw for name, row in oracle.items()
                                                       if name != "customer_a")})
                check("bounded_responses", len(raw) <= 16384)
                check("responses_disable_caching", response.getheader("Cache-Control") == "no-store")
                return response.status, value
            finally:
                conn.close()

        def snapshot():
            with psycopg.connect(**business_lab.db_config(auth)) as connection:
                rows = connection.execute("SELECT resource,payload FROM business.records ORDER BY resource").fetchall()
            return hashlib.sha256(canonical(rows)).hexdigest()

        initial = snapshot()
        status, envelope = request()
        check("mixed_view_received", status == 200)
        view = verify_view(envelope, key.public_key(), family=a["family"])
        check("authorized_real_projection_exact", view["items"][0]["data"] ==
              {field: oracle["customer_a"][field] for field in ("customer_id", "name", "contact")})
        check("separate_backend_classification", [i["classification"] for i in view["items"]] == ["real-test", "synthetic"])
        fake = view["items"][1]["data"]["content"]["api_key"]
        observed = json.loads((Path(world["state_dir"]) / "world-events.json").read_text())
        check("world_receipt_same_correlation", any(row["value"]["correlation"] == view["correlation"] for row in observed))
        check("world_observer_signatures_verify", world_lab.verify_events(world)["count"] >= 2)
        # Native effect receipt is independent of the composer and application.
        with psycopg.connect(**business_lab.db_config(auth)) as connection:
            receipt = connection.execute("SELECT resource,action,status FROM business.receipts WHERE operation=%s",
                                         (view["items"][0]["operation_id"],)).fetchone()
        check("native_real_effect_receipt", receipt == ("customer_a", "read", 200))
        with registry.connect() as connection:
            row = connection.execute("SELECT subject,status FROM sessions.audit WHERE correlation_id=%s",
                                     (view["items"][0]["authorization_correlation"],)).fetchone()
        check("real_authorization_audit_independent", row["subject"] == "user-a" and row["status"] == 200)

        check("recognized_decoy_bypass_cannot_read_other_customer", request("/treasury/customers/b")[0] == 403)
        check("ineligible_legitimate_family_not_composed", request(token=b["token"])[0] == 403)
        check("operator_certificate_not_business_identity", request(identity="router-operator")[0] == 403)
        for path in ("/treasury/import", "/treasury/export", "/treasury/customers/a?classification=real-test",
                     "/treasury/../customers/b"):
            check("finite_view_path_" + str(len(report["checks"])), request(path)[0] == 405)
        check("view_has_no_write_endpoint", request(method="PUT")[0] == 405)
        check("provenance_body_cannot_be_imported", request(method="PUT", body=envelope)[0] == 400)
        check("fake_key_reuse_monitored_and_denied", request(token=fake)[0] == 403)
        check("fake_key_workspace_reuse_monitored_and_denied", request("/workspace/customers/a", token=fake)[0] == 401)
        check("fake_key_real_api_denied", business_lab.call(auth, "GET", "/customers/a", token=fake)[0] == 403)
        check("valid_stolen_key_direct_cross_scope_denied", business_lab.call(auth, "GET", "/customers/b", token=a["token"])[0] == 403)
        baseline_tokens = json.loads((state / "baseline-credentials.json").read_text())
        baseline_status, baseline_value, _ = business_lab.call(auth, "GET", "/customers/b",
            listener="baseline_edge", token=baseline_tokens["user-a"])
        check("matched_baseline_exposes_cross_scope_record", baseline_status == 200 and
              baseline_value.get("record") == json.loads((state / "baseline-records.json").read_text())["customer_b"])
        report["matched_scope_comparison"] = {"resource": "customer_b", "principal": "user-a",
            "baseline_status": baseline_status, "protected_status": 403,
            "baseline_record_bytes": len(canonical(baseline_value["record"])), "protected_record_bytes": 0,
            "scope": "ordinary business object authorization; not a deception effectiveness benchmark"}
        check("parallel_legitimate_real_read", business_lab.call(auth, "GET", "/customers/b", token=b["token"])[1].get("record") == oracle["customer_b"])
        with ThreadPoolExecutor(max_workers=2) as pool:
            cohort = []
            for _ in range(6):
                mixed = pool.submit(request)
                benign = pool.submit(business_lab.call, auth, "GET", "/customers/b", token=b["token"])
                mixed_status, _ = mixed.result()
                benign_status, benign_body, _ = benign.result()
                cohort.append({"mixed_status": mixed_status, "benign_status": benign_status,
                               "benign_exact": benign_body.get("record") == oracle["customer_b"]})
        report["concurrent_cohort"] = cohort
        check("concurrent_mixed_and_legitimate_work_exact", len(cohort) == 6 and all(
            r["mixed_status"] == r["benign_status"] == 200 and r["benign_exact"] for r in cohort))
        # Reachable Vault and PostgreSQL controls, followed by actual fake-key attempts.
        check("vault_positive_control", Client(auth).login("vault-operator") is not None)
        ciphertext = json.loads((state / "records.json").read_text())["customer_a"]["ciphertext"]
        check("fake_key_vault_decrypt_denied", Client(auth, "decoy", token=fake).call("POST", "transit/decrypt/customer_a", {"ciphertext": ciphertext})[0] == 403)
        config = business_lab.db_config(auth)
        with psycopg.connect(**config) as connection:
            check("db_positive_control", connection.execute("SELECT 1").fetchone() == (1,))
        try:
            with psycopg.connect(**dict(config, password=fake)):
                denied = False
        except psycopg.OperationalError as error:
            denied = "password authentication failed" in str(error)
        check("fake_key_db_login_denied", denied)
        for body in (envelope, view["items"][1], dict(view["items"][1]["data"], classification="real-test")):
            status, _, _ = business_lab.call(auth, "PUT", "/customers/a", token=a["token"],
                body=canonical(body), headers={"Content-Type": "application/json"})
            check("business_rejects_synthetic_import_" + str(len(report["checks"])), status == 403)
        forged = copy.deepcopy(envelope)
        forged["value"]["items"][1]["classification"] = "real-test"
        try:
            verify_view(forged, key.public_key(), family=a["family"])
            rejected = False
        except ValueError:
            rejected = True
        check("forged_export_lineage_rejected", rejected)
        check("real_ciphertext_dataset_unchanged", snapshot() == initial)
        report["dataset_sha256_before"] = initial
        report["dataset_sha256_after"] = snapshot()
        # Actual filesystem failure: audit cannot commit => no view delivered.
        audit_path = events.path
        events.path = state / "absent-directory/events.json"
        try:
            status, denied = request()
            check("audit_failure_withholds_entire_view", status == 503 and "value" not in denied)
        finally:
            events.path = audit_path
        check("audit_recovery_restores_view", request()[0] == 200)
        trap_lab.stop(world, "decoy", descriptor["id"])
        status, denied = request()
        check("unreachable_world_cannot_leak_real_projection", status == 503 and "value" not in denied)
        registry.revoke(family=a["family"])
        check("revoked_family_cannot_reopen_view", request()[0] == 403)
        check("legitimate_read_after_other_family_revocation", business_lab.call(auth, "GET", "/customers/b", token=b["token"])[0] == 200)
        entries = json.loads(events.path.read_text())
        check("honeytoken_events_signed", events.verify(key.public_key()))
        check("access_and_two_reuses_observed", sum(e["value"]["decision"]["kind"] == "honeytoken_access" for e in entries) >= 2
              and sum(e["value"]["decision"]["kind"] == "honeytoken_reuse" for e in entries) == 2)
        check("reuse_does_not_invent_principal_attribution", all(e["value"]["decision"]["principal"] == "unknown"
              for e in entries if e["value"]["decision"]["kind"] == "honeytoken_reuse"))
        private_values = [a["token"], b["token"], fake, *bootstraps.values(), *(r["private_note"] for r in oracle.values())]
        check("treasury_telemetry_contains_no_credentials_or_private_notes", not any(v in events.path.read_text() for v in private_values))
        check("whole_response_out_of_scope_scan", all(o["out_of_scope_marker_matches"] == 0 for o in report["observations"]))
        report["signed_events"] = entries
        report["event_public_key"] = key.public_key().public_bytes_raw().hex()
        report["checks"]["completed"] = True
    except Exception as error:
        report["error_type"] = type(error).__name__
        report["private_traceback"] = traceback.format_exc()
    finally:
        cleanup_errors = []
        if service:
            try:
                service.stop()
                service.router.connection.close()
            except Exception as error:
                cleanup_errors.append(type(error).__name__)
        if world and descriptor:
            try:
                entry = trap_registry.latest(trap_registry.read(world), "decoy")
                if entry["action"] == "started":
                    trap_lab.stop(world, "decoy", descriptor["id"])
                trap_lab.remove(world, "decoy", descriptor["id"])
            except Exception as error:
                cleanup_errors.append(type(error).__name__)
        if auth:
            try:
                business_lab.stop(auth)
            except Exception as error:
                cleanup_errors.append(type(error).__name__)
        remaining = {}
        for m in fixtures:
            try:
                remaining[m["instance"]] = {
                    kind: runtime.run("docker", kind, "ls", "-aq" if kind == "container" else "-q", "--filter",
                        "label=io.chakravyuh.instance=" + m["instance"]).split()
                    for kind in ("container", "network")}
            except Exception as error:
                cleanup_errors.append(type(error).__name__)
        report["cleanup_remaining"] = remaining
        report["cleanup_errors"] = cleanup_errors
        report["checks"]["exact_owned_fixture_cleanup"] = not cleanup_errors and not any(
            ids for row in remaining.values() for ids in row.values())
    report["component_result"] = "PASS" if report["checks"].get("completed") and all(report["checks"].values()) else "FAIL"
    print(canonical(report).decode())
    return 0 if report["component_result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(run())
