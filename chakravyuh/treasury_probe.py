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
    worlds_used = []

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
        worlds_used.append((world, descriptor))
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
                    "in_scope_projection_marker_matches": sum(oracle['customer_a'][field].encode() in raw
                                                               for field in ('name', 'contact')),
                    "all_private_note_matches": sum(row['private_note'].encode() in raw for row in oracle.values()),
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
        check("projection_marker_scan_positive_control", report['observations'][-1]['in_scope_projection_marker_matches'] == 2)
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

        def reads():
            with psycopg.connect(**business_lab.db_config(auth)) as connection:
                return {row[0]: {'resource': row[1], 'action': row[2], 'status': row[3]}
                        for row in connection.execute("SELECT operation,resource,action,status FROM business.receipts "
                                                      "WHERE resource='customer_a' AND action='read'")}

        def closed_denial(name, status, body, expected_status, outcome):
            observation = report['observations'][-1]
            correlation = body.get('correlation') if isinstance(body, dict) else None
            check(name, status == expected_status and isinstance(body, dict)
                  and set(body) == {'outcome', 'correlation'} and body['outcome'] == outcome
                  and isinstance(correlation, str) and len(correlation) == 32
                  and all(c in '0123456789abcdef' for c in correlation)
                  and observation['in_scope_projection_marker_matches'] == 0
                  and observation['all_private_note_matches'] == 0
                  and observation['out_of_scope_marker_matches'] == 0)
            return {'status': status, 'body': body, 'observation': dict(observation)}

        # Freeze an actually observed healthy snapshot to exercise the original
        # unavailable-world 503 path deterministically. This is a fault-control
        # phase, not a measurement of how often a natural health race occurs.
        service.health.stop()
        check('outage_health_monitor_paused', not service.health._thread.is_alive())
        service.health.refresh()
        check('outage_snapshot_observed_healthy', service.health.snapshot.get('a') == 'healthy')
        valid_status, valid_record, _ = business_lab.call(auth, 'GET', '/customers/a', token=a['token'])
        check('outage_current_credential_positive_control', valid_status == 200 and valid_record.get('record') == oracle['customer_a'])
        stopped = trap_lab.stop(world, "decoy", descriptor["id"])
        observed_stop = trap_lab.observe(world, descriptor)
        check('outage_world_stop_independently_observed', stopped['outcome'] == 'RUNTIME_STOP_VERIFIED'
              and not observed_stop['State']['Running'] and observed_stop['State']['Pid'] == 0
              and observed_stop['State']['Status'] == 'exited')
        before_reads = reads()
        status, denied = request()
        stale_denial = closed_denial('unreachable_world_cannot_leak_real_projection', status, denied, 503, 'unknown')
        after_reads = reads()
        new_reads = {operation: receipt for operation, receipt in after_reads.items() if operation not in before_reads}
        check('stale_health_real_read_is_withheld_after_world_failure', before_reads.items() <= after_reads.items()
              and len(new_reads) == 1 and all(row['status'] == 200 for row in new_reads.values()))

        # Observe the stopped process through the real monitor. This distinct
        # path denies before attempting a protected projection, with HTTP 403.
        service.health.refresh()
        check('outage_snapshot_observed_unreachable', service.health.snapshot.get('a') == 'unreachable')
        before_reads = reads()
        status, denied = request()
        observed_denial = closed_denial('observed_unhealthy_world_denies_without_projection', status, denied, 403, 'denied')
        check('observed_unhealthy_world_does_not_read_real_projection', reads() == before_reads)
        valid_status, valid_record, _ = business_lab.call(auth, 'GET', '/customers/a', token=a['token'])
        check('outage_same_credential_remains_valid', valid_status == 200 and valid_record.get('record') == oracle['customer_a'])
        report['world_outage'] = {'scope': 'Native stopped world with deliberately paused health monitor; not a natural-race frequency measurement',
            'container_id': observed_stop['Id'], 'image_id': observed_stop['Image'], 'state': observed_stop['State'],
            'stop_receipt': stopped['receipt'],
            'registry_public_key': (trap_registry.paths(world)[1] / 'signing.pub').read_bytes().hex(),
            'stale_healthy_denial': stale_denial, 'real_read_receipts_withheld': new_reads,
            'observed_unhealthy_denial': observed_denial}

        # Restore a reachable positive before testing revocation. Otherwise an
        # unavailable world could mask broken credential revocation. World
        # instances are immutable by registry design, so the replacement is a
        # fresh world project; label 'a' and the shared health map carry the
        # new binding into routing, the monitor and the Treasury alike.
        prior_id = descriptor['container_id']
        trap_lab.remove(world, 'decoy', descriptor['id'])
        recovery_world = world_lab.bootstrap("chakravyuh-treasury-world-recovery-" + suffix)
        fixtures.append(recovery_world)
        descriptor = world_lab.create(recovery_world)
        worlds_used.append((recovery_world, descriptor))
        service.worlds['a'] = (recovery_world, descriptor)
        service.health.refresh()
        check('outage_recovery_world_health_observed', service.health.snapshot.get('a') == 'healthy')
        current_route = service.router.current(a['family'], verify_chain=True)
        service.rotate(a['family'], 'a', expect_version=current_route['route_version'])
        status, recovered = request()
        recovered_view = verify_view(recovered, key.public_key(), family=a['family'])
        check('world_recovery_restores_exact_mixed_view', status == 200
              and descriptor['container_id'] != prior_id
              and recovered_view['items'][0]['data'] == {field: oracle['customer_a'][field]
                                                       for field in ('customer_id', 'name', 'contact')})
        report['world_recovery'] = {'old_container_id': prior_id, 'new_container_id': descriptor['container_id'],
            'replacement_project': recovery_world['project'], 'healthy_snapshot': service.health.snapshot['a'],
            'view_sha256': hashlib.sha256(canonical(recovered)).hexdigest(),
            'route_version': recovered_view['route_version'], 'world_version': recovered_view['world_version']}
        registry.revoke(family=a["family"])
        check("revoked_family_cannot_reopen_view", request()[0] == 403)
        check("legitimate_read_after_other_family_revocation", business_lab.call(auth, "GET", "/customers/b", token=b["token"])[0] == 200)
        entries = events.entries()
        check("honeytoken_events_signed", events.verify(key.public_key()))
        check("access_and_two_reuses_observed", sum(e["value"]["decision"]["kind"] == "honeytoken_access" for e in entries) >= 2
              and sum(e["value"]["decision"]["kind"] == "honeytoken_reuse" for e in entries) == 2)
        check("reuse_does_not_invent_principal_attribution", all(e["value"]["decision"]["principal"] == "unknown"
              for e in entries if e["value"]["decision"]["kind"] == "honeytoken_reuse"))
        private_values = [a["token"], b["token"], fake, *bootstraps.values(), *(r["private_note"] for r in oracle.values())]
        check("treasury_telemetry_contains_no_credentials_or_private_notes", not any(v in canonical(entries).decode() for v in private_values))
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
        for w_manifest, w_descriptor in worlds_used:
            try:
                entry = trap_registry.latest(trap_registry.read(w_manifest), "decoy")
                action = entry["action"] if entry else None
                if action == "started":
                    trap_lab.stop(w_manifest, "decoy", entry["descriptor"]["id"])
                    action = "stopped"
                if action == "stopped":
                    trap_lab.remove(w_manifest, "decoy", entry["descriptor"]["id"])
                    action = "removed"
                if action != "removed":
                    raise runtime.RuntimeFailure("sandbox cleanup state: " + str(action))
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
