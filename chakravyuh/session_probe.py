"""Real API/session/stream evidence; this is not complete downstream revocation."""

import json
import hashlib
import http.client
import math
import socket
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh import evidence_lab, runtime, session_lab
from chakravyuh.evidence import verify


def integration():
    inputs = [*sorted((runtime.ROOT / "chakravyuh").glob("*.py")),
              *sorted((runtime.ROOT / "runtime").glob("*")), runtime.ROOT / ".dockerignore", runtime.ROOT / "uv.lock"]
    inputs = [path for path in inputs if path.is_file()]
    source_inputs = {str(path.relative_to(runtime.ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs}
    with socket.socket() as edge, socket.socket() as api:
        edge.bind(("127.0.0.1", 0))
        api.bind(("127.0.0.1", 0))
        ports = edge.getsockname()[1], api.getsockname()[1]
    manifest = session_lab.bootstrap("chakravyuh-session-http-" + uuid.uuid4().hex[:8], *ports)
    state = Path(manifest["state_dir"])
    report = {"component": "session-registry-http", "component_result": "FAIL", "checks": {},
              "product_acceptance": "NOT TESTED", "end_to_end_revocation": "NOT TESTED", "project": manifest["project"],
              "limitations": ["Only registry admission and registered bounded HTTP streams exist in this component.",
                              "Vault, business DB connections, broker/runtime handles and native Linux remain untested."]}
    report["source_inputs"] = source_inputs
    checks = report["checks"]
    sensitive_values = []
    correlations = []
    def call(method, path, **kwargs):
        result = session_lab.request(manifest, method, path, **kwargs)
        if "evidence_correlation_id" in result[1]:
            correlations.append({"method": method, "path": path, "http_status": result[0],
                                 "correlation_id": result[1]["evidence_correlation_id"]})
        return result

    def login(principal, **extra):
        status, credential, headers = call("POST", "/login", body=dict(bootstrap_token=bootstrap[principal], **extra))
        if status != 201:
            raise runtime.RuntimeFailure("fixture login failed")
        sensitive_values.extend([credential["token"], credential["csrf"]])
        return credential, headers

    def drain():
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            status, health, _ = call("GET", "/health", identity="operator")
            if status == 200 and health["evidence_pending"] == 0:
                return
            time.sleep(.1)
        raise runtime.RuntimeFailure("evidence outbox did not drain")

    try:
        session_lab.start(manifest)
        report["image_ids"] = {name: runtime.ensure_owned(manifest, session_lab.compose(manifest, "ps", "-q", name))["Image"]
                               for name in ("sessions", "evidence", "evidence-db")}
        bootstrap = json.loads((state / "bootstrap-credentials.json").read_text())
        sensitive_values.extend(bootstrap.values())
        # A deferred constraint fails at COMMIT, after INSERT has succeeded.
        # Neither the single response nor the first stream frame may escape.
        fault_credential, _ = login("service-b")
        with psycopg.connect(**evidence_lab.db_config(manifest, "postgres"), autocommit=True) as admin:
            admin.execute("""CREATE FUNCTION sessions.reject_admission_commit() RETURNS trigger
                LANGUAGE plpgsql AS $$ BEGIN
                IF NEW.subject='service-b' AND NEW.action='admit' THEN
                    RAISE EXCEPTION 'synthetic admission commit failure';
                END IF; RETURN NEW; END $$""")
            admin.execute("""CREATE CONSTRAINT TRIGGER reject_admission_commit
                AFTER INSERT ON sessions.audit DEFERRABLE INITIALLY DEFERRED
                FOR EACH ROW EXECUTE FUNCTION sessions.reject_admission_commit()""")
            try:
                status, failed_body, _ = call("GET", "/whoami", token=fault_credential["token"])
                checks["audit_commit_failure_blocks_single_response"] = status == 503 and failed_body == {"registry": "unknown"}
                failed_stream = session_lab.http_connection(manifest)
                try:
                    failed_stream.request("GET", "/stream", headers={"Authorization": "Bearer " + fault_credential["token"]})
                    try:
                        failed_response = failed_stream.getresponse()
                        checks["audit_commit_failure_blocks_stream_output"] = (
                            failed_response.status == 503
                            and json.loads(failed_response.read()) == {"registry": "unknown"})
                    except http.client.RemoteDisconnected:
                        checks["audit_commit_failure_blocks_stream_output"] = True
                finally:
                    failed_stream.close()
                checks["failed_admission_commit_has_no_durable_row"] = admin.execute(
                    "SELECT count(*) FROM sessions.audit WHERE subject='service-b' AND action='admit'").fetchone()[0] == 0
            finally:
                admin.execute("DROP TRIGGER reject_admission_commit ON sessions.audit")
                admin.execute("DROP FUNCTION sessions.reject_admission_commit()")
        checks["admission_recovers_after_commit_fault_removed"] = call("GET", "/whoami", token=fault_credential["token"])[0] == 200
        first, headers = login("user-a")
        checks["secure_cookie_attributes"] = all(flag in headers.get("Set-Cookie", "") for flag in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/"))
        status, who, _ = call("GET", "/whoami", token=first["token"], headers={"X-Role": "admin", "X-User": "user-b"})
        checks["caller_headers_cannot_change_identity"] = status == 200 and who["principal"] == "user-a" and who["role"] == "user"
        checks["forged_cookie_denied"] = call("GET", "/whoami", headers={"Cookie": "__Host-chakra=" + "f" * 64})[0] == 401
        checks["wrong_workload_certificate_denied"] = call("GET", "/whoami", token=first["token"], identity="wrong-identity")[0] == 403
        cookie = {"Cookie": "__Host-chakra=" + first["token"]}
        checks["cookie_mutation_requires_csrf"] = call("POST", "/renew", body={}, headers=cookie)[0] == 401
        checks["cross_origin_mutation_denied"] = call("POST", "/renew", body={}, headers=dict(cookie, Origin="https://attacker.invalid", **{"X-CSRF-Token": first["csrf"]}))[0] == 401
        checks["wrong_csrf_denied"] = call("POST", "/renew", body={}, headers=dict(cookie, Origin=f"https://localhost:{ports[1]}", **{"X-CSRF-Token": "f" * 64}))[0] == 401
        checks["denied_mutation_did_not_rotate"] = call("GET", "/whoami", token=first["token"])[0] == 200
        status, renewed, _ = call("POST", "/renew", body={}, headers=dict(cookie, Origin=f"https://localhost:{ports[1]}", **{"X-CSRF-Token": first["csrf"]}))
        checks["legitimate_cookie_renewal"] = status == 200 and call("GET", "/whoami", token=renewed["token"])[0] == 200
        sensitive_values.extend([renewed["token"], renewed["csrf"]])
        checks["renewed_old_token_denied"] = call("GET", "/whoami", token=first["token"])[0] == 401
        checks["renewal_cannot_increase_role"] = call("POST", "/renew", body={"role": "admin"}, token=renewed["token"])[0] == 401
        checks["ordinary_client_cannot_revoke_others"] = call("POST", "/revoke", body={"family": renewed["family"]}, token=renewed["token"])[0] == 403
        checks["login_cannot_select_privilege"] = call("POST", "/login", body={"bootstrap_token": bootstrap["user-a"], "role": "admin"})[0] == 401
        expiring, _ = login("user-a", ttl=1)
        time.sleep(1.05)
        checks["expired_session_denied_over_http"] = call("GET", "/whoami", token=expiring["token"])[0] == 401
        # Actual long-lived TLS connection, not a database-row stand-in.
        streaming, _ = login("user-a")
        legitimate, _ = login("user-b")
        stream = session_lab.http_connection(manifest)
        stream.request("GET", "/stream", headers={"Authorization": "Bearer " + streaming["token"]})
        response = stream.getresponse()
        first_frame = json.loads(response.readline())
        done = threading.Event()
        legitimate_statuses = []
        def normal_work():
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and (not done.is_set() or len(legitimate_statuses) < 5):
                legitimate_statuses.append(call("GET", "/whoami", token=legitimate["token"])[0])
                time.sleep(.01)
        with ThreadPoolExecutor(max_workers=1) as pool:
            work = pool.submit(normal_work)
            began = time.monotonic_ns()
            status, receipt, _ = call("POST", "/revoke", body={"family": streaming["family"]}, identity="operator")
            acknowledged = time.monotonic_ns()
            trailing = response.read()
            eof = time.monotonic_ns()
            stream.close()
            done.set()
            work.result(timeout=5)
        frames = [first_frame] + [json.loads(line) for line in trailing.splitlines()]
        checks["registered_stream_closed_before_registry_receipt"] = status == 200 and receipt["registry_state"] == "revoked" and receipt["active_operations"] == 0
        checks["stream_effects_preceded_committed_fence"] = all(frame["emitted_ns"] <= receipt["fence_committed_ns"] for frame in frames)
        checks["stream_token_followup_denied"] = call("GET", "/whoami", token=streaming["token"])[0] == 401
        checks["parallel_legitimate_work_survives"] = bool(legitimate_statuses) and all(code == 200 for code in legitimate_statuses)
        report["stream_observation"] = {"request_start_ns": began, "acknowledged_ns": acknowledged, "eof_observed_ns": eof,
            "receipt": receipt, "frames": frames, "legitimate_statuses": legitimate_statuses,
            "request_to_eof_ms": (eof - began) / 1e6}
        trials = []
        for _ in range(100):
            credential, _ = login("user-b")
            trial_stream = session_lab.http_connection(manifest)
            trial_stream.request("GET", "/stream", headers={"Authorization": "Bearer " + credential["token"]})
            trial_response = trial_stream.getresponse()
            trial_first = json.loads(trial_response.readline())
            began = time.monotonic_ns()
            status, receipt, _ = call("POST", "/revoke", body={"family": credential["family"]}, identity="operator")
            trial_trailing = trial_response.read()
            trial_stream.close()
            trial_frames = [trial_first] + [json.loads(line) for line in trial_trailing.splitlines()]
            probe = call("GET", "/whoami", token=credential["token"])[0]
            ended = time.monotonic_ns()
            trials.append({"start_ns": began, "verified_ns": ended, "http_status": status,
                "registry_state": receipt["registry_state"], "fresh_probe_status": probe,
                "stream_eof_observed": True, "active_operations": receipt["active_operations"],
                "all_frames_before_fence": all(frame["emitted_ns"] <= receipt["fence_committed_ns"] for frame in trial_frames),
                "revocation_and_fresh_probe_ms": (ended - began) / 1e6})
        timings = sorted(trial["revocation_and_fresh_probe_ms"] for trial in trials)
        report["registry_http_trials"] = trials
        report["registry_http_latency_ms"] = {"p95": timings[math.ceil(.95 * len(timings)) - 1], "maximum": max(timings), "n": len(timings)}
        checks["one_hundred_http_revocations_denied"] = all(trial["http_status"] == 200 and trial["registry_state"] == "revoked" and trial["fresh_probe_status"] == 401 for trial in trials)
        checks["one_hundred_actual_streams_closed"] = all(trial["stream_eof_observed"] and trial["active_operations"] == 0 and trial["all_frames_before_fence"] for trial in trials)
        checks["registry_http_p95_within_one_second"] = report["registry_http_latency_ms"]["p95"] <= 1000
        # Outage leaves real durable pending records; restoration must deliver them.
        collector = session_lab.compose(manifest, "ps", "-q", "evidence")
        runtime.ensure_owned(manifest, collector)
        runtime.run("docker", "stop", "-t", "3", collector)
        outage_credential, _ = login("user-a")
        checks["collector_outage_visible_as_pending"] = call("GET", "/health", identity="operator")[1]["evidence_pending"] > 0
        runtime.run("docker", "start", collector)
        drain()
        _, bundle = evidence_lab.request(manifest, "GET", "/bundle", identity="operator")
        key = Ed25519PublicKey.from_public_bytes((state / "signing.pub").read_bytes())
        checks["session_audit_chain_verified"] = verify(bundle, key, bundle["checkpoint"])["integrity"] == "VERIFIED"
        before_count = len(bundle["entries"])
        # Real remote commit/local rollback ambiguity, injected while sender is stopped.
        sender = session_lab.compose(manifest, "ps", "-q", "sessions")
        runtime.ensure_owned(manifest, sender)
        runtime.run("docker", "stop", "-t", "3", sender)
        with session_lab.registry(manifest).connect() as connection:
            latest = connection.execute("SELECT sequence,correlation_id FROM sessions.audit ORDER BY sequence DESC LIMIT 1").fetchone()
            connection.execute("UPDATE sessions.audit SET receipt=NULL WHERE sequence=%s", (latest["sequence"],))
            connection.execute("UPDATE sessions.delivery SET next_sequence=next_sequence-1 WHERE singleton=true")
        checks["other_producer_cannot_read_receipt"] = evidence_lab.request(manifest, "GET", "/receipts/" + latest["correlation_id"])[0] == 404
        runtime.run("docker", "start", sender)
        session_lab.wait_ready(manifest)
        drain()
        _, recovered = evidence_lab.request(manifest, "GET", "/bundle", identity="operator")
        checks["lost_ack_recovered_without_duplicate_append"] = len(recovered["entries"]) == before_count and verify(recovered, key, bundle["checkpoint"])["integrity"] == "VERIFIED"
        status, disabled, _ = call("POST", "/disable", body={"principal": "user-a"}, identity="operator")
        checks["disabled_bootstrap_cannot_login_again"] = status == 200 and disabled["registry_state"] == "revoked" and call("POST", "/login", body={"bootstrap_token": bootstrap["user-a"]})[0] == 401
        runtime.run("docker", "restart", "-t", "3", sender)
        session_lab.wait_ready(manifest)
        checks["revocation_survives_service_restart"] = call("GET", "/whoami", token=outage_credential["token"])[0] == 401
        database = session_lab.compose(manifest, "ps", "-q", "evidence-db")
        runtime.ensure_owned(manifest, database)
        runtime.run("docker", "stop", "-t", "3", database)
        checks["registry_outage_prevents_admission"] = call("GET", "/whoami", token=legitimate["token"])[0] == 503
        runtime.run("docker", "start", database)
        session_lab.wait_ready(manifest)
        drain()
        _, final_bundle = evidence_lab.request(manifest, "GET", "/bundle", identity="operator")
        logs = runtime.run("docker", "logs", sender, include_stderr=True) + runtime.run("docker", "logs", collector, include_stderr=True)
        checks["credentials_absent_from_evidence_and_logs"] = all(secret not in json.dumps(final_bundle) and secret not in logs for secret in sensitive_values)
        checks["final_source_chain_verified"] = verify(final_bundle, key, final_bundle["checkpoint"])["integrity"] == "VERIFIED"
        indexed = {entry["value"]["correlation_id"]: entry["value"] for entry in final_bundle["entries"]}
        checks["response_correlations_match_signed_actual_status"] = all(
            row["correlation_id"] in indexed and indexed[row["correlation_id"]]["status"] == row["http_status"]
            for row in correlations)
        report["correlated_requests"] = correlations
        report["evidence_records"] = len(final_bundle["entries"])
        (state / "session-bundle.json").write_text(json.dumps(final_bundle) + "\n")
        (state / "session-checkpoint.json").write_text(json.dumps(final_bundle["checkpoint"]) + "\n")
        report["evidence_checkpoint"] = final_bundle["checkpoint"]
        report["signing_public_key_hex"] = key.public_bytes_raw().hex()
        checks["source_inputs_unchanged_during_run"] = all(hashlib.sha256((runtime.ROOT / name).read_bytes()).hexdigest() == expected for name, expected in source_inputs.items())
        report["component_result"] = "PASS" if all(checks.values()) else "FAIL"
    finally:
        try:
            session_lab.stop(manifest)
            report["cleanup"] = "owned containers/networks removed; private state retained"
        except runtime.RuntimeFailure:
            report["cleanup"] = "FAILED"
            report["component_result"] = "FAIL"
        (state / "http-report.json").write_text(json.dumps(report, indent=2) + "\n")
        (state / "http-report.json").chmod(0o600)
    return report


if __name__ == "__main__":
    try:
        result = integration()
        print(json.dumps(result, indent=2))
        raise SystemExit(0 if result["component_result"] == "PASS" else 1)
    except (OSError, ValueError, KeyError, runtime.RuntimeFailure, psycopg.Error, http.client.HTTPException):
        print('{"component_result":"FAIL","error":"inspect private local HTTP session report","product_acceptance":"NOT TESTED"}')
        raise SystemExit(1)
