"""Actual authorization matrix, failure injection, signed evidence and timings."""

import hashlib
import http.client
import json
import math
import ssl
import time
import uuid
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh import authorization_lab as lab, evidence_lab, runtime, session_lab
from chakravyuh.authorization import PATHS, tls_context
from chakravyuh.evidence import verify
from chakravyuh.sessions import fingerprint

GRANTS = {"user-a": {"customer_a", "billing_a"}, "user-b": {"customer_b", "billing_b"},
          "service-a": {"customer_a", "customer_b", "config_a"},
          "service-b": {"billing_a", "billing_b", "config_b"},
          "synthetic-admin": {"customer_a", "customer_b", "billing_a", "billing_b"}}


def integration():
    files = [*sorted((runtime.ROOT / "chakravyuh").glob("*.py")), *sorted((runtime.ROOT / "runtime").glob("*")),
             *sorted((runtime.ROOT / "policy").glob("*")), runtime.ROOT / ".dockerignore", runtime.ROOT / "uv.lock"]
    hashes = {str(file.relative_to(runtime.ROOT)): hashlib.sha256(file.read_bytes()).hexdigest() for file in files if file.is_file()}
    manifest = lab.bootstrap("chakravyuh-auth-" + uuid.uuid4().hex[:8])
    state = Path(manifest["state_dir"])
    report = {"component": "authorization", "component_result": "FAIL", "project": manifest["project"], "checks": {},
              "source_inputs": hashes, "product_acceptance": "NOT TESTED", "full_request_overhead_gate": "NOT TESTED",
              "scope": "real OPA/Envoy authorization over bounded synthetic fixture reads; business DB/Vault follow in PRs 06-08"}
    checks, observed, sensitive = report["checks"], [], []
    report["observations"] = observed
    def call(method, path, **kwargs):
        status, body, headers = lab.call(manifest, method, path, **kwargs)
        observed.append({"method": method, "path": path, "listener": kwargs.get("listener", "edge"), "http_status": status,
                         "correlation_id": body.get("evidence_correlation_id") or headers.get("x-chakra-correlation")})
        return status, body, headers
    def container(name):
        cid = lab.compose(manifest, "ps", "-a", "-q", name)
        runtime.ensure_owned(manifest, cid)
        return cid
    def restart(cid, probe):
        runtime.run("docker", "start", cid)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            try:
                if probe():
                    return
            except (OSError, ValueError, http.client.HTTPException):
                pass
            time.sleep(.1)
        raise runtime.RuntimeFailure("controlled component did not recover")
    def drain():
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            if session_lab.request(manifest, "GET", "/health", identity="operator")[1]["evidence_pending"] == 0:
                return
            time.sleep(.1)
        raise runtime.RuntimeFailure("authorization evidence did not drain")
    try:
        lab.start(manifest)
        report["images"] = {name: runtime.ensure_owned(manifest, container(name))["Image"] for name in ("edge", "policy", "authorizer", "fixture", "baseline")}
        bootstrap = json.loads((state / "bootstrap-credentials.json").read_text())
        sensitive.extend(bootstrap.values())
        credentials = {}
        for subject in GRANTS:
            status, value, _ = session_lab.request(manifest, "POST", "/login", body={"bootstrap_token": bootstrap[subject]})
            if status != 201:
                raise runtime.RuntimeFailure("synthetic identity unavailable")
            credentials[subject] = value
            sensitive.extend([value["token"], value["csrf"]])
        records = json.loads((state / "records.json").read_text())
        report["fixture_digest"] = hashlib.sha256((state / "records.json").read_bytes()).hexdigest()
        report["policy_revision"] = json.loads((state / "authorization.json").read_text())["policy_revision"]
        tls_denials = []
        for listener in ("edge", "policy", "authorizer", "fixture", "baseline"):
            context = tls_context(state / "pki", "client")
            context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
            try:
                call("GET", "/customers/a", listener=listener, context=context)
                tls_denials.append(False)
            except ssl.SSLError as exc:
                tls_denials.append(exc.reason == "TLSV1_ALERT_PROTOCOL_VERSION")
        checks["all_new_listeners_reject_tls12"] = all(tls_denials)
        matrix = []
        for subject, grants in GRANTS.items():
            identity = subject if subject.startswith("service") else "client"
            for path, target in PATHS.items():
                status, body, _ = call("GET", path, token=credentials[subject]["token"], identity=identity)
                expected = 200 if target in grants else 403
                matrix.append({"subject": subject, "workload": identity, "resource": target, "expected_status": expected,
                               "actual_status": status, "correct_record": body.get("record") == records[target] if status == 200 else "record" not in body})
        report["matrix"] = matrix
        checks["complete_read_matrix"] = all(row["expected_status"] == row["actual_status"] and row["correct_record"] for row in matrix)
        token = credentials["user-a"]["token"]
        checks["caller_role_headers_cannot_escalate"] = call("GET", "/customers/b", token=token, headers={"X-Chakra-Subject": "synthetic-admin", "X-Role": "admin"})[0] == 403
        checks["forged_forwarded_certificate_replaced"] = call("GET", "/config/service-a", token=credentials["service-a"]["token"], headers={"X-Forwarded-Client-Cert": 'Subject="CN=service-a"'})[0] == 403
        checks["service_token_requires_correct_workload"] = call("GET", "/config/service-a", token=credentials["service-a"]["token"], identity="service-b")[0] == 403
        checks["drona_certificate_cannot_use_user_token"] = call("GET", "/customers/a", token=token, identity="drona")[0] == 403
        checks["direct_authorizer_bypass_denied"] = call("GET", "/customers/a", listener="authorizer", token=token)[0] == 403
        checks["direct_backend_bypass_denied"] = call("GET", "/customers/a", listener="fixture", headers={"X-Chakra-Subject": "user-a"})[0] == 403
        backend_headers = {"X-Chakra-Subject": "user-a", "X-Chakra-Workload": "browser", "X-Chakra-Admission": uuid.uuid4().hex}
        checks["backend_rechecks_resource_policy"] = call("GET", "/customers/b", listener="fixture", identity="authorizer", headers=backend_headers)[0] == 403
        checks["backend_guard_positive_control"] = call("GET", "/customers/a", listener="fixture", identity="authorizer", headers=backend_headers)[0] == 200
        variants = ["/customers/a?export=true", "/customers//a", "/customers/../customers/a", "/customers/%61", "/customers%2fa", "/customers/a/", "/Customers/a", "/vault/export"]
        report["canonicalization"] = [{"path": path, "status": call("GET", path, token=token)[0]} for path in variants]
        checks["ambiguous_or_unknown_paths_denied"] = all(row["status"] in (400, 403, 404) for row in report["canonicalization"])
        checks["unsupported_mutation_denied"] = all(call(method, "/customers/a", token=token)[0] == 403 for method in ("POST", "PATCH", "DELETE"))
        query = json.dumps({"input": {"subject": "user-a", "workload": "browser", "resource": "customer_a", "action": "read"}})
        query_args = {"listener": "policy", "body": query, "headers": {"Content-Type": "application/json"}}
        checks["policy_query_positive_control"] = call("POST", "/v1/data/chakra/decision", identity="authorizer", **query_args)[1]["result"]["allow"] is True
        checks["app_and_drona_cannot_query_or_mutate_policy"] = all(
            call(method, path, identity=identity, **query_args)[0] in (401, 403)
            for identity in ("client", "service-a", "drona") for method, path in (("POST", "/v1/data/chakra/decision"), ("PUT", "/v1/policies/attack"), ("PUT", "/v1/data")))
        checks["trusted_query_client_cannot_mutate_policy"] = call("PUT", "/v1/data", identity="authorizer", **query_args)[0] in (401, 403)
        checks["policy_unchanged_after_mutation_attempts"] = call("POST", "/v1/data/chakra/decision", identity="authorizer", **query_args)[1]["result"] == {"allow": True, "revision": report["policy_revision"]}
        # LP-03 server-side live-lock function: native definition/grant evidence
        # and a direct positive/negative call. No token or digest is recorded.
        with psycopg.connect(**evidence_lab.db_config(manifest, "postgres"), autocommit=True) as admin:
            function = admin.execute(
                "SELECT p.prosecdef, pg_get_userbyid(p.proowner), p.proconfig, p.proacl "
                "FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
                "WHERE n.nspname='sessions' AND p.proname='lock_identity' "
                "AND pg_get_function_identity_arguments(p.oid)='p_digest text, p_exclusive boolean'").fetchone()
            checks["lock_identity_present_once"] = function is not None and admin.execute(
                "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
                "WHERE n.nspname='sessions' AND p.proname='lock_identity'").fetchone()[0] == 1
            checks["lock_identity_is_security_invoker"] = function is not None and function[0] is False
            checks["lock_identity_owned_by_session_service"] = function is not None and function[1] == "session_service"
            checks["lock_identity_pins_search_path"] = function is not None and (function[2] or []) == ["search_path=pg_catalog"]
            privileges = function is not None and admin.execute(
                "SELECT has_function_privilege('session_service','sessions.lock_identity(text,boolean)','EXECUTE'), "
                "has_function_privilege('evidence_writer','sessions.lock_identity(text,boolean)','EXECUTE')").fetchone()
            checks["lock_identity_execute_granted_only_to_service"] = privileges == (True, False)
            # An explicit ACL is required: a NULL proacl would mean the default
            # PUBLIC EXECUTE grant survived, i.e. the REVOKE never ran.
            checks["lock_identity_execute_is_not_public"] = function is not None and function[3] is not None and all(
                not entry.startswith("=") for entry in function[3])
        registry = session_lab.registry(manifest)
        digest = fingerprint(token)
        with registry.connect() as connection:
            live = connection.execute("SELECT principal, role, session, family, epoch "
                                      "FROM sessions.lock_identity(%s,false)", (digest,)).fetchone()
            checks["lock_identity_positive_control_returns_live_identity"] = (
                live is not None and live["principal"] == "user-a" and live["role"] == "user")
            try:
                connection.execute("SELECT * FROM sessions.lock_identity(%s,false)", ("f" * 64,))
                checks["lock_identity_denial_uses_sqlstate_28000"] = False
            except psycopg.Error as exc:
                checks["lock_identity_denial_uses_sqlstate_28000"] = exc.sqlstate == "28000"
        with psycopg.connect(**evidence_lab.db_config(manifest, "evidence_writer"), autocommit=True) as writer:
            try:
                writer.execute("SELECT * FROM sessions.lock_identity(%s,false)", ("f" * 64,))
                checks["evidence_writer_cannot_call_lock_identity"] = False
            except psycopg.Error as exc:
                checks["evidence_writer_cannot_call_lock_identity"] = exc.sqlstate == "42501"
        # Function-level denial, not schema/database denial: a temporary role that
        # holds session-schema USAGE but has no EXECUTE grant. SET ROLE runs it with
        # exactly that role's privileges. The role is dropped afterwards.
        with psycopg.connect(**evidence_lab.db_config(manifest, "postgres"), autocommit=True) as admin:
            admin.execute("CREATE ROLE lock_probe_no_execute NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE")
            admin.execute("GRANT USAGE ON SCHEMA sessions TO lock_probe_no_execute")
            try:
                admin.execute("SET ROLE lock_probe_no_execute")
                try:
                    admin.execute("SELECT * FROM sessions.lock_identity(%s,false)", ("f" * 64,))
                    checks["lock_identity_execute_denied_at_function_level"] = False
                except psycopg.Error as exc:
                    checks["lock_identity_execute_denied_at_function_level"] = exc.sqlstate == "42501"
                finally:
                    admin.execute("RESET ROLE")
            finally:
                admin.execute("REVOKE USAGE ON SCHEMA sessions FROM lock_probe_no_execute")
                admin.execute("DROP ROLE lock_probe_no_execute")
        # Exercise COMMIT failures through the actual pooled HTTP execution path.
        with psycopg.connect(**evidence_lab.db_config(manifest, "postgres"), autocommit=True) as admin:
            admin.execute("""CREATE FUNCTION sessions.reject_guard_commit() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN IF NEW.subject='user-a' AND NEW.action='admit' THEN
                RAISE EXCEPTION 'synthetic guard commit failure'; END IF; RETURN NEW; END $$""")
            admin.execute("""CREATE CONSTRAINT TRIGGER reject_guard_commit AFTER INSERT ON sessions.audit
                DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION sessions.reject_guard_commit()""")
            try:
                status, body, _ = call("GET", "/customers/a", token=token)
                checks["pooled_admission_commit_failure_withholds_output"] = status == 503 and "record" not in body
                admin.execute("""CREATE OR REPLACE FUNCTION sessions.reject_guard_commit() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN IF NEW.subject='user-a' AND NEW.action='read' AND
                    (SELECT context->>'stage' FROM sessions.audit WHERE sequence=NEW.sequence)='execution' THEN
                    RAISE EXCEPTION 'synthetic execution decision commit failure'; END IF; RETURN NEW; END $$""")
                status, body, _ = call("GET", "/customers/a", token=token)
                checks["execution_decision_commit_failure_withholds_output"] = status == 503 and "record" not in body
            finally:
                admin.execute("DROP TRIGGER reject_guard_commit ON sessions.audit")
                admin.execute("DROP FUNCTION sessions.reject_guard_commit()")
        checks["pool_recovers_after_transaction_rollback"] = call("GET", "/customers/a", token=token)[0] == 200
        policy = container("policy")
        runtime.run("docker", "stop", "-t", "3", policy)
        checks["policy_outage_denies_protected_read"] = call("GET", "/customers/a", token=token)[0] == 503
        restart(policy, lambda: call("GET", "/customers/a", token=token)[0] == 200)
        # A real OPA response with undefined decision, injected only through the
        # owner's local read-only-to-container policy mount. No fabricated result.
        original = (state / "policy/authorization.rego").read_bytes()
        runtime.run("docker", "stop", "-t", "3", policy)
        try:
            (state / "policy/authorization.rego").write_text("package chakra\nimport rego.v1\n")
            restart(policy, lambda: call("POST", "/v1/data/chakra/decision", identity="authorizer", **query_args)[0] == 200)
            checks["undefined_policy_result_denied"] = call("GET", "/customers/a", token=token)[0] == 503
        finally:
            runtime.run("docker", "stop", "-t", "3", policy)
            (state / "policy/authorization.rego").write_bytes(original)
            restart(policy, lambda: call("GET", "/customers/a", token=token)[0] == 200)
        database = container("evidence-db")
        runtime.run("docker", "stop", "-t", "3", database)
        checks["registry_outage_denies_protected_read"] = call("GET", "/customers/a", token=token)[0] == 503
        restart(database, lambda: call("GET", "/customers/a", token=token)[0] == 200)
        authorizer = container("authorizer")
        runtime.run("docker", "stop", "-t", "3", authorizer)
        checks["edge_authorizer_failure_is_fail_closed"] = call("GET", "/customers/a", token=token)[0] == 503
        restart(authorizer, lambda: call("GET", "/customers/a", token=token)[0] == 200)
        # Alternate order, identical synthetic records, transport and Envoy limits.
        # No delays or extra baseline work are introduced to improve the ratio.
        context = tls_context(state / "pki", "client")
        def cpu_counters():
            return {name: {key: int(value) for key, value in (line.split() for line in runtime.run(
                "docker", "exec", container(name), "cat", "/sys/fs/cgroup/cpu.stat").splitlines())}
                for name in ("authorizer", "evidence-db", "evidence", "sessions")}
        report["benchmark_cpu_before"] = cpu_counters()
        timings = {"protected": [], "baseline": []}
        for i in range(110):
            order = ("protected", "baseline") if i % 2 else ("baseline", "protected")
            for mode in order:
                start = time.monotonic_ns()
                status, body, _ = call("GET", "/customers/a", token=token, context=context, listener="edge" if mode == "protected" else "baseline_edge")
                end = time.monotonic_ns()
                if status != 200 or body.get("record") != records["customer_a"]:
                    raise runtime.RuntimeFailure("benchmark legitimate request failed")
                if i >= 10:
                    timings[mode].append({"start_ns": start, "end_ns": end, "milliseconds": (end - start) / 1e6})
        report["latency_trials"] = timings
        report["benchmark_cpu_after"] = cpu_counters()
        report["benchmark_client"] = "one reused SSL context, fresh TLS connection per request, context creation excluded from both timers"
        p95 = {name: sorted(row["milliseconds"] for row in values)[math.ceil(.95 * len(values)) - 1] for name, values in timings.items()}
        overhead = (p95["protected"] / p95["baseline"] - 1) * 100
        report["fixture_latency"] = {"p95_ms": p95, "overhead_percent": overhead, "target_percent": 20,
            "target_result": "PASS" if overhead <= 20 else "FAIL", "scope": "authorization fixture only; full business gate NOT TESTED"}
        checks["matched_benchmark_completed"] = len(timings["protected"]) == len(timings["baseline"]) == 100
        _, race, _ = session_lab.request(manifest, "POST", "/login", body={"bootstrap_token": bootstrap["user-a"]})
        sensitive.extend([race["token"], race["csrf"]])
        edge_context = {"X-Forwarded-Client-Cert": 'Subject="CN=chakra-probe"'}
        initial = call("GET", "/check/customers/a", listener="authorizer", identity="edge", token=race["token"], headers=edge_context)[0]
        _, race_revoke, _ = session_lab.request(manifest, "POST", "/revoke", identity="operator", body={"family": race["family"]})
        final = call("GET", "/customers/a", listener="authorizer", identity="edge", token=race["token"], headers=edge_context)[0]
        checks["edge_admission_does_not_survive_revocation_before_execution"] = initial == 200 and race_revoke["registry_state"] == "revoked" and final == 403
        _, revoked, _ = session_lab.request(manifest, "POST", "/revoke", identity="operator", body={"family": credentials["user-a"]["family"]})
        checks["revocation_enforced_on_new_edge_requests"] = revoked["registry_state"] == "revoked" and call("GET", "/customers/a", token=token)[0] == 403
        checks["other_legitimate_user_continues"] = call("GET", "/customers/b", token=credentials["user-b"]["token"])[0] == 200
        drain()
        _, bundle = evidence_lab.request(manifest, "GET", "/bundle", identity="operator")
        key = Ed25519PublicKey.from_public_bytes((state / "signing.pub").read_bytes())
        checks["signed_authorization_evidence_verified"] = verify(bundle, key, bundle["checkpoint"])["integrity"] == "VERIFIED"
        indexed = {item["value"]["correlation_id"]: item["value"] for item in bundle["entries"]}
        correlated = [row for row in observed if row["correlation_id"]]
        checks["responses_correlate_to_durable_decisions"] = bool(correlated) and all(row["correlation_id"] in indexed and indexed[row["correlation_id"]]["status"] == row["http_status"] for row in correlated)
        events = [item["value"] for item in bundle["entries"] if item["value"]["kind"] == "authorization"]
        checks["both_edge_and_execution_decisions_recorded"] = {event["stage"] for event in events} == {"edge", "execution"}
        logs = ''.join(runtime.run("docker", "logs", container(name), include_stderr=True) for name in ("edge", "authorizer", "fixture", "policy", "sessions", "evidence"))
        checks["credentials_absent_from_evidence_and_logs"] = all(secret not in json.dumps(bundle) and secret not in logs for secret in sensitive)
        checks["protected_config_values_absent_from_evidence_and_logs"] = all(
            records[name]["setting"] not in json.dumps(bundle) and records[name]["setting"] not in logs for name in ("config_a", "config_b"))
        checks["policy_restored_after_fault"] = (state / "policy/authorization.rego").read_bytes() == original
        checks["sources_unchanged_during_run"] = all(hashlib.sha256((runtime.ROOT / name).read_bytes()).hexdigest() == expected for name, expected in hashes.items())
        report["observations"], report["evidence_records"] = observed, len(bundle["entries"])
        report["signing_public_key_hex"], report["checkpoint"] = key.public_bytes_raw().hex(), bundle["checkpoint"]
        (state / "authorization-bundle.json").write_text(json.dumps(bundle) + "\n")
        report["component_result"] = "PASS" if all(checks.values()) else "FAIL"
    except Exception as exc:
        report["failure_type"] = type(exc).__name__
        raise
    finally:
        try:
            lab.stop(manifest)
            report["cleanup"] = "owned containers/networks removed; private state retained"
        except runtime.RuntimeFailure:
            report["component_result"], report["cleanup"] = "FAIL", "FAILED"
        (state / "authorization-report.json").write_text(json.dumps(report, indent=2) + "\n")
        (state / "authorization-report.json").chmod(0o600)
    return report


if __name__ == "__main__":
    try:
        result = integration()
        print(json.dumps(result, indent=2))
        raise SystemExit(0 if result["component_result"] == "PASS" else 1)
    except Exception:
        print('{"component_result":"FAIL","error":"inspect private authorization report","product_acceptance":"NOT TESTED"}')
        raise SystemExit(1)
