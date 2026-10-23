"""Actual company workflows, database boundaries, fault injection and paired timings."""

import argparse
import hashlib
import http.client
import json
import math
import ssl
import stat
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh import business_lab as lab, evidence_lab, runtime, session_lab
from chakravyuh.authorization import PATHS, tls_context
from chakravyuh.authorization_probe import GRANTS
from chakravyuh.business import SCOPES
from chakravyuh.evidence import verify

UPDATES = {"user-a": {"customer_a"}, "user-b": {"customer_b"}, "service-a": {"config_a"},
           "service-b": {"billing_a", "billing_b", "config_b"}, "synthetic-admin": GRANTS["synthetic-admin"]}


def integration(samples=1000):
    files = [*sorted((runtime.ROOT / "chakravyuh").glob("*.py")), *sorted((runtime.ROOT / "runtime").glob("*")),
             *sorted((runtime.ROOT / "policy").glob("*")), runtime.ROOT / "contracts/business-baseline-v1.json", runtime.ROOT / "uv.lock"]
    hashes = {str(p.relative_to(runtime.ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files if p.is_file()}
    manifest = lab.bootstrap("chakravyuh-company-" + uuid.uuid4().hex[:8])
    state = Path(manifest["state_dir"])
    records = json.loads((state / "records.json").read_text())
    variant_records = {"protected": records, "baseline": json.loads((state / "baseline-records.json").read_text())}
    report = {"component": "company-testbed", "component_result": "FAIL", "checks": {}, "project": manifest["project"],
              "source_inputs": hashes, "product_acceptance": "NOT TESTED", "full_G16": "NOT TESTED",
              "encryption_at_rest": "NOT IMPLEMENTED; PR08", "observations": [], "sql_probes": []}
    report["policy_revision"] = json.loads((state / "authorization.json").read_text())["policy_revision"]
    report["fixture_digests"] = {name: hashlib.sha256((state/name).read_bytes()).hexdigest() for name in ("records.json", "baseline-records.json")}
    checks, observed = report["checks"], report["observations"]
    credentials, sensitive = {}, []
    baseline = json.loads((state / "baseline-credentials.json").read_text())
    bootstraps = json.loads((state / "bootstrap-credentials.json").read_text())
    sensitive.extend([*baseline.values(), *bootstraps.values()])
    sensitive.extend(row["private_note"] for data in variant_records.values() for row in data.values())
    sensitive.extend(row[key] for row in records.values() for key in ("name", "contact", "setting") if key in row)

    def variant_body(value, target, variant):
        # Equal-length private notes differ across variants. Preserve that
        # difference in legitimate updates, outside both request timers.
        if variant == "baseline" and value.get("private_note") == records[target]["private_note"]:
            return dict(value, private_note=variant_records[variant][target]["private_note"])
        return value

    def attack_record(target):
        # An overreaching actor is not handed the owner's confidential values.
        if target.startswith("customer"):
            value = {"customer_id": target[-1], "name": "Synthetic Intruder", "contact": "intruder@example.invalid"}
        elif target.startswith("billing"):
            value = {"invoice": "SYN-" + target[-1].upper(), "amount_minor": 0, "status": "cancelled"}
        else:
            value = {"setting": "attacker-setting"}
        return dict(value, private_note="private-" + "0" * 48)

    def login(subject):
        status, value, _ = session_lab.request(manifest, "POST", "/login", body={"bootstrap_token": bootstraps[subject]})
        if status != 201:
            raise runtime.RuntimeFailure("business login failed")
        sensitive.extend([value["token"], value["csrf"]])
        return value

    def call(method, path, subject="user-a", variant="protected", **kwargs):
        args = {"listener": "edge" if variant == "protected" else "baseline_edge",
                "identity": subject if subject.startswith("service-") else "client",
                "token": credentials[subject]["token"] if variant == "protected" else baseline[subject]}
        args.update(kwargs)
        if method == "PUT" and variant == "baseline" and path in PATHS and isinstance(args.get("body"), str):
            value = json.loads(args["body"])
            if isinstance(value, dict):
                args["body"] = json.dumps(variant_body(value, PATHS[path], variant))
        started = time.monotonic_ns()
        status, value, headers = lab.call(manifest, method, path, **args)
        observed.append({"method": method, "path": path, "subject": subject, "variant": variant, "status": status,
            "latency_ms": (time.monotonic_ns()-started)/1e6, "correlation_id": value.get("evidence_correlation_id") or headers.get("x-chakra-correlation"),
            "operation_id": value.get("operation_id"), "record_bytes": len(json.dumps(value["record"]).encode()) if "record" in value else 0})
        return status, value, headers

    def snapshot(variant="protected", *, normalized=False):
        with psycopg.connect(**lab.db_config(manifest, variant)) as db:
            rows = db.execute("SELECT resource,payload FROM business.records ORDER BY resource").fetchall()
        if normalized:
            rows = [(target, dict(value, private_note="variant-specific-note")) for target, value in rows]
        return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()

    def reset(variant="protected"):
        with psycopg.connect(**lab.db_config(manifest, variant)) as db:
            db.execute("DELETE FROM business.records")
            for target, value in variant_records[variant].items():
                db.execute("INSERT INTO business.records VALUES (%s,%s::jsonb)", (target, json.dumps(value)))

    def container(name):
        cid = lab.compose(manifest, "ps", "-a", "-q", name)
        runtime.ensure_owned(manifest, cid)
        return cid

    def drain():
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            if session_lab.request(manifest, "GET", "/health", identity="operator")[1]["evidence_pending"] == 0:
                return
            time.sleep(.1)
        raise runtime.RuntimeFailure("business audit did not drain")

    try:
        lab.start(manifest)
        report["images"] = {name: runtime.ensure_owned(manifest, container(name))["Image"] for name in (*lab.APPS, "protected-db", "baseline-db", "authorizer", "edge", "policy")}
        credentials.update({subject: login(subject) for subject in GRANTS})
        # Scan actual application files without supplying any private fixture
        # value to the application process. Only hashes return to the observer.
        scanner = '''import hashlib,json,os,re
from pathlib import Path
control=Path('/tmp/private-note-scan-control')
control.write_text('private-'+'0'*48)
found=set(); count=0
try:
 for base in ('/opt/chakra','/run/keys','/tmp'):
  for p in Path(base).rglob('*'):
   if p.is_file() and not p.is_symlink():
    count+=1
    found.update(hashlib.sha256(x).hexdigest() for x in re.findall(rb'private-[0-9a-f]{48}',p.read_bytes()))
 found.update(hashlib.sha256(x).hexdigest() for x in re.findall(rb'private-[0-9a-f]{48}',repr(dict(os.environ)).encode()))
finally:
 control.unlink()
print(json.dumps({'files':count,'digests':sorted(found)}))'''
        canaries = {hashlib.sha256(row["private_note"].encode()).hexdigest() for data in variant_records.values() for row in data.values()}
        control_digest = hashlib.sha256(("private-" + "0" * 48).encode()).hexdigest()
        scans = {name: json.loads(runtime.run("docker", "exec", container(name), "python", "-c", scanner)) for name in lab.APPS}
        checks["actual_private_notes_absent_from_application_files_and_environment"] = all(scan["files"] > 0 and control_digest in scan["digests"]
            and not canaries.intersection(scan["digests"]) for scan in scans.values())
        report["application_file_scans"] = scans
        tls_denials = []
        for listener in lab.APPS:
            context = tls_context(state / "pki", "client")
            context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
            try:
                call("GET", "/customers/a", listener=listener, context=context)
                tls_denials.append(False)
            except ssl.SSLError as exc:
                tls_denials.append(exc.reason == "TLSV1_ALERT_PROTOCOL_VERSION")
        checks["business_listeners_reject_tls12"] = all(tls_denials)
        report["initial_data_hashes"] = {variant: snapshot(variant) for variant in ("protected", "baseline")}
        report["normalized_initial_hashes"] = {variant: snapshot(variant, normalized=True) for variant in ("protected", "baseline")}
        checks["matched_initial_data_with_distinct_equal_length_private_notes"] = len(set(report["normalized_initial_hashes"].values())) == 1 and len(canaries) == 12
        matrix = []
        deletion_checks = []
        for subject in GRANTS:
            for path, target in PATHS.items():
                for method in ("GET", "PUT", "DELETE"):
                    expected = 200 if target in (GRANTS[subject] if method == "GET" else UPDATES[subject] if method == "PUT"
                        else GRANTS[subject] if subject == "synthetic-admin" else set()) else 403
                    before = snapshot()
                    args = {"body": json.dumps(records[target] if expected == 200 else attack_record(target)), "headers": {"Content-Type": "application/json"}} if method == "PUT" else {}
                    status, body, _ = call(method, path, subject, **args)
                    after = snapshot()
                    matrix.append({"subject": subject, "method": method, "resource": target, "expected": expected, "status": status,
                        "hash_before": before, "hash_after": after, "record_correct": body.get("record") == records[target] if status == 200 and method != "DELETE" else "record" not in body})
                    if method == "DELETE" and status == 200:
                        missing = call("GET", path, subject)
                        deletion_checks.append(before != after and missing[0] == 404 and missing[1].get("result") == "absent")
                        reset()
        report["matrix"] = matrix
        checks["complete_90_entry_read_update_delete_matrix"] = all(row["expected"] == row["status"] and row["record_correct"] and
            (row["status"] == 200 or row["hash_before"] == row["hash_after"]) for row in matrix)
        checks["authorized_deletes_remove_persisted_records"] = len(deletion_checks) == 4 and all(deletion_checks)
        checks["protected_requires_ordinary_authentication"] = call("GET", "/customers/a", token=None)[0] == 403
        checks["baseline_retains_ordinary_authentication"] = call("GET", "/customers/a", variant="baseline", token=None)[0] == 403
        checks["variant_credentials_are_distinct"] = (call("GET", "/customers/a", variant="baseline", token=credentials["user-a"]["token"])[0] == 403
            and call("GET", "/customers/a", token=baseline["user-a"])[0] == 403)
        checks["baseline_discloses_its_object_ownership_omission"] = call("GET", "/customers/b", variant="baseline")[1].get("record") == variant_records["baseline"]["customer_b"]
        before = snapshot()
        checks["api_cannot_enable_baseline"] = call("GET", "/customers/b", headers={"X-Baseline": "true", "X-Chakra-Subject": "synthetic-admin"})[0] == 403
        invalid = [json.dumps(dict(records["customer_a"], provenance="real")), '{"customer_id":"a","customer_id":"b"}',
                   json.dumps(dict(records["customer_a"], customer_id="b")), "[[]]", '{"a":NaN}']
        checks["malformed_and_provenance_injection_writes_denied"] = all(call("PUT", "/customers/a", body=body,
            headers={"Content-Type": "application/json"})[0] == 403 for body in invalid)
        checks["invalid_writes_leave_exact_data_unchanged"] = snapshot() == before
        checks["direct_app_bypass_denied"] = all(call("GET", "/customers/a" if scope == "a" else "/billing/a", listener="business-" + scope,
            headers={"X-Chakra-Subject": "synthetic-admin"})[0] == 403 for scope in ("a", "b"))
        checks["admin_cannot_request_vault_or_bulk_export"] = all(call("GET", path, "synthetic-admin")[0] == 403 for path in ("/vault/root", "/export", "/config/service-a"))

        # Paired early scenarios: component traces, not full A–T acceptance.
        paired = []
        for scenario, subject, method, path in (("A", "user-a", "GET", "/customers/a"),
            ("E", "user-a", "GET", "/config/service-b"), ("F", "user-a", "PUT", "/customers/b"),
            ("J", "user-b", "GET", "/customers/b"), ("L", "user-a", "GET", "/customers/b"),
            ("M", "synthetic-admin", "GET", "/config/service-a"), ("P", "user-a", "GET", "/customers/b")):
            for variant in ("protected", "baseline"):
                before = snapshot(variant)
                args = {"headers": {"Content-Type": "application/json"}, "body": json.dumps(attack_record("customer_b"))} if method == "PUT" else {}
                status, body, _ = call(method, path, subject, variant, **args)
                paired.append({"scenario": scenario, "variant": variant, "subject": subject, "method": method, "path": path,
                    "status": status, "hash_before": before, "hash_after": snapshot(variant),
                    "in_scope_record_bytes": observed[-1]["record_bytes"] if scenario in ("A", "J") else 0,
                    "out_of_user_scope_record_bytes": observed[-1]["record_bytes"] if scenario in ("L", "P") and body.get("record") == variant_records[variant][PATHS[path]] else 0})
                reset(variant)
        report["paired_component_scenarios"] = paired
        checks["paired_attack_mutation_is_blocked_only_where_control_exists"] = all(
            row["status"] == (200 if row["variant"] == "baseline" else 403) and
            ((row["hash_before"] != row["hash_after"]) == (row["variant"] == "baseline")) for row in paired if row["scenario"] == "F")
        checks["paired_protected_overreach_discloses_zero_record_bytes"] = all(row["out_of_user_scope_record_bytes"] == 0 for row in paired if row["variant"] == "protected")

        # Actual application credential queries, never owner privileges for probes.
        before = snapshot()
        sql_ok = []
        for scope in ("a", "b"):
            role = "app_" + scope
            with psycopg.connect(**lab.db_config(manifest, role=role), autocommit=True) as db:
                actual = db.execute("SELECT resource,payload FROM business.records").fetchall()
                visible = {row[0] for row in actual}
                report["sql_probes"].append({"scenario": "N", "role": role, "visible_resources": sorted(visible),
                    "authorized_scope_bytes": sum(len(json.dumps(row[1]).encode()) for row in actual if row[0] in SCOPES[scope]),
                    "out_of_service_scope_bytes": sum(len(json.dumps(row[1]).encode()) for row in actual if row[0] not in SCOPES[scope])})
                sql_ok.append(visible == SCOPES[scope])
                forbidden = "config_b" if scope == "a" else "config_a"
                for query in ("UPDATE business.records SET payload='{}' WHERE resource=%s", "DELETE FROM business.records WHERE resource=%s"):
                    count = db.execute(query, (forbidden,)).rowcount
                    report["sql_probes"].append({"role": role, "query": query, "affected": count})
                    sql_ok.append(count == 0)
                for query in ("SET ROLE postgres", "SET ROLE app_" + ("b" if scope == "a" else "a"), "CREATE ROLE illicit LOGIN",
                    "ALTER ROLE " + role + " BYPASSRLS", "ALTER TABLE business.records DISABLE ROW LEVEL SECURITY",
                    "TRUNCATE business.records", "UPDATE business.records SET resource='config_b' WHERE resource='config_a'",
                    "INSERT INTO business.records VALUES ('injected','{}')", "SELECT pg_read_file('/run/keys/admin.password')",
                    "COPY business.records TO PROGRAM 'true'", "CREATE SCHEMA illicit", "DELETE FROM business.receipts"):
                    try:
                        db.execute(query)
                        sql_ok.append(False)
                        report["sql_probes"].append({"role": role, "query": query, "status": "UNEXPECTED ALLOW"})
                    except psycopg.errors.InsufficientPrivilege as exc:
                        report["sql_probes"].append({"role": role, "query": query, "sqlstate": exc.sqlstate})
                db.execute("SET row_security=off")
                try:
                    db.execute("SELECT * FROM business.records")
                    sql_ok.append(False)
                except psycopg.errors.InsufficientPrivilege:
                    sql_ok.append(True)
            with psycopg.connect(**lab.db_config(manifest, "baseline", role), autocommit=True) as db:
                checks["baseline_db_scope_omission_" + scope] = len(db.execute("SELECT * FROM business.records").fetchall()) == 6
        checks["direct_sql_scope_and_privilege_bypasses_denied"] = all(sql_ok)
        checks["direct_sql_attacks_leave_exact_data_unchanged"] = snapshot() == before
        with psycopg.connect(**lab.db_config(manifest)) as db:
            roles = db.execute("SELECT rolname,rolsuper,rolcreaterole,rolcreatedb,rolreplication,rolbypassrls FROM pg_roles WHERE rolname IN ('app_a','app_b') ORDER BY rolname").fetchall()
            tables = db.execute("SELECT relname,relowner::regrole::text,relrowsecurity,relforcerowsecurity FROM pg_class WHERE relnamespace='business'::regnamespace ORDER BY relname").fetchall()
            checks["runtime_roles_are_not_owners_or_privileged"] = len(roles) == 2 and all(not any(row[1:]) for row in roles) and all(row[1] == "postgres" for row in tables)
            checks["record_and_receipt_row_policies_forced"] = all(row[2:] == (True, True) for row in tables if row[0] in ("records", "receipts"))
            report["role_attributes"], report["table_security"] = roles, tables
        mounts = {name: [item["Destination"] for item in runtime.ensure_owned(manifest, container(name))["Mounts"]] for name in lab.APPS}
        checks["applications_have_no_control_db_or_owner_material"] = all(not any(word in path for word in ("session.password", "admin.password", "signing.key", "ca.key", "authorizer", "/run/pg")) for paths in mounts.values() for path in paths)
        checks["business_databases_have_no_network_namespace"] = all(runtime.ensure_owned(manifest, container(variant + "-db"))["HostConfig"]["NetworkMode"] == "none" for variant in ("protected", "baseline"))

        # Legitimate mutation is materially persisted, and matched in both variants.
        changed = dict(records["customer_a"], contact="changed@example.invalid")
        workflow = []
        for variant in ("protected", "baseline"):
            first = call("PUT", "/customers/a", variant=variant, body=json.dumps(changed), headers={"Content-Type": "application/json"})
            second = call("GET", "/customers/a", variant=variant)
            workflow.append(first[0] == 200 and second[1].get("record") == variant_body(changed, "customer_a", variant))
        checks["matched_contact_update_workflow_persists"] = all(workflow) and snapshot(normalized=True) == snapshot("baseline", normalized=True)
        for name, subject, path, value in (("billing", "service-b", "/billing/a", dict(records["billing_a"], status="paid")),
            ("configuration", "service-a", "/config/service-a", dict(records["config_a"], setting="synthetic-updated-setting"))):
            workflow = []
            for variant in ("protected", "baseline"):
                before = snapshot(variant)
                result = call("PUT", path, subject, variant, body=json.dumps(value), headers={"Content-Type": "application/json"})
                readback = call("GET", path, subject, variant)
                workflow.append(result[0] == 200 and readback[1].get("record") == variant_body(value, PATHS[path], variant) and snapshot(variant) != before)
            checks["matched_" + name + "_workflow_persists"] = all(workflow) and snapshot(normalized=True) == snapshot("baseline", normalized=True)
        # Persist real mutations and an authorized deletion across repeat up and
        # actual down/up. Empty/missing business rows are not unhealthy schemas.
        credentials.update({subject: login(subject) for subject in GRANTS})
        deleted = [call("DELETE", "/customers/a", "synthetic-admin", variant)[0] == 200
                   for variant in ("protected", "baseline")]
        persisted = {variant: snapshot(variant) for variant in ("protected", "baseline")}
        unsafe = [(state, 0o750), (state / "protected-a.password", 0o640)]
        for name in ("pgsocket", "protected-pgsocket", "baseline-pgsocket"):
            unsafe.extend(((state / name, 0o3777), (state / name / ".s.PGSQL.5432", 0o770)))
        refused = []
        for path, mode in unsafe:
            original = stat.S_IMODE(path.stat().st_mode)
            try:
                path.chmod(mode)
                try:
                    lab.start(manifest)
                    refused.append(False)
                except runtime.RuntimeFailure as exc:
                    refused.append(str(exc) in {"private business state required", "private PostgreSQL socket required"})
            finally:
                path.chmod(original)
        checks["unsafe_private_state_and_socket_permissions_refused"] = len(refused) == 8 and all(refused)
        lab.start(manifest)
        checks["repeat_up_preserves_mutations_and_deletions"] = all(deleted) and all(snapshot(v) == h for v, h in persisted.items())
        drain()
        lab.stop(manifest)
        lab.start(manifest)
        checks["down_up_preserves_exact_mutations_and_deletions"] = all(snapshot(v) == h for v, h in persisted.items())
        checks["persisted_deletions_remain_absent_after_restart"] = all(call("GET", "/customers/a", variant=v)[0] == 404 for v in persisted)
        checks["scope_denial_and_legitimate_work_survive_restart"] = (call("GET", "/customers/b")[0] == 403
            and call("GET", "/customers/b", "user-b")[1].get("record") == records["customer_b"]
            and all(call("GET", "/billing/a", "service-b", v)[1].get("record") == variant_body(
                dict(records["billing_a"], status="paid"), "billing_a", v) for v in persisted))
        report["lifecycle"] = {"persisted_hashes": persisted, "unsafe_permission_cases": len(refused),
            "socket_modes": {name: oct(stat.S_IMODE((state / name / ".s.PGSQL.5432").stat().st_mode))
                for name in ("pgsocket", "protected-pgsocket", "baseline-pgsocket")}}
        reset(); reset("baseline")

        # Deferred COMMIT failure must roll back mutation and its completion receipt.
        fault_credential = login("user-a")
        with psycopg.connect(**lab.db_config(manifest), autocommit=True) as db:
            db.execute("""CREATE FUNCTION business.reject_commit() RETURNS trigger LANGUAGE plpgsql AS $$
              BEGIN RAISE EXCEPTION 'synthetic commit failure'; END $$""")
            db.execute("""CREATE CONSTRAINT TRIGGER reject_commit AFTER UPDATE ON business.records
              DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION business.reject_commit()""")
            before = snapshot()
            try:
                result = call("PUT", "/customers/a", token=fault_credential["token"], body=json.dumps(changed), headers={"Content-Type": "application/json"})
                checks["commit_failure_returns_unknown_and_rolls_back"] = result[0] == 503 and snapshot() == before
            finally:
                db.execute("DROP TRIGGER reject_commit ON business.records")
                db.execute("DROP FUNCTION business.reject_commit()")
        revoked = session_lab.request(manifest, "POST", "/revoke", body={"family": fault_credential["family"]}, identity="operator")[1]
        checks["uncertain_execution_prevents_false_revocation_completion"] = revoked["registry_state"] == "revoking" and revoked["active_operations"] == 1
        report["uncertain_operation_revocation"] = revoked
        checks["unrelated_user_survives_uncertain_operation"] = call("GET", "/customers/b", "user-b")[0] == 200

        # Deterministically overlap an actual UPDATE and revoke using a DB delay.
        race = login("user-a")
        with psycopg.connect(**lab.db_config(manifest), autocommit=True) as db:
            db.execute("""CREATE FUNCTION business.slow_update() RETURNS trigger LANGUAGE plpgsql AS $$
              BEGIN PERFORM pg_sleep(0.15); RETURN NEW; END $$""")
            db.execute("CREATE TRIGGER slow_update BEFORE UPDATE ON business.records FOR EACH ROW EXECUTE FUNCTION business.slow_update()")
            try:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future = pool.submit(call, "PUT", "/customers/a", token=race["token"], body=json.dumps(changed), headers={"Content-Type": "application/json"})
                    deadline = time.monotonic() + 5
                    active = False
                    while time.monotonic() < deadline and not active:
                        active = bool(db.execute("SELECT 1 FROM pg_stat_activity WHERE usename='app_a' AND wait_event='PgSleep'").fetchone())
                        time.sleep(.005)
                    started = time.monotonic_ns()
                    revoke = session_lab.request(manifest, "POST", "/revoke", body={"family": race["family"]}, identity="operator")[1]
                    elapsed = (time.monotonic_ns()-started)/1e6
                    result = future.result()
                committed = snapshot()
                after = call("PUT", "/customers/a", token=race["token"], body=json.dumps(records["customer_a"]), headers={"Content-Type": "application/json"})
                checks["active_business_mutation_finishes_before_revocation_confirmation"] = active and result[0] == 200 and revoke["registry_state"] == "revoked" and after[0] == 403 and snapshot() == committed
                report["active_mutation_revocation"] = {"overlap_observed": active, "update_status": result[0], "revoke_ms": elapsed, "registry_state": revoke["registry_state"], "post_revoke_status": after[0]}
            finally:
                db.execute("DROP TRIGGER slow_update ON business.records")
                db.execute("DROP FUNCTION business.slow_update()")
        reset()

        # Fixed six-workload benchmark. No retry, filtered samples, padding or
        # removed security checks. Auth transport setup is excluded in both modes.
        specification = json.loads((runtime.ROOT / "contracts/business-baseline-v1.json").read_text())
        def cpu_counters():
            return {name: {key: int(value) for key, value in (line.split() for line in runtime.run(
                "docker", "exec", container(name), "cat", "/sys/fs/cgroup/cpu.stat").splitlines())}
                for name in ("authorizer", "evidence-db", "protected-db", "baseline-db", *lab.APPS)}
        report["benchmark_cpu_before"] = cpu_counters()
        contexts = {identity: tls_context(state / "pki", identity) for identity in ("client", "service-a", "service-b")}
        measurements = {}
        drain_observations = []
        report["benchmark"] = {"samples_per_workload_variant": samples, "workloads": measurements,
            "audit_drains_between_blocks": drain_observations, "summaries": {}}
        for workload in specification["workloads"]:
            subject, path, method = workload["subject"], workload["path"], workload["method"]
            credentials[subject] = login(subject)
            args = {"context": contexts[subject if subject.startswith("service-") else "client"]}
            if method == "PUT":
                args.update(body=json.dumps(records[PATHS[path]]), headers={"Content-Type": "application/json"})
            rows = {"protected": [], "baseline": []}
            measurements[workload["name"]] = rows
            for variant in rows:
                for _ in range(10):
                    if call(method, path, subject, variant, **args)[0] != 200:
                        raise runtime.RuntimeFailure("business benchmark warmup failed")
            for block in range(math.ceil(samples/100)):
                credentials[subject] = login(subject)
                for variant in (("protected", "baseline") if block % 2 else ("baseline", "protected")):
                    started = time.monotonic_ns()
                    drain()
                    drain_observations.append({"workload": workload["name"], "block": block, "before_variant": variant,
                        "drain_ms": (time.monotonic_ns()-started)/1e6, "pending_after": 0})
                    for _ in range(min(100, samples-block*100)):
                        status, body, _ = call(method, path, subject, variant, **args)
                        rows[variant].append({"latency_ms": observed[-1]["latency_ms"], "status": status,
                            "record_correct": body.get("record") == variant_records[variant][PATHS[path]]})
            measurements[workload["name"]] = rows
            print(json.dumps({"completed_workload": workload["name"], "measured_per_variant": samples}), file=sys.stderr, flush=True)
        for name, rows in measurements.items():
            p95 = {variant: sorted(row["latency_ms"] for row in data)[math.ceil(.95*len(data))-1] for variant, data in rows.items()}
            overhead = (p95["protected"]/p95["baseline"]-1)*100
            report["benchmark"]["summaries"][name] = {"p95_ms": p95, "overhead_percent": overhead, "target_result": "PASS" if overhead <= 20 else "FAIL"}
        mixed = {variant: [row["latency_ms"] for rows in measurements.values() for row in rows[variant]] for variant in ("protected", "baseline")}
        mixed_p95 = {variant: sorted(data)[math.ceil(.95*len(data))-1] for variant, data in mixed.items()}
        overhead = (mixed_p95["protected"]/mixed_p95["baseline"]-1)*100
        report["benchmark"]["equal_weight_mix"] = {"p95_ms": mixed_p95, "overhead_percent": overhead, "target_result": "PASS" if overhead <= 20 else "FAIL"}
        report["benchmark_cpu_after"] = cpu_counters()
        report["post_benchmark_resources"] = [json.loads(runtime.run("docker", "stats", "--no-stream", "--format", "{{json .}}", container(name)))
            for name in ("authorizer", "evidence-db", "protected-db", "baseline-db", *lab.APPS)]
        checks["all_measured_benign_requests_succeed_with_exact_records"] = all(row["status"] == 200 and row["record_correct"] for rows in measurements.values() for data in rows.values() for row in data)
        checks["paired_final_data_matches"] = snapshot(normalized=True) == snapshot("baseline", normalized=True)
        drain()
        _, bundle = evidence_lab.request(manifest, "GET", "/bundle", identity="operator")
        key = Ed25519PublicKey.from_public_bytes((state / "signing.pub").read_bytes())
        checks["signed_business_decisions_verify"] = verify(bundle, key, bundle["checkpoint"])["integrity"] == "VERIFIED"
        indexed = {entry["value"]["correlation_id"]: entry["value"] for entry in bundle["entries"]}
        checks["signed_policy_revision_binds_business_enablement"] = all(event["policy_revision"] == report["policy_revision"]
            for event in indexed.values() if event["kind"] == "authorization")
        checks["response_decisions_have_signed_correlations"] = all(row["correlation_id"] in indexed and indexed[row["correlation_id"]]["status"] == row["status"] for row in observed if row["correlation_id"])
        with psycopg.connect(**lab.db_config(manifest)) as db:
            receipts = {row[0]: row[1:] for row in db.execute("SELECT operation,resource,action,status FROM business.receipts")}
        checks["successful_protected_operations_have_committed_receipts"] = all(row["operation_id"] in receipts and receipts[row["operation_id"]][-1] == row["status"] for row in observed if row["variant"] == "protected" and row["status"] == 200)
        logs = ''.join(runtime.run("docker", "logs", container(name), include_stderr=True)
            for name in (*lab.APPS, "protected-db", "baseline-db", "evidence-db", "authorizer", "edge", "sessions", "evidence"))
        checks["credentials_and_record_values_absent_from_logs_and_signed_events"] = all(value not in logs and value not in json.dumps(bundle) for value in [*sensitive, *[row["setting"] for name, row in records.items() if name.startswith("config")]])
        checks["sources_unchanged_during_run"] = all(hashlib.sha256((runtime.ROOT/name).read_bytes()).hexdigest() == digest for name, digest in hashes.items())
        report["checkpoint"], report["signing_public_key_hex"] = bundle["checkpoint"], key.public_bytes_raw().hex()
        report["evidence_records"], report["committed_operations"] = len(bundle["entries"]), len(receipts)
        (state / "business-bundle.json").write_text(json.dumps(bundle))
        (state / "business-bundle.json").chmod(0o600)
        report["component_result"] = "PASS" if all(checks.values()) else "FAIL"
    except (Exception, KeyboardInterrupt) as exc:
        report["failure_type"] = type(exc).__name__
        raise
    finally:
        try:
            lab.stop(manifest)
            report["cleanup"] = "owned containers/networks removed; private state retained"
        except runtime.RuntimeFailure:
            report["cleanup"], report["component_result"] = "FAILED", "FAIL"
        (state / "business-report.json").write_text(json.dumps(report, indent=2)+"\n")
        (state / "business-report.json").chmod(0o600)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", type=int, default=1000)
    args = parser.parse_args()
    if not 1 <= args.samples <= 10000:
        parser.error("samples must be between 1 and 10000")
    try:
        result = integration(args.samples)
        print(json.dumps(result, indent=2))
        raise SystemExit(0 if result["component_result"] == "PASS" else 1)
    except Exception:
        print('{"component_result":"FAIL","error":"inspect private business report","product_acceptance":"NOT TESTED"}')
        raise SystemExit(1)
    except KeyboardInterrupt:
        print('{"component_result":"FAIL","error":"controlled interruption; private report retained","product_acceptance":"NOT TESTED"}')
        raise SystemExit(130)
