"""Owned local evidence service lifecycle and real integration verification."""

from __future__ import annotations

import argparse
import copy
import hashlib
import http.client
import json
import os
import secrets
import socket
import ssl
import subprocess
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import runtime
from chakravyuh.evidence import EvidenceFailure, authentic, canonical, protected_copy, verify

COMPOSE = runtime.ROOT / "runtime/evidence-compose.yaml"


def compose(manifest, *args):
    return runtime.run("docker", "compose", "-f", str(COMPOSE), "-p", manifest["project"], *args,
                       env=runtime.environment(manifest), timeout=180)


def bootstrap(project, port=19443):
    manifest = runtime.bootstrap(project, port)
    state = Path(manifest["state_dir"])
    old = os.umask(0o077)
    try:
        for name in ("pgdata", "pgsocket", "export"):
            (state / name).mkdir(mode=0o700)
        for name in ("admin.password", "writer.password"):
            (state / name).write_text(secrets.token_hex(32))
        key = Ed25519PrivateKey.generate()
        (state / "signing.key").write_bytes(key.private_bytes_raw())
        (state / "signing.pub").write_bytes(key.public_key().public_bytes_raw())
        (state / "receipt.key").write_bytes(Ed25519PrivateKey.generate().private_bytes_raw())
        (state / "evidence.json").write_text(json.dumps({"stream": manifest["instance"],
                                                        "producers": {"chakra-probe": "transport"}}))
        pki = state / "pki"
        runtime.run("openssl", "req", "-new", "-newkey", "ed25519", "-nodes", "-subj", "/CN=evidence-operator",
                    "-keyout", str(pki / "operator.key"), "-out", str(pki / "operator.csr"))
        runtime.run("openssl", "x509", "-req", "-in", str(pki / "operator.csr"), "-CA", str(pki / "ca.crt"),
                    "-CAkey", str(pki / "ca.key"), "-CAcreateserial", "-days", "2", "-extfile", str(pki / "client.ext"),
                    "-out", str(pki / "operator.crt"))
    finally:
        os.umask(old)
    return manifest


def start(manifest):
    runtime.preflight()
    runtime.ensure_project_owned(manifest)
    state = Path(manifest["state_dir"])
    for name in ("admin.password", "writer.password", "signing.key", "evidence.json", "pki/ca.crt",
                 "pki/server.crt", "pki/server.key"):
        path = state / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size or path.stat().st_mode & 0o077:
            raise runtime.RuntimeFailure("required evidence secret/config file missing or permissions unsafe")
    for name in ("pgdata", "pgsocket"):
        path = state / name
        # Official PostgreSQL entrypoint sets its socket directory to 03775.
        # The enclosing state is 0700 and each actual socket is configured 0700.
        forbidden = 0o077 if name == "pgdata" else 0o002
        if path.is_symlink() or not path.is_dir() or path.stat().st_mode & forbidden:
            raise runtime.RuntimeFailure("required private state directory missing or permissions unsafe")
    compose(manifest, "up", "-d", "--build")
    database = compose(manifest, "ps", "-q", "evidence-db")
    runtime.ensure_owned(manifest, database)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            # initdb briefly runs a temporary server before the final PID 1
            # postgres process. A query during that phase is not readiness.
            if runtime.run("docker", "exec", database, "cat", "/proc/1/comm") != "postgres":
                time.sleep(.1)
                continue
            if request(manifest, "GET", "/health", identity="operator")[0] == 200:
                return
        except (OSError, http.client.HTTPException, runtime.RuntimeFailure):
            pass
        time.sleep(.1)
    raise runtime.RuntimeFailure("evidence service did not become ready")


def stop(manifest):
    runtime.ensure_project_owned(manifest)
    compose(manifest, "down", "--timeout", "3")


def request(manifest, method, path, body=None, identity="client"):
    pki = Path(manifest["state_dir"]) / "pki"
    context = ssl.create_default_context(cafile=str(pki / "ca.crt"))
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(pki / f"{identity}.crt", pki / f"{identity}.key")
    connection = http.client.HTTPSConnection("localhost", manifest["port"], timeout=4, context=context)
    try:
        connection.request(method, path, body=canonical(body) if body is not None else None,
                           headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def db_config(manifest, role="evidence_writer"):
    state = Path(manifest["state_dir"])
    password = "writer.password" if role == "evidence_writer" else "admin.password"
    return {"host": str(state / "pgsocket"), "dbname": "chakra", "user": role,
            "password": (state / password).read_text(), "connect_timeout": 3}


def integration():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    manifest = bootstrap("chakravyuh-evidence-" + uuid.uuid4().hex[:8], port)
    state = Path(manifest["state_dir"])
    report = {"component": "evidence-recorder", "component_result": "FAIL", "checks": {},
              "product_acceptance": "NOT TESTED", "off_system_protection": "NOT TESTED",
              "project": manifest["project"], "inventory": runtime.preflight()}
    report.update(instance=manifest['instance'], source_revision=runtime.run('git', 'rev-parse', 'HEAD'),
                  source_dirty=bool(runtime.run('git', 'status', '--porcelain', '--untracked-files=no')))
    checks = report["checks"]
    try:
        start(manifest)
        key = Ed25519PrivateKey.from_private_bytes((state / "signing.key").read_bytes())
        receipt_key = Ed25519PrivateKey.from_private_bytes((state / "receipt.key").read_bytes())
        report["signing_public_key_hex"] = key.public_key().public_bytes_raw().hex()
        report["receipt_public_key_hex"] = receipt_key.public_key().public_bytes_raw().hex()
        # Generate evidence from an actual authorized request and a denied request.
        before = time.monotonic_ns()
        status, _ = request(manifest, "GET", "/health", identity="operator")
        event = {"kind": "request", "outcome": "allowed", "resource": "health", "subject": "legitimate_probe",
                 "sequence": 1, "status": status, "latency_us": (time.monotonic_ns() - before) // 1000,
                 "correlation_id": uuid.uuid4().hex, "authorization": "CHAKRA_PRIVATE_CANARY_do_not_log",
                 "raw_body": "CHAKRA_PRIVATE_CANARY_do_not_log"}
        status, receipt = request(manifest, "POST", "/events", event)
        checks["actual_request_recorded"] = status == 201
        checks["authenticated_wrong_producer_denied"] = request(manifest, "POST", "/events", event, "wrong-identity")[0] == 403
        checks["producer_identity_spoof_denied"] = request(manifest, "POST", "/events", dict(event, producer="vault"))[0] == 400
        checks["producer_cannot_export_history"] = request(manifest, "GET", "/bundle")[0] == 403
        checks["producer_cannot_delete_history"] = request(manifest, "DELETE", "/events")[0] == 405
        checks["replay_rejected"] = request(manifest, "POST", "/events", event)[0] == 409
        checks["sequence_gap_rejected"] = request(manifest, "POST", "/events", dict(event, sequence=3))[0] == 409
        before = time.monotonic_ns()
        denied_status, _ = request(manifest, "GET", "/health", identity="wrong-identity")
        status, receipt = request(manifest, "POST", "/events", dict(event, sequence=2, outcome="denied",
                subject="negative_probe", status=denied_status, correlation_id=uuid.uuid4().hex,
                latency_us=(time.monotonic_ns() - before) // 1000))
        checks["denied_request_recorded"] = status == 201 and denied_status == 403
        if status != 201 or "checkpoint" not in receipt:
            raise runtime.RuntimeFailure("evidence append did not return committed receipt")
        _, bundle = request(manifest, "GET", "/bundle", identity="operator")
        checkpoint = receipt["checkpoint"]
        verified = verify(bundle, key.public_key(), checkpoint)
        checks["signed_chain_verified"] = verified["integrity"] == "VERIFIED"
        checks["sequence_loss_visible"] = verified["sequence_rejections"] == 2 and verified["coverage"] == "UNKNOWN"
        checks["secret_canaries_redacted"] = b"CHAKRA_PRIVATE_CANARY" not in canonical(bundle)
        report["observed_timeline"] = bundle
        (state / "bundle.json").write_bytes(canonical(bundle))
        (state / "checkpoint.json").write_bytes(canonical(checkpoint))
        denied = []
        for statement in ("UPDATE evidence.records SET body='tampered'", "DELETE FROM evidence.records",
                          "TRUNCATE evidence.records", "DROP TABLE evidence.records", "CREATE TABLE public.forbidden (x int)"):
            try:
                with psycopg.connect(**db_config(manifest)) as connection:
                    connection.execute(statement)
                denied.append(False)
            except psycopg.errors.InsufficientPrivilege:
                denied.append(True)
        checks["database_role_cannot_rewrite_history"] = all(denied)
        for name, altered in (("record_tamper_detected", copy.deepcopy(bundle)),
                              ("deleted_tail_detected", copy.deepcopy(bundle)),
                              ("checkpoint_tamper_detected", copy.deepcopy(bundle))):
            if name == "record_tamper_detected":
                altered["entries"][0]["value"]["status"] = 599
            elif name == "deleted_tail_detected":
                altered["entries"].pop()
            else:
                altered["checkpoint"]["value"]["count"] -= 1
            try:
                verify(altered, key.public_key(), checkpoint)
                checks[name] = False
            except EvidenceFailure:
                checks[name] = True
        receipt = protected_copy(bundle, key.public_key(), checkpoint, state / "export", receipt_key)
        copy_claim = authentic(receipt, receipt_key.public_key())
        checks["local_copy_receipt_verified"] = copy_claim["bundle_sha256"] == hashlib.sha256(canonical(bundle)).hexdigest()
        try:
            protected_copy(bundle, key.public_key(), checkpoint, state / "export", receipt_key)
            checks["copy_overwrite_refused"] = False
        except FileExistsError:
            checks["copy_overwrite_refused"] = True
        report["copy_receipt"] = receipt
        container = compose(manifest, "ps", "-q", "evidence")
        database = compose(manifest, "ps", "-q", "evidence-db")
        report["image_ids"] = {"collector": runtime.ensure_owned(manifest, container)["Image"],
                               "database": runtime.ensure_owned(manifest, database)["Image"]}
        db_inspect = runtime.ensure_owned(manifest, database)
        checks["database_has_no_tcp_network"] = db_inspect["HostConfig"]["NetworkMode"] == "none" and not db_inspect["NetworkSettings"]["Ports"]
        checks["database_socket_owner_only"] = (state / "pgsocket/.s.PGSQL.5432").stat().st_mode & 0o777 == 0o700
        # Actual ENOSPC in a bounded 2 MiB tmpfs tablespace; never fill the host disk.
        with psycopg.connect(**db_config(manifest, "postgres"), autocommit=True) as admin:
            admin.execute("CREATE TABLESPACE evidence_quota LOCATION '/run/evidence-quota'")
            admin.execute("ALTER TABLE evidence.records SET TABLESPACE evidence_quota")
        filled = subprocess.run(["docker", "exec", database, "dd", "if=/dev/zero",
                                 "of=/run/evidence-quota/fill", "bs=1024", "count=2048"],
                                capture_output=True, text=True, timeout=10, check=False)
        checks["bounded_storage_really_full"] = filled.returncode != 0 and "No space left on device" in filled.stderr
        latest_checkpoint = checkpoint
        next_sequence = 3
        full_status = None
        full_response = {}
        for _ in range(40):
            before = time.monotonic_ns()
            observed, _ = request(manifest, "GET", "/health", identity="operator")
            full_status, full_response = request(manifest, "POST", "/events", dict(
                event, sequence=next_sequence, status=observed, correlation_id=uuid.uuid4().hex,
                latency_us=(time.monotonic_ns() - before) // 1000))
            if full_status != 201:
                break
            latest_checkpoint = full_response["checkpoint"]
            next_sequence += 1
        checks["full_storage_write_visible_unknown"] = full_status == 503 and full_response.get("evidence") == "unknown"
        checks["full_storage_never_reports_ingestion_healthy"] = request(manifest, "GET", "/health", identity="operator")[1].get("ingestion") == "UNKNOWN"
        runtime.run("docker", "exec", database, "rm", "/run/evidence-quota/fill")
        with psycopg.connect(**db_config(manifest, "postgres"), autocommit=True) as admin:
            admin.execute("ALTER TABLE evidence.records SET TABLESPACE pg_default")
            admin.execute("DROP TABLESPACE evidence_quota")
        report["full_storage_probe"] = {"last_http_status": full_status, "next_producer_sequence": next_sequence,
                                         "limit_bytes": 2 * 1024 * 1024}
        logs = runtime.run("docker", "logs", container, include_stderr=True) + runtime.run("docker", "logs", database, include_stderr=True)
        checks["secrets_absent_from_container_logs"] = all(value not in logs for value in (
            "CHAKRA_PRIVATE_CANARY", (state / "admin.password").read_text(), (state / "writer.password").read_text(), key.private_bytes_raw().hex()))
        runtime.run("docker", "stop", "-t", "3", database)
        outage_status, outage = request(manifest, "POST", "/events", dict(event, sequence=next_sequence))
        checks["storage_outage_visible_fail_closed"] = outage_status == 503 and outage.get("evidence") == "unknown"
        runtime.run("docker", "start", database)
        start(manifest)
        _, resumed = request(manifest, "GET", "/bundle", identity="operator")
        checks["restart_retains_verified_history"] = verify(resumed, key.public_key(), latest_checkpoint)["records"] == next_sequence + 1
        raced_event = dict(event, sequence=next_sequence, correlation_id=uuid.uuid4().hex)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: request(manifest, "POST", "/events", raced_event), range(2)))
        checks["concurrent_duplicate_commits_once"] = sorted(code for code, _ in results) == [201, 409]
        newest = max((response["checkpoint"] for _, response in results), key=lambda item: item["value"]["count"])
        _, raced = request(manifest, "GET", "/bundle", identity="operator")
        checks["concurrent_chain_remains_verifiable"] = verify(raced, key.public_key(), newest)["records"] == next_sequence + 3
        report["source_inputs"] = {str(path.relative_to(runtime.ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                                  for path in (Path(__file__), runtime.ROOT / "chakravyuh/evidence.py", COMPOSE,
                                               runtime.ROOT / "runtime/evidence_server.py", runtime.ROOT / "runtime/evidence-init.sh",
                                               runtime.ROOT / "runtime/Evidence.Dockerfile", runtime.ROOT / "runtime/requirements.txt")}
        checks["all_required_component_checks_ran"] = len(checks) == 27
        report["component_result"] = "PASS" if all(checks.values()) else "FAIL"
    finally:
        try:
            stop(manifest)
            report["cleanup"] = "owned containers/networks removed; private state retained"
        except runtime.RuntimeFailure:
            report["cleanup"] = "FAILED"
            report["component_result"] = "FAIL"
        (state / "integration.json").write_text(json.dumps(report, indent=2) + "\n")
        (state / "integration.json").chmod(0o600)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("bootstrap", "up", "down", "verify"))
    parser.add_argument("--project", default="chakravyuh-evidence")
    parser.add_argument("--port", type=int, default=19443)
    args = parser.parse_args()
    try:
        if args.command == "verify":
            result = integration()
        elif args.command == "bootstrap":
            bootstrap(args.project, args.port)
            result = {"status": "private evidence state initialized"}
        else:
            manifest = runtime.load_manifest(args.project)
            (start if args.command == "up" else stop)(manifest)
            result = {"status": args.command, "product_acceptance": "NOT TESTED"}
        print(json.dumps(result, indent=2))
        return 1 if result.get("component_result") == "FAIL" else 0
    except (ValueError, OSError, runtime.RuntimeFailure, psycopg.Error, http.client.HTTPException):
        print('{"component_result":"FAIL","product_acceptance":"NOT TESTED","error":"inspect private local evidence state"}')
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
