"""Local session-registry integration against owned PostgreSQL infrastructure."""

from __future__ import annotations

import json
import argparse
import http.client
import math
import os
import secrets
import socket
import ssl
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg

from chakravyuh import evidence_lab, runtime
from chakravyuh.sessions import Denied, IDENTITIES, Registry, fingerprint

COMPOSE = runtime.ROOT / "runtime/session-compose.yaml"


def compose(manifest, *args):
    environment = runtime.environment(manifest)
    environment["CHAKRA_SESSION_PORT"] = str(manifest["session_port"])
    return runtime.run("docker", "compose", "-f", str(evidence_lab.COMPOSE), "-f", str(COMPOSE),
                       "-p", manifest["project"], *args, env=environment, timeout=180)


def bootstrap(project, port=19443, session_port=19444):
    if type(session_port) is not int or not 1024 <= session_port <= 65535 or session_port == port:
        raise runtime.RuntimeFailure("session listener requires a distinct unprivileged port")
    manifest = evidence_lab.bootstrap(project, port)
    state = Path(manifest["state_dir"])
    old = os.umask(0o077)
    try:
        manifest["session_port"] = session_port
        manifest["component"] = "session-registry"
        (state / "manifest.json").write_text(json.dumps(manifest))
        credentials = {principal: secrets.token_hex(32) for principal in sorted(IDENTITIES)}
        (state / "bootstrap-credentials.json").write_text(json.dumps(credentials))
        (state / "session-fixtures.json").write_text(json.dumps({principal: {
            "digest": fingerprint(token), "role": "business-admin" if principal == "synthetic-admin" else
            ("service" if principal.startswith("service") else "user")} for principal, token in credentials.items()}))
        (state / "session.password").write_text(secrets.token_hex(32))
        (state / "session.json").write_text(json.dumps({"instance": manifest["instance"],
                                                        "origin": f"https://localhost:{session_port}"}))
        (state / "evidence.json").write_text(json.dumps({"stream": manifest["instance"],
            "producers": {"chakra-probe": "transport", "session-recorder": "sessions"}}))
        pki = state / "pki"
        for name, cn, usage, names in (("server", "evidence", "serverAuth", "DNS:evidence,DNS:localhost,IP:127.0.0.1"),
                                       ("session-server", "sessions", "serverAuth", "DNS:sessions,DNS:localhost,IP:127.0.0.1"),
                                       ("recorder", "session-recorder", "clientAuth", "DNS:session-recorder")):
            runtime.run("openssl", "req", "-new", "-newkey", "ed25519", "-nodes", "-subj", f"/CN={cn}",
                        "-keyout", str(pki / f"{name}.key"), "-out", str(pki / f"{name}.csr"))
            (pki / f"{name}.ext").write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={usage}\nsubjectAltName={names}\n")
            runtime.run("openssl", "x509", "-req", "-in", str(pki / f"{name}.csr"), "-CA", str(pki / "ca.crt"),
                        "-CAkey", str(pki / "ca.key"), "-CAcreateserial", "-days", "2", "-extfile", str(pki / f"{name}.ext"),
                        "-out", str(pki / f"{name}.crt"))
    finally:
        os.umask(old)
    return manifest


def registry(manifest):
    state = Path(manifest["state_dir"])
    registry = Registry({"host": str(state / "pgsocket"), "dbname": "chakra", "user": "session_service",
                     "password": (state / "session.password").read_text()}, manifest["instance"])
    if manifest.get('credential_protocol'):
        from chakravyuh.credential_inventory import Inventory, PROTOCOL
        from chakravyuh.resource_vault import Revoker
        from chakravyuh.authorization import tls_context
        if manifest['credential_protocol'] != PROTOCOL:
            raise runtime.RuntimeFailure('unsupported credential protocol')
        registry.crypto_inventory = Inventory(registry,
            Revoker(tls_context(state/'pki','crypto-revoker'),'localhost',manifest['vault_port'],reuse_transport=False))
    return registry


def start(manifest):
    runtime.preflight()
    runtime.ensure_project_owned(manifest)
    for name in ("session.password", "session-fixtures.json", "session.json", "admin.password", "writer.password",
                 "signing.key", "signing.pub", "evidence.json", "pki/ca.crt", "pki/server.crt", "pki/server.key",
                 "pki/session-server.crt", "pki/session-server.key", "pki/recorder.crt", "pki/recorder.key"):
        path = Path(manifest["state_dir"]) / name
        if not path.is_file() or path.is_symlink() or path.stat().st_mode & 0o077:
            raise runtime.RuntimeFailure("private session bootstrap files required")
    compose(manifest, "up", "-d", "--build")
    wait_ready(manifest)


def wait_ready(manifest):
    database = compose(manifest, "ps", "-q", "evidence-db")
    runtime.ensure_owned(manifest, database)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            if runtime.run("docker", "exec", database, "cat", "/proc/1/comm") == "postgres":
                with registry(manifest).connect() as connection:
                    if (connection.execute("SELECT count(*) AS n FROM sessions.principals").fetchone()["n"] == 5
                            and request(manifest, "GET", "/health", identity="operator")[0] == 200):
                        return
        except (runtime.RuntimeFailure, psycopg.Error, OSError, http.client.HTTPException):
            pass
        time.sleep(.1)
    raise runtime.RuntimeFailure("session registry did not become ready")


def stop(manifest):
    runtime.ensure_project_owned(manifest)
    compose(manifest, "down", "--timeout", "3")


def http_connection(manifest, identity="client"):
    pki = Path(manifest["state_dir"]) / "pki"
    context = ssl.create_default_context(cafile=str(pki / "ca.crt"))
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(pki / f"{identity}.crt", pki / f"{identity}.key")
    return http.client.HTTPSConnection("localhost", manifest["session_port"], context=context, timeout=4)


def request(manifest, method, path, body=None, token=None, identity="client", headers=None):
    connection = http_connection(manifest, identity)
    outgoing = {"Content-Type": "application/json"}
    if token:
        outgoing["Authorization"] = "Bearer " + token
    outgoing.update(headers or {})
    try:
        connection.request(method, path, json.dumps(body) if body is not None else None, outgoing)
        response = connection.getresponse()
        return response.status, json.loads(response.read()), dict(response.getheaders())
    finally:
        connection.close()


def core_integration():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        session_port = sock.getsockname()[1]
    manifest = bootstrap("chakravyuh-session-" + uuid.uuid4().hex[:8], port, session_port)
    state = Path(manifest["state_dir"])
    report = {"component": "session-registry-core", "component_result": "FAIL", "checks": {},
              "product_acceptance": "NOT TESTED", "end_to_end_revocation": "NOT TESTED", "project": manifest["project"],
              "limitations": ["HTTP/cookie/CSRF and actual remote stream closure not implemented by this core check.",
                              "No Vault, business DB or runtime dependent handles exist yet."]}
    checks = report["checks"]
    try:
        start(manifest)
        service = registry(manifest)
        bootstrap_tokens = json.loads((state / "bootstrap-credentials.json").read_text())
        private_values = list(bootstrap_tokens.values())
        issued = []
        def remember(credential):
            private_values.extend([credential["token"], credential["csrf"]])
            issued.append(credential["token"])
            return credential
        credential = remember(service.login(bootstrap_tokens["user-a"]))
        with service.guard(credential["token"]) as subject:
            checks["valid_identity_admitted"] = subject["principal"] == "user-a" and subject["role"] == "user"
        try:
            with service.guard("f" * 64):
                pass
            checks["forged_credential_denied"] = False
        except Denied:
            checks["forged_credential_denied"] = True
        replacement = remember(service.renew(credential["token"], credential["csrf"]))
        try:
            with service.guard(credential["token"]):
                pass
            checks["old_rotated_credential_denied"] = False
        except Denied:
            checks["old_rotated_credential_denied"] = True
        with service.guard(replacement["token"]):
            checks["legitimate_renewal_admitted"] = True
        try:
            service.renew(replacement["token"], "f" * 64)
            checks["wrong_csrf_digest_denied"] = False
        except Denied:
            checks["wrong_csrf_digest_denied"] = True
        expiring = remember(service.login(bootstrap_tokens["user-a"], ttl=1))
        time.sleep(1.05)
        try:
            with service.guard(expiring["token"]):
                pass
            checks["expired_credential_denied"] = False
        except Denied:
            checks["expired_credential_denied"] = True
        # A real held transaction models the future guarded effect contract;
        # this is not yet proof of socket closure or complete service revocation.
        held = threading.Event()
        released = threading.Event()
        effect_times = {}
        def effect():
            with service.guard(replacement["token"]):
                held.set()
                time.sleep(.1)
                effect_times["effect_completed_ns"] = time.monotonic_ns()
            released.set()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(effect)
            if not held.wait(2):
                raise runtime.RuntimeFailure("guarded transaction did not start")
            receipt = service.revoke(family=replacement["family"])
            effect_times["revocation_returned_ns"] = time.monotonic_ns()
            future.result()
        checks["revocation_waited_for_guarded_effect"] = (released.is_set() and receipt["registry_state"] == "revoked"
            and effect_times["effect_completed_ns"] <= effect_times["revocation_returned_ns"])
        report["guarded_effect_order"] = effect_times
        measurements = []
        denied = 0
        for _ in range(100):
            session = remember(service.login(bootstrap_tokens["user-b"]))
            before = time.monotonic_ns()
            result = service.revoke(family=session["family"])
            try:
                with service.guard(session["token"]):
                    pass
                rejected = False
            except Denied:
                rejected = True
                denied += 1
            measurements.append({"revoke_and_fresh_probe_ms": (time.monotonic_ns() - before) / 1e6,
                                 "fresh_probe_denied": rejected, "registry_state": result["registry_state"]})
        checks["one_hundred_revoked_tokens_denied"] = denied == 100
        report["registry_trials"] = measurements
        timings = sorted(row["revoke_and_fresh_probe_ms"] for row in measurements)
        report["registry_latency_ms"] = {"p95": timings[math.ceil(.95 * len(timings)) - 1], "maximum": max(timings), "n": len(timings)}
        checks["registry_only_revocation_p95_within_target"] = report["registry_latency_ms"]["p95"] <= 1000
        # LP-03: expiry must be judged after the family lock wait, not from a
        # statement-start timestamp. A separate transaction holds the family
        # row, expires the credential and commits while the guarded call is
        # blocked on that lock; the post-wait re-read must deny it.
        waiting = remember(service.login(bootstrap_tokens["user-a"]))
        started, finished = threading.Event(), threading.Event()
        def hold_then_expire():
            with service.connect() as holder:
                holder.execute("SELECT id FROM sessions.families WHERE id=%s FOR UPDATE", (waiting["family"],))
                started.set()
                time.sleep(.2)
                holder.execute("UPDATE sessions.credentials SET expires_at=clock_timestamp()-interval '1 second' "
                               "WHERE family=%s", (waiting["family"],))
            finished.set()
        denied_during_wait = False
        with ThreadPoolExecutor(max_workers=1) as pool:
            task = pool.submit(hold_then_expire)
            if not started.wait(2):
                raise runtime.RuntimeFailure("family lock holder did not start")
            try:
                with service.guard(waiting["token"]):
                    pass
            except Denied:
                denied_during_wait = True
            task.result()
        checks["credential_expiring_during_lock_wait_denied_after_wait"] = denied_during_wait and finished.is_set()
        race = remember(service.login(bootstrap_tokens["user-a"]))
        barrier = threading.Barrier(2)
        def renewal():
            barrier.wait()
            try:
                return service.renew(race["token"])
            except Denied:
                return None
        def revocation():
            barrier.wait()
            return service.revoke(family=race["family"])
        with ThreadPoolExecutor(max_workers=2) as pool:
            renewed, revoked = pool.submit(renewal), pool.submit(revocation)
            next_credential = renewed.result()
            revoked.result()
        if next_credential:
            remember(next_credential)
        race_denied = []
        for token in [race["token"]] + ([next_credential["token"]] if next_credential else []):
            try:
                with service.guard(token):
                    pass
                race_denied.append(False)
            except Denied:
                race_denied.append(True)
        checks["renew_revoke_race_cannot_resurrect"] = all(race_denied)
        disabled = remember(service.login(bootstrap_tokens["service-a"]))
        service.revoke(principal="service-a")
        try:
            service.login(bootstrap_tokens["service-a"])
            checks["disabled_bootstrap_cannot_reissue"] = False
        except Denied:
            checks["disabled_bootstrap_cannot_reissue"] = True
        with service.connect() as connection:
            stored = connection.execute("SELECT * FROM sessions.credentials").fetchall()
            principals = connection.execute("SELECT * FROM sessions.principals").fetchall()
            private_dump = json.dumps([stored, principals], default=str)
            checks["raw_credentials_not_stored"] = all(value not in private_dump for value in private_values)
            checks["issued_credentials_stored_as_digests"] = {fingerprint(token) for token in issued}.issubset({row["digest"] for row in stored})
            checks["durable_audit_outbox_exists"] = connection.execute("SELECT count(*) AS n FROM sessions.audit").fetchone()["n"] > 200
        database = compose(manifest, "ps", "-q", "evidence-db")
        runtime.ensure_owned(manifest, database)
        runtime.run("docker", "restart", "-t", "3", database)
        wait_ready(manifest)
        try:
            with service.guard(disabled["token"]):
                pass
            checks["disabled_identity_denied_after_restart"] = False
        except Denied:
            checks["disabled_identity_denied_after_restart"] = True
        runtime.run("docker", "stop", "-t", "3", database)
        try:
            with service.guard(disabled["token"]):
                pass
            checks["registry_outage_fails_closed"] = False
        except psycopg.Error:
            checks["registry_outage_fails_closed"] = True
        report["component_result"] = "PASS" if all(checks.values()) else "FAIL"
    finally:
        try:
            stop(manifest)
            report["cleanup"] = "owned containers/networks removed; private state retained"
        except runtime.RuntimeFailure:
            report["cleanup"] = "FAILED"
            report["component_result"] = "FAIL"
        (state / "core-report.json").write_text(json.dumps(report, indent=2) + "\n")
        (state / "core-report.json").chmod(0o600)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("core-verify", "bootstrap", "up", "down"), nargs="?", default="core-verify")
    parser.add_argument("--project", default="chakravyuh-session")
    parser.add_argument("--port", type=int, default=19443)
    parser.add_argument("--session-port", type=int, default=19444)
    args = parser.parse_args()
    try:
        if args.command == "core-verify":
            result = core_integration()
        elif args.command == "bootstrap":
            bootstrap(args.project, args.port, args.session_port)
            result = {"status": "private synthetic registry state initialized"}
        else:
            manifest = runtime.load_manifest(args.project)
            if manifest.get("component") != "session-registry":
                raise runtime.RuntimeFailure("not a session-registry project")
            (start if args.command == "up" else stop)(manifest)
            result = {"status": args.command, "product_acceptance": "NOT TESTED"}
        print(json.dumps(result, indent=2))
        return 1 if result.get("component_result") == "FAIL" else 0
    except (OSError, ValueError, KeyError, runtime.RuntimeFailure, psycopg.Error, http.client.HTTPException):
        print('{"component_result":"FAIL","error":"inspect private local session state","product_acceptance":"NOT TESTED"}')
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
