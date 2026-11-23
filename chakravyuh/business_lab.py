"""Owned company deployment with distinct protected/baseline databases and keys."""

import argparse
import copy
import hashlib
import http.client
import json
import os
import secrets
import socket
import stat
import string
import time
from pathlib import Path

import psycopg

from chakravyuh import authorization_lab, evidence_lab, runtime, session_lab
from chakravyuh.business import SCOPES
from chakravyuh.sessions import IDENTITIES, fingerprint

COMPOSE = runtime.ROOT / "runtime/business-compose.yaml"
APPS = ("business-a", "business-b", "baseline-a", "baseline-b")


def private_records():
    # Actual fixture values exist only in owner state/DB, never image/source.
    # Business fields match; the caller gives each variant distinct private notes.
    records = {}
    for scope in ("a", "b"):
        word = lambda: ''.join(secrets.choice(string.ascii_lowercase) for _ in range(16))
        records["customer_" + scope] = {"customer_id": scope, "name": "Synthetic " + word(), "contact": word() + "@example.invalid"}
        records["billing_" + scope] = {"invoice": "SYN-" + scope.upper(), "amount_minor": 1000 + secrets.randbelow(99000), "status": "open"}
        records["config_" + scope] = {"setting": "setting-" + secrets.token_hex(16)}
    return {target: dict(value, private_note="private-" + secrets.token_hex(24)) for target, value in records.items()}


def compose(manifest, *args):
    environment = runtime.environment(manifest)
    environment["CHAKRA_SESSION_PORT"] = str(manifest["session_port"])
    environment.update({f"CHAKRA_{name.upper().replace('-', '_')}_PORT": str(port) for name, port in manifest["ports"].items()})
    extra = []
    if manifest.get("encrypted_resources"):
        environment["CHAKRA_VAULT_PORT"] = str(manifest["vault_port"])
        extra = ["-f", str(runtime.ROOT / "runtime/vault-compose.yaml"),
                 "-f", str(runtime.ROOT / "runtime/resource-compose.yaml")]
    # The third-party overlay must precede the Escape Barrier overlay: it
    # replaces the synthetic server's command and mounts, while the barrier
    # still appends its own resolv.conf mount and namespace binding.
    if manifest.get("thirdparty"):
        extra += ["-f", str(runtime.ROOT / "runtime/thirdparty-compose.yaml")]
    if manifest.get("escape_enabled"):
        extra += ["-f", str(runtime.ROOT / "runtime/escape-compose.yaml")]
    if manifest.get("pressure_enabled"):
        extra += ["-f", str(runtime.ROOT / "runtime/pressure-compose.yaml")]
    return runtime.run("docker", "compose", "-f", str(evidence_lab.COMPOSE), "-f", str(session_lab.COMPOSE),
        "-f", str(authorization_lab.COMPOSE), "-f", str(COMPOSE), *extra, "-p", manifest["project"], *args,
        env=environment, timeout=180)


def build(manifest):
    """Build each owned image once; duplicate Compose services share artifacts."""
    config = json.loads(compose(manifest, 'config', '--format', 'json'))
    unique = {}
    for name, service in config['services'].items():
        if 'build' not in service: continue
        image = service['image']
        if image in unique and unique[image][1] != service['build']:
            raise runtime.RuntimeFailure('conflicting build definitions for shared image')
        unique.setdefault(image, (name, service['build']))
    if unique and 'CHAKRA_FROZEN_INPUTS' not in os.environ:
        compose(manifest, 'build', *(name for name, _ in unique.values()))


def bootstrap(project):
    manifest = authorization_lab.bootstrap(project)
    state, sockets = Path(manifest["state_dir"]), [socket.socket() for _ in APPS]
    old = os.umask(0o077)
    try:
        for name, sock in zip(APPS, sockets):
            sock.bind(("127.0.0.1", 0))
            manifest["ports"][name] = sock.getsockname()[1]
        manifest["component"] = "company-testbed"
        (state / "manifest.json").write_text(json.dumps(manifest))
        config = json.loads((state / "authorization.json").read_text())
        config["policy_revision"] = hashlib.sha256(json.dumps({"rules_sha256": config["policy_revision"],
            "business_enabled": True}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        config["business_backends"] = {target: "business-" + scope for scope, targets in SCOPES.items() for target in targets}
        (state / "authorization.json").write_text(json.dumps(config))
        (state / "policy-data.json").write_text(json.dumps({"policy_revision": config["policy_revision"], "business_enabled": True}))
        records = private_records()
        (state / "records.json").write_text(json.dumps(records, sort_keys=True))
        (state / "baseline-records.json").write_text(json.dumps({target: dict(value, private_note="private-" + secrets.token_hex(24))
            for target, value in records.items()}, sort_keys=True))
        tokens = {name: secrets.token_hex(32) for name in sorted(IDENTITIES)}
        (state / "baseline-credentials.json").write_text(json.dumps(tokens))
        identities = {fingerprint(token): name for name, token in tokens.items()}
        for variant in ("protected", "baseline"):
            for directory in (f"{variant}-pgdata", f"{variant}-pgsocket"):
                (state / directory).mkdir(mode=0o700)
            for role in ("admin", "a", "b"):
                (state / f"{variant}-{role}.password").write_text(secrets.token_hex(32))
            (state / f"{variant}.variant").write_text(variant)
        pki = state / "pki"
        for name in APPS:
            runtime.run("openssl", "req", "-new", "-newkey", "ed25519", "-nodes", "-subj", f"/CN={name}",
                "-keyout", str(pki / f"{name}.key"), "-out", str(pki / f"{name}.csr"))
            usage = "serverAuth,clientAuth" if name.startswith("business") else "serverAuth"
            (pki / f"{name}.ext").write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={usage}\nsubjectAltName=DNS:{name},DNS:localhost,IP:127.0.0.1\n")
            runtime.run("openssl", "x509", "-req", "-in", str(pki / f"{name}.csr"), "-CA", str(pki / "ca.crt"),
                "-CAkey", str(pki / "ca.key"), "-CAcreateserial", "-days", "2", "-extfile", str(pki / f"{name}.ext"), "-out", str(pki / f"{name}.crt"))
            variant = "protected" if name.startswith("business") else "baseline"
            (state / f"{name}.json").write_text(json.dumps({"scope": name[-1], "variant": variant,
                "policy_revision": config["policy_revision"], "db_role": "app_" + name[-1],
                "identities": identities if variant == "baseline" else {}}))
        envoy = authorization_lab.envoy_config()
        template = envoy["static_resources"]["clusters"].pop()
        for name in ("baseline-a", "baseline-b"):
            cluster = copy.deepcopy(template)
            cluster["name"] = cluster["load_assignment"]["cluster_name"] = name
            cluster["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]["socket_address"]["address"] = name
            tls = cluster["transport_socket"]["typed_config"]
            tls["sni"] = name
            tls["common_tls_context"]["validation_context"]["match_typed_subject_alt_names"][0]["matcher"]["exact"] = name
            envoy["static_resources"]["clusters"].append(cluster)
        manager = envoy["static_resources"]["listeners"][1]["filter_chains"][0]["filters"][0]["typed_config"]
        manager["route_config"]["virtual_hosts"][0]["routes"] = [
            {"match": {"prefix": "/customers/"}, "route": {"cluster": "baseline-a", "timeout": "2s"}},
            {"match": {"path": "/config/service-a"}, "route": {"cluster": "baseline-a", "timeout": "2s"}},
            {"match": {"prefix": "/"}, "route": {"cluster": "baseline-b", "timeout": "2s"}}]
        (state / "envoy.json").write_text(json.dumps(envoy))
    finally:
        os.umask(old)
        for sock in sockets:
            sock.close()
    return manifest


def db_config(manifest, variant="protected", role="postgres"):
    state = Path(manifest["state_dir"])
    suffix = "admin" if role == "postgres" else role[-1]
    return {"host": str(state / f"{variant}-pgsocket"), "dbname": "company", "user": role,
            "password": (state / f"{variant}-{suffix}.password").read_text(), "connect_timeout": 2}


def validate_bindings(manifest):
    """Validate every source and encrypted seed before ANY database/service up."""
    if manifest.get("encrypted_resources"):
        from chakravyuh.resource_lab import require_encrypted_seed
        require_encrypted_seed(manifest)
    from chakravyuh import pressure_lab
    pressure_lab.require(manifest)
    # Validate every bind source before Desktop can create an absent file as a directory.
    state = Path(manifest["state_dir"])
    if (state.is_symlink() or not state.is_dir() or state.stat().st_mode & 0o077
            or state.stat().st_uid != manifest["uid"]):
        raise runtime.RuntimeFailure("private business state required")
    socket_dirs = {state / name for name in ("pgsocket", "protected-pgsocket", "baseline-pgsocket")}
    config = json.loads(compose(manifest, "config", "--format", "json"))
    for service in config["services"].values():
        for mount in service.get("volumes", []):
            path = Path(mount["source"])
            if not path.exists() or path.is_symlink():
                raise runtime.RuntimeFailure("missing business mount")
            if path.is_relative_to(state):
                # PostgreSQL manages these exact directories as 03775. The
                # private enclosing state and each actual 0700 socket remain
                # the access boundary; never relax secret/config permissions.
                forbidden = 0o002 if path in socket_dirs and path.is_dir() else 0o077
                if path.stat().st_mode & forbidden or path.stat().st_uid != manifest["uid"]:
                    raise runtime.RuntimeFailure("private business state required")
                for parent in path.parents:
                    if parent == state or not parent.is_relative_to(state):
                        break
                    if parent.is_symlink() or parent.stat().st_mode & 0o077:
                        raise runtime.RuntimeFailure("private business parent required")
    for directory in socket_dirs:
        sock = directory / ".s.PGSQL.5432"
        if sock.is_symlink() or (sock.exists() and (not stat.S_ISSOCK(sock.stat().st_mode)
                or stat.S_IMODE(sock.stat().st_mode) != 0o700 or sock.stat().st_uid != manifest["uid"])):
            raise runtime.RuntimeFailure("private PostgreSQL socket required")
    return socket_dirs


def start(manifest):
    runtime.preflight()
    runtime.ensure_project_owned(manifest)
    from chakravyuh import escape_lab
    escape_lab.require(manifest)
    socket_dirs = validate_bindings(manifest)
    if manifest.get('escape_enabled'):
        # Guard/DNS/control creation is owned by escape_lab.start. Rebuilding
        # them here could replace the exact namespace that was just verified.
        compose(manifest, 'up', '-d', '--no-build', '--no-recreate')
    else:
        build(manifest)
        compose(manifest, "up", "-d", "--no-build")
    if manifest.get("escape_enabled"):
        try:
            escape_lab.require(manifest, workloads=True)
        except Exception:
            # Compose may recreate a guard after the preflight. A fresh guard
            # starts quarantined; never report exposed applications as ready.
            compose(manifest, 'stop', '--timeout', '1', 'business-a', 'business-b')
            raise
    session_lab.wait_ready(manifest)
    # A real third-party application needs longer than the synthetic server to
    # finish its own startup; the bound stays finite.
    deadline = time.monotonic() + (120 if manifest.get("thirdparty") else 35)
    observation = {}
    while time.monotonic() < deadline:
        observation = {}
        try:
            ready = True
            for variant in ("protected", "baseline"):
                cid = compose(manifest, "ps", "-q", f"{variant}-db")
                runtime.ensure_owned(manifest, cid)
                observation[variant + '_postgres'] = runtime.run("docker", "exec", cid, "cat", "/proc/1/comm") == "postgres"
                ready &= observation[variant + '_postgres']
                with psycopg.connect(**db_config(manifest, variant)) as db:
                    # Business rows are mutable, including legitimate deletion.
                    # Readiness checks the persisted schema, never seed contents.
                    db.execute("SELECT resource,payload FROM business.records LIMIT 0")
                    db.execute("SELECT operation,resource,action,status FROM business.receipts LIMIT 0")
            observation['sockets'] = all((directory / ".s.PGSQL.5432").is_socket()
                and stat.S_IMODE((directory / ".s.PGSQL.5432").stat().st_mode) == 0o700
                for directory in socket_dirs)
            ready &= observation['sockets']
            observation['invalid_credential_status'] = call(manifest, "GET", "/customers/a", token="f" * 64)[0]
            ready &= observation['invalid_credential_status'] == 403
            tokens = json.loads((Path(manifest["state_dir"]) / "baseline-credentials.json").read_text())
            baseline_status, baseline_value, _ = call(manifest, "GET", "/customers/a", listener="baseline_edge", token=tokens["user-a"])
            ready &= (baseline_status in (200, 404) and baseline_value.get("resource") == "customer_a"
                      and baseline_value.get("result") == ("found" if baseline_status == 200 else "absent"))
            observation['baseline_status'] = baseline_status
            observation['baseline_schema'] = (baseline_value.get('resource') == 'customer_a'
                and baseline_value.get('result') == ('found' if baseline_status == 200 else 'absent'))
            if manifest.get("thirdparty"):
                # The guarded third-party slot speaks plain HTTP and has no
                # synthetic denial path; its readiness is its own observed
                # behaviour. The sibling synthetic service keeps the
                # direct-call denial check.
                from chakravyuh import thirdparty_lab
                observation['direct_app_statuses'] = [
                    call(manifest, "GET", "/customers/a",
                         listener=thirdparty_lab.SIBLING)[0]]
                ready &= observation['direct_app_statuses'] == [403]
                observation['thirdparty'] = thirdparty_lab.readiness(manifest)
                ready &= observation['thirdparty']['ready']
            else:
                observation['direct_app_statuses'] = [call(manifest, "GET", "/customers/a" if name.endswith("a") else "/billing/a", listener=name)[0] for name in APPS[:2]]
                ready &= all(status == 403 for status in observation['direct_app_statuses'])
            if ready:
                return
        except (OSError, psycopg.Error, ValueError, http.client.HTTPException, runtime.RuntimeFailure) as exc:
            observation['error_type'] = type(exc).__name__
        time.sleep(.1)
    # Closed diagnostic fields only; never response bodies, tokens or SQL data.
    diagnostic = Path(manifest['state_dir']) / 'business-readiness-failure.json'
    diagnostic.write_text(json.dumps(observation, sort_keys=True) + '\n')
    diagnostic.chmod(0o600)
    raise runtime.RuntimeFailure("company deployment did not become ready")


call = authorization_lab.call


def stop(manifest):
    runtime.ensure_project_owned(manifest)
    compose(manifest, "down", "--timeout", "3")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("bootstrap", "up", "down"))
    parser.add_argument("--project", default="chakravyuh-company")
    args = parser.parse_args()
    manifest = bootstrap(args.project) if args.command == "bootstrap" else runtime.load_manifest(args.project)
    if args.command == "up":
        start(manifest)
    elif args.command == "down":
        stop(manifest)
    print(json.dumps({"project": manifest["project"], "ports": manifest["ports"], "product_acceptance": "NOT TESTED"}))
