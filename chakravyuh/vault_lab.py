"""Persistent non-dev Vault fixture with operator-only initialization/unseal custody."""

import argparse
import http.client
import json
import os
import socket
import stat
import time
from pathlib import Path

from chakravyuh import evidence_lab, runtime
from chakravyuh.vault import ACTORS, KEYS, Client, policies

COMPOSE = runtime.ROOT / "runtime/vault-compose.yaml"


def compose(manifest, *args):
    environment = runtime.environment(manifest)
    environment["CHAKRA_VAULT_PORT"] = str(manifest["vault_port"])
    return runtime.run("docker", "compose", "-f", str(evidence_lab.COMPOSE), "-f", str(COMPOSE),
        "-p", manifest["project"], *args, env=environment, timeout=180)


def loopback_port(occupied, exclusions):
    for _ in range(32):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        if port not in occupied and not any(low <= port <= high for low, high in exclusions):
            return port
    raise runtime.RuntimeFailure("distinct publishable Vault fixture port unavailable")


def bootstrap(project):
    exclusions = runtime.excluded_port_ranges()
    manifest = evidence_lab.bootstrap(project, loopback_port(set(), exclusions))
    return configure(manifest, exclusions=exclusions)


def configure(manifest, *, exclusions=()):
    """Add private Vault state to a fresh owner-created component manifest."""
    occupied = {manifest["port"], manifest.get("session_port"), *manifest.get("ports", {}).values()}
    manifest["vault_port"] = loopback_port(occupied, exclusions)
    state = Path(manifest["state_dir"])
    previous = os.umask(0o077)
    try:
        manifest["component"] = "independent-vault"
        (state / "manifest.json").write_text(json.dumps(manifest))
        for name in ("vault-data", "vault-audit"):
            (state / name).mkdir(mode=0o700)
        (state / "vault-data/raft").mkdir(mode=0o700)
        pki = state / "pki"
        for name in (*ACTORS, "vault-operator", "vault-observer", "vault"):
            usage = "serverAuth" if name == "vault" else "clientAuth"
            runtime.run("openssl", "req", "-new", "-newkey", "ed25519", "-nodes", "-subj", f"/CN={name}",
                "-keyout", str(pki / f"{name}.key"), "-out", str(pki / f"{name}.csr"))
            (pki / f"{name}.ext").write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={usage}\nsubjectAltName=DNS:{name},DNS:localhost,IP:127.0.0.1\n")
            runtime.run("openssl", "x509", "-req", "-in", str(pki / f"{name}.csr"), "-CA", str(pki / "ca.crt"),
                "-CAkey", str(pki / "ca.key"), "-CAcreateserial", "-days", "2", "-extfile", str(pki / f"{name}.ext"), "-out", str(pki / f"{name}.crt"))
        (state / "vault.hcl").write_text('''ui = false
disable_mlock = true
api_addr = "https://vault:8200"
cluster_addr = "https://127.0.0.1:8201"
log_level = "warn"
storage "raft" {
  path = "/vault/file/raft"
  node_id = "local-vault"
}
listener "tcp" {
  address = "0.0.0.0:8200"
  cluster_address = "127.0.0.1:8201"
  tls_cert_file = "/run/keys/vault.crt"
  tls_key_file = "/run/keys/vault.key"
  tls_client_ca_file = "/run/keys/ca.crt"
  tls_require_and_verify_client_cert = true
  tls_min_version = "tls13"
  tls_max_version = "tls13"
  max_request_size = 32768
  max_request_duration = "30s"
}
''')
        (state / "vault-policies.json").write_text(json.dumps(policies(), sort_keys=True))
        config = json.loads((state / "evidence.json").read_text())
        config["producers"]["vault-observer"] = "vault"
        (state / "evidence.json").write_text(json.dumps(config))
    finally:
        os.umask(previous)
    return manifest


def start(manifest, *, vault_only=False):
    runtime.preflight(); runtime.ensure_project_owned(manifest)
    state = Path(manifest["state_dir"])
    if state.is_symlink() or state.stat().st_mode & 0o077 or state.stat().st_uid != manifest["uid"]:
        raise runtime.RuntimeFailure("private Vault state required")
    for name in ("vault.hcl", "pki/ca.crt", "pki/vault.crt", "pki/vault.key", "admin.password",
                 "writer.password", "signing.key", "evidence.json", "pki/server.crt", "pki/server.key"):
        path = state / name
        if (not path.is_file() or path.is_symlink() or path.stat().st_mode & 0o077
                or path.stat().st_uid != manifest["uid"]):
            raise runtime.RuntimeFailure("private Vault mount required")
    for name in ("pki", "vault-data", "vault-data/raft", "vault-audit", "pgdata", "pgsocket"):
        path = state / name
        if (not path.is_dir() or path.is_symlink() or path.stat().st_uid != manifest["uid"]
                or path.stat().st_mode & (0o002 if name == "pgsocket" else 0o077)):
            raise runtime.RuntimeFailure("private Vault directory required")
    sock = state / "pgsocket/.s.PGSQL.5432"
    if sock.is_symlink() or (sock.exists() and (not stat.S_ISSOCK(sock.stat().st_mode)
            or stat.S_IMODE(sock.stat().st_mode) != 0o700 or sock.stat().st_uid != manifest["uid"])):
        raise runtime.RuntimeFailure("private PostgreSQL socket required")
    compose(manifest, "up", "-d", "--build", *(("vault",) if vault_only else ()))
    database = None if vault_only else compose(manifest, "ps", "-q", "evidence-db")
    if database:
        runtime.ensure_owned(manifest, database)
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            if database and runtime.run("docker", "exec", database, "cat", "/proc/1/comm") != "postgres":
                time.sleep(.1)
                continue
            status, health, _ = Client(manifest).call("GET", "sys/health")
            if (status in (200, 501, 503) and type(health.get("sealed")) is bool
                    and (vault_only or (evidence_lab.request(manifest, "GET", "/health", identity="operator")[0] == 200
                         and sock.is_socket() and stat.S_IMODE(sock.stat().st_mode) == 0o700))):
                return health
        except (OSError, ValueError, http.client.HTTPException):
            pass
        time.sleep(.1)
    raise runtime.RuntimeFailure("Vault fixture did not become ready")


def unseal(manifest):
    custody = json.loads((Path(manifest["state_dir"]) / "operator-custody.json").read_text())
    client = Client(manifest, timeout=30)
    for key in custody["keys_base64"][:2]:
        client.require("POST", "sys/unseal", {"key": key})
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if client.call("GET", "sys/health")[0] == 200:
            return
        time.sleep(.1)
    raise runtime.RuntimeFailure("Vault unseal did not reach active state")


def provision(manifest, *, configure_extra=None):
    state = Path(manifest["state_dir"])
    custody_path = state / "operator-custody.json"
    client = Client(manifest, timeout=30)
    if custody_path.exists() or client.call("GET", "sys/health")[0] != 501:
        raise runtime.RuntimeFailure("initialize only a fresh Vault fixture")
    previous = os.umask(0o077)
    try:
        custody = client.require("POST", "sys/init", {"secret_shares": 3, "secret_threshold": 2})
        custody_path.write_text(json.dumps(custody))
        unseal(manifest)
        client.token = custody["root_token"]
        client.require("PUT", "sys/audit/file", {"type": "file", "options": {
            "file_path": "/vault/logs/audit.jsonl", "mode": "0600", "hmac_accessor": "true", "log_raw": "false"}})
        for name in ("User-Agent", "Correlation-Id", "X-Correlation-Id"):
            client.require("POST", "sys/config/auditing/request-headers/" + name, {"hmac": True})
        client.require("POST", "sys/mounts/transit", {"type": "transit"})
        for key in KEYS:
            client.require("POST", "transit/keys/" + key, {"type": "aes256-gcm96", "exportable": False,
                "allow_plaintext_backup": False})
        for name, policy in policies().items():
            client.require("PUT", "sys/policies/acl/" + name, {"policy": json.dumps(policy)})
        client.require("POST", "sys/auth/cert", {"type": "cert"})
        for name in (*ACTORS, "vault-operator"):
            client.require("POST", "auth/cert/certs/" + name, {
                "certificate": (state / "pki/ca.crt").read_text(), "allowed_common_names": [name],
                "allowed_dns_sans": [name], "token_policies": [name], "token_no_default_policy": True,
                "token_ttl": "300s", "token_max_ttl": "300s", "token_explicit_max_ttl": "300s",
                "token_type": "service", "display_name": name})
        # Bind operator removal authority to these exact fixture identities.
        # Revoking known tokens alone would miss tokens an attacker issued.
        entities = {}
        for actor in ACTORS:
            authentication = Client(manifest, actor).login(actor)
            entities[actor] = authentication["entity_id"]
            client.require("POST", "auth/token/revoke-accessor", {"accessor": authentication["accessor"]})
        configured = policies(entities)
        client.require("PUT", "sys/policies/acl/vault-operator", {"policy": json.dumps(configured["vault-operator"])})
        (state / "vault-identities.json").write_text(json.dumps(entities))
        (state / "vault-policies.json").write_text(json.dumps(configured, sort_keys=True))
        if configure_extra is not None:
            # Owner-only fresh provisioning hook; never mounted into workloads.
            configure_extra(manifest, client)
        client.require("POST", "auth/token/revoke-self")
        if client.call("GET", "auth/token/lookup-self")[0] != 403:
            raise runtime.RuntimeFailure("bootstrap root revocation unverified")
        (state / "vault-provisioned.json").write_text(json.dumps({"root_revoked": True, "keys": list(KEYS),
            "operator_custody": "LOCAL_ONLY", "independent_backup": "NOT TESTED"}))
    finally:
        os.umask(previous)


def stop(manifest):
    runtime.ensure_project_owned(manifest)
    compose(manifest, "down", "--timeout", "3")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("bootstrap", "up", "provision", "unseal", "down"))
    parser.add_argument("--project", default="chakravyuh-vault")
    args = parser.parse_args()
    try:
        manifest = bootstrap(args.project) if args.command == "bootstrap" else runtime.load_manifest(args.project)
        if args.command == "up": start(manifest)
        elif args.command == "provision": provision(manifest)
        elif args.command == "unseal": unseal(manifest)
        elif args.command == "down": stop(manifest)
        print(json.dumps({"project": manifest["project"], "command": args.command, "product_acceptance": "NOT TESTED"}))
    except (OSError, ValueError, KeyError, http.client.HTTPException, runtime.RuntimeFailure):
        print('{"component_result":"FAIL","error":"inspect private Vault fixture state","product_acceptance":"NOT TESTED"}')
        raise SystemExit(1)
