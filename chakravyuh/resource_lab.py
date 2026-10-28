"""Fresh encrypted company fixtures; no automatic reinitialization or unseal."""

import argparse
import json
import os
import re
import secrets
import uuid
from pathlib import Path

from chakravyuh import business_lab, resource_vault, runtime, vault_lab, session_lab
from chakravyuh.authorization import tls_context
from chakravyuh.vault import Client, KEYS
from chakravyuh.business import SCOPES
from chakravyuh.resource_access import ResourceAccess


def bootstrap(project):
    manifest = business_lab.bootstrap(project)
    previous = os.umask(0o077)
    try:
        vault_lab.configure(manifest)
        resource_vault.certificate(manifest)
        from chakravyuh.credential_inventory import PROTOCOL
        manifest.update(component="encrypted-resource-access", encrypted_resources=True, credential_protocol=PROTOCOL)
        state = Path(manifest["state_dir"])
        (state / "manifest.json").write_text(json.dumps(manifest))
        (state / "resource-controller.password").write_text(secrets.token_hex(32))
        (state / "protected.variant").write_text("protected-encrypted")
        (state / "credential-runtime").mkdir(mode=0o700)
        for name in ("authorization", "business-a", "business-b", "session"):
            path = state / f"{name}.json"
            config = json.loads(path.read_text()); config["encrypted_resources"] = True
            config["credential_protocol"] = PROTOCOL
            path.write_text(json.dumps(config))
        (state / "plaintext-oracle.json").write_bytes((state / "records.json").read_bytes())
    finally:
        os.umask(previous)
    return manifest


def require_encrypted_seed(manifest):
    state = Path(manifest["state_dir"])
    if not (state / "resource-prepared.json").is_file():
        raise runtime.RuntimeFailure("encrypted fixture preparation required before database startup")
    values = json.loads((state / "records.json").read_text())
    prepared = json.loads((state / 'resource-prepared.json').read_text())
    # Recovery may legitimately contain deletions. This owner-only format
    # marker permits a partial seed; it is not security/recovery evidence.
    recovery = prepared.get('seed_mode') == 'restored-subset'
    if (not isinstance(values, dict) or (not set(values) <= set(KEYS) if recovery else set(values) != set(KEYS))
        or any(not isinstance(v, dict) or set(v) != {"ciphertext"}
        or not isinstance(v["ciphertext"], str) or not re.fullmatch(r"vault:v[0-9]+:[A-Za-z0-9+/=]{1,16384}", v["ciphertext"])
        for v in values.values())):
        raise runtime.RuntimeFailure("ciphertext-only database seed required")


def issuer(manifest):
    return resource_vault.Issuers({scope: tls_context(Path(manifest["state_dir"]) / "pki", "crypto-issuer-" + scope)
        for scope in SCOPES}, "localhost", manifest["vault_port"])


def prepare(manifest, *, configure_extra=None):
    state = Path(manifest["state_dir"])
    if (state / "protected-pgdata/PG_VERSION").exists() or (state / "resource-prepared.json").exists():
        raise runtime.RuntimeFailure("prepare only a fresh encrypted database")
    health = vault_lab.start(manifest, vault_only=True)
    if not health["initialized"]:
        def configure(fixture, root):
            resource_vault.configure(fixture, root)
            if configure_extra is not None:
                configure_extra(fixture, root)
        vault_lab.provision(manifest, configure_extra=configure)
    elif health["sealed"] or not (state / "vault-provisioned.json").is_file():
        raise runtime.RuntimeFailure("explicit operator recovery/unseal required")
    custody = json.loads((state / "operator-custody.json").read_text())
    if Client(manifest, token=custody["root_token"]).call("GET", "auth/token/lookup-self")[0] != 403:
        raise runtime.RuntimeFailure("bootstrap root revocation unverified")
    controller = issuer(manifest)
    plaintext = json.loads((state / "plaintext-oracle.json").read_text())
    encrypted = {name: controller.encrypt(name, plaintext[name], uuid.uuid4().hex) for name in KEYS}
    previous = os.umask(0o077)
    try:
        (state / "records.json").write_text(json.dumps(encrypted, sort_keys=True))
        (state / "resource-prepared.json").write_text(json.dumps({"component": "encrypted-resource-access",
            "product_acceptance": "NOT TESTED", "seed_resources": list(KEYS)}))
    finally:
        os.umask(previous)
    require_encrypted_seed(manifest)


def start(manifest):
    require_encrypted_seed(manifest)
    business_lab.start(manifest)
    # No data-dependent readiness and no automatic unseal. A sealed Vault is a
    # real unavailable dependency, not an excuse to select the plaintext path.


def reconcile(manifest, operation):
    """Explicit owner action for one operation; no application completion claim."""
    if not isinstance(operation, str) or not re.fullmatch(r"[a-f0-9]{32}", operation):
        raise runtime.RuntimeFailure("exact operation required")
    state = Path(manifest["state_dir"])
    registry = session_lab.registry(manifest)
    access = ResourceAccess(registry, dict(business_lab.db_config(manifest), user="resource_controller",
        password=(state / "resource-controller.password").read_text()), issuer(manifest), timeout=2)
    try:
        # An operator may reconcile while the executor is still live. Drain
        # its live guard before testing capability absence or closing leaves;
        # otherwise preparation could create authority after a false close.
        with registry.reconciliation_guard(operation):
            receipt = access.close(operation)
        # close already commits the terminal journal and timestamp atomically.
        # A second finish would rewrite that timestamp on every reconciliation.
        return {"operation": operation, "resource_authority": "fenced", "receipt_present": receipt is not None,
            "effect_status": receipt.status if receipt else None, "product_acceptance": "NOT TESTED"}
    finally:
        access.pool.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("bootstrap", "prepare", "up", "unseal", "down", "reconcile"))
    parser.add_argument("--project", default="chakravyuh-resources")
    parser.add_argument("--operation")
    args = parser.parse_args()
    try:
        manifest = bootstrap(args.project) if args.command == "bootstrap" else runtime.load_manifest(args.project)
        if args.command == "prepare": prepare(manifest)
        elif args.command == "up": start(manifest)
        elif args.command == "unseal": vault_lab.unseal(manifest)
        elif args.command == "down": business_lab.stop(manifest)
        result = reconcile(manifest, args.operation) if args.command == "reconcile" else {"product_acceptance": "NOT TESTED"}
        print(json.dumps(dict(result, project=manifest["project"], command=args.command)))
    except Exception:
        print('{"component_result":"FAIL","error":"inspect private resource fixture state","product_acceptance":"NOT TESTED"}')
        raise SystemExit(1)
