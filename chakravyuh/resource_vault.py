"""Owner provisioning and exact-resource, single-use Transit grants.

Only the trusted execution boundary receives the issuer certificate. Application
certificates authenticate transport but cannot log in or mint these grants.
"""

import base64
import json
import threading
import time
from pathlib import Path

from chakravyuh import runtime
from chakravyuh.business import SCOPES
from chakravyuh.vault import ACTORS, Client, KEYS
from chakravyuh.transport_budget import HTTPSPool


def configure(manifest, root):
    state = Path(manifest["state_dir"])
    policy_inventory = json.loads((state / 'vault-policies.json').read_text())
    # PR07's standalone certificate roles must not bypass live session lineage
    # in this integrated deployment. Their initial tokens were already revoked.
    for actor in ACTORS:
        root.require('DELETE', 'auth/cert/certs/' + actor)
        root.require('DELETE', 'sys/policies/acl/' + actor)
        policy_inventory.pop(actor, None)
    issuers = {scope: {"auth/token/revoke-accessor": {"capabilities": ["update"]},
              "auth/token/lookup-accessor": {"capabilities": ["update"]}} for scope in SCOPES}
    for resource in KEYS:
        for action in ("encrypt", "decrypt"):
            name = f"one-{action}-{resource}"
            policy = {"path": {
                f"transit/{action}/{resource}": {"capabilities": ["update"],
                    "allowed_parameters": {"plaintext" if action == "encrypt" else "ciphertext": []}}}}
            root.require("PUT", "sys/policies/acl/" + name, {"policy": json.dumps(policy)})
            policy_inventory[name] = policy
            root.require("POST", "auth/token/roles/" + name, {"allowed_policies": [name],
                "disallowed_policies": ["root", "default"], "orphan": False, "renewable": False,
                "token_explicit_max_ttl": 30, "token_num_uses": 1, "token_no_default_policy": True,
                "token_type": "service"})
            scope = next(scope for scope, resources in SCOPES.items() if resource in resources)
            issuers[scope]["auth/token/create/" + name] = {"capabilities": ["update"]}
    # Versioned reusable roles are separate from one-use bootstrap/reference
    # grants. Vault enforces absolute lifetime and exact resource/action scope.
    for resource in KEYS:
        scope = next(scope for scope, resources in SCOPES.items() if resource in resources)
        for action in ("encrypt", "decrypt"):
            name = f"family-v1-{action}-{resource}"
            policy = {"path": {f"transit/{action}/{resource}": {
                "capabilities": ["update"], "allowed_parameters": {
                    "plaintext" if action == "encrypt" else "ciphertext": []}}}}
            root.require("PUT", "sys/policies/acl/" + name, {"policy": json.dumps(policy)})
            policy_inventory[name] = policy
            root.require("POST", "auth/token/roles/" + name, {
                "allowed_policies": [name], "disallowed_policies": ["root", "default"],
                "orphan": False, "renewable": False, "token_explicit_max_ttl": 30,
                "token_num_uses": 0, "token_no_default_policy": True, "token_type": "service"})
            issuers[scope]["auth/token/create/" + name] = {"capabilities": ["update"]}
    # The existing trusted session service receives closure authority only.
    # Native accessor APIs are not family-scoped: this identity can cause
    # availability loss by revoking other handles, but cannot mint or decrypt.
    name = "crypto-revoker"
    policy = {"path": {path: {"capabilities": ["update"]} for path in
                      ("auth/token/revoke-accessor", "auth/token/lookup-accessor")}}
    root.require("PUT", "sys/policies/acl/" + name, {"policy": json.dumps(policy)})
    policy_inventory[name] = policy
    root.require("POST", "auth/cert/certs/" + name, {
        "certificate": (state / "pki/ca.crt").read_text(), "allowed_common_names": [name],
        "allowed_dns_sans": [name], "token_policies": [name], "token_no_default_policy": True,
        "token_ttl": "300s", "token_max_ttl": "300s", "token_explicit_max_ttl": "300s",
        "token_type": "service"})
    for scope, policy in issuers.items():
        name = 'crypto-issuer-' + scope
        root.require('PUT', 'sys/policies/acl/' + name, {'policy': json.dumps({'path': policy})})
        policy_inventory[name] = {'path': policy}
        root.require('POST', 'auth/cert/certs/' + name, {
            'certificate': (state / 'pki/ca.crt').read_text(), 'allowed_common_names': [name],
            'allowed_dns_sans': [name], 'token_policies': [name], 'token_no_default_policy': True,
            'token_ttl': '300s', 'token_max_ttl': '300s', 'token_explicit_max_ttl': '300s', 'token_type': 'service'})
    (state / 'vault-policies.json').write_text(json.dumps(policy_inventory, sort_keys=True))
    # Real application certificates have no Vault login role. Each issuer leaf
    # can create grants only for its own three resources, enforced by Vault ACLs.


def certificate(manifest):
    pki = Path(manifest["state_dir"]) / "pki"
    for name in [*('crypto-issuer-' + scope for scope in SCOPES), 'crypto-revoker']:
        runtime.run("openssl", "req", "-new", "-newkey", "ed25519", "-nodes", "-subj", f"/CN={name}",
            "-keyout", str(pki / f"{name}.key"), "-out", str(pki / f"{name}.csr"))
        (pki / f"{name}.ext").write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:{name}\n")
        runtime.run("openssl", "x509", "-req", "-in", str(pki / f"{name}.csr"), "-CA", str(pki / "ca.crt"),
            "-CAkey", str(pki / "ca.key"), "-CAcreateserial", "-days", "2", "-extfile", str(pki / f"{name}.ext"), "-out", str(pki / f"{name}.crt"))
        for suffix in ("key", "csr", "ext", "crt"):
            (pki / f"{name}.{suffix}").chmod(0o600)

class Issuer:
    def __init__(self, context, host="vault", port=8200, *, name="crypto-issuer-a", reuse_transport=False):
        self.context, self.host, self.port, self.name = context, host, port, name
        self.lock, self.token, self.accessor, self.refresh_at = threading.Lock(), None, None, 0
        self.transport = HTTPSPool(host, port, context) if reuse_transport else None

    def client(self, token=None):
        return Client({"vault_port": self.port}, context=self.context, host=self.host, token=token, timeout=.5, pool=self.transport)

    def close(self):
        if self.transport is not None: self.transport.close()

    def controller(self, *, refresh=False):
        # Reuse only a bounded controller credential, never a session/policy
        # decision. Every issued grant follows the live external admission fence.
        with self.lock:
            if refresh or time.monotonic() >= self.refresh_at:
                client = self.client()
                auth = client.login(self.name)
                self.token, self.accessor = client.token, auth["accessor"]
                self.refresh_at = time.monotonic() + min(auth["lease_duration"], 300) - 60
            client = self.client(self.token)
            client.accessor = self.accessor
            return client

    def issue(self, resource, action, operation, *, before_issue=None):
        if resource not in KEYS or action not in ("encrypt", "decrypt"):
            raise runtime.RuntimeFailure("invalid crypto scope")
        name = f"one-{action}-{resource}"
        for attempt in range(2):
            controller = self.controller(refresh=bool(attempt))
            if before_issue is not None:
                before_issue(controller.accessor)
            status, value, _ = controller.call("POST", "auth/token/create/" + name,
                {"policies": [name], "num_uses": 1, "ttl": "30s", "renewable": False,
                 "no_default_policy": True, "meta": {"operation": operation}})
            if status == 200:
                break
            # Retry only a definitive rejection, never an ambiguous lost reply.
            # Operator reconciliation can invalidate the cached parent token.
            if status != 403 or attempt:
                raise runtime.RuntimeFailure("crypto grant issuance failed")
        auth = value["auth"]
        if (auth["token_policies"] != [name] or auth['policies'] != [name]
                or auth.get('orphan') is not False or auth.get('token_type') != 'service'
                or auth["num_uses"] != 1 or auth["renewable"]
                or not 0 < auth["lease_duration"] <= 30):
            raise runtime.RuntimeFailure("unexpected crypto grant")
        return auth

    def revoke(self, accessor):
        with self.lock:
            if self.accessor == accessor:
                self.refresh_at = 0
        controller = self.controller()
        # A spent single-use token may retain an accessor index briefly while
        # its token is already unusable: actual lookup returns403, not400. Prove
        # this caller's lookup authority with a live positive control on both
        # sides; an arbitrary permission failure alone is never absence proof.
        def control():
            status, value, _ = controller.call("POST", "auth/token/lookup-accessor", {"accessor": controller.accessor})
            return status == 200 and value.get("data", {}).get("accessor") == controller.accessor
        if not control():
            controller = self.controller(refresh=True)
            if not control():
                raise runtime.RuntimeFailure("crypto lookup authority unavailable")
        status, _, _ = controller.call("POST", "auth/token/revoke-accessor", {"accessor": accessor})
        if status not in (200, 204, 400):
            raise runtime.RuntimeFailure("crypto revocation unverified")
        deadline = time.monotonic() + .25
        while True:
            status, value, _ = controller.call("POST", "auth/token/lookup-accessor", {"accessor": accessor})
            if status in (400, 403) and not value.get('data'):
                break
            data = value.get('data') or {}
            # Native Vault can briefly expose the tainted token entry through
            # administrative lookup while asynchronous deletion is pending.
            # Never call that entry closed: wait for actual invalid/absent proof.
            if (status != 200 or data.get('accessor') != accessor
                    or type(data.get('num_uses')) is not int or data['num_uses'] >= 0
                    or time.monotonic() >= deadline):
                raise runtime.RuntimeFailure("crypto handle remains valid or unknown")
            time.sleep(.005)
        if not control():
            raise runtime.RuntimeFailure("crypto lookup authority unavailable")

    def encrypt(self, resource, value, operation):
        auth = self.issue(resource, "encrypt", operation)
        try:
            body = base64.b64encode(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).decode()
            cipher = self.client(auth["client_token"]).require("POST", "transit/encrypt/" + resource,
                {"plaintext": body})["data"]["ciphertext"]
            return {"ciphertext": cipher}
        finally:
            self.revoke(auth["accessor"])


class Issuers:
    """Separate native Vault issuance scopes; no all-resource issuer credential.

    The trusted executor holds both leaves. A stolen individual issuer credential
    cannot mint the other service's grants. Compromise of the complete executor
    remains compromise of the trusted enforcement boundary.
    """
    def __init__(self, contexts, host='vault', port=8200, *, reuse_transport=False):
        if set(contexts) != set(SCOPES):
            raise runtime.RuntimeFailure('both scoped issuer contexts required')
        self.scopes = {scope: Issuer(context, host, port, name='crypto-issuer-' + scope, reuse_transport=reuse_transport)
            for scope, context in contexts.items()}

    def close(self):
        for issuer in self.scopes.values(): issuer.close()

    def for_resource(self, resource):
        for scope, resources in SCOPES.items():
            if resource in resources:
                return self.scopes[scope]
        raise runtime.RuntimeFailure('unknown issuer resource')

    def issue(self, resource, action, operation, *, before_issue=None):
        return self.for_resource(resource).issue(resource, action, operation, before_issue=before_issue)

    def encrypt(self, resource, value, operation):
        return self.for_resource(resource).encrypt(resource, value, operation)

    def client(self, token=None):
        # The token's exact native policy controls the operation. The leaf here
        # authenticates TLS transport and does not change token authorization.
        return self.scopes['a'].client(token)

    def controller(self):
        return self.scopes['a'].controller()

    def revoke(self, accessor):
        issuer = next((issuer for issuer in self.scopes.values() if issuer.accessor == accessor), self.scopes['a'])
        issuer.revoke(accessor)


class Revoker:
    """Trusted session closure client; native policy denies mint/Transit/admin."""
    def __init__(self, context, host='vault', port=8200, *, reuse_transport=True):
        self.issuer = Issuer(context, host, port, name='crypto-revoker', reuse_transport=reuse_transport)

    def for_resource(self, resource):
        if resource not in KEYS:
            raise runtime.RuntimeFailure('invalid closure resource')
        return self.issuer

    def close(self):
        self.issuer.close()
