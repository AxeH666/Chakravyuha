"""Exact-resource Vault policies and a bounded TLS client; no local cryptography."""

import http.client
import json
import ssl
import socket
import time
import uuid
from pathlib import Path
from contextlib import closing

from chakravyuh.business import SCOPES
from chakravyuh.runtime import RuntimeFailure
from chakravyuh.transport_budget import HTTPSConnection

KEYS = tuple(sorted(set.union(*SCOPES.values())))
ACTORS = ("service-a", "service-b", "synthetic-admin", "drona", "decoy")


def policies(entities=None):
    result = {}
    for actor in ACTORS:
        paths = {"auth/token/lookup-self": {"capabilities": ["read"]},
                 "auth/token/revoke-self": {"capabilities": ["update"]},
                 "sys/capabilities-self": {"capabilities": ["update"]}}
        if actor.startswith("service-"):
            for key in SCOPES[actor[-1]]:
                for action in ("encrypt", "decrypt"):
                    paths[f"transit/{action}/{key}"] = {"capabilities": ["update"],
                        "allowed_parameters": {"plaintext" if action == "encrypt" else "ciphertext": []}}
        result[actor] = {"path": paths}
    paths = {"auth/token/lookup-self": {"capabilities": ["read"]},
             "auth/token/revoke-accessor": {"capabilities": ["update"]},
             "auth/token/lookup-accessor": {"capabilities": ["update"]},
             "sys/seal": {"capabilities": ["update", "sudo"]},
             "sys/capabilities-self": {"capabilities": ["update"]},
             "sys/audit-hash/file": {"capabilities": ["update"]}}
    for actor in ACTORS:
        paths[f"auth/cert/certs/{actor}"] = {"capabilities": ["read", "delete"]}
    for actor, entity in (entities or {}).items():
        if actor not in ACTORS or str(uuid.UUID(entity)) != entity:
            raise RuntimeFailure("invalid Vault entity binding")
        paths[f"identity/entity/id/{entity}"] = {"capabilities": ["delete"]}
    for key in KEYS:
        paths[f"transit/keys/{key}"] = {"capabilities": ["read"]}
        paths[f"transit/keys/{key}/rotate"] = {"capabilities": ["update"]}
    result["vault-operator"] = {"path": paths}
    return result


class Client:
    def __init__(self, manifest, identity="vault-operator", token=None, *, context=None, timeout=4, host="localhost", pool=None):
        self.host, self.port, self.token, self.timeout = host, manifest["vault_port"], token, timeout
        if context is None:
            pki = Path(manifest["state_dir"]) / "pki"
            context = ssl.create_default_context(cafile=str(pki / "ca.crt"))
            context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
            context.load_cert_chain(pki / f"{identity}.crt", pki / f"{identity}.key")
        self.context = context
        if pool is not None and not pool.matches(host, self.port, context):
            raise ValueError('Vault pool endpoint/certificate mismatch')
        self.pool = pool

    def call(self, method, path, body=None, *, headers=None):
        request_headers = {"Content-Type": "application/json"}
        if self.token:
            request_headers["X-Vault-Token"] = self.token
        request_headers.update(headers or {})
        started = time.monotonic_ns()
        lease = self.pool.connection(self.timeout) if self.pool is not None else closing(
            HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self.context, family=socket.AF_INET))
        with lease as connection:
            connection.request(method, "/v1/" + path, body=None if body is None else json.dumps(body), headers=request_headers)
            response = connection.getresponse()
            raw = response.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise RuntimeFailure("Vault response exceeds bound")
            if response.length not in (None, 0):
                raise RuntimeFailure("incomplete Vault response")
            try:
                value = json.loads(raw) if raw else {}
            except (ValueError, RecursionError) as exc:
                raise RuntimeFailure("invalid Vault response") from exc
            if not isinstance(value, dict):
                raise RuntimeFailure("invalid Vault response type")
            return response.status, value, (time.monotonic_ns() - started) / 1e6

    def require(self, method, path, body=None, statuses=(200, 204)):
        status, value, _ = self.call(method, path, body)
        if status not in statuses:
            # Never put a response, token or plaintext in an exception/log.
            raise RuntimeFailure("required Vault operation failed")
        return value

    def login(self, actor):
        value = self.require("POST", "auth/cert/login", {"name": actor})["auth"]
        self.token = value["client_token"]
        return value
