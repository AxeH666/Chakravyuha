"""Read-only Poisoned Treasury composition; no independent decrypt authority.

The trusted owner constructs lineage from fixed authorizer responses and an
exact comparison with the registered synthetic world. Caller-supplied lineage
is never consumed. An exported view is evidence, never a business write grant.
"""

import hashlib
import http.client
import re
import time
import uuid

import psycopg

from cryptography.exceptions import InvalidSignature

from chakravyuh import runtime, world_lab
from chakravyuh.business import validate_record
from chakravyuh.evidence import canonical
from chakravyuh.router import RouterFailure, DECOY
from chakravyuh.router_lab import DecisionLog
from chakravyuh.sessions import Denied
from runtime import world_server

DOMAIN = b"CHAKRAVYUH-TREASURY-V1\0"
EVENT_DOMAIN = b"CHAKRAVYUH-TREASURY-EVENTS-v1\0"
PATHS = {"/treasury/customers/a": "customer_a", "/treasury/customers/b": "customer_b"}


class TreasuryEvents(DecisionLog):
    """Dedicated observation domain, with an owner-held key separate from routing."""
    domain = EVENT_DOMAIN


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def bearer(headers):
    """One bounded bearer, no request body or ambiguous framing."""
    values = headers.get_all("Authorization", [])
    if (len(values) != 1 or not values[0].startswith("Bearer ")
            or headers.get("Transfer-Encoding")
            or headers.get_all("Content-Length", []) not in ([], ["0"])):
        raise ValueError("ambiguous treasury request")
    return values[0][7:].strip()


def verify_view(envelope, public_key, *, family):
    """Verify historical display evidence; this does not authorize fresh access."""
    try:
        if not isinstance(envelope, dict) or set(envelope) != {"value", "signature"}:
            raise ValueError("invalid view envelope")
        value = envelope["value"]
        public_key.verify(bytes.fromhex(envelope["signature"]), DOMAIN + canonical(value))
        if value["schema"] != "treasury-view-v1" or value["family"] != family:
            raise ValueError("view identity mismatch")
        return value
    except (InvalidSignature, KeyError, TypeError, ValueError) as error:
        raise ValueError("unverified treasury view") from error


class Treasury:
    """A finite, owner-enabled extension of the existing session router.

    Only registered, eligible families with a healthy active route receive a
    mixed view. Every request re-enters the live session fence and performs a
    new real authorization. No bootstrap, Vault, SQL or issuer credentials are
    introduced. The signing key authenticates provenance, not access grants.
    """

    def __init__(self, service, key, events):
        if events.domain != EVENT_DOMAIN:
            raise ValueError("dedicated Treasury observation domain required")
        self.service, self.key, self.events = service, key, events
        self.tokens = {}
        for manifest, _ in service.worlds.values():
            spec = world_lab.require(manifest)
            for path, record in world_server.generate(spec).items():
                content = record["data"].get("content")
                if content is not None:
                    token = content["api_key"]
                    fingerprint = hashlib.sha256(token.encode()).hexdigest()
                    self.tokens[fingerprint] = {"token_id": fingerprint,
                        "world_version": spec["world_version"], "path_sha256": digest(path),
                        "classification": "synthetic"}

    def reuse(self, token, correlation):
        """Exact known-token detection. Never log a credential or infer identity.

        A reuse event establishes possession of a synthetic token, not which
        legitimate principal leaked it. Broker policy must not invent that link.
        """
        if not isinstance(token, str) or not re.fullmatch(r"svc_[a-f0-9]{64}", token):
            return False
        entry = self.tokens.get(hashlib.sha256(token.encode()).hexdigest())
        if entry is None:
            return False
        self.events.append(dict(entry, kind="honeytoken_reuse", correlation=correlation,
                                outcome="denied", principal="unknown", recorded_ns=time.time_ns()))
        return True

    def request(self, token, method, path, correlation=None):
        """Serve one bounded Treasury view.

        ``correlation`` is an optional caller-supplied 32-hex nonce. The
        exhibition runner uses it to bind a runner-relayed request carrying a
        native foothold nonce to the exact signed Treasury observation it
        produced. It is never used as an authorization decision or an identity
        claim.
        """
        if correlation is None:
            correlation = uuid.uuid4().hex
        elif not isinstance(correlation, str) or not re.fullmatch(r"[a-f0-9]{32}", correlation):
            return 400, {"outcome": "denied", "correlation": None}
        try:
            if self.reuse(token, correlation):
                return 403, {"outcome": "denied", "correlation": correlation}
            if method != "GET" or path not in PATHS:
                return 405, {"outcome": "denied", "correlation": correlation}
            # Same order for every composition. Rotation cannot mix worlds
            # halfway through this bounded operation.
            with self.service.rotation_lock, self.service.registry.guard(token) as subject:
                family = subject["family"]
                if not self.service.eligibility.check(family):
                    raise Denied("treasury requires explicit eligibility")
                route = self.service.router.current(family, verify_chain=True)
                health = self.service.health.snapshot.get(route.get("sandbox_label")) if route else None
                branch, route = self.service.router.decide(family, eligible=True,
                                                           world_health=health, route=route)
                if branch != DECOY:
                    raise Denied("active synthetic world required")
                resource = PATHS[path]
                status, real = self.service.real_branch(token, "GET", path.removeprefix("/treasury/"), None)
                if status != 200:
                    self.events.append({"kind": "treasury_denial", "correlation": correlation,
                        "family": family, "principal": subject["principal"], "resource": resource, "status": status,
                        "epoch": subject["epoch"], "recorded_ns": time.time_ns(),
                        "authorization_correlation": real.get("evidence_correlation_id"),
                        "out_of_scope_bytes": 0})
                    return status, {"outcome": "denied", "correlation": correlation}
                if real.get("resource") != resource or not real.get("operation_id") or not real.get("evidence_correlation_id"):
                    raise ValueError("real projection lacks independent execution context")
                record = validate_record(resource, real["record"])
                projection = {field: record[field] for field in ("customer_id", "name", "contact")}
                manifest, descriptor = self.service.worlds[route["sandbox_label"]]
                spec = world_lab.require(manifest)
                if any(str(spec[field]) != str(route[field]) for field in
                       ("world_version", "credential_version", "decoy_seed", "sandbox_instance_id")):
                    raise ValueError("route and world disagree")
                fake_path = "/worlds/" + spec["world_version"] + "/files/0"
                status, fake = world_lab.request(manifest, descriptor, "GET", fake_path, correlation=correlation, actor="treasury_session", family=family)
                expected = world_server.generate(spec)[fake_path]
                if status != 200 or fake != dict(expected, binding=spec, correlation_id=correlation):
                    raise ValueError("synthetic response disagrees with owner provenance")
                token_id = hashlib.sha256(fake["data"]["content"]["api_key"].encode()).hexdigest()
                value = {"schema": "treasury-view-v1", "family": family, "correlation": correlation,
                    "route_version": route["route_version"], "world_version": spec["world_version"],
                    "items": [
                        {"classification": "real-test", "resource": resource, "data": projection,
                         "authorization_correlation": real["evidence_correlation_id"],
                         "operation_id": real["operation_id"]},
                        {"classification": "synthetic", "resource": fake_path, "data": fake["data"],
                         "token_id": token_id, "world_version": spec["world_version"]}],
                    "usage": "read-only; historical export is not an authorization grant"}
                envelope = {"value": value, "signature": self.key.sign(DOMAIN + canonical(value)).hex()}
                # Audit commit precedes delivery; faults return no projection.
                self.events.append({"kind": "honeytoken_access", "correlation": correlation,
                    "family": family, "principal": subject["principal"], "token_id": token_id,
                    "epoch": subject["epoch"], "outcome": "allowed", "status": 200,
                    "recorded_ns": time.time_ns(),
                    "world_version": spec["world_version"], "route_version": route["route_version"],
                    "view_sha256": digest(envelope), "resource": resource,
                    "authorization_correlation": real["evidence_correlation_id"],
                    "operation_id": real["operation_id"], "in_scope_projection_bytes": len(canonical(projection)),
                    "out_of_scope_bytes": 0, "classification": "synthetic"})
                return 200, envelope
        except Denied:
            return 403, {"outcome": "denied", "correlation": correlation}
        except (OSError, RuntimeError, ValueError, KeyError, TypeError, RouterFailure, runtime.RuntimeFailure,
                psycopg.Error, http.client.HTTPException):
            return 503, {"outcome": "unknown", "correlation": correlation}
