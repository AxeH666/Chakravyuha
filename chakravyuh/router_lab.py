"""Session-aware Rotating World router fixture (PR15).

Owner-side trusted HTTPS service that routes live, registry-authenticated
sessions either to the real protected business API or to a pre-validated decoy
world, per the operator-approved eligibility policy and the durable signed
route state in :mod:`chakravyuh.router`.

Trust boundaries (spec §22 item 3):

- Session admission and every sensitive effect re-enter the live session
  ``Registry.guard`` fence; nothing caches an authorization decision.
- The client never chooses a branch, upstream, socket path or world version.
  The branch comes only from the durable route state; the world path is built
  exclusively from the route's binding fields; the real upstream is the fixed
  protected authorization fixture.
- A routed family whose decoy is expired, retired, stopped or unreachable is
  denied fail-closed. A broken decoy route never falls back to the real view.
- Operator mutations (rotate/rollback/retire/current) require the operator
  client certificate; the separation is enforced inside one trusted process,
  not a distinct trust boundary. A transition commits only after a real health
  observation of the successor. Per-world health is refreshed outside the
  session fence by a background monitor; a stale observation fails closed.
"""

import hashlib
import http.server
import json
import os
import ssl
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import unquote

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import authorization_lab, runtime, trap_lab, world_lab
from chakravyuh.evidence import canonical
from chakravyuh.router import (DENY, DECOY, REAL, Router, RouterFailure, Eligibility,
                               write_private)
from chakravyuh.sessions import Denied

DOMAIN = b"CHAKRAVYUH-ROUTER-DECISIONS-v1\0"
WORKSPACE_PREFIX = "/workspace/"
MAX_BODY = 4096
DECISION_LOG_BOUND = 8192


class DecisionLog:
    """Signed hash-chained decision log in owner-private storage. Appends are
    lock-serialized and atomically replaced; the log is bounded and verifiable."""

    def __init__(self, path: Path, key: Ed25519PrivateKey):
        self.path, self.key = path, key
        self.lock = threading.Lock()
        if not path.exists():
            write_private(path, [])

    def append(self, decision: dict) -> dict:
        with self.lock:
            events = json.loads(self.path.read_text())
            if len(events) >= DECISION_LOG_BOUND:
                raise RouterFailure("decision log bound reached")
            event = {"sequence": len(events) + 1,
                     "previous": hashlib.sha256(canonical(events[-1])).hexdigest() if events else "0" * 64,
                     "decision": decision}
            entry = {"value": event, "signature": self.key.sign(DOMAIN + canonical(event)).hex()}
            write_private(self.path, events + [entry])
            return entry

    def verify(self, verify_key) -> bool:
        """Verify the whole decision-log chain and every signature."""
        expected = "0" * 64
        events = json.loads(self.path.read_text())
        for index, entry in enumerate(events):
            event = entry["value"]
            if event["sequence"] != index + 1 or event["previous"] != expected:
                return False
            try:
                verify_key.verify(bytes.fromhex(entry["signature"]), DOMAIN + canonical(event))
            except Exception:
                return False
            expected = hashlib.sha256(canonical(entry)).hexdigest()
        return True


def world_health(world_manifest, world_descriptor):
    """Runtime observation of the decoy, not the decoy's own word."""
    try:
        if not trap_lab.observe(world_manifest, world_descriptor)["State"]["Running"]:
            return "unreachable"
        status, _ = world_lab.request(world_manifest, world_descriptor, "GET",
                                      "/worlds/" + world_lab.require(world_manifest)["world_version"])
        return "healthy" if status == 200 else "unreachable"
    except (runtime.RuntimeFailure, OSError):
        return "unreachable"


def world_binding(world_manifest):
    """The five recorded binding fields from the verified world spec."""
    spec = world_lab.require(world_manifest)
    return {field: str(spec[field]) for field in
            ("world_version", "credential_version", "decoy_seed", "route_version", "sandbox_instance_id")}


def serialize_body(body):
    """Bodies read from the JSON handler are re-serialized to canonical bytes
    before forwarding; the previous dict passthrough crashed http.client."""
    return canonical(body) if body is not None else None


class HealthMonitor:
    """Background per-world health snapshot refreshed outside the session
    fence, so the Registry guard spans only the bounded branch effect. Uses the
    runtime running-state observation only; the full decoy HTTP round trip is
    exercised at rotation commit, not per request."""

    def __init__(self, worlds, interval=2.0):
        self.worlds = worlds
        self.interval = interval
        self.snapshot = {label: "healthy" for label in worlds}
        self._stop = threading.Event()
        self._thread = None

    def refresh(self):
        for label, (manifest, descriptor) in self.worlds.items():
            try:
                running = trap_lab.observe(manifest, descriptor)["State"]["Running"]
                self.snapshot[label] = "healthy" if running else "unreachable"
            except (runtime.RuntimeFailure, OSError):
                self.snapshot[label] = "unreachable"

    def _loop(self):
        while not self._stop.wait(self.interval):
            self.refresh()

    def start(self):
        self.refresh()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)


class RoutingService:
    """HTTPS routing service. One world label per bound family; several worlds
    may be registered so a healthy successor can replace an active route."""

    def __init__(self, *, auth_manifest, registry, worlds, router: Router, eligibility: Eligibility,
                 decision_log: DecisionLog, pki: Path, port: int, operator_port: int, real_identity="client"):
        self.auth_manifest = auth_manifest
        self.registry = registry
        self.worlds = dict(worlds)  # label -> (manifest, descriptor)
        self.router = router
        self.eligibility = eligibility
        self.decision_log = decision_log
        self.pki = pki
        self.port, self.operator_port = port, operator_port
        self.real_identity = real_identity
        self.audit_degraded = False
        self.rotation_lock = threading.Lock()
        self.health = HealthMonitor(self.worlds)
        self._servers = []
        # Optional owner-enabled PR16 read-only mixed view. No new upstream
        # credential, decrypt capability or client-selected backend is added.
        self.treasury = None

    # -- branch execution --------------------------------------------------

    def workspace(self, token, method, suffix, *, body=None, headers=None):
        """One routed request. The Registry guard fence is held across the
        bounded branch effect and response read only: the decision-log write
        happens outside the fence, the per-world health snapshot is refreshed
        by the background monitor, and a stale observation fails closed
        because branch errors become denials."""
        correlation = uuid.uuid4().hex
        decision = {"correlation": correlation, "branch": None, "method": method,
                    "workspace_path_sha256": hashlib.sha256(suffix.encode()).hexdigest(),
                    "route_version": None, "world_version": None, "at": round(time.time(), 3)}
        outcome = None
        try:
            if self.treasury is not None and self.treasury.reuse(token, correlation):
                raise Denied("synthetic credential has no authority")
            with self.registry.guard(token) as subject:
                family = subject["family"]
                decision["family"] = family
                eligible = self.eligibility.check(family)
                route = self.router.current(family, verify_chain=True) if eligible else None
                if route is not None and route.get("state") == "active":
                    health = self.health.snapshot.get(route.get("sandbox_label"))
                else:
                    health = None
                branch, route = self.router.decide(family, eligible=eligible, world_health=health,
                                                   route=route)
                decision.update(branch=branch,
                                route_version=route.get("route_version") if route else None,
                                world_version=route.get("world_version") if route else None)
                try:
                    if branch == REAL:
                        status, payload = self.real_branch(token, method, suffix, body)
                    elif branch == DECOY:
                        status, payload = self.decoy_branch(route, method, suffix, correlation, body)
                    else:
                        status, payload = 503, {"outcome": "denied", "reason": "decoy route unavailable",
                                                "correlation": correlation}
                except (runtime.RuntimeFailure, OSError, RouterFailure, TypeError,
                        ValueError, KeyError) as error:
                    status, payload = 503, {"outcome": "denied", "reason": "branch execution failed",
                                            "correlation": correlation, "detail": type(error).__name__}
                decision["status"] = status
                outcome = (status, dict(payload, branch=branch, correlation=correlation,
                                        route_version=decision["route_version"]))
        except Denied:
            outcome = (401, {"outcome": "denied", "reason": "credential denied", "correlation": correlation})
        except (RouterFailure, OSError, ValueError):
            outcome = (503, {"outcome": "unknown", "correlation": correlation})
        finally:
            # Outside the session fence: the audit write must not extend the
            # revoker's lock-hold window. Audit exhaustion (or any audit write
            # fault) degrades VISIBLY — the flag rides on the response, and the
            # attempt is never presented as recorded.
            try:
                self.decision_log.append(decision)
            except (RouterFailure, OSError, ValueError, KeyError) as error:
                self.audit_degraded = True
                decision["audit_error"] = type(error).__name__
                if outcome is not None:
                    outcome = (outcome[0], dict(outcome[1], audit_degraded=True))
        status, payload = outcome
        if self.audit_degraded:
            payload = dict(payload, audit_degraded=True)
        return status, payload

    def real_branch(self, token, method, suffix, body):
        # Fixed real upstream: the protected authorization fixture. Client
        # input cannot change the host, port, identity or listener. The body is
        # serialized here; a dict body would crash http.client.
        status, payload, _ = authorization_lab.call(self.auth_manifest, method, "/" + suffix,
                                                    listener="edge", identity=self.real_identity,
                                                    token=token,
                                                    body=serialize_body(body))
        if isinstance(payload, (bytes, str)) and payload:
            payload = json.loads(payload)
        if payload is not None and not isinstance(payload, dict):
            # A non-object upstream response is an upstream fault, not a
            # client error; never hand it back as a malformed request.
            return 502, {"outcome": "upstream_error", "detail": "non-object upstream response"}
        return status, payload

    def decoy_branch(self, route, method, suffix, correlation, body=None):
        manifest, descriptor = self.worlds[route["sandbox_label"]]
        # The world path is built from the route's own binding fields; the
        # client never supplies a world version, socket path or upstream.
        target = "/worlds/" + route["world_version"] + "/" + suffix
        status, value = world_lab.request(manifest, descriptor, method, target, body=body,
                                          correlation=correlation)
        return status, value

    def world_health_of(self, route):
        label = route.get("sandbox_label")
        if label not in self.worlds:
            return None
        manifest, descriptor = self.worlds[label]
        return world_health(manifest, descriptor)

    # -- operator mutations --------------------------------------------------

    def rotate(self, family, label, *, expect_version=None):
        """Operator rotation: health-observe the successor, then CAS commit.
        Refuses (pointer unchanged) when the successor is not healthy."""
        with self.rotation_lock:
            if label not in self.worlds:
                raise RouterFailure("unknown world label")
            manifest, descriptor = self.worlds[label]
            health = world_health(manifest, descriptor)
            current = self.router.current(family, verify_chain=True)
            draft = Router.plan(family, current["principal"] if current else "operator-routed",
                                world_binding(manifest), operator_approved=True, ttl=3600)
            draft["sandbox_label"] = label
            value = self.router.commit_transition(draft, healthy=health == "healthy",
                                                  expect_version=expect_version)
            return dict(value, sandbox_label=label, health=health)

    def rollback(self, family, *, expect_version):
        """Operator rollback to the most recent prior active route for this
        family; refused when the pointer moved or when the rollback target's
        world is not healthy. Credential state untouched."""
        with self.rotation_lock:
            target = self.router.previous_active(family, expect_version=expect_version)
            if target is None:
                raise RouterFailure("no prior route to roll back to")
            label = target.get("sandbox_label")
            health = self.world_health_of(target) if label in self.worlds else "unreachable"
            restored = self.router.rollback(family, expect_version=expect_version,
                                            healthy=health == "healthy")
            return dict(restored, health=health)

    # -- HTTP plumbing -------------------------------------------------------

    def serve(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(self.pki / "router-server.crt", self.pki / "router-server.key")
        context.load_verify_locations(cafile=self.pki / "ca.crt")
        context.verify_mode = ssl.CERT_REQUIRED
        self.health.start()

        service = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _reply(self, status, payload):
                body = canonical(payload)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read_body(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                if not 0 <= length <= MAX_BODY:
                    raise ValueError("request body bound")
                return json.loads(self.rfile.read(length)) if length else {}

            def _peer_cn(self):
                subject = dict(x[0] for x in self.connection.getpeercert().get("subject", []))
                return subject.get("commonName", "")

            def dispatch(self):
                try:
                    if self.path.startswith("/treasury/"):
                        self.close_connection = True
                        if self._peer_cn() != "session-client" or service.treasury is None:
                            self._reply(403, {"outcome": "denied"})
                            return
                        authorization = self.headers.get_all("Authorization", [])
                        if (len(authorization) != 1 or not authorization[0].startswith("Bearer ")
                                or self.headers.get("Transfer-Encoding")
                                or self.headers.get_all("Content-Length", []) not in ([], ["0"])):
                            self._reply(400, {"outcome": "denied"})
                            return
                        status, payload = service.treasury.request(authorization[0][7:], self.command, self.path)
                        self._reply(status, payload)
                        return
                    if self.path.startswith(WORKSPACE_PREFIX):
                        if self._peer_cn() != "session-client":
                            self._reply(403, {"outcome": "denied", "reason": "client certificate required"})
                            return
                        token = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
                        suffix = unquote(self.path[len(WORKSPACE_PREFIX):]).strip("/")
                        if not suffix or any(part in ("", ".", "..") for part in suffix.split("/")):
                            self._reply(400, {"outcome": "denied", "reason": "invalid workspace path"})
                            return
                        body = self._read_body() if self.command in ("POST", "PUT", "DELETE") else None
                        status, payload = service.workspace(token, self.command, suffix, body=body)
                        self._reply(status, payload)
                        return
                    if self.path.startswith("/router/"):
                        if self._peer_cn() != "router-operator":
                            self._reply(403, {"outcome": "denied", "reason": "operator certificate required"})
                            return
                        body = self._read_body() if self.command in ("POST", "PUT", "DELETE") else {}
                        if not isinstance(body, dict):
                            raise ValueError("operator body must be a JSON object")
                        if self.command == "POST" and self.path == "/router/routes":
                            try:
                                value = service.rotate(body["family"], body["label"],
                                                       expect_version=body.get("expect_version"))
                                self._reply(200, {"outcome": "rotated", "route": value})
                            except RouterFailure as error:
                                self._reply(409, {"outcome": "rejected", "reason": str(error)})
                            return
                        if self.command == "POST" and self.path == "/router/routes/rollback":
                            try:
                                value = service.rollback(body["family"], expect_version=body["expect_version"])
                                self._reply(200, {"outcome": "rolled-back", "route": value})
                            except RouterFailure as error:
                                committed = getattr(error, "committed", False)
                                self._reply(409, {"outcome": "committed_checkpoint_stale" if committed
                                                  else "rejected",
                                                  "warning": "the mutation IS committed; the owner"
                                                  " checkpoint is stale" if committed else None,
                                                  "reason": str(error)})
                            return
                        if self.command == "POST" and self.path == "/router/routes/retire":
                            try:
                                value = service.retire(body["family"], expect_version=body["expect_version"])
                                self._reply(200, {"outcome": "retired", "route": value})
                            except RouterFailure as error:
                                committed = getattr(error, "committed", False)
                                self._reply(409, {"outcome": "committed_checkpoint_stale" if committed
                                                  else "rejected",
                                                  "warning": "the mutation IS committed; the owner"
                                                  " checkpoint is stale" if committed else None,
                                                  "reason": str(error)})
                            return
                        if self.command == "GET" and self.path.startswith("/router/routes/current"):
                            query = dict(part.split("=", 1) for part in self.path.split("?", 1)[1].split("&")) \
                                if "?" in self.path else {}
                            route = service.router.current(query.get("family", ""), verify_chain=True)
                            self._reply(200, {"route": route})
                            return
                        self._reply(404, {"outcome": "unknown"})
                        return
                    self._reply(404, {"outcome": "unknown"})
                except (ValueError, json.JSONDecodeError, KeyError, TypeError):
                    self._reply(400, {"outcome": "denied", "reason": "malformed request"})
                except RouterFailure as error:
                    self._reply(503, {"outcome": "denied", "reason": "route state unavailable",
                                      "detail": str(error)})

            do_GET = do_POST = do_PUT = do_DELETE = dispatch

        # TLSServer performs the TLS handshake inside the worker thread with a
        # bounded deadline, caps concurrent workers and bounds header reading;
        # a silent or slow peer can stall its own thread, never the accept
        # loop or the other listener (the PR14 bounded-transport pattern).
        from runtime.transport import TLSServer
        for port in (self.port, self.operator_port):
            server = TLSServer(("127.0.0.1", port), Handler)
            server.context = context
            server.daemon_threads = True
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self._servers.append(server)

    def stop(self):
        self.health.stop()
        for server in self._servers:
            server.shutdown()
            server.server_close()
        self._servers.clear()

    def retire(self, family, *, expect_version):
        """Operator retire: explicitly un-route the family (fail-closed for the
        previously routed family; not an implicit return to the real view)."""
        with self.rotation_lock:
            value = self.router.retire(family, expect_version=expect_version)
            return value


def bootstrap_router_pki(pki: Path):
    """Issue the router server and operator certificates from the session CA."""
    old = os.umask(0o077)
    try:
        for name, cn, usage in (("router-server", "router", "serverAuth"),
                                ("router-operator", "router-operator", "clientAuth"),
                                ("session-client", "session-client", "clientAuth")):
            runtime.run("openssl", "req", "-new", "-newkey", "ed25519", "-nodes", "-subj", f"/CN={cn}",
                        "-keyout", str(pki / f"{name}.key"), "-out", str(pki / f"{name}.csr"))
            san = "subjectAltName=DNS:localhost,IP:127.0.0.1\n" if usage == "serverAuth" else ""
            (pki / f"{name}.ext").write_text(
                f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={usage}\n{san}")
            runtime.run("openssl", "x509", "-req", "-in", str(pki / f"{name}.csr"),
                        "-CA", str(pki / "ca.crt"), "-CAkey", str(pki / "ca.key"),
                        "-CAcreateserial", "-days", "2", "-extfile", str(pki / f"{name}.ext"),
                        "-out", str(pki / f"{name}.crt"))
    finally:
        os.umask(old)
