"""Authenticated session API with real bounded, revocable response streams."""

import http.client
import atexit
import json
import socket
import ssl
import threading
import time
from contextlib import contextmanager
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh.evidence import authentic, canonical, digest
from chakravyuh.sessions import Denied, Registry
from chakravyuh.runtime import RuntimeFailure
from chakravyuh.pressure import Budgets, Limited
from runtime.transport import TLSServer

COOKIE = "__Host-chakra"


class Handler(BaseHTTPRequestHandler):
    timeout = 2

    def identity(self):
        subject = dict(item for group in self.connection.getpeercert().get("subject", ()) for item in group)
        return subject.get("commonName")

    def respond(self, status, value, credential=None):
        body = canonical(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if credential:
            self.send_header("Set-Cookie", f"{COOKIE}={credential['token']}; Secure; HttpOnly; SameSite=Strict; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or not lengths[0].isdigit() or not 1 <= int(lengths[0]) <= 2048
                or "Transfer-Encoding" in self.headers or self.headers.get_content_type() != "application/json"):
            raise Denied("invalid framing")
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise Denied("duplicate field")
                result[key] = value
            return result
        value = json.loads(self.rfile.read(int(lengths[0])), object_pairs_hook=unique)
        if not isinstance(value, dict):
            raise Denied("invalid body")
        return value

    def credential(self, mutation=False):
        authorization = self.headers.get_all("Authorization", [])
        cookies = self.headers.get_all("Cookie", [])
        if len(authorization) > 1 or len(cookies) > 1 or (authorization and cookies):
            raise Denied("ambiguous credential")
        if authorization:
            if not authorization[0].startswith("Bearer "):
                raise Denied("invalid credential")
            return authorization[0][7:], None
        if not cookies or sum(part.strip().split("=", 1)[0] == COOKIE for part in cookies[0].split(";")) != 1:
            raise Denied("missing credential")
        parsed = SimpleCookie()
        parsed.load(cookies[0])
        if COOKIE not in parsed:
            raise Denied("invalid cookie")
        csrf = None
        if mutation:
            if self.headers.get_all("Origin", []) != [self.server.origin] or len(self.headers.get_all("X-CSRF-Token", [])) != 1:
                raise Denied("CSRF denied")
            csrf = self.headers["X-CSRF-Token"]
        return parsed[COOKIE].value, csrf

    def reject(self, status=401, principal=None):
        try:
            if principal is None:
                correlation = self.server.registry.denied_event(status)
            else:
                with self.server.registry.connect() as connection:
                    correlation = self.server.registry.audit(connection, principal, "denied", status, "deny")
        except psycopg.Error:
            return self.respond(503, {"registry": "unknown"})
        return self.respond(status, {"error": "stream budget exhausted" if status == 429 else "access denied",
                                     "evidence_correlation_id": correlation})

    def handle_call(self, mutation):
        try:
            if self.identity() not in ("chakra-probe", "evidence-operator"):
                return self.reject(403)
            if mutation and self.headers.get("Origin") not in (None, self.server.origin):
                raise Denied("origin denied")
            if not mutation and self.path == "/health":
                if self.identity() != "evidence-operator":
                    return self.reject(403)
                with self.server.registry.connect() as connection:
                    pending = connection.execute("SELECT count(*) AS n FROM sessions.audit WHERE receipt IS NULL").fetchone()["n"]
                return self.respond(200, {"registry": "available", "evidence_pending": pending, "end_to_end_revocation": "NOT TESTED"})
            if mutation and self.path == "/login":
                body = self.body()
                if set(body) - {"bootstrap_token", "ttl"} or "bootstrap_token" not in body:
                    raise Denied("invalid login")
                result = self.server.registry.login(body["bootstrap_token"], body.get("ttl", 300))
                return self.respond(201, result, result)
            if mutation and self.path in ("/revoke", "/disable"):
                if self.identity() != "evidence-operator":
                    return self.reject(403)
                body = self.body()
                field = "family" if self.path == "/revoke" else "principal"
                if set(body) != {field}:
                    raise Denied("invalid target")
                return self.respond(200, self.server.registry.revoke(**{field: body[field]}))
            token, csrf = self.credential(mutation)
            if mutation and self.path == "/renew":
                if self.body():
                    raise Denied("renewal does not accept privilege fields")
                result = self.server.registry.renew(token, csrf)
                return self.respond(200, result, result)
            if not mutation and self.path == "/whoami":
                with self.server.registry.guard(token) as identity:
                    return self.respond(200, identity)
            if not mutation and self.path == "/stream":
                with self.server.stream_admission(token):
                    return self.stream(token)
            return self.respond(404, {"error": "unsupported operation"})
        except (Denied, ValueError, RecursionError, CookieError):
            self.reject()
        except Limited as error:
            self.reject(429, error.principal)
        except (RuntimeFailure, OSError, http.client.HTTPException) as error:
            # A drained operation can now reach native credential retirement
            # even during Vault outage. Transport failure is unknown closure,
            # never an HTTP success or a reason to mark inventory closed.
            print(json.dumps({'event': 'session_dependency_failed', 'type': type(error).__name__,
                'credential_closure': 'unverified'}), flush=True)
            self.respond(503, {"registry": "unknown", "credential_closure": "unverified"})
        except psycopg.Error as error:
            print(json.dumps({'event': 'session_dependency_failed', 'type': type(error).__name__,
                'sqlstate': error.sqlstate if error.sqlstate in ('40P01', '55P03', '57014', '53300', 'P0001') else None}), flush=True)
            self.respond(503, {"registry": "unknown"})

    def stream(self, token):
        operation = self.server.registry.begin_operation(token)
        sent = False
        try:
            self.server.extend_stream(self.connection)
            self.connection.settimeout(.2)
            deadline = time.monotonic() + 5
            for tick in range(250):  # Bounded iterations and per-iteration DB/socket timeouts.
                if time.monotonic() >= deadline:
                    break
                try:
                    with self.server.registry.guard(token) as identity:
                        if not sent:
                            self.send_response(200)
                            self.send_header("Content-Type", "application/x-ndjson")
                            self.send_header("Cache-Control", "no-store")
                            self.end_headers()
                            sent = True
                        self.wfile.write(canonical(dict(identity, operation=operation, tick=tick,
                                                       emitted_ns=time.monotonic_ns())) + b"\n")
                        self.wfile.flush()
                except (Denied, psycopg.Error):
                    break
                time.sleep(.02)
        finally:
            # Close the real transport before acknowledging the operation drained.
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.connection.close()
            try:
                self.server.registry.finish_operation(operation)
            except psycopg.Error:
                print('{"event":"stream_close_receipt_unavailable","state":"unknown"}', flush=True)

    def do_GET(self):
        self.handle_call(False)

    def do_POST(self):
        self.handle_call(True)

    def log_message(self, *_):
        pass


class Server(TLSServer):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Long streams cannot occupy all eight TLS request workers. Keys are
        # native principals, so extra tokens/families never buy extra capacity.
        self.stream_budgets = Budgets(concurrent=2)
        self.stream_slots = threading.BoundedSemaphore(3)

    @contextmanager
    def stream_admission(self, token):
        # Do not create admission audit/operation work for every excess stream.
        # This short native lookup authenticates quota attribution only. Both
        # begin_operation and the original per-frame guard still reauthorize.
        principal = self.registry.budget_principal(token)
        with self.stream_budgets.lease(principal):
            if not self.stream_slots.acquire(blocking=False):
                raise Limited('global stream capacity exhausted', principal)
            try:
                # begin_operation and each emitted frame recheck live fences;
                # the attribution guard is never held across the five seconds.
                yield
            finally:
                self.stream_slots.release()

    def handle_error(self, *_):
        print('{"event":"session_handler_failed","state":"unknown"}', flush=True)


def collector_request(context, method, path, body=None):
    connection = http.client.HTTPSConnection("evidence", 8443, context=context, timeout=1)
    try:
        connection.request(method, path, canonical(body) if body else None, {"Content-Type": "application/json"})
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def deliver(registry, context, public_key):
    while True:
        pending = False
        try:
            with registry.connect() as connection:
                connection.execute("SELECT pg_advisory_xact_lock(72104001)")
                row = connection.execute("SELECT * FROM sessions.audit WHERE receipt IS NULL ORDER BY sequence LIMIT 1").fetchone()
                if row:
                    pending = True
                    number = connection.execute("SELECT next_sequence FROM sessions.delivery WHERE singleton=true FOR UPDATE").fetchone()["next_sequence"]
                    event = {"kind": "credential_use", "resource": "session", "subject": row["subject"],
                             "outcome": row["outcome"], "status": row["status"], "latency_us": 0, "timing_status": "not_measured",
                             "action": row["action"], "sequence": number, "correlation_id": row["correlation_id"]}
                    # Optional authorization metadata exists only in PR 05's
                    # schema. PR 04 fixtures remain supported without migration.
                    event.update(row.get("context") or {})
                    status, receipt = collector_request(context, "GET", "/receipts/" + row["correlation_id"])
                    if status == 404:
                        status, receipt = collector_request(context, "POST", "/events", event)
                        if status != 201:
                            raise ValueError("evidence not committed")
                    elif status == 200:
                        record = authentic(receipt["record"], public_key)
                        if record.get("producer") != "sessions" or any(record.get(field) != value for field, value in event.items()):
                            raise ValueError("receipt does not match pending event")
                        checkpoint = authentic(receipt["checkpoint"], public_key)
                        if checkpoint["head"] != digest(receipt["record"]) or checkpoint["count"] != record["ordinal"]:
                            raise ValueError("receipt binding mismatch")
                    else:
                        raise ValueError("evidence unavailable")
                    authentic(receipt["checkpoint"], public_key)
                    connection.execute("UPDATE sessions.audit SET receipt=%s::jsonb WHERE sequence=%s",
                                       (json.dumps(receipt["checkpoint"]), row["sequence"]))
                    connection.execute("UPDATE sessions.delivery SET next_sequence=next_sequence+1 WHERE singleton=true")
        except (OSError, ValueError, KeyError, psycopg.Error, http.client.HTTPException):
            # Outbox stays pending; health exposes its real outstanding count.
            time.sleep(.1)
        if not pending:
            time.sleep(.01)


if __name__ == "__main__":
    config = json.loads(Path("/run/keys/session.json").read_text())
    registry = Registry({"host": "/run/pg", "dbname": "chakra", "user": "session_service",
                         "password": Path("/run/keys/session.password").read_text().strip()}, config["instance"])
    if config.get('encrypted_resources'):
        from chakravyuh.credential_inventory import Inventory, PROTOCOL
        from chakravyuh.resource_vault import Revoker
        from chakravyuh.authorization import tls_context
        if config.get('credential_protocol') != PROTOCOL:
            raise RuntimeFailure('encrypted session protocol migration required')
        revoker = Revoker(tls_context('/run/keys','crypto-revoker'))
        registry.crypto_inventory = Inventory(registry, revoker)
        atexit.register(revoker.close)
    # Dedicated single-worker pool: HTTP guards retain their existing connection
    # lifecycle and do not compete with delivery for a nested transaction lease.
    delivery_registry = Registry(registry.connection, registry.instance, pool_size=2)
    atexit.register(delivery_registry.pool.close)
    outbound = ssl.create_default_context(cafile="/run/keys/ca.crt")
    outbound.minimum_version = outbound.maximum_version = ssl.TLSVersion.TLSv1_3
    outbound.load_cert_chain("/run/keys/recorder.crt", "/run/keys/recorder.key")
    public_key = Ed25519PublicKey.from_public_bytes(Path("/run/keys/signing.pub").read_bytes())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain("/run/keys/session-server.crt", "/run/keys/session-server.key")
    context.load_verify_locations("/run/keys/ca.crt")
    server = Server(("0.0.0.0", 8443), Handler)
    server.context, server.registry, server.origin = context, registry, config["origin"]
    threading.Thread(target=deliver, args=(delivery_registry, outbound, public_key), daemon=True).start()
    server.serve_forever()
