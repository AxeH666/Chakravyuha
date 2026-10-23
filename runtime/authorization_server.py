"""Trusted admission/execution boundary; no application or DRONA authority here."""

import http.client
import atexit
import json
import re
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import psycopg

from chakravyuh.authorization import Policy, forwarded_workload, peer, request, resource, tls_context
from chakravyuh.business import ACTIONS, read_body
from chakravyuh.evidence import canonical
from chakravyuh.sessions import Denied, Registry
from runtime.transport import TLSServer


class Handler(BaseHTTPRequestHandler):
    timeout = 2

    def respond(self, status, value, correlation=None):
        payload = canonical(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        if correlation:
            self.send_header("X-Chakra-Correlation", correlation)
        self.end_headers()
        self.wfile.write(payload)

    def record(self, subject, workload, target, stage, action, status):
        registry = self.server.registry
        with registry.connect() as connection:
            # An authorized lookup after a legitimate deletion can return 404;
            # missing business data is not an authorization violation.
            correlation = registry.audit(connection, subject, "allowed" if status in (200, 404) else "unknown" if status == 503 else "denied", status, action)
            context = {"kind": "authorization", "resource": target, "stage": stage,
                       "workload": workload, "policy_revision": self.server.policy.revision}
            connection.execute("UPDATE sessions.audit SET context=%s::jsonb WHERE correlation_id=%s", (json.dumps(context), correlation))
        return correlation

    def handle_call(self):
        stage = "edge" if self.path.startswith("/check/") else "execution"
        path = self.path[6:] if stage == "edge" else self.path
        subject, workload, target = "negative_probe", "unknown", "unknown_resource"
        business = self.server.backends is not None
        action = ACTIONS.get(self.command, "unsupported") if business else "read" if self.command == "GET" else "unsupported"
        try:
            if peer(self.connection) != "chakra-edge":
                raise Denied("invalid caller")
            if not business and (self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length", "0") != "0"):
                raise Denied("body not permitted")
            workload = forwarded_workload(self.headers)
            target = resource(path)
            body = read_body(self, target) if business and stage == "execution" else None
            values = self.headers.get_all("Authorization", [])
            if len(values) != 1 or not re.fullmatch(r"Bearer [a-f0-9]{64}", values[0]):
                raise Denied("invalid credential")
            with self.server.registry.guard(values[0][7:]) as identity:
                subject = identity["principal"]
                allowed = self.server.policy.decide(subject, workload, target, action)
                correlation = self.record(subject, workload, target, stage, action, 200 if allowed else 403)
                if not allowed:
                    return self.respond(403, {"error": "policy denied", "evidence_correlation_id": correlation}, correlation)
                if stage == "edge":
                    return self.respond(200, {"admission": "allowed", "evidence_correlation_id": correlation}, correlation)
                # This second live guard spans the bounded real backend read and
                # response. The earlier ext_authz result is never a cached grant.
                operation = self.server.registry.begin_operation(values[0][7:]) if business else None
                outgoing = {
                    "X-Chakra-Subject": subject, "X-Chakra-Workload": workload,
                    "X-Chakra-Admission": correlation}
                if operation:
                    outgoing["X-Chakra-Operation"] = operation
                if body is not None:
                    outgoing["Content-Type"] = "application/json"
                status, value, _ = request(self.server.outbound, self.server.backends[target] if business else "fixture",
                    self.command if business else "GET", path, headers=outgoing,
                    body=json.dumps(body) if body is not None else None)
                if (status not in (200, 404) or value.get("policy_revision") != self.server.policy.revision
                        or (business and value.get("operation_id") != operation)):
                    raise ValueError("backend did not verify authorization")
                if operation:
                    self.server.registry.finish_operation(operation)
                if status != 200:
                    correlation = self.record(subject, workload, target, stage, action, status)
                return self.respond(status, dict(value, evidence_correlation_id=correlation), correlation)
        except Denied:
            status = 403
        except (OSError, ValueError, KeyError, psycopg.Error, http.client.HTTPException):
            status = 503
        try:
            correlation = self.record(subject, workload, target, stage, action, status)
        except psycopg.Error:
            correlation = None
        self.respond(status, {"error": "access denied" if status == 403 else "authorization unknown",
                              "evidence_correlation_id": correlation}, correlation)

    do_GET = handle_call
    do_POST = handle_call
    do_PUT = handle_call
    do_PATCH = handle_call
    do_DELETE = handle_call

    def log_message(self, *_):
        pass


class Server(TLSServer):
    def handle_error(self, *_):
        print('{"event":"authorization_handler_failed","state":"unknown"}', flush=True)


if __name__ == "__main__":
    config = json.loads(Path("/run/keys/authorization.json").read_text())
    server = Server(("0.0.0.0", 8443), Handler)
    server.context = tls_context("/run/keys", "authorizer", server=True)
    server.outbound = tls_context("/run/keys", "authorizer")
    server.policy = Policy(server.outbound, config["policy_revision"])
    server.backends = config.get("business_backends")
    server.registry = Registry({"host": "/run/pg", "dbname": "chakra", "user": "session_service",
        "password": Path("/run/keys/session.password").read_text().strip()}, config["instance"], pool_size=8)
    atexit.register(server.registry.pool.close)
    server.serve_forever()
