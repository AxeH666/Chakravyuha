"""Two independently credentialed synthetic business services; same baseline code."""

import atexit
import http.client
import json
import re
from pathlib import Path

import psycopg
from psycopg_pool import ConnectionPool

from chakravyuh.authorization import Policy, forwarded_workload, peer, request, resource, tls_context
from chakravyuh.business import ACTIONS, SCOPES, baseline_allowed, read_body
from chakravyuh.evidence import canonical
from chakravyuh.sessions import Denied, IDENTITIES, fingerprint
from chakravyuh.runtime import RuntimeFailure
from chakravyuh.transport_budget import HTTPSPool
from runtime.transport import TLSServer, PersistentHandler


class Handler(PersistentHandler):
    timeout = 2

    def handle_call(self):
        status, value = 403, {"error": "business access denied"}
        try:
            target, action = resource(self.path), ACTIONS.get(self.command, "unsupported")
            if target not in SCOPES[self.server.scope]:
                raise Denied("wrong service")
            body = read_body(self, target, encrypted=self.server.encrypted)
            if self.server.baseline:
                if peer(self.connection) != "chakra-edge":
                    raise Denied("invalid peer")
                tokens = self.headers.get_all("Authorization", [])
                if len(tokens) != 1 or not tokens[0].startswith("Bearer "):
                    raise Denied("ordinary authentication required")
                subject = self.server.identities.get(fingerprint(tokens[0][7:]))
                if not subject or not baseline_allowed(subject, forwarded_workload(self.headers), target, action):
                    raise Denied("ordinary role denied")
                operation = None
            else:
                if peer(self.connection) != "chakra-authorizer":
                    raise Denied("direct business access denied")
                fields = [self.headers.get_all(name, []) for name in
                          ("X-Chakra-Subject", "X-Chakra-Workload", "X-Chakra-Admission", "X-Chakra-Operation")]
                if any(len(field) != 1 for field in fields):
                    raise Denied("invalid execution context")
                subject, workload, admission, operation = [field[0] for field in fields]
                if subject not in IDENTITIES or any(not re.fullmatch(r"[a-f0-9]{32}", v) for v in (admission, operation)):
                    raise Denied("invalid identity")
                if not self.server.policy.decide(subject, workload, target, action):
                    raise Denied("independent policy denied")
            if self.server.encrypted:
                status, value = self.encrypted_effect(target, action, operation, body)
            else:
                with self.server.pool.connection() as db:
                    if action == "read":
                        row = db.execute("SELECT payload FROM business.records WHERE resource=%s", (target,)).fetchone()
                    elif action == "update":
                        row = db.execute("UPDATE business.records SET payload=%s::jsonb WHERE resource=%s RETURNING payload",
                                         (json.dumps(body), target)).fetchone()
                    elif action == "delete":
                        row = db.execute("DELETE FROM business.records WHERE resource=%s RETURNING payload", (target,)).fetchone()
                    else:
                        raise Denied("unsupported operation")
                    status = 200 if row else 404
                    value = {"resource": target, "result": "absent" if not row else "deleted" if action == "delete" else "found",
                             "policy_revision": self.server.revision, "operation_id": operation}
                    if row and action != "delete":
                        value["record"] = row[0]
                    if operation:
                        # Commit receipt and mutation together. Admission does not
                        # assert completion; a lost response remains UNKNOWN upstream.
                        db.execute("INSERT INTO business.receipts (operation,resource,action,status) VALUES (%s,%s,%s,%s)",
                                   (operation, target, action, status))
            # No response before COMMIT succeeds, including deferred triggers.
        except Denied:
            status, value = 403, {"error": "business access denied"}
        except (OSError, ValueError, KeyError, RuntimeFailure, psycopg.Error, http.client.HTTPException):
            status, value = 503, {"error": "business outcome unknown"}
        payload = canonical(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def encrypted_effect(self, target, action, operation, body):
        capabilities = self.headers.get_all("X-Chakra-Data-Capability", [])
        if len(capabilities) != 1 or not re.fullmatch(r"[a-f0-9]{64}", capabilities[0]):
            raise Denied("resource capability required")
        if self.server.pressure:
            status, value, _ = request(self.server.crypto_context, 'authorizer', 'POST', '/perform',
                body=json.dumps({'operation': operation, 'capability': capabilities[0], 'payload': body}),
                headers={'Content-Type': 'application/json'}, unix_path='/run/data-rpc/executor.sock',
                pool=self.server.executor_pool)
            if status != 200 or set(value) != {'effect'}:
                raise ValueError('data executor denied or unknown')
            row = value['effect']
        else:
            with self.server.pool.connection() as db:
                row = db.execute("SELECT * FROM business.perform(%s,%s,%s::jsonb)",
                    (operation, capabilities[0], json.dumps(body) if body is not None else None)).fetchone()
        if row is None or tuple(row[1:3]) != (target, action) or row[0] not in (200, 404):
            raise ValueError("invalid database effect proof")
        status, ciphertext = row[0], row[3]
        value = {"resource": target, "result": "absent" if status == 404 else "deleted" if action == "delete" else "found",
                 "policy_revision": self.server.revision, "operation_id": operation}
        if status == 200 and action == "read":
            value["ciphertext"] = ciphertext["ciphertext"]
        # The trusted executor verifies the native ciphertext digest and performs
        # scoped decryption. No reusable decrypt handle enters this workload.
        return status, value

    do_GET = handle_call
    do_PUT = handle_call
    do_DELETE = handle_call
    do_POST = handle_call
    do_PATCH = handle_call

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    config = json.loads(Path("/run/keys/business.json").read_text())
    server = TLSServer(("0.0.0.0", 8443), Handler)
    # Keep a downstream connection through the one-second sampling cadence and a
    # bounded demo run. Connection liveness only; authorization and data rules
    # are unchanged.
    server.idle_seconds, server.connection_seconds, server.max_requests = 5, 120, 256
    server.scope, server.baseline = config["scope"], config["variant"] == "baseline"
    server.encrypted = config.get("encrypted_resources", False)
    server.pressure = config.get('pressure_boundary') == 'bounded-executor-v1'
    if config.get('pressure_boundary') and not server.pressure:
        raise ValueError('unknown pressure configuration')
    if server.encrypted and server.baseline:
        raise ValueError("contradictory deployment configuration")
    server.revision, server.identities = config["policy_revision"], config.get("identities", {})
    server.context = tls_context("/run/keys", "business", server=True)
    server.crypto_context = tls_context("/run/keys", "business")
    server.policy = Policy(server.crypto_context, server.revision)
    atexit.register(server.policy.close)
    if server.pressure:
        server.executor_pool = HTTPSPool('authorizer', 8443, server.crypto_context,
            unix_path='/run/data-rpc/executor.sock', max_size=2,
            idle_seconds=.3, max_age=20, max_uses=32)
        atexit.register(server.executor_pool.close)
    if not server.pressure:
        server.pool = ConnectionPool(kwargs={"host": "/run/business-pg", "dbname": "company", "user": config["db_role"],
            "password": Path("/run/keys/business.password").read_text().strip(), "connect_timeout": 2,
            "options": "-c statement_timeout=500 -c lock_timeout=200 -c idle_in_transaction_session_timeout=1000"},
            min_size=1, max_size=4, timeout=.5, max_waiting=16, open=True)
        atexit.register(server.pool.close)
    server.serve_forever()
