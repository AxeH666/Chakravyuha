"""Trusted admission/execution boundary; no application or DRONA authority here."""

import http.client
import base64
import hashlib
import atexit
import json
import re
import time
import traceback
import threading
from contextlib import contextmanager, ExitStack
from pathlib import Path

import psycopg

from chakravyuh.authorization import Policy, forwarded_workload, peer, request, resource, tls_context
from chakravyuh.business import ACTIONS, SCOPES, read_body, validate_record
from chakravyuh.evidence import ADMISSION_LIMITS, canonical
from chakravyuh.sessions import Denied, Registry
from chakravyuh.sessions import fingerprint
from psycopg_pool import ConnectionPool, PoolTimeout
from chakravyuh.resource_access import ResourceAccess, log_cleanup_failure
from chakravyuh.credential_inventory import CredentialManager, PROTOCOL
from chakravyuh.resource_vault import Issuers
from chakravyuh.runtime import RuntimeFailure
from chakravyuh.pressure import Budgets, Limited
from chakravyuh.transport_budget import HTTPSPool
from runtime.transport import TLSServer, PersistentHandler


class Handler(PersistentHandler):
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

    def record(self, subject, workload, target, stage, action, status, *, admission_limit=None):
        registry = self.server.registry
        with registry.connect() as connection:
            # An authorized lookup after a legitimate deletion can return 404;
            # missing business data is not an authorization violation.
            context = {"kind": "authorization", "resource": target, "stage": stage,
                       "workload": workload, "policy_revision": self.server.policy.revision}
            if status == 429 and admission_limit in ADMISSION_LIMITS:
                context["admission_limit"] = admission_limit
            correlation = registry.audit(connection, subject,
                "allowed" if status in (200, 404) else "unknown" if status == 503 else "denied",
                status, action, context)
        return correlation

    def handle_call(self):
        stage = "edge" if self.path.startswith("/check/") else "execution"
        path = self.path[6:] if stage == "edge" else self.path
        subject, workload, target = "negative_probe", "unknown", "unknown_resource"
        business = self.server.backends is not None
        action = ACTIONS.get(self.command, "unsupported") if business else "read" if self.command == "GET" else "unsupported"
        operation = None
        admission_limit = None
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
            with self.server.admit(values[0][7:], stage) as identity:
                subject = identity["principal"]
                authority = getattr(self.server, 'agent_authority', None)
                decision_started = time.monotonic_ns() if authority is not None else None
                allowed = self.server.policy.decide(subject, workload, target, action)
                task_decision = None
                if authority is not None:
                    task_allowed, reason, task_context, task_revision = authority.decide(
                        self.headers.get_all('X-Chakra-Task-Proof', []), identity, workload, target, action)
                    task_decision = dict(role_allowed=allowed, task_allowed=task_allowed,
                        reason=reason, context=task_context, revision=task_revision,
                        decision_ns=time.monotonic_ns()-decision_started)
                    allowed = allowed and task_allowed
                correlation = self.record(subject, workload, target, stage, action, 200 if allowed else 403)
                if task_decision is not None:
                    authority.record(correlation=correlation, identity=identity, stage=stage,
                        workload=workload, resource=target, action=action,
                        policy_revision=self.server.policy.revision, **task_decision)
                if not allowed:
                    return self.respond(403, {"error": "policy denied", "evidence_correlation_id": correlation}, correlation)
                if stage == "edge":
                    # Exit/commit admission leases before Envoy receives this
                    # preliminary verdict and starts the separately guarded
                    # execution request. Otherwise a fast handoff briefly
                    # counts one benign request twice against global capacity.
                    return 200, {"admission": "allowed", "evidence_correlation_id": correlation}, correlation
                # This second live guard spans the bounded real backend read and
                # response. The earlier ext_authz result is never a cached grant.
                # LP-02 candidate 1: registration inserts the initial operation
                # context atomically, before any downstream authority exists.
                operation = self.server.registry.begin_operation(values[0][7:],
                    self.server.resources.initial_context(target, action) if self.server.resources else
                    {'target': target, 'action': action, 'phase': 'preparing'}) if business else None
                proof, failure = None, None
                backend_started = False
                try:
                    outgoing = {
                        "X-Chakra-Subject": subject, "X-Chakra-Workload": workload,
                        "X-Chakra-Admission": correlation}
                    sent_body = body
                    if self.server.resources:
                        extra, sent_body, crypto_token = self.server.resources.prepare(
                            identity, operation, target, action, body)
                        outgoing.update(extra)
                    if operation:
                        outgoing["X-Chakra-Operation"] = operation
                    if body is not None:
                        outgoing["Content-Type"] = "application/json"
                    backend = self.server.backends[target] if business else 'fixture'
                    serialized = json.dumps(sent_body) if sent_body is not None else None
                    backend_started = True
                    status, value, _ = request(self.server.outbound, backend,
                        self.command if business else "GET", path, headers=outgoing,
                        body=serialized,
                        pool=self.server.backend_pools[backend])
                    if self.server.resources:
                        proof = self.server.resources.fence(operation)
                        if proof is None or proof.operation != operation \
                                or (proof.resource, proof.action, proof.status) != (target, action, status):
                            raise ValueError("backend result disagrees with independent effect proof")
                        if (value.get("policy_revision") != self.server.policy.revision
                                or value.get("operation_id") != operation):
                            raise ValueError("backend context mismatch")
                        plaintext = None
                        if action == "read" and status == 200:
                            ciphertext = value.get("ciphertext")
                            if (not isinstance(ciphertext, str) or len(ciphertext) > 16384
                                    or hashlib.sha256(ciphertext.encode()).hexdigest() != proof.payload_digest):
                                raise ValueError("backend ciphertext disagrees with native receipt")
                            encoded = self.server.resources.decrypt(identity, operation, target, ciphertext, crypto_token)
                            raw = base64.b64decode(encoded, validate=True)
                            if len(raw) > 2048:
                                raise ValueError("plaintext bound exceeded")
                            plaintext = validate_record(target, json.loads(raw))
                        # Never forward arbitrary application response fields.
                        value = {"resource": target, "result": "absent" if status == 404 else "deleted" if action == "delete" else "found",
                            "policy_revision": self.server.policy.revision, "operation_id": operation}
                        if plaintext is not None:
                            value["record"] = plaintext
                except BaseException as error:
                    failure = error
                    raise
                finally:
                    try:
                        if self.server.resources:
                            # Covers preparation and every later failure, while
                            # retaining native fencing and close-before-output.
                            # Unknown native state must remain pending in close.
                            self.server.resources.close(operation, proof)
                        elif operation and not backend_started:
                            # Legacy non-resource path: nothing was dispatched.
                            # After dispatch its uncertain effects still require
                            # existing reconciliation, never a forced terminal bit.
                            self.server.registry.finish_operation(operation)
                    except BaseException as cleanup:
                        if failure is None:
                            raise
                        log_cleanup_failure(operation, failure, cleanup, 'operation_close')
                if (status not in (200, 404) or value.get("policy_revision") != self.server.policy.revision
                        or (business and value.get("operation_id") != operation)):
                    raise ValueError("backend did not verify authorization")
                if operation and not self.server.resources:
                    self.server.registry.finish_operation(operation)
                if self.server.resources and action == "update" and status == 200:
                    value["record"] = body
                if authority is not None:
                    # A task may expire or be retired while its bounded read is
                    # in flight. Recheck before releasing the protected output;
                    # the same native session guard is still held here.
                    decision_started = time.monotonic_ns()
                    task_allowed, reason, task_context, task_revision = authority.decide(
                        self.headers.get_all('X-Chakra-Task-Proof', []), identity, workload, target, action)
                    role_allowed = self.server.policy.decide(subject, workload, target, action)
                    decision_ns = time.monotonic_ns()-decision_started
                    final_status = status if role_allowed and task_allowed else 403
                    correlation = self.record(subject, workload, target, stage, action, final_status)
                    authority.record(correlation=correlation, identity=identity, stage='output',
                        workload=workload, resource=target, action=action,
                        policy_revision=self.server.policy.revision, role_allowed=role_allowed,
                        task_allowed=task_allowed, reason=reason, context=task_context, revision=task_revision,
                        decision_ns=decision_ns)
                    if final_status == 403:
                        return self.respond(403, {"error": "policy denied", "evidence_correlation_id": correlation}, correlation)
                elif status != 200:
                    correlation = self.record(subject, workload, target, stage, action, status)
                return self.respond(status, dict(value, evidence_correlation_id=correlation), correlation)
        except Denied:
            status = 403
        except Limited as error:
            if error.principal: subject = error.principal
            admission_limit = error.limit
            status = 429
        except (OSError, ValueError, KeyError, RuntimeFailure, psycopg.Error, http.client.HTTPException) as exc:
            frame = traceback.extract_tb(exc.__traceback__)[-1]
            # Closed diagnostic metadata only: no exception text, headers,
            # credentials, SQL parameters or decrypted response bodies.
            print(json.dumps({'event': 'authorization_dependency_failed', 'type': type(exc).__name__,
                'source': Path(frame.filename).name, 'line': frame.lineno, 'operation_id': operation}), flush=True)
            status = 503
        try:
            correlation = self.record(subject, workload, target, stage, action, status, admission_limit=admission_limit)
        except psycopg.Error:
            status = 503
            correlation = None
        self.respond(status, {"error": "request budget exhausted" if status == 429 else "access denied" if status == 403 else "authorization unknown",
                              "evidence_correlation_id": correlation}, correlation)

    def dispatch(self):
        preliminary = self.handle_call()
        if preliminary is not None:
            self.respond(*preliminary)

    do_GET = dispatch
    do_POST = dispatch
    do_PUT = dispatch
    do_PATCH = dispatch
    do_DELETE = dispatch

    def log_message(self, *_):
        pass


class Server(TLSServer):
    # Keep a downstream connection through the one-second sampling cadence and
    # a bounded demo run. This is connection liveness only: TLS, admission,
    # budgets, deadlines and every authorization decision are unchanged.
    idle_seconds = 5
    connection_seconds = 120
    max_requests = 256

    @contextmanager
    def admit(self, token, stage):
        with ExitStack() as stack:
            hinted = None
            if self.pressure:
                # Attribution only, never an authorization cache. A dedicated
                # single native connection prevents waiting hint lookups from
                # taking the nested live-guard/audit pool's reserved capacity.
                with self.hints.connection() as db:
                    row = db.execute('SELECT f.principal FROM sessions.credentials c JOIN sessions.families f ON f.id=c.family '
                        'JOIN sessions.principals p ON p.id=f.principal WHERE c.digest=%s AND NOT c.revoked '
                        "AND c.expires_at>clock_timestamp() AND f.state='active' AND f.expires_at>clock_timestamp() "
                        'AND c.epoch=f.epoch AND f.principal_epoch=p.epoch AND p.enabled',
                        (fingerprint(token),)).fetchone()
                if row is None: raise Denied('credential denied')
                hinted = row['principal']
                stack.enter_context(self.budgets.lease(hinted, consume=stage == 'edge'))
            if not self.admission_slots.acquire(timeout=.2):
                raise Limited('executor concurrency exhausted', hinted, limit='executor_concurrency')
            stack.callback(self.admission_slots.release)
            identity = stack.enter_context(self.registry.guard(token))
            if hinted is not None and hinted != identity['principal']: raise Denied('identity changed')
            yield identity

    def handle_error(self, *_):
        print('{"event":"authorization_handler_failed","state":"unknown"}', flush=True)


if __name__ == "__main__":
    config = json.loads(Path("/run/keys/authorization.json").read_text())
    server = Server(("0.0.0.0", 8443), Handler)
    server.admission_slots = threading.BoundedSemaphore(3)
    server.pressure = config.get('pressure_boundary') == 'bounded-executor-v1'
    server.budgets = Budgets()
    if config.get('pressure_boundary') and not server.pressure:
        raise ValueError('unknown pressure configuration')
    server.context = tls_context("/run/keys", "authorizer", server=True)
    server.outbound = tls_context("/run/keys", "authorizer")
    server.policy = Policy(server.outbound, config["policy_revision"])
    atexit.register(server.policy.close)
    server.backends = config.get("business_backends")
    backend_hosts = set(server.backends.values()) if server.backends else {'fixture'}
    server.backend_pools = {host: HTTPSPool(host, 8443, server.outbound,
        idle_seconds=2, max_age=30, max_uses=64) for host in backend_hosts}
    for pool in server.backend_pools.values():
        atexit.register(pool.close)
    server.registry = Registry({"host": "/run/pg", "dbname": "chakra", "user": "session_service",
        "password": Path("/run/keys/session.password").read_text().strip()}, config["instance"], pool_size=8)
    atexit.register(server.registry.pool.close)
    server.agent_authority = None
    if 'agent_authority' in config:
        if config['agent_authority'] != 'task-grants-v1':
            raise ValueError('unsupported agent authority profile')
        from chakravyuh.agent_authority_runtime import TaskAuthority
        server.agent_authority = TaskAuthority('/run/agent-policy', config['instance'],
            '/run/agent-journal/decisions.sqlite', registry=server.registry)
        atexit.register(server.agent_authority.close)
    if server.pressure:
        server.hints = ConnectionPool(kwargs=server.registry._connection_options(), min_size=1, max_size=1,
            num_workers=1, timeout=.1, max_waiting=8, open=True)
        atexit.register(server.hints.close)
    server.resources = None
    if config.get("encrypted_resources"):
        if config.get('credential_protocol') != PROTOCOL:
            raise RuntimeFailure('encrypted executor protocol migration required')
        issuers = Issuers({scope: tls_context("/run/keys", "crypto-issuer-" + scope) for scope in SCOPES}, reuse_transport=True)
        # Recovery now queries the registry before the HTTP loop starts. The
        # previous lazy startup did not need this pool readiness barrier. This
        # bounded startup wait does not extend any request's .5s pool deadline.
        #
        # A first-init PostgreSQL container briefly serves, shuts down and
        # restarts during fixture creation. The executor may therefore connect
        # to the temporary instance and receive AdminShutdown. Retry recovery
        # for a bounded period, discarding only partially built local pools;
        # no listener serves work until recovery has completed, and a genuine
        # outage still fails closed after the deadline.
        deadline = time.monotonic() + 30
        credentials = None
        while True:
            try:
                server.registry.pool.wait(timeout=30)
                credentials = CredentialManager(server.registry, issuers, '/run/credential-runtime/executor.lock')
                server.resources = ResourceAccess(server.registry, {"host": "/run/resource-pg", "dbname": "company",
                    "user": "resource_controller", "password": Path("/run/keys/resource-controller.password").read_text().strip()},
                    issuers, credentials=credentials)
                server.resources.pool.wait(timeout=30)
                # The previous executor may have died after an effect or before
                # output. Fence every old registered resource operation before
                # this listener serves work. Session streams belong to the
                # separate session process.
                with server.registry.connect() as db:
                    old = db.execute("SELECT id FROM sessions.operations WHERE instance=%s AND closed_at IS NULL "
                        "AND resources ? 'target' ORDER BY opened_at,id LIMIT 65", (server.registry.instance,)).fetchall()
                if len(old) > 64:
                    raise RuntimeFailure('startup operation recovery bound exceeded')
                for row in old:
                    server.resources.close(row['id'])
                break
            except (psycopg.OperationalError, psycopg.errors.InsufficientPrivilege, PoolTimeout):
                # The session DB init may create the role before it grants the
                # schema. The archive state query is new in R2; retry the same
                # bounded startup window instead of exiting the executor.
                if server.resources is not None:
                    server.resources.pool.close(); server.resources = None
                if credentials is not None:
                    credentials.close(); credentials = None
                if time.monotonic() >= deadline:
                    raise
                time.sleep(.25)
        atexit.register(server.resources.pool.close)
        atexit.register(issuers.close)
        atexit.register(credentials.close)
    if server.pressure:
        from runtime.data_executor import create
        for scope in ('a','b'):
            data_server = create(server.context, scope)
            atexit.register(data_server.pool.close)
            threading.Thread(target=data_server.serve_forever, name='chakra-data-executor-'+scope, daemon=True).start()
    server.serve_forever()
