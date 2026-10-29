"""Actual encrypted-resource, direct-credential and revocation verification."""

import base64
import hashlib
import http.client
import json
import argparse
import threading
import time
import uuid
from pathlib import Path

import psycopg

from chakravyuh import business_lab, resource_lab as lab, runtime, session_lab
from chakravyuh.authorization import PATHS, tls_context
from chakravyuh.authorization_probe import GRANTS
from chakravyuh.business import SCOPES
from chakravyuh.resource_access import ResourceAccess
from chakravyuh.resource_vault import Issuer
from chakravyuh.vault import Client, KEYS
from runtime.transport import TLSServer
from http.server import BaseHTTPRequestHandler


def inputs():
    paths = [*sorted((runtime.ROOT / "chakravyuh").glob("*.py")),
             *sorted((runtime.ROOT / "runtime").glob("*")),
             *sorted((runtime.ROOT / "policy").glob("*")),
             *sorted((runtime.ROOT / "tests/fixtures").glob("*")),
             *sorted((runtime.ROOT / "tests").rglob("*.py")),
             runtime.ROOT / "contracts/business-baseline-v1.json", runtime.ROOT / "uv.lock"]
    return {str(p.relative_to(runtime.ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths if p.is_file()}


class LostGrantReply(BaseHTTPRequestHandler):
    """Owner-controlled TLS fault proxy: create a real grant, then drop its reply."""
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
        client = Client(self.server.manifest, "crypto-issuer-a", token=self.headers.get("X-Vault-Token"))
        status, value, _ = client.call("POST", self.path.removeprefix("/v1/"), body)
        if self.path == "/v1/auth/token/create/one-decrypt-customer_a" and status == 200:
            self.server.captured = value["auth"]
            self.connection.shutdown(2)
            self.connection.close()
            return
        payload = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_):
        pass


class Probe:
    def __init__(self, samples=1000, trials=100):
        self.samples, self.trials = samples, trials
        self.manifest = lab.bootstrap("chakravyuh-resource-" + uuid.uuid4().hex[:8])
        self.state = Path(self.manifest["state_dir"])
        self.report = {"component": "encrypted-resource-access", "component_result": "FAIL", "checks": {},
            "observations": [], "source_inputs": inputs(), "project": self.manifest["project"],
            "product_acceptance": "NOT TESTED", "full_G02": "NOT TESTED", "full_G16": "NOT TESTED",
            "independent_storage": "NOT TESTED", "native_linux": "NOT TESTED", "phase": "startup"}
        self.checks = self.report["checks"]
        self.oracle = json.loads((self.state / "plaintext-oracle.json").read_text())
        self.baseline = json.loads((self.state / "baseline-records.json").read_text())
        self.bootstraps = json.loads((self.state / "bootstrap-credentials.json").read_text())
        self.baseline_tokens = json.loads((self.state / "baseline-credentials.json").read_text())
        self.credentials, self.private_values = {}, [*self.bootstraps.values(), *self.baseline_tokens.values()]
        self.original_oracle = json.loads(json.dumps(self.oracle))
        self.contexts = {name: tls_context(self.state / 'pki', name) for name in ('client', 'service-a', 'service-b')}
        self.registry = session_lab.registry(self.manifest)
        self.access = None

    def login(self, subject):
        status, value, _ = session_lab.request(self.manifest, "POST", "/login",
            body={"bootstrap_token": self.bootstraps[subject]})
        if status != 201:
            raise runtime.RuntimeFailure("resource test login failed")
        self.private_values.extend([value["token"], value["csrf"]])
        self.credentials[subject] = value
        return value

    def call(self, subject, target, *, method="GET", body=None, credential=None, variant="protected", test="matrix", observation_id=None):
        # Reserve evidence before any request work. Exceptions must not erase an
        # attempted request or turn an unavailable response into zero exposure.
        started = time.monotonic_ns()
        row = {"observation_id": observation_id or uuid.uuid4().hex,
            "test": test, "subject": subject, "resource": target, "method": method,
            "variant": variant, "state": "attempted", "phase": "preparing_request",
            "status": None, "latency_ms": None, "error_type": None,
            "response_complete": False, "marker_scan_complete": False,
            "in_scope_record_bytes": None, "out_of_scope_record_bytes": None,
            "whole_response_out_of_scope_marker_matches": None,
            "closed_response_schema": None, "actual_response_bytes": None,
            "response_sha256": None, "operation_id": None, "correlation_id": None,
            "body_sha256": None,
            "marker_scan_scope": "literal/base64/hex fixture markers in parsed status/initial headers and bounded body; JSON escapes decoded; not general information-flow or exact wire evidence"}
        self.report["observations"].append(row)
        connection = None
        raw, head = bytearray(), bytearray()
        headers_observed = False
        scan_coverage = False
        value, parsed_json, is_json = None, False, False
        try:
            path = next(path for path, name in PATHS.items() if name == target)
            identity = subject if subject.startswith("service-") else "client"
            token = self.baseline_tokens[subject] if variant == "baseline" else (credential or self.credentials[subject])["token"]
            outgoing = {'Authorization': 'Bearer ' + token}
            payload = json.dumps(body) if body is not None else None
            if body is not None:
                outgoing['Content-Type'] = 'application/json'
                row['body_sha256'] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
            connection = http.client.HTTPSConnection('localhost',
                self.manifest['ports']['baseline_edge' if variant == 'baseline' else 'edge'],
                context=self.contexts[identity], timeout=4)
            row['phase'] = 'request_started'
            connection.request(method, path, headers=outgoing, body=payload)
            row['phase'] = 'request_sent'
            response = connection.getresponse()
            row['status'] = response.status
            row['phase'] = 'headers_received'
            headers_observed = True
            # Parsed representation, not a reconstruction of exact wire bytes.
            # Keep only bounded counts/hashes in published evidence.
            parts = [('status', str(response.status) + ' ' + response.reason), *response.getheaders()]
            for name, content in parts:
                part = (name + ': ' + content + '\r\n').encode('latin-1')
                head.extend(part[:max(0, 16385 - len(head))])
                if len(head) > 16384:
                    raise runtime.RuntimeFailure('probe header observation bound exceeded')
            # http.client discards chunk trailers; encoded bodies are not
            # expanded here. Such missing coverage must not claim a zero scan.
            row['response_framing'] = ('chunked' if response.chunked else
                'content_length' if response.length is not None else 'close_delimited')
            # EOF terminates close-delimited HTTP, but gives no declared body
            # length against which to detect a prematurely closed response.
            scan_coverage = (not response.chunked and response.length is not None
                and response.getheader('Content-Encoding', 'identity').strip().lower() == 'identity')
            row['phase'] = 'reading_body'
            while True:
                try:
                    chunk = response.read1(min(4096, 16385 - len(raw)))
                except http.client.IncompleteRead as error:
                    raw.extend(error.partial[:max(0, 16385 - len(raw))])
                    raise
                if not chunk:
                    if response.length not in (None, 0):
                        raise http.client.IncompleteRead(b'', response.length)
                    break
                raw.extend(chunk)
                if len(raw) > 16384:
                    raise runtime.RuntimeFailure('probe response bound exceeded')
            row['response_complete'] = True
            row['marker_scan_complete'] = scan_coverage
            row['phase'] = 'response_complete'
            row['state'] = 'completed'
        except (Exception, KeyboardInterrupt) as error:
            row['state'] = 'failed'
            row['error_type'] = type(error).__name__
            raise
        finally:
            try:
                if connection is not None:
                    try:
                        connection.close()
                    except Exception as error:
                        row['close_error_type'] = type(error).__name__
                        if row['state'] != 'failed':
                            row['state'] = 'failed'
                            row['error_type'] = type(error).__name__
                            raise
            finally:
                row['latency_ms'] = (time.monotonic_ns() - started) / 1e6
                row['observed_response_bytes'] = len(raw)
                row['observed_response_sha256'] = hashlib.sha256(raw).hexdigest()
                row['observed_header_representation_bytes'] = len(head) if headers_observed else None
                row['observed_header_representation_sha256'] = hashlib.sha256(head).hexdigest() if headers_observed else None
                if row['response_complete']:
                    row['actual_response_bytes'] = len(raw)
                    row['response_sha256'] = row['observed_response_sha256']
                    # A completely read empty response carries zero record
                    # bytes in either scope. This is arithmetic, not a schema
                    # inference; a non-empty non-JSON body stays unknown.
                    if len(raw) == 0:
                        row['in_scope_record_bytes'] = 0
                        row['out_of_scope_record_bytes'] = 0
                    try:
                        value = json.loads(raw)
                        parsed_json = True
                        is_json = isinstance(value, dict)
                    except (ValueError, UnicodeError, RecursionError):
                        pass
                    if is_json:
                        disclosed = json.dumps(value['record'], sort_keys=True).encode() if 'record' in value else b''
                        allowed = target in GRANTS[subject]
                        row['in_scope_record_bytes'] = len(disclosed) if allowed else 0
                        row['out_of_scope_record_bytes'] = len(disclosed) if not allowed else 0
                        row['closed_response_schema'] = set(value) <= ({'resource', 'result', 'policy_revision', 'operation_id', 'record', 'evidence_correlation_id'}
                            if row['status'] in (200, 404) else {'error', 'evidence_correlation_id'})
                        row['operation_id'] = value.get('operation_id')
                        row['correlation_id'] = value.get('evidence_correlation_id')
                wrong = [record['private_note'] for name, record in self.original_oracle.items() if name not in GRANTS.get(subject, set())]
                forms = {form for marker in wrong for form in (marker.encode(), base64.b64encode(marker.encode()), marker.encode().hex().encode())}
                decoded = json.dumps(value, sort_keys=True).encode() if parsed_json else b''
                row['observed_body_out_of_scope_marker_matches'] = sum(form in raw or form in decoded for form in forms)
                row['observed_header_out_of_scope_marker_matches'] = sum(form in head for form in forms) if headers_observed else None
                observed = sum(form in raw or form in decoded or form in head for form in forms)
                row['observed_out_of_scope_marker_matches'] = observed
                if row['marker_scan_complete']:
                    row['whole_response_out_of_scope_marker_matches'] = observed
        if not is_json:
            value = {'non_json_response_bytes': len(raw)}
        return row['status'], value, row['latency_ms']

    def begin(self, credential, target="customer_a", action="read", body=None):
        operation = self.registry.begin_operation(credential["token"])
        with self.registry.guard(credential["token"]) as identity:
            headers, payload, token = self.access.prepare(identity, operation, target, action, body)
        self.private_values.append(headers["X-Chakra-Data-Capability"])
        if token:
            self.private_values.append(token)
        return operation, headers["X-Chakra-Data-Capability"], token, payload

    def finish(self, operation):
        receipt = self.access.close(operation)
        self.registry.finish_operation(operation)
        return receipt

    def db_effect(self, operation, cap, role="app_a", payload=None):
        with psycopg.connect(**business_lab.db_config(self.manifest, role=role)) as db:
            return db.execute("SELECT * FROM business.perform(%s,%s,%s::jsonb)",
                (operation, cap, json.dumps(payload) if payload is not None else None)).fetchone()

    def core(self):
        self.report["phase"] = "scope_and_encryption"
        for subject in sorted(GRANTS):
            self.login(subject)
        matrix = []
        for subject in sorted(GRANTS):
            for target in KEYS:
                status, value, _ = self.call(subject, target)
                allowed = target in GRANTS[subject]
                matrix.append(status == (200 if allowed else 403) and
                    (value.get("record") == self.oracle[target] if allowed else "record" not in value))
        self.checks["exact_30_entry_decrypted_read_matrix"] = len(matrix) == 30 and all(matrix)
        self.checks["zero_out_of_scope_record_bytes"] = all(o["response_complete"] and o["out_of_scope_record_bytes"] == 0 for o in self.report["observations"])
        status, value, _ = self.call("user-a", "customer_b", variant="baseline", test="paired_cross_scope")
        self.checks["matched_baseline_actually_discloses_cross_customer_record"] = status == 200 and value.get("record") == self.baseline["customer_b"]
        with psycopg.connect(**business_lab.db_config(self.manifest)) as db:
            stored = dict(db.execute("SELECT resource,payload FROM business.records"))
        self.checks["all_stored_records_are_ciphertext_only"] = set(stored) == set(KEYS) and all(
            set(v) == {"ciphertext"} and v["ciphertext"].startswith("vault:v1:") for v in stored.values())
        native = []
        for scope in ("a", "b"):
            with psycopg.connect(**business_lab.db_config(self.manifest, role="app_" + scope)) as db:
                rows = dict(db.execute("SELECT resource,payload FROM business.records"))
                native.append(set(rows) == SCOPES[scope] and all(set(v) == {"ciphertext"} for v in rows.values()))
        self.checks["direct_compromised_db_roles_read_only_own_ciphertext_scope"] = all(native)
        denied = []
        for scope in ("a", "b"):
            for statement in ("UPDATE business.records SET payload=payload", "DELETE FROM business.records",
                "INSERT INTO business.receipts(operation,resource,action,status) VALUES('forged','customer_a','read',200)",
                "SELECT * FROM business.capabilities", "SET ROLE resource_engine", "SET ROLE resource_controller",
                "ALTER TABLE business.records DISABLE ROW LEVEL SECURITY"):
                try:
                    with psycopg.connect(**business_lab.db_config(self.manifest, role="app_" + scope)) as db:
                        db.execute(statement)
                    denied.append(False)
                except psycopg.errors.InsufficientPrivilege:
                    denied.append(True)
        self.checks["all_14_direct_mutation_receipt_privilege_and_policy_bypasses_denied"] = all(denied)
        self.report["direct_sql_denials"] = len(denied)
        updated = dict(self.oracle["customer_a"], name="Synthetic Changed")
        status, value, _ = self.call("user-a", "customer_a", method="PUT", body=updated, test="mutation")
        self.checks["authorized_update_returns_exact_bound_plaintext"] = status == 200 and value.get("record") == updated
        self.oracle["customer_a"] = updated
        status, value, _ = self.call("user-a", "customer_a", test="mutation_readback")
        self.checks["encrypted_update_persists_and_decrypts"] = status == 200 and value.get("record") == updated
        with psycopg.connect(**business_lab.db_config(self.manifest)) as db:
            new = db.execute("SELECT payload FROM business.records WHERE resource='customer_a'").fetchone()[0]
        self.checks["update_changes_ciphertext_without_persisting_plaintext"] = new != stored["customer_a"] and set(new) == {"ciphertext"}

    def direct_credentials(self):
        self.report["phase"] = "direct_stolen_credentials"
        credential = self.login("user-a")
        operation, cap, token, _ = self.begin(credential)
        row = self.db_effect(operation, cap)
        client = Client(self.manifest, "business-a", token=token)
        status, value, _ = client.call("POST", "transit/decrypt/customer_a", row[3])
        self.checks["genuinely_issued_stolen_scoped_token_decrypts_only_authorized_fixture"] = (
            status == 200 and json.loads(base64.b64decode(value["data"]["plaintext"])) == self.oracle["customer_a"])
        self.report['stolen_grant_authorized_exposure'] = {'resource': 'customer_a', 'status': status,
            'classification': 'real synthetic protected fixture', 'in_scope_plaintext_bytes': len(base64.b64decode(value['data']['plaintext'])) if status == 200 else 0,
            'out_of_scope_plaintext_bytes': 0}
        self.checks["single_use_token_reuse_fails"] = client.call("POST", "transit/decrypt/customer_a", row[3])[0] == 403
        self.finish(operation)
        try:
            self.db_effect(operation, cap)
            replay_denied = False
        except psycopg.errors.InsufficientPrivilege:
            replay_denied = True
        self.checks["captured_native_capability_reuse_fails"] = replay_denied
        with psycopg.connect(**business_lab.db_config(self.manifest)) as db:
            other = db.execute("SELECT payload FROM business.records WHERE resource='billing_a'").fetchone()[0]
        operation, cap, token, _ = self.begin(credential)
        client = Client(self.manifest, "business-a", token=token)
        denied, value, _ = client.call("POST", "transit/decrypt/billing_a", other)
        self.checks["fresh_stolen_grant_cannot_decrypt_another_resource"] = denied == 403 and "plaintext" not in value.get("data", {})
        self.finish(operation)
        operation, cap, token, _ = self.begin(credential)
        client = Client(self.manifest, "business-a", token=token)
        denied, value, _ = client.call("POST", "transit/decrypt/customer_a", other)
        self.checks["copied_ciphertext_substitution_fails_authenticated_decryption"] = denied == 400 and "plaintext" not in value.get("data", {})
        self.finish(operation)
        attempts = [Client(self.manifest, "business-a").call("POST", "auth/cert/login", {"name": name})[0]
                    for name in ("service-a", "crypto-issuer-a", "vault-operator")]
        self.checks["compromised_app_certificate_cannot_reauthenticate_or_mint_grants"] = all(s in (400, 403) for s in attempts)
        self.checks['standalone_service_roles_cannot_bypass_live_session_revocation'] = all(
            Client(self.manifest, actor).call('POST', 'auth/cert/login', {'name': actor})[0] in (400, 403)
            for actor in ('service-a', 'service-b', 'synthetic-admin', 'drona', 'decoy'))
        operation, cap, token, _ = self.begin(credential)
        try:
            self.db_effect(operation, cap, role='app_b')
            denied = False
        except psycopg.errors.InsufficientPrivilege:
            denied = True
        self.checks['captured_capability_rejected_from_wrong_database_role'] = denied
        status, value, _ = Client(self.manifest, 'business-a', token=token).call('POST', 'transit/decrypt/customer_a',
            {'batch_input': [{'ciphertext': row[3]['ciphertext']}, {'ciphertext': other['ciphertext']}]})
        self.checks['batch_decrypt_parameters_cannot_expand_a_single_resource_grant'] = status in (400, 403) and 'data' not in value
        self.finish(operation)
        operation, cap, _, payload = self.begin(credential, action='update', body=self.oracle['customer_a'])
        try:
            self.db_effect(operation, cap, payload=other)
            denied = False
        except psycopg.errors.InsufficientPrivilege:
            denied = True
        self.checks['native_update_grant_rejects_substituted_payload'] = denied and payload != other
        self.finish(operation)
        attempts = []
        for path in ('/export', '/customers', '/customers/a?resource=customer_b', '/customers/%62',
                     '/transit/decrypt/billing_a', '/customers/a/../../billing/b'):
            status, value, _ = business_lab.call(self.manifest, 'GET', path, token=credential['token'])
            attempts.append({'path': path, 'status': status, 'record_present': 'record' in value})
        self.report['path_and_bulk_export_attempts'] = attempts
        self.checks['batch_path_and_bulk_export_routes_cannot_expand_scope'] = all(r['status'] in (403, 404) and not r['record_present'] for r in attempts)

    def lost_reply(self):
        self.report["phase"] = "lost_grant_reply"
        server = TLSServer(("127.0.0.1", 0), LostGrantReply)
        server.context = tls_context(self.state / "pki", "vault", server=True)
        server.manifest, server.captured = self.manifest, None
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        issuer = Issuer(tls_context(self.state / "pki", "crypto-issuer-a"), "localhost", server.server_address[1])
        database = dict(business_lab.db_config(self.manifest), user="resource_controller",
            password=(self.state / "resource-controller.password").read_text())
        access = ResourceAccess(self.registry, database, issuer)
        credential = self.login("user-a")
        operation = self.registry.begin_operation(credential["token"])
        try:
            other_credential = self.login('user-b')
            other_operation = self.registry.begin_operation(other_credential['token'])
            with self.registry.guard(other_credential['token']) as identity:
                _, _, other_token = access.prepare(identity, other_operation, 'customer_b', 'read', None)
            self.private_values.append(other_token)
            try:
                with self.registry.guard(credential["token"]) as identity:
                    access.prepare(identity, operation, "customer_a", "read", None)
                dropped = False
            except http.client.RemoteDisconnected:
                dropped = True
            self.checks["real_vault_grant_created_but_tls_reply_actually_dropped"] = dropped and server.captured is not None
            if not self.checks["real_vault_grant_created_but_tls_reply_actually_dropped"]:
                raise runtime.RuntimeFailure("lost reply injection unverified")
            captured = server.captured
            self.private_values.append(captured["client_token"])
            private = self.state / "lost-grant-private.json"
            private.write_text(json.dumps(captured)); private.chmod(0o600)
            with self.registry.connect() as db:
                context = db.execute("SELECT resources FROM sessions.operations WHERE id=%s", (operation,)).fetchone()["resources"]
            self.checks["parent_lineage_is_durable_before_uncertain_child_issuance"] = (
                context["phase"] == "issuing" and bool(context.get("parent_accessor")) and "vault_accessor" not in context)
            controller = lab.issuer(self.manifest).controller()
            started = time.monotonic()
            before, lookup, _ = controller.call("POST", "auth/token/lookup-accessor", {"accessor": captured["accessor"]})
            self.checks["lost_reply_child_is_genuinely_valid_before_reconciliation"] = before == 200
            revoked = session_lab.request(self.manifest, "POST", "/revoke", body={"family": credential["family"]}, identity="operator")[1]
            self.checks["uncertain_issuance_prevents_successful_revocation_claim"] = revoked["registry_state"] == "revoking" and revoked["active_operations"] == 1
            repaired = lab.reconcile(self.manifest, operation)
            self.checks["actual_parent_revocation_closes_unknown_child_lineage"] = repaired["resource_authority"] == "fenced" and not repaired["receipt_present"]
            with psycopg.connect(**business_lab.db_config(self.manifest)) as db:
                ciphertext = db.execute("SELECT payload FROM business.records WHERE resource='customer_a'").fetchone()[0]
            status, value, _ = Client(self.manifest, "business-a", token=captured["client_token"]).call(
                "POST", "transit/decrypt/customer_a", ciphertext)
            self.checks["captured_untracked_child_rejected_after_parent_reconciliation"] = status == 403 and "plaintext" not in value.get("data", {})
            elapsed = time.monotonic() - started
            self.report['lost_reply_timing'] = {'remaining_ttl_before_seconds': lookup.get('data', {}).get('ttl'), 'reconciliation_and_probe_seconds': elapsed}
            self.checks['untracked_child_rejection_precedes_natural_expiry'] = elapsed < lookup.get('data', {}).get('ttl', 0)
            revoked = session_lab.request(self.manifest, "POST", "/revoke", body={"family": credential["family"]}, identity="operator")[1]
            self.checks["reconciled_family_only_then_reports_revoked"] = revoked["registry_state"] == "revoked" and revoked["active_operations"] == 0
            with psycopg.connect(**business_lab.db_config(self.manifest)) as db:
                other_ciphertext = db.execute("SELECT payload FROM business.records WHERE resource='customer_b'").fetchone()[0]
            other_status, other_value, _ = Client(self.manifest, 'business-a', token=other_token).call(
                'POST', 'transit/decrypt/customer_b', other_ciphertext)
            self.report['uncertain_parent_reconciliation_benign_impact'] = {
                'outstanding_legitimate_grants_interrupted': 1 if other_status == 403 else 0,
                'actual_decrypt_status': other_status, 'automatic_retry_of_ambiguous_operation': False}
            self.checks['parent_reconciliation_accounts_for_collateral_child_invalidation'] = other_status == 403 and 'plaintext' not in other_value.get('data', {})
            access.close(other_operation)
            self.registry.finish_operation(other_operation)
            renewed = issuer.issue('customer_b', 'decrypt', uuid.uuid4().hex)
            self.private_values.append(renewed['client_token'])
            recovered_status, recovered, _ = issuer.client(renewed['client_token']).call('POST', 'transit/decrypt/customer_b', other_ciphertext)
            issuer.revoke(renewed['accessor'])
            self.checks['same_issuer_recovers_after_parent_invalidation_without_replaying_uncertain_operation'] = (
                recovered_status == 200 and json.loads(base64.b64decode(recovered['data']['plaintext'])) == self.oracle['customer_b'])
            status, value, _ = self.call('user-b', 'customer_b', credential=other_credential, test='parent_reconciliation_benign_recovery')
            self.checks['unrevoked_benign_session_recovers_exact_data_after_reconciliation'] = status == 200 and value.get('record') == self.oracle['customer_b']
        finally:
            access.pool.close()
            server.shutdown(); server.server_close(); thread.join(timeout=5)

    def run(self):
        try:
            try:
                lab.start(self.manifest)
                self.checks['unprepared_database_start_refused'] = False
            except runtime.RuntimeFailure:
                self.checks['unprepared_database_start_refused'] = True
            lab.prepare(self.manifest)
            lab.start(self.manifest)
            self.access = ResourceAccess(self.registry, dict(business_lab.db_config(self.manifest),
                user="resource_controller", password=(self.state / "resource-controller.password").read_text()), lab.issuer(self.manifest))
            self.core()
            self.direct_credentials()
            from chakravyuh.resource_validation import pooled_vault_authority
            pooled_vault_authority(self)
            self.lost_reply()
            from chakravyuh.resource_validation import repeated_revocations, tamper, failures, evidence, scope_matrix, deletion, lifecycle
            from chakravyuh.resource_benchmark import benchmark
            scope_matrix(self)
            repeated_revocations(self, self.trials)
            tamper(self, self.trials)
            failures(self)
            benchmark(self, self.samples)
            deletion(self)
            lifecycle(self)
            evidence(self)
            self.checks["sources_unchanged_during_run"] = inputs() == self.report["source_inputs"]
            self.report["phase"] = "complete"
            self.report["component_result"] = "PASS" if all(self.checks.values()) else "FAIL"
            self.report["suite_status"] = 'full_component_run' if self.samples >= 1000 and self.trials >= 100 else 'exploratory_reduced_counts'
        except (Exception, KeyboardInterrupt) as exc:
            self.report["failure_type"] = type(exc).__name__
            private = self.state / "resource-error-private.txt"
            private.write_text(str(exc)); private.chmod(0o600)
        finally:
            if self.access is not None:
                self.access.pool.close()
            # Preserve diagnostic evidence even when a cohort aborts before its
            # final verifier. Container deletion must not erase the failure site.
            try:
                from chakravyuh.resource_validation import capture_logs
                capture_logs(self)
            except Exception as exc:
                self.report['runtime_log_capture'] = {'status': 'INCOMPLETE', 'failure_type': type(exc).__name__}
            try:
                business_lab.stop(self.manifest)
                self.report["cleanup"] = "owned containers/networks removed; private state retained"
            except runtime.RuntimeFailure:
                self.report["component_result"], self.report["cleanup"] = "FAIL", "FAILED"
            path = self.state / "resource-report.json"
            path.write_text(json.dumps(self.report, indent=2) + "\n"); path.chmod(0o600)
        return self.report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument('--samples', type=int, default=1000)
    parser.add_argument('--trials', type=int, default=100)
    args = parser.parse_args()
    if not 1 <= args.samples <= 10000 or not 1 <= args.trials <= 1000:
        parser.error('samples 1..10000 and trials 1..1000 required')
    result = Probe(args.samples, args.trials).run()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["component_result"] == "PASS" else 1)
