"""Native long-stream budgets, operator continuity and actual failure recovery."""

import base64
import hashlib
import json
import socket
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh import backup_store, evidence_lab, runtime, session_lab
from chakravyuh.evidence import canonical, verify
from chakravyuh.resource_probe import inputs


def free_port():
    with socket.socket() as connection:
        connection.bind(('127.0.0.1', 0))
        return connection.getsockname()[1]


class Probe:
    def __init__(self):
        self.project = 'chakravyuh-session-pressure-' + uuid.uuid4().hex[:8]
        self.manifest, self.state = None, None
        self.held, self.secrets = [], []
        self.report = {'component': 'session-stream-pressure', 'component_result': 'FAIL',
                       'project': self.project, 'source_inputs': inputs(), 'checks': {},
                       'observations': [], 'stream_attempts': [],
                       'product_acceptance': 'NOT TESTED', 'native_linux': 'NOT TESTED',
                       'independent_storage': 'NOT TESTED'}

    def check(self, name, condition):
        self.report['checks'][name] = bool(condition)
        if not condition:
            raise runtime.RuntimeFailure('session pressure proof failed: ' + name)

    def call(self, label, method, path, **kwargs):
        began = time.monotonic_ns()
        status, value, _ = session_lab.request(self.manifest, method, path, **kwargs)
        self.report['observations'].append({'label': label, 'status': status,
            'elapsed_ms': (time.monotonic_ns() - began) / 1e6,
            'correlation': value.get('evidence_correlation_id')})
        return status, value

    def login(self, principal):
        status, credential = self.call('login_' + principal, 'POST', '/login',
            body={'bootstrap_token': self.bootstrap[principal]})
        self.check('login_' + credential.get('family', 'failed'), status == 201)
        self.secrets.extend((credential['token'], credential['csrf']))
        return credential

    def stream(self, credential):
        connection = session_lab.http_connection(self.manifest)
        try:
            connection.request('GET', '/stream', headers={'Authorization': 'Bearer ' + credential['token']})
            response = connection.getresponse()
            row = {'status': response.status}
            if response.status == 200:
                frame = json.loads(response.readline())
                row.update(operation=frame['operation'], principal=frame['principal'], family=frame['family'])
                self.held.append((connection, response))
            else:
                value = json.loads(response.read())
                row['correlation'] = value.get('evidence_correlation_id')
                connection.close()
            self.report['stream_attempts'].append(row)
            return row
        except BaseException:
            connection.close()
            raise

    def active(self, family=None):
        with session_lab.registry(self.manifest).connect() as db:
            if family:
                return db.execute('SELECT count(*) AS n FROM sessions.operations WHERE family=%s AND closed_at IS NULL',
                                  (family,)).fetchone()['n']
            return db.execute('SELECT count(*) AS n FROM sessions.operations WHERE closed_at IS NULL').fetchone()['n']

    def release(self):
        for connection, response in self.held:
            response.close()
            connection.close()
        self.held.clear()
        deadline = time.monotonic() + 7
        while self.active() and time.monotonic() < deadline:
            time.sleep(.05)
        self.check('all_stream_operations_really_drained_' + str(len(self.report['stream_attempts'])), self.active() == 0)

    def continuity(self, credential, prefix):
        self.check(prefix + '_operator_health', self.call(prefix + '_health', 'GET', '/health', identity='operator')[0] == 200)
        status, value = self.call(prefix + '_benign', 'GET', '/whoami', token=credential['token'])
        self.check(prefix + '_unrelated_identity', status == 200 and value['principal'] == 'user-b')
        self.login('user-b')

    def exercise(self):
        credentials = [self.login('user-a') for _ in range(4)]
        benign = self.login('user-b')
        service = self.login('service-a')
        self.continuity(benign, 'positive')
        first = self.stream(credentials[0])
        second = self.stream(credentials[1])
        with ThreadPoolExecutor(max_workers=6) as pool:
            attempts = list(pool.map(self.stream, [credentials[i % 4] for i in range(6)]))
        self.check('eight_real_attempts_only_two_same_principal_streams',
                   first['status'] == second['status'] == 200 and all(r['status'] == 429 for r in attempts))
        self.check('native_only_two_actual_operations_across_families', self.active() == 2)
        self.continuity(benign, 'same_principal_saturation')
        status, result = self.call('revoke_while_attacker_streams_active', 'POST', '/revoke',
            identity='operator', body={'family': credentials[0]['family']})
        self.check('operator_revoke_is_real_and_not_delayed_to_expiry', status == 200
                   and result['registry_state'] == 'revoked' and result['active_operations'] == 0
                   and self.active(credentials[0]['family']) == 0 and self.active() == 1)
        self.check('revoked_stolen_token_cannot_reenter',
                   self.call('revoked_followup', 'GET', '/whoami', token=credentials[0]['token'])[0] == 401)
        self.check('capacity_denial_did_not_revoke_other_families',
                   self.call('still_valid_family', 'GET', '/whoami', token=credentials[2]['token'])[0] == 200)
        self.release()

        with ThreadPoolExecutor(max_workers=8) as pool:
            racing = list(pool.map(self.stream, [credentials[1 + i % 3] for i in range(8)]))
        self.check('racing_families_share_two_principal_slots',
                   sum(r['status'] == 200 for r in racing) == 2
                   and sum(r['status'] == 429 for r in racing) == 6 and self.active() == 2)
        self.release()

        self.check('aggregate_A_first', self.stream(credentials[2])['status'] == 200)
        self.check('aggregate_A_second', self.stream(credentials[3])['status'] == 200)
        self.check('aggregate_B_reserved_scope', self.stream(benign)['status'] == 200)
        self.check('aggregate_bound_applies_across_principals', self.stream(service)['status'] == 429 and self.active() == 3)
        self.continuity(benign, 'aggregate_saturation')
        self.release()

        with psycopg.connect(**evidence_lab.db_config(self.manifest, 'postgres'), autocommit=True) as db:
            db.execute("""CREATE FUNCTION sessions.reject_test_operation() RETURNS trigger LANGUAGE plpgsql
                AS $$ BEGIN RAISE EXCEPTION 'synthetic operation failure'; END $$""")
            db.execute('CREATE TRIGGER reject_test_operation BEFORE INSERT ON sessions.operations '
                       'FOR EACH ROW EXECUTE FUNCTION sessions.reject_test_operation()')
            try:
                self.check('native_operation_error_not_reported_success', self.stream(credentials[2])['status'] == 503)
                self.check('native_failed_insert_really_rolled_back', self.active() == 0)
            finally:
                db.execute('DROP TRIGGER reject_test_operation ON sessions.operations')
                db.execute('DROP FUNCTION sessions.reject_test_operation()')
        self.check('operation_error_released_stream_lease', self.stream(credentials[2])['status'] == 200)
        self.release()

        self.stream(credentials[2]); self.stream(credentials[3])
        with psycopg.connect(**evidence_lab.db_config(self.manifest, 'postgres'), autocommit=True) as db:
            db.execute("""CREATE FUNCTION sessions.reject_test_budget_audit() RETURNS trigger LANGUAGE plpgsql
                AS $$ BEGIN IF NEW.status=429 THEN RAISE EXCEPTION 'synthetic audit failure'; END IF; RETURN NEW; END $$""")
            db.execute('CREATE TRIGGER reject_test_budget_audit BEFORE INSERT ON sessions.audit '
                       'FOR EACH ROW EXECUTE FUNCTION sessions.reject_test_budget_audit()')
            before = db.execute('SELECT count(*) FROM sessions.audit WHERE status=429').fetchone()[0]
            try:
                self.check('failed_denial_audit_returns_unknown_not_durable_429', self.stream(credentials[1])['status'] == 503)
                self.check('failed_denial_has_no_committed_audit_row',
                           db.execute('SELECT count(*) FROM sessions.audit WHERE status=429').fetchone()[0] == before)
            finally:
                db.execute('DROP TRIGGER reject_test_budget_audit ON sessions.audit')
                db.execute('DROP FUNCTION sessions.reject_test_budget_audit()')
        self.check('restored_audit_returns_real_budget_denial', self.stream(credentials[1])['status'] == 429)
        self.release()

        self.check('expiry_positive_stream', self.stream(credentials[2])['status'] == 200)
        connection, response = self.held.pop()
        began = time.monotonic_ns()
        response.read(); connection.close()
        self.report['natural_stream_completion_ms'] = (time.monotonic_ns() - began) / 1e6
        self.release()
        self.check('natural_completion_releases_capacity', self.stream(credentials[2])['status'] == 200)
        self.release()

    def evidence(self):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            status, value = session_lab.request(self.manifest, 'GET', '/health', identity='operator')[:2]
            if status == 200 and value['evidence_pending'] == 0:
                break
            time.sleep(.1)
        else:
            raise runtime.RuntimeFailure('session pressure evidence pending')
        status, bundle = evidence_lab.request(self.manifest, 'GET', '/bundle', identity='operator')
        public = (self.state / 'signing.pub').read_bytes()
        proof = verify(bundle, Ed25519PublicKey.from_public_bytes(public), bundle['checkpoint'])
        self.check('actual_signed_control_evidence_verified', status == 200 and proof['integrity'] == 'VERIFIED')
        events = {entry['value']['correlation_id']: entry['value'] for entry in bundle['entries']}
        denials = [row for row in self.report['stream_attempts'] if row['status'] == 429]
        self.check('all_budget_denials_have_signed_native_principal_and_status', all(
            row['correlation'] in events and events[row['correlation']]['status'] == 429
            and events[row['correlation']]['subject'] in ('user-a', 'service-a') for row in denials))
        logs = []
        for name in ('sessions', 'evidence'):
            cid = session_lab.compose(self.manifest, 'ps', '-q', name)
            runtime.ensure_owned(self.manifest, cid)
            logs.append(runtime.run('docker', 'logs', cid, include_stderr=True))
        surface = canonical(bundle) + '\n'.join(logs).encode()
        secrets = self.secrets + [p.read_text().strip() for p in self.state.glob('*.password')]
        self.check('known_credentials_absent_from_actual_evidence_and_logs', all(
            form not in surface for value in secrets for form in
            (value.encode(), base64.b64encode(value.encode()), value.encode().hex().encode())))
        backup_store.write(self.state / 'session-pressure-bundle.json', bundle)
        self.report['evidence'] = {'signed_records': proof['records'], 'public_key': public.hex(),
            'checkpoint': bundle['checkpoint'], 'bundle_sha256': hashlib.sha256(canonical(bundle)).hexdigest()}

    def run(self):
        try:
            self.manifest = session_lab.bootstrap(self.project, free_port(), free_port())
            self.state = Path(self.manifest['state_dir'])
            self.bootstrap = json.loads((self.state / 'bootstrap-credentials.json').read_text())
            self.secrets.extend(self.bootstrap.values())
            session_lab.start(self.manifest)
            self.exercise()
            self.evidence()
            self.check('source_inputs_unchanged', inputs() == self.report['source_inputs'])
            self.report['component_result'] = 'PASS'
        except Exception as error:
            self.report['error_type'] = type(error).__name__
            if self.state:
                backup_store.write(self.state / 'session-pressure-error.txt', traceback.format_exc().encode())
        finally:
            for connection, response in self.held:
                response.close(); connection.close()
            if self.manifest:
                try:
                    session_lab.stop(self.manifest)
                    remaining = runtime.run('docker', 'ps', '-aq', '--filter',
                                            'label=io.chakravyuh.instance=' + self.manifest['instance']).split()
                    self.report['cleanup_remaining'] = remaining
                    if remaining:
                        self.report['component_result'] = 'FAIL'
                except runtime.RuntimeFailure:
                    self.report['component_result'], self.report['cleanup'] = 'FAIL', 'UNKNOWN'
        return self.report


if __name__ == '__main__':
    result = Probe().run()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['component_result'] == 'PASS' else 1)
