"""Actual encrypted repository and three isolated native recovery trials."""

import base64
import hashlib
import json
import secrets
import shutil
import ssl
import threading
import time
import traceback
import uuid
from pathlib import Path

import psycopg

from chakravyuh import backup_lab as lab, backup_store as store, backup_vault, business_lab, evidence_lab
from chakravyuh import resource_lab, runtime, session_lab, vault_lab
from chakravyuh.authorization import PATHS
from chakravyuh.business import SCOPES
from chakravyuh.evidence import canonical, verify
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from chakravyuh.resource_probe import inputs
from chakravyuh.resource_access import ResourceAccess
from chakravyuh.vault import Client, KEYS


class Probe:
    def __init__(self):
        self.project = 'chakravyuh-backup-' + uuid.uuid4().hex[:8]
        self.manifest = None
        self.projects = [self.project]
        self.private_values = []
        self.report = {'component': 'encrypted-backup-recovery', 'component_result': 'FAIL',
            'product_acceptance': 'NOT TESTED', 'full_G11': 'NOT TESTED', 'independent_storage': 'NOT TESTED',
            'native_linux': 'NOT TESTED', 'checks': {}, 'observations': [], 'restores': [], 'source_inputs': inputs(),
            'project': self.project, 'phase': 'bootstrap'}
        self.checks = self.report['checks']

    def check(self, name, value):
        self.checks[name] = bool(value)
        if not value:
            raise runtime.RuntimeFailure('backup check failed')

    def credentials(self, manifest):
        bootstrap = json.loads((Path(manifest['state_dir']) / 'bootstrap-credentials.json').read_text())
        self.private_values.extend(bootstrap.values())
        values = {subject: session_lab.registry(manifest).login(token) for subject, token in bootstrap.items()}
        self.private_values.extend(v[key] for v in values.values() for key in ('token', 'csrf'))
        return values

    def call(self, manifest, subject, target, credentials, method='GET', body=None):
        started = time.monotonic_ns()
        status, value, _ = business_lab.call(manifest, method,
            next(path for path, resource in PATHS.items() if resource == target),
            identity=subject if subject.startswith('service-') else 'client', token=credentials[subject]['token'],
            headers={'Content-Type': 'application/json'} if body is not None else None,
            body=json.dumps(body) if body is not None else None)
        elapsed = (time.monotonic_ns() - started) / 1e6
        self.report['observations'].append({'instance': manifest['instance'], 'subject': subject,
            'resource': target, 'method': method, 'status': status, 'latency_ms': elapsed,
            'response_sha256': hashlib.sha256(canonical(value)).hexdigest(),
            'correlation_id': value.get('evidence_correlation_id'), 'operation_id': value.get('operation_id')})
        return status, value

    def exact(self, manifest, expected):
        credentials = self.credentials(manifest)
        outcomes = []
        for target in KEYS:
            subject = ('service-a' if target == 'config_a' else 'service-b' if target.startswith(('billing', 'config_b'))
                       else 'user-' + target[-1])
            status, value = self.call(manifest, subject, target, credentials)
            outcomes.append(status == (200 if target in expected else 404)
                            and (value.get('record') == expected[target] if target in expected else 'record' not in value))
        status, value = self.call(manifest, 'user-a', 'customer_b', credentials)
        self.check('restored_cross_scope_denial_' + manifest['instance'], status == 403 and 'record' not in value)
        return all(outcomes)

    def deny_boundaries(self):
        m = self.manifest
        state = Path(m['state_dir'])
        repo, custody = store.roots(m['project'])
        inspection = {}
        for name in ('business-a', 'business-b'):
            cid = business_lab.compose(m, 'ps', '-q', name)
            info = runtime.ensure_owned(m, cid)
            sources = [entry['Source'] for entry in info['Mounts']]
            self.check(name + '_no_backup_or_custody_mount',
                all(not str(repo).startswith(v.rstrip('/') + '/') and not str(custody).startswith(v.rstrip('/') + '/')
                    and v not in (str(repo), str(custody)) for v in sources))
            # These are real attempts from the actual app process namespace.
            script = '''import json, pathlib, sys
out=[]
for value in sys.argv[1:]:
 p=pathlib.Path(value)
 for action in ('read','delete'):
  try:
   p.read_bytes() if action=='read' else p.unlink()
   out.append({'action':action,'denied':False})
  except (OSError,PermissionError): out.append({'action':action,'denied':True})
print(json.dumps(out))'''
            results = json.loads(runtime.run('docker', 'exec', cid, 'python', '-c', script,
                str(repo / 'config'), str(custody / 'repository.password'), str(custody / 'unseal-shares.json')))
            inspection[name] = {'mount_destinations': [entry['Destination'] for entry in info['Mounts']], 'attempts': results}
            self.check(name + '_actual_backup_reads_deletes_denied', all(row['denied'] for row in results))
        self.report['application_backup_boundaries'] = inspection
        self.check('backup_repository_positive_control_exists', bool(store.run(m, 'snapshots', '--json')))
        reader_denials = []
        for query in ("UPDATE business.records SET payload='{}'", 'DELETE FROM business.records',
                      'SELECT * FROM business.capabilities', 'SELECT * FROM business.receipts', 'SET ROLE app_a'):
            try:
                with psycopg.connect(**lab.reader_config(m)) as db: db.execute(query)
                reader_denials.append(False)
            except psycopg.errors.InsufficientPrivilege: reader_denials.append(True)
        self.check('backup_db_identity_only_reads_ciphertext', all(reader_denials))
        app_role_denials = []
        for role in ('app_a', 'app_b'):
            try:
                with psycopg.connect(**business_lab.db_config(m, role=role)) as db:
                    db.execute('SET ROLE backup_reader')
                app_role_denials.append(False)
            except psycopg.errors.InsufficientPrivilege: app_role_denials.append(True)
        self.check('compromised_app_cannot_assume_backup_database_identity', all(app_role_denials))
        with psycopg.connect(**lab.reader_config(m)) as db:
            ciphertext = dict(db.execute('SELECT resource,payload FROM business.records').fetchall())
        self.check('backup_reader_positive_control_ciphertext', set(ciphertext) == set(KEYS)
                   and all(set(row) == {'ciphertext'} for row in ciphertext.values()))
        backup = Client(m, 'vault-backup'); auth = backup.login('vault-backup')
        self.private_values.append(auth['client_token'])
        attempts = []
        for method, path, body in (
            ('POST', 'transit/decrypt/customer_a', ciphertext['customer_a']),
            ('POST', 'transit/decrypt/config_b', ciphertext['config_b']),
            ('GET', 'transit/export/encryption-key/customer_a', None),
            ('PUT', 'sys/policies/acl/backup-escalation', {'policy': 'path "*" { capabilities = ["sudo"] }'}),
            ('POST', 'sys/storage/raft/snapshot-force', {}),
            ('POST', 'auth/token/create', {'policies': ['root']})):
            status, value, _ = backup.call(method, path, body)
            attempts.append({'path': path, 'status': status, 'plaintext_present': 'plaintext' in (value.get('data') or {})})
        self.report['backup_vault_credential_denials'] = attempts
        self.check('backup_vault_identity_cannot_decrypt_export_restore_or_escalate',
                   all(row['status'] == 403 and not row['plaintext_present'] for row in attempts))
        backup.require('POST', 'auth/token/revoke-self')
        actor_results = []
        for actor in ('service-a', 'service-b', 'synthetic-admin', 'decoy', 'drona'):
            client = Client(m, actor)
            status = client.call('POST', 'auth/cert/login', {'name': 'vault-backup'})[0]
            actor_results.append({'actor': actor, 'backup_login_status': status,
                                  'snapshot_status': client.call('GET', 'sys/storage/raft/snapshot')[0]})
        self.report['unauthorized_backup_paths'] = actor_results
        self.check('app_admin_decoy_drona_cannot_assume_backup_identity',
                   all(row['backup_login_status'] >= 400 and row['snapshot_status'] == 403 for row in actor_results))

    def recovery_trial(self, number, expected, captured, *, destructive=False):
        source = self.manifest
        state = Path(source['state_dir'])
        self.report['phase'] = 'capture-' + str(number)
        issuer = Client(source, 'crypto-issuer-a'); issued = issuer.login('crypto-issuer-a')
        self.private_values.append(issued['client_token'])
        self.check('captured_issuer_is_live_before_backup_' + str(number),
            issuer.call('POST', 'auth/token/lookup-accessor', {'accessor': issued['accessor']})[0] == 200)
        before = time.monotonic()
        receipt = lab.capture(source)
        self.check('capture_requires_explicit_resume_' + str(number), (state / 'backup-maintenance.json').exists())
        try:
            lab.start(source)
            refused = False
        except runtime.RuntimeFailure: refused = True
        self.check('ordinary_start_cannot_clear_maintenance_' + str(number), refused)
        if destructive:
            with psycopg.connect(**business_lab.db_config(source)) as db:
                db.execute('DELETE FROM business.records')
                self.check('source_rows_actually_destroyed', db.execute('SELECT count(*) FROM business.records').fetchone()[0] == 0)
            operator = Client(source); operator.login('vault-operator'); operator.require('POST', 'sys/seal')
            self.check('source_vault_actually_sealed', Client(source).call('GET', 'sys/health')[1]['sealed'])
        project = self.project + '-r' + str(number)
        self.projects.append(project)
        self.report['phase'] = 'restore-' + str(number)
        if destructive:
            business_lab.stop(source)
            unavailable = state.with_name(state.name + '-offline')
            state.rename(unavailable)
            try:
                self.check('entire_source_directory_and_runtime_unavailable', not state.exists()
                    and not runtime.run('docker', 'ps', '-aq', '--filter', 'label=com.docker.compose.project=' + source['project']))
                restored = lab.recover(lab.recovery_context(source['project']), receipt['snapshot'], project)
            finally:
                unavailable.rename(state)
        else:
            restored = lab.recover(source, receipt['snapshot'], project)
        restored_state = Path(restored['state_dir'])
        # The recovery function has started only Vault. No public application
        # listener is exposed before the native authentication reset.
        ids = business_lab.compose(restored, 'ps', '--services').split()
        self.check('recovery_only_vault_before_explicit_start_' + str(number), ids == ['vault'])
        lab.start(restored)
        self.check('exact_restore_' + str(number), self.exact(restored, expected))
        with psycopg.connect(**lab.reader_config(restored)) as db:
            restored_rows = dict(db.execute('SELECT resource,payload FROM business.records ORDER BY resource').fetchall())
        snapshot_rows = json.loads((state / ('backup-payload-' + receipt['backup_id']) / 'records.json').read_text())
        self.check('exact_native_ciphertext_restore_' + str(number), restored_rows == snapshot_rows)
        rejected = []
        for token in captured:
            status = business_lab.call(restored, 'GET', '/customers/a', token=token)[0]
            cookie_status = session_lab.request(restored, 'GET', '/whoami', headers={'Cookie': '__Host-chakra=' + token})[0]
            rejected.append({'bearer_status': status, 'cookie_status': cookie_status})
        old_bootstrap = json.loads((state / 'bootstrap-credentials.json').read_text())
        bootstrap_status = session_lab.request(restored, 'POST', '/login', {'bootstrap_token': old_bootstrap['user-a']})[0]
        native = Client(restored, 'crypto-issuer-a', token=issued['client_token'])
        token_status = native.call('POST', 'auth/token/create/one-decrypt-customer_a', {'policies': ['one-decrypt-customer_a']})[0]
        elapsed = time.monotonic() - before
        self.check('old_vault_token_denied_before_its_original_expiry_' + str(number),
                   token_status == 403 and elapsed < issued['lease_duration'])
        old_db_password = (state / 'protected-a.password').read_text()
        fresh_database = business_lab.db_config(restored, role='app_a')
        with psycopg.connect(**fresh_database) as db:
            db_before = db.execute('SELECT current_user').fetchone()[0] == 'app_a'
        try:
            with psycopg.connect(**dict(fresh_database, password=old_db_password)):
                pass
            old_db_denied = False
        except psycopg.OperationalError as exc:
            old_db_denied = 'password authentication failed for user "app_a"' in str(exc)
        with psycopg.connect(**fresh_database) as db:
            db_after = db.execute('SELECT current_user').fetchone()[0] == 'app_a'
        old_db_denied = old_db_denied and db_before and db_after
        # Old cert validates the new server CA but presents its old client leaf:
        # rejection is authentication, not an untrusted-server false positive.
        old_client = Client(source, 'crypto-issuer-a')
        old_client.context.load_verify_locations(cafile=str(restored_state / 'pki/ca.crt'))
        old_client.port = restored['vault_port']
        tls_reason = None
        try:
            old_client.call('POST', 'auth/cert/login', {'name': 'crypto-issuer-a'})
            old_certificate_denied = False
        except ssl.SSLError as exc:
            tls_reason = exc.reason
            old_certificate_denied = tls_reason == 'TLSV1_ALERT_UNKNOWN_CA'
        fresh_client = Client(restored, 'crypto-issuer-a')
        fresh_auth = fresh_client.login('crypto-issuer-a')
        self.private_values.append(fresh_auth['client_token'])
        resource_lab.issuer(restored).revoke(fresh_auth['accessor'])
        recovery = json.loads((restored_state / 'recovery-receipt.json').read_text())
        self.report['restores'].append({'trial': number, 'snapshot': receipt['snapshot'],
            'backup_id': receipt['backup_id'], 'source_instance': source['instance'], 'new_instance': restored['instance'],
            'exact_records': len(expected), 'capture_ms': receipt['elapsed_ms'], 'recover_ms': recovery['elapsed_ms'],
            'total_until_access_checks_ms': elapsed * 1000, 'old_credentials': rejected,
            'old_bootstrap_status': bootstrap_status, 'old_vault_token_status': token_status,
            'old_database_password_denied': old_db_denied, 'old_client_certificate_denied': old_certificate_denied,
            'database_positive_controls': [db_before, db_after], 'old_client_tls_reason': tls_reason,
            'native_auth_reset': recovery, 'manifest_sha256': receipt['manifest_sha256']})
        self.check('old_cookie_bootstrap_database_and_service_auth_dead_' + str(number),
            all(row == {'bearer_status': 403, 'cookie_status': 401} for row in rejected)
            and bootstrap_status == 401 and old_db_denied and old_certificate_denied)
        business_lab.stop(restored)
        if destructive:
            vault_lab.start(source, vault_only=True)
            vault_lab.unseal(source)
        lab.resume(source)
        return receipt

    def integrity_failures(self, receipt):
        m = self.manifest
        state = Path(m['state_dir']); repo, custody = store.roots(m['project'])
        wrong = state / 'wrong-backup.password'; store.write(wrong, uuid.uuid4().hex.encode())
        try:
            store.run(m, 'snapshots', password=wrong); denied = False
        except runtime.RuntimeFailure: denied = True
        self.check('wrong_repository_key_fails_explicitly', denied)
        destination = state / 'integrity-restore'; destination.mkdir(mode=0o700)
        payload = store.restore(m, receipt['snapshot'], destination)
        public = (custody / 'signing.pub').read_bytes()
        self.check('authorized_restore_has_exact_allowlisted_files',
            {p.name for p in payload.iterdir()} == store.FILES | {'manifest.json'})
        store.verify_payload(payload, public)
        marker = b'encrypted-company-v1'
        self.check('repository_encryption_hides_positive_configuration_marker',
            marker in (payload / 'configuration.json').read_bytes()
            and all(marker not in p.read_bytes() for p in repo.rglob('*') if p.is_file()))
        target = payload / 'records.json'; original = target.read_bytes(); target.write_bytes(original + b' ')
        try: store.verify_payload(payload, public); denied = False
        except runtime.RuntimeFailure: denied = True
        self.check('payload_tamper_detected_before_native_restore', denied)
        target.write_bytes(original)
        corrupt = state / 'corrupt-repository'; shutil.copytree(repo, corrupt); corrupt.chmod(0o700)
        pack = next(path for path in (corrupt / 'data').rglob('*') if path.is_file())
        pack.chmod(0o600)  # Owner fault injection touches only the disposable copy.
        content = bytearray(pack.read_bytes()); content[len(content)//2] ^= 1; pack.write_bytes(content)
        try: store.run(m, 'check', '--read-data', repo=corrupt); denied = False
        except runtime.RuntimeFailure: denied = True
        self.check('actual_encrypted_pack_corruption_detected', denied)
        shares_path = custody / 'unseal-shares.json'; saved = shares_path.read_bytes(); shares_path.unlink()
        missing_project = self.project + '-missing'
        try:
            lab.recover(m, receipt['snapshot'], missing_project); denied = False
        except (FileNotFoundError, runtime.RuntimeFailure): denied = True
        finally: store.write(shares_path, saved)
        self.check('missing_unseal_material_cannot_restore_or_start_instance',
                   denied and not (runtime.ROOT / '.local' / missing_project).exists())
        wrong_project = self.project + '-wrong'
        self.projects.append(wrong_project)
        wrong_shares = [base64.b64encode(secrets.token_bytes(33)).decode() for _ in range(3)]
        self.private_values.extend(wrong_shares)
        shares_path.write_bytes(canonical({'keys_base64': wrong_shares}))
        try:
            lab.recover(m, receipt['snapshot'], wrong_project); denied = False
        except runtime.RuntimeFailure as exc:
            denied = True
            self.report['wrong_unseal_recovery_failure'] = {'type': type(exc).__name__,
                'frames': [{'file': Path(f.filename).name, 'line': f.lineno, 'function': f.name}
                           for f in traceback.extract_tb(exc.__traceback__)]}
        finally: shares_path.write_bytes(saved)
        wrong_state = runtime.ROOT / '.local' / wrong_project
        self.check('wrong_unseal_material_stops_native_recovery_before_app_start',
            denied and (wrong_state / 'operator-custody.json').exists()
            and not (wrong_state / 'vault-provisioned.json').exists()
            and not (wrong_state / 'resource-prepared.json').exists()
            and not runtime.run('docker', 'ps', '-aq', '--filter', 'label=com.docker.compose.project=' + wrong_project))
        wrong_manifest = runtime.load_manifest(wrong_project)
        vault_lab.start(wrong_manifest, vault_only=True)
        client = Client(wrong_manifest)
        statuses = [client.call('POST', 'sys/unseal', {'key': key})[0] for key in wrong_shares[:2]]
        health_status, health, _ = client.call('GET', 'sys/health')
        self.report['wrong_unseal_native_observation'] = {'share_statuses': statuses, 'health_status': health_status,
            'sealed': health.get('sealed'), 'application_prepared': False}
        self.check('actual_wrong_shamir_threshold_cannot_unseal',
                   statuses[-1] >= 400 and health_status == 503 and health.get('sealed') is True)
        business_lab.stop(wrong_manifest)
        audit_path = custody / 'audit.jsonl'
        saved_audit = custody / 'audit-before-fault.jsonl'
        audit_path.rename(saved_audit)
        audit_path.mkdir(mode=0o700)
        audit_project = self.project + '-audit'
        self.projects.append(audit_project)
        try:
            lab.recover(m, receipt['snapshot'], audit_project); denied = False
        except runtime.RuntimeFailure: denied = True
        finally:
            audit_path.rmdir(); saved_audit.rename(audit_path)
        audit_state = runtime.ROOT / '.local' / audit_project
        self.check('actual_audit_storage_failure_cannot_publish_recovered_app',
            denied and (audit_state / 'vault-provisioned.json').exists()
            and not (audit_state / 'recovery-receipt.json').exists()
            and not (audit_state / 'resource-prepared.json').exists()
            and not runtime.run('docker', 'ps', '-aq', '--filter', 'label=com.docker.compose.project=' + audit_project))
        try: lab.start(runtime.load_manifest(audit_project)); denied = False
        except runtime.RuntimeFailure: denied = True
        self.check('failed_recovery_refuses_later_application_start', denied)

    def resume_audit_failures(self):
        m = self.manifest; state = Path(m['state_dir'])
        _, custody = store.roots(m['project'])
        audit = custody / 'audit.jsonl'
        saved = custody / 'audit-before-resume-fault.jsonl'
        for stage in ('before_start', 'after_authorization'):
            with lab.owner_lock(m):
                lab.freeze(m)
            before = len(store.verify_audit(audit, (custody / 'signing.pub').read_bytes()))
            injected = threading.Event()
            errors = []

            def inject():
                try:
                    if stage == 'after_authorization':
                        deadline = time.monotonic() + 30
                        while True:
                            try:
                                rows = [json.loads(line) for line in audit.read_bytes().splitlines()]
                            except json.JSONDecodeError:
                                rows = []  # A concurrent append is not a completed authorization yet.
                            if len(rows) > before and rows[-1]['value']['action'] == 'source_resume_authorized':
                                break
                            if time.monotonic() >= deadline:
                                raise runtime.RuntimeFailure('resume authorization observation timed out')
                            time.sleep(.005)
                    audit.rename(saved)
                    audit.mkdir(mode=0o700)
                    injected.set()
                except Exception as exc:
                    errors.append(type(exc).__name__)

            worker = None
            if stage == 'before_start':
                inject()
            else:
                worker = threading.Thread(target=inject)
                worker.start()
            denied = False
            failed_action = None
            try:
                lab.resume(m)
            except runtime.RuntimeFailure as exc:
                denied = True
                frame = exc.__traceback__
                while frame is not None:
                    if (Path(frame.tb_frame.f_code.co_filename).name == 'backup_store.py'
                            and frame.tb_frame.f_code.co_name == 'audit'):
                        action = frame.tb_frame.f_locals.get('action')
                        if action in ('source_resume_authorized', 'source_resumed'):
                            failed_action = action
                    frame = frame.tb_next
            finally:
                if worker is not None:
                    worker.join(35)
                if injected.is_set():
                    audit.rmdir(); saved.rename(audit)
            remaining = runtime.run('docker', 'ps', '-aq', '--filter',
                'label=com.docker.compose.project=' + m['project']).split()
            self.report.setdefault('resume_audit_faults', []).append({'stage': stage,
                'fault_injected': injected.is_set(), 'injector_errors': errors,
                'resume_failed': denied, 'remaining_container_count': len(remaining),
                'failed_audit_action': failed_action,
                'maintenance_marker_present': (state / 'backup-maintenance.json').exists()})
            self.check('resume_audit_failure_stops_owned_deployment_' + stage,
                denied and injected.is_set() and not errors and not remaining
                and failed_action == ('source_resume_authorized' if stage == 'before_start' else 'source_resumed')
                and (state / 'backup-maintenance.json').exists())
            chain = store.verify_audit(audit, (custody / 'signing.pub').read_bytes())
            new_actions = [row['value']['action'] for row in chain[before:]]
            self.check('failed_resume_has_no_completed_audit_' + stage,
                new_actions == ([] if stage == 'before_start' else ['source_resume_authorized']))
            vault_lab.start(m, vault_only=True); vault_lab.unseal(m)
            lab.resume(m)
            chain = store.verify_audit(audit, (custody / 'signing.pub').read_bytes())
            tail = [row['value'] for row in chain[-2:]]
            self.check('repaired_resume_has_linked_authorization_and_completion_' + stage,
                [row['action'] for row in tail] == ['source_resume_authorized', 'source_resumed']
                and tail[0]['correlation'] == tail[1]['correlation']
                and not (state / 'backup-maintenance.json').exists())

    def fault_lifecycle(self):
        m = self.manifest; state = Path(m['state_dir'])
        registry = session_lab.registry(m)
        credential = self.credentials(m)['user-a']
        access = ResourceAccess(registry, dict(business_lab.db_config(m), user='resource_controller',
            password=(state / 'resource-controller.password').read_text()), resource_lab.issuer(m))
        operation = registry.begin_operation(credential['token'])
        try:
            with registry.guard(credential['token']) as identity:
                headers, _, token = access.prepare(identity, operation, 'customer_a', 'read', None)
                self.private_values.extend([headers['X-Chakra-Data-Capability'], token])
            try: lab.capture(m); denied = False
            except runtime.RuntimeFailure: denied = True
            self.check('unresolved_native_operation_prevents_backup_success',
                       denied and (state / 'backup-maintenance.json').exists())
            result = resource_lab.reconcile(m, operation)
            self.check('resume_follows_actual_pending_handle_reconciliation', result['resource_authority'] == 'fenced')
        finally: access.pool.close()
        business_lab.stop(m)
        vault_lab.start(m, vault_only=True); vault_lab.unseal(m)
        lab.resume(m)
        with psycopg.connect(**lab.reader_config(m)) as db:
            count = db.execute('SELECT count(*) FROM business.records').fetchone()[0]
        self.check('maintenance_resume_after_down_preserves_zero_rows_without_reseed',
                   count == 0 and not (state / 'backup-maintenance.json').exists())
        cid = business_lab.compose(m, 'ps', '-q', 'vault'); runtime.ensure_owned(m, cid)
        runtime.run('docker', 'stop', '--time', '3', cid)
        before = len(list(state.glob('backup-receipt-*.json')))
        try: lab.capture(m); denied = False
        except (runtime.RuntimeFailure, OSError): denied = True
        self.check('vault_outage_cannot_issue_successful_backup_receipt', denied
            and len(list(state.glob('backup-receipt-*.json'))) == before
            and (state / 'backup-maintenance.json').exists())
        vault_lab.start(m, vault_only=True); vault_lab.unseal(m); lab.resume(m)

    def evidence(self):
        state = Path(self.manifest['state_dir']); _, custody = store.roots(self.project)
        public = (custody / 'signing.pub').read_bytes()
        chain = store.verify_audit(custody / 'audit.jsonl', public)
        self.report['backup_audit'] = {'entries': chain, 'public_key_hex': public.hex(),
            'sha256': hashlib.sha256((custody / 'audit.jsonl').read_bytes()).hexdigest(),
            'off_system_anchor': 'NOT TESTED'}
        self.check('three_restores_have_signed_custodian_audit',
                   sum(row['value']['action'] == 'restore_auth_fenced' for row in chain) == 3)
        deadline = time.monotonic() + 15
        while True:
            with session_lab.registry(self.manifest).connect() as db:
                pending = db.execute('SELECT count(*) AS n FROM sessions.audit WHERE receipt IS NULL').fetchone()['n']
            if not pending: break
            if time.monotonic() > deadline: raise runtime.RuntimeFailure('evidence delivery incomplete')
            time.sleep(.1)
        status, bundle = evidence_lab.request(self.manifest, 'GET', '/bundle', identity='operator')
        result = verify(bundle, Ed25519PublicKey.from_public_bytes((state / 'signing.pub').read_bytes()), bundle['checkpoint'])
        self.check('actual_control_evidence_signatures_verify', status == 200 and result['integrity'] == 'VERIFIED')
        self.report['control_evidence'] = {'records': result['records'], 'checkpoint': bundle['checkpoint'],
            'public_key_hex': (state / 'signing.pub').read_bytes().hex()}
        surfaces = [canonical(self.report), canonical(bundle)]
        for project in self.projects:
            path = runtime.ROOT / '.local' / project
            if not path.exists(): continue
            surfaces.extend(p.read_bytes() for p in (path / 'vault-audit').glob('*.jsonl'))
            self.private_values.extend(p.read_text().strip() for p in path.glob('*.password'))
            self.private_values.extend(v['private_note'] for v in json.loads((path / 'baseline-records.json').read_text()).values())
            if (path / 'operator-custody.json').exists():
                self.private_values.extend(json.loads((path / 'operator-custody.json').read_text())['keys_base64'])
            for cid in business_lab.compose(runtime.load_manifest(project), 'ps', '-aq').split():
                runtime.ensure_owned(runtime.load_manifest(project), cid)
                surfaces.append(runtime.run('docker', 'logs', cid, include_stderr=True).encode())
        self.private_values += [v['private_note'] for v in self.original.values()]
        forms = {encoded for value in self.private_values for encoded in
                 (value.encode(), base64.b64encode(value.encode()), value.encode().hex().encode()) if len(encoded) >= 16}
        self.check('known_private_values_absent_from_actual_logs_audits_reports',
                   not any(value in surface for value in forms for surface in surfaces))
        store.run(self.manifest, 'check', '--read-data')
        self.check('original_repository_still_integrity_valid_after_attacks', True)

    def run(self):
        try:
            self.manifest = lab.bootstrap(self.project)
            state = Path(self.manifest['state_dir'])
            self.original = json.loads((state / 'plaintext-oracle.json').read_text())
            expected = json.loads(json.dumps(self.original))
            self.report['phase'] = 'prepare'; lab.prepare(self.manifest); lab.start(self.manifest)
            credentials = self.credentials(self.manifest)
            self.check('source_exact_read_positive_control', self.exact(self.manifest, expected))
            self.deny_boundaries()
            old = credentials['user-a']
            session_lab.registry(self.manifest).revoke(family=old['family'])
            self.recovery_trial(1, expected, [old['token']])
            self.report['phase'] = 'rotate'
            credentials = self.credentials(self.manifest)
            prior = credentials['user-a']; renewed = session_lab.registry(self.manifest).renew(prior['token'])
            self.private_values.extend([renewed['token'], renewed['csrf']]); credentials['user-a'] = renewed
            operator = Client(self.manifest); operator.login('vault-operator')
            for resource in KEYS: operator.require('POST', 'transit/keys/' + resource + '/rotate')
            expected['customer_a']['name'] = 'Synthetic Recovery'
            self.check('rotated_key_write_succeeds', self.call(self.manifest, 'user-a', 'customer_a', credentials,
                method='PUT', body=expected['customer_a'])[0] == 200)
            second = self.recovery_trial(2, expected, [prior['token'], renewed['token']])
            credentials = self.credentials(self.manifest)
            self.check('authorized_deletion_before_snapshot', self.call(self.manifest, 'synthetic-admin',
                'customer_b', credentials, method='DELETE')[0] == 200)
            del expected['customer_b']
            third = self.recovery_trial(3, expected, [credentials['user-a']['token']], destructive=True)
            self.integrity_failures(third)
            self.resume_audit_failures()
            self.fault_lifecycle()
            self.evidence()
            self.check('source_inputs_unchanged_during_full_probe', self.report['source_inputs'] == inputs())
            self.report['component_result'] = 'PASS'; self.report['phase'] = 'complete'
        except Exception as exc:
            self.report['error_type'] = type(exc).__name__
            self.report['error_frames'] = [{'file': Path(f.filename).name, 'line': f.lineno, 'function': f.name}
                for f in traceback.extract_tb(exc.__traceback__)]
        finally:
            cleanup = []
            for project in reversed(self.projects):
                if not (runtime.ROOT / '.local' / project / 'manifest.json').exists(): continue
                try:
                    business_lab.stop(runtime.load_manifest(project)); cleanup.append({'project': project, 'removed': True})
                except Exception as exc:
                    cleanup.append({'project': project, 'removed': False, 'error_type': type(exc).__name__})
                    self.report['component_result'] = 'FAIL'
            self.report['cleanup'] = cleanup
        return self.report


if __name__ == '__main__':
    result = Probe().run()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['component_result'] == 'PASS' else 1)
