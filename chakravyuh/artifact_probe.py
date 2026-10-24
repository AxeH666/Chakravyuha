"""Native artifact ACL, verified execution, at-rest and isolated recovery evidence."""

import base64
import copy
import gzip
import hashlib
import io
import json
import os
import re
import sys
import secrets
import ssl
import subprocess
import tarfile
import time
import traceback
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import artifact_lab as lab, artifact_store as artifacts, artifact_vault
from chakravyuh import backup_lab, backup_store as store, business_lab, runtime
from chakravyuh.evidence import canonical
from chakravyuh.resource_probe import inputs
from chakravyuh.vault import Client


def scan_stream(stream, patterns, *, chunk_size=1024*1024):
    """Observe bytes across arbitrary read boundaries, including long patterns."""
    if chunk_size < 1 or any(not isinstance(value, bytes) or not value for value in patterns):
        raise ValueError('nonempty byte patterns and positive read size required')
    overlap = max((len(value) for value in patterns), default=1) - 1
    tail, total, found = b'', 0, False
    while chunk := stream.read(chunk_size):
        total += len(chunk)
        window = tail + chunk
        found |= any(value in window for value in patterns)
        tail = window[-overlap:] if overlap else b''
    return total, found


class BuildObserver:
    """Probe-only CPython observation, never a sandbox or enforcement control."""
    def __init__(self, manifest):
        self.manifest = manifest
        self.active = False
        self.events = []
        sys.addaudithook(self.observe)

    def observe(self, event, args):
        if not self.active:
            return
        if event == 'subprocess.Popen':
            self.events.append({'event': event})
        elif event == 'socket.connect':
            address = args[1]
            expected = (isinstance(address, tuple) and len(address) >= 2
                and address[0] in ('localhost', '127.0.0.1', '::1')
                and address[1] == self.manifest['vault_port'])
            self.events.append({'event': event, 'category': 'vault_endpoint' if expected else 'unexpected'})
        elif event == 'open' and type(args[2]) is int and args[2] & (
                os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC):
            category = 'unexpected'
            if isinstance(args[0], str):
                path = Path(args[0])
                state = Path(self.manifest['state_dir'])
                custody = artifacts.custody(self.manifest)
                for parent, name, label in ((state, 'artifacts.json', 'encrypted_catalog'),
                    (custody, 'allowed.json', 'external_authorization')):
                    if path.parent == parent and (path.name == name or re.fullmatch(
                            re.escape(name) + r'\.next-[a-f0-9]{32}', path.name)):
                        category = label
                if path == store.roots(self.manifest['project'])[1] / 'owner.lock':
                    category = 'owner_lock'
            self.events.append({'event': 'open_for_write', 'category': category})

    def call(self, operation):
        self.events = []
        self.active = True
        try:
            result = operation()
        finally:
            self.active = False
        return result, {'subprocess_events': [v for v in self.events if v['event'] == 'subprocess.Popen'],
            'connection_events': [v for v in self.events if v['event'] == 'socket.connect'],
            'write_open_events': [v for v in self.events if v['event'] == 'open_for_write'],
            'scope': 'observed trusted Python build; not host-wide monitoring or sandbox enforcement'}

    def positive_control(self):
        path = Path(self.manifest['state_dir']) / ('observer-positive-' + uuid.uuid4().hex)
        def operation():
            store.write(path, b'non-secret observer positive control')
            runtime.run('/bin/true')
        try:
            _, observed = self.call(operation)
            return observed
        finally:
            if path.exists():
                path.unlink()


class Probe:
    def __init__(self):
        self.project = 'chakravyuh-artifact-' + uuid.uuid4().hex[:8]
        self.manifest = None
        self.projects = []
        self.markers = []
        self.expected = {}
        self.report = {'component': 'protected-artifact-lifecycle', 'component_result': 'FAIL',
            'product_acceptance': 'NOT TESTED', 'native_linux': 'NOT TESTED',
            'independent_storage': 'NOT TESTED', 'project': self.project,
            'checks': {}, 'phase': 'bootstrap', 'source_inputs': inputs(), 'launches': [], 'denials': []}

    def check(self, name, result):
        self.report['checks'][name] = bool(result)
        if not result:
            raise runtime.RuntimeFailure('artifact probe check failed')

    def build(self, scope, version):
        marker, tag = secrets.token_hex(32), secrets.token_hex(32)
        self.markers.extend([marker.encode(), tag.encode()])
        source = ('import hashlib\n# private synthetic artifact ' + marker + '\nREAD_OWN_CODE=SOURCE_BYTES\n'
            'def main():\n return {"total":sum(CONFIGURATION["values"]),'
            '"tag_sha256":hashlib.sha256(CONFIGURATION["tag"].encode()).hexdigest()}\n').encode()
        config = {'values': [version, 2, 3], 'tag': tag}
        self.markers.extend([source, canonical(config), base64.b64encode(source),
            base64.b64encode(canonical(config)), base64.b64encode(artifacts.bundle(source, config))])
        self.expected[scope] = {'total': version + 5, 'tag_sha256': artifacts.digest(tag.encode())}
        result, trace = self.build_observer.call(lambda: lab.build(self.manifest, scope, version, source, config))
        categories = {row['category'] for row in trace['write_open_events']}
        self.check('observed_private_build_path_' + scope + str(version), not trace['subprocess_events']
            and categories == {'owner_lock', 'encrypted_catalog', 'external_authorization'}
            and trace['connection_events'] and all(v['category'] == 'vault_endpoint' for v in trace['connection_events']))
        self.report.setdefault('observed_builds', []).append(dict(trace, scope=scope, version=version))
        return result

    def launch(self, manifest, envelope):
        out = lab.launch(manifest, envelope)
        scope = envelope['value']['scope']
        self.check('exact_runtime_result_' + manifest['instance'] + '_' + scope,
            out['result']['result'] == self.expected[scope])
        self.check('runtime_can_read_own_code_' + manifest['instance'] + '_' + scope,
            out['result']['runtime_can_read_own_code'] is True)
        control = out['runtime']
        self.check('runtime_controls_' + manifest['instance'] + '_' + scope,
            control['network'] == 'none' and control['read_only'] and control['cap_drop'] == ['ALL']
            and control['security_opt'] == ['no-new-privileges:true']
            and control['memory'] == control['memory_swap'] == 64*1024*1024
            and control['pids_limit'] == 16 and control['user'] == f"{manifest['uid']}:{manifest['gid']}"
            and control['log_driver'] == 'none'
            and out['result']['core_dump_limit'] == [0, 0] and out['result']['swap_max'] == '0'
            and len(control['mounts']) == 1 and control['mounts'][0]['Destination'] == '/loader.py'
            and control['mounts'][0]['RW'] is False
            and not any(any(word in v.upper() for word in ('VAULT', 'TOKEN', 'SECRET', 'SIGNING')) for v in control['environment']))
        receipt = out['receipt']
        pin = store.private(store.roots(manifest['project'])[1] / 'signing.pub').read_bytes()
        Ed25519PublicKey.from_public_bytes(pin).verify(bytes.fromhex(receipt['signature']),
            b'CHAKRAVYUH-ARTIFACT-RECEIPT-v1\0' + canonical(receipt['value']))
        self.report['launches'].append(out)
        return out

    def reject(self, name, envelope):
        before = time.time()
        rejected = False
        try:
            lab.launch(self.manifest, envelope)
        except runtime.RuntimeFailure:
            rejected = True
        events = runtime.run('docker', 'events', '--since', str(int(before)), '--until', str(int(time.time())+1),
            '--filter', 'type=container', '--filter', 'event=create',
            '--filter', 'label=io.chakravyuh.instance=' + self.manifest['instance'],
            '--filter', 'label=io.chakravyuh.component=artifact-runtime', '--format', '{{json .}}')
        self.report['denials'].append({'case': name, 'rejected': rejected, 'created_events': len(events.splitlines())})
        self.check(name, rejected and not events)

    def authenticated_corruption(self, envelope):
        path = artifacts.custody(self.manifest) / 'allowed.json'
        original = path.read_bytes()
        objects = copy.deepcopy(envelope['value']['objects'])
        cipher = objects['source']['ciphertext']
        prefix, encoded = cipher.rsplit(':', 1)
        raw = bytearray(base64.b64decode(encoded)); raw[-1] ^= 1
        objects['source']['ciphertext'] = prefix + ':' + base64.b64encode(raw).decode()
        objects['source']['cipher_sha256'] = artifacts.digest(objects['source']['ciphertext'].encode())
        malformed = artifacts.sign(self.manifest, 'a', envelope['value']['version'], objects)
        authorization = json.loads(original)
        authorization['releases']['a']['digest'] = artifacts.digest(canonical(malformed))
        try:
            store.replace_private(path, canonical(authorization))
            artifacts.verify(malformed, (artifacts.custody(self.manifest) / 'signing.pub').read_bytes(), authorization)
            client = Client(self.manifest, 'artifact-deployer-a'); client.login('artifact-deployer-a')
            try:
                status, body, _ = client.call('POST', 'transit/decrypt/artifact-a-source',
                    {'ciphertext': objects['source']['ciphertext']})
                self.check('authenticated_corrupt_release_native_gcm_denial',
                    status == 400 and 'plaintext' not in (body.get('data') or {}))
            finally:
                client.require('POST', 'auth/token/revoke-self')
            self.reject('owner_authorized_corrupt_release_denied_before_create', malformed)
        finally:
            store.replace_private(path, original)

    def audit_failure(self, envelope):
        path = store.roots(self.project)[1] / 'audit.jsonl'
        saved = path.with_name('audit.saved')
        before = artifacts.digest(path.read_bytes())
        path.rename(saved); path.mkdir(mode=0o700)
        try:
            self.reject('audit_storage_failure_denied_before_create', envelope)
        finally:
            path.rmdir(); saved.rename(path)
        self.check('audit_failure_records_no_false_completion', artifacts.digest(path.read_bytes()) == before)

    def legacy_backup_rejection(self, receipt):
        state = Path(self.manifest['state_dir'])
        directory = state / ('legacy-format-probe-' + uuid.uuid4().hex)
        directory.mkdir(mode=0o700)
        original = state / ('backup-payload-' + receipt['backup_id'])
        for name in ('records.json', 'vault.snap'):
            store.write(directory / name, (original / name).read_bytes())
        store.write(directory / 'configuration.json', backup_lab.CONFIGURATION)
        meta = json.loads((original / 'manifest.json').read_text())['value']
        meta = {k: v for k, v in meta.items() if k not in ('schema', 'files')}
        meta['backup_id'] = uuid.uuid4().hex
        custody = store.roots(self.project)[1]
        key = Ed25519PrivateKey.from_private_bytes((custody / 'signing.key').read_bytes())
        store.seal_payload(directory, meta, key)
        snapshot = store.backup(self.manifest, directory)
        project = self.project + '-legacy'
        try:
            backup_lab.recover(backup_lab.recovery_context(self.project), snapshot, project)
            denied = False
        except runtime.RuntimeFailure as exc:
            denied = str(exc) == 'artifact custody requires artifact-aware backup'
        self.check('validly_signed_legacy_backup_rejected_for_artifact_custody',
            denied and not (runtime.ROOT / '.local' / project).exists())
        self.report['legacy_format_fault'] = {'synthetic_owner_signed_v1_snapshot': snapshot,
            'native_repository_used': True, 'artifact_custody_requirement_enforced': denied}

    def application_paths(self):
        m = self.manifest
        state = Path(m['state_dir'])
        paths = [state / 'artifacts.json', artifacts.custody(m) / 'signing.key',
                 artifacts.custody(m) / 'allowed.json', state / 'pki/artifact-deployer-a.key',
                 state / 'pki/artifact-builder-b.key']
        script = '''import json, pathlib, sys
positive=bool(pathlib.Path('/run/keys/business.json').read_bytes())
rows=[]
for name in sys.argv[1:]:
 for action in ('read','delete'):
  try:
   path=pathlib.Path(name)
   path.read_bytes() if action=='read' else path.unlink()
   rows.append({'action':action,'denied':False})
  except OSError: rows.append({'action':action,'denied':True})
print(json.dumps({'positive':positive,'attempts':rows}))'''
        observations = {}
        for name in ('business-a', 'business-b'):
            cid = business_lab.compose(m, 'ps', '-q', name)
            runtime.ensure_owned(m, cid)
            result = json.loads(runtime.run('docker', 'exec', cid, 'python', '-c', script, *map(str, paths)))
            self.check('actual_' + name + '_artifact_paths_denied', result['positive']
                and len(result['attempts']) == 10 and all(r['denied'] for r in result['attempts']))
            observations[name] = result
        self.report['actual_application_path_probes'] = observations

    def access(self, releases):
        m = self.manifest
        observations = []
        authorized_exposure = []
        def denied_call(client, method, path, body=None):
            status, value, _ = client.call(method, path, body)
            encoded = canonical(value)
            return {'path': path, 'status': status, 'response_sha256': artifacts.digest(encoded),
                    'data_present': bool(value.get('data')),
                    'private_pattern_present': any(pattern in encoded for pattern in self.markers)}
        for scope in artifacts.SCOPES:
            other = 'b' if scope == 'a' else 'a'
            for purpose in ('builder', 'deployer'):
                client = Client(m, 'artifact-' + purpose + '-' + scope)
                auth = client.login('artifact-' + purpose + '-' + scope)
                self.check('scoped_login_' + purpose + scope, auth['policies'] == ['artifact-' + purpose + '-' + scope]
                    and 0 < auth['lease_duration'] <= 300)
                for kind in artifacts.KINDS:
                    item = releases[scope]['value']['objects'][kind]
                    if purpose == 'deployer':
                        plain = artifacts.plaintext(client, scope, kind, item)
                        self.check('native_decrypt_positive_' + scope + kind, len(plain) == item['plain_size'])
                        authorized_exposure.append({'scope': scope, 'kind': kind, 'authorized_plaintext_bytes': len(plain),
                            'sha256': artifacts.digest(plain)})
                    else:
                        self.check('native_encrypt_positive_' + scope + kind,
                            client.call('POST', 'transit/encrypt/' + artifact_vault.key_name(scope, kind),
                                {'plaintext': base64.b64encode(b'synthetic-positive-control').decode()})[0] == 200)
                own = releases[scope]['value']['objects']['build']['ciphertext']
                foreign = releases[other]['value']['objects']['build']['ciphertext']
                paths = [('transit/decrypt/' + artifact_vault.key_name(other, 'build'), {'ciphertext': foreign}),
                    ('transit/encrypt/' + artifact_vault.key_name(other, 'build'), {'plaintext': 'dGVzdA=='}),
                    ('transit/' + ('decrypt' if purpose == 'builder' else 'encrypt') + '/' + artifact_vault.key_name(scope, 'build'),
                     {'ciphertext': own} if purpose == 'builder' else {'plaintext': 'dGVzdA=='}),
                    ('transit/decrypt/customer_a', {'ciphertext': own}),
                    ('auth/token/create', {'policies': ['root']}),
                    ('transit/keys/' + artifact_vault.key_name(scope, 'build') + '/rotate', {})]
                rows = [denied_call(client, 'POST', path, body) for path, body in paths]
                rows.append(denied_call(client, 'GET', 'transit/export/encryption-key/' + artifact_vault.key_name(scope, 'build')))
                observations.append({'identity': purpose + '-' + scope, 'attempts': rows})
                self.check('scope_purpose_escalation_denials_' + purpose + scope,
                    all(r['status'] == 403 and not r['data_present'] and not r['private_pattern_present'] for r in rows))
                client.require('POST', 'auth/token/revoke-self')
                self.check('revoked_artifact_token_denied_' + purpose + scope,
                    client.call('GET', 'auth/token/lookup-self')[0] == 403)
        for actor in ('service-a', 'service-b', 'synthetic-admin', 'drona', 'decoy', 'vault-backup', 'crypto-issuer-a'):
            client = Client(m, actor)
            if actor in ('vault-backup', 'crypto-issuer-a'): auth = client.login(actor)
            denied = denied_call(client, 'POST', 'transit/decrypt/artifact-a-build',
                                {'ciphertext': releases['a']['value']['objects']['build']['ciphertext']})
            impersonation = client.call('POST', 'auth/cert/login', {'name': 'artifact-deployer-a'})[0]
            self.check('unapproved_actor_denied_' + actor, denied['status'] == 403 and impersonation >= 400
                and not denied['data_present'] and not denied['private_pattern_present'])
            observations.append({'identity': actor, 'decrypt_denial': denied, 'impersonation_status': impersonation})
            if actor == 'vault-backup': client.require('POST', 'auth/token/revoke-self')
            elif actor == 'crypto-issuer-a':
                operator = Client(m); operator.login('vault-operator')
                operator.require('POST', 'auth/token/revoke-accessor', {'accessor': auth['accessor']})
                self.check('resource_issuer_cleanup_verified', client.call('POST', 'auth/token/lookup-accessor',
                    {'accessor': auth['accessor']})[0] == 403)
        self.report['native_acl_observations'] = observations
        self.report['authorized_scope_exposure'] = authorized_exposure

    def image_scan(self):
        # Only the exact pinned runtime image is exported. No protected build is
        # submitted to Docker; inspect actual layer bytes, including gzip blobs.
        process = subprocess.Popen(['docker', 'image', 'save', artifacts.IMAGE], stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL)
        scanned, members = 0, 0
        found = False
        try:
            with tarfile.open(fileobj=process.stdout, mode='r|*') as archive:
                for member in archive:
                    if not member.isfile(): continue
                    stream = archive.extractfile(member)
                    prefix = stream.read(2)
                    reader = io.BufferedReader(_PrefixReader(prefix, stream))
                    if prefix == b'\x1f\x8b': reader = gzip.GzipFile(fileobj=reader)
                    size, matched = scan_stream(reader, self.markers)
                    scanned += size; found |= matched
                    members += 1
            status = process.wait(timeout=30)
            self.check('pinned_image_layer_plaintext_scan', status == 0 and scanned > 1000000 and not found)
            self.report['image_layer_scan'] = {'image': artifacts.IMAGE, 'bytes_scanned': scanned,
                'members': members, 'private_marker_count': len(self.markers), 'matches': int(found)}
        finally:
            if process.poll() is None: process.kill(); process.wait()

    def at_rest(self):
        state = Path(self.manifest['state_dir'])
        catalog = artifacts.verify_catalog(store.private(state / 'artifacts.json').read_bytes(), self.manifest)
        paths = [p for p in state.rglob('*') if p.is_file() and not p.is_symlink()]
        count, total = 0, 0
        for path in paths:
            with path.open('rb') as stream:
                size, matched = scan_stream(stream, self.markers)
                if matched:
                    raise runtime.RuntimeFailure('protected artifact plaintext found at rest')
                total += size
            count += 1
        self.check('protected_artifact_plaintext_absent_in_state', count > 0)
        self.report['at_rest_scan'] = {'files': count, 'bytes': total, 'private_marker_count': len(self.markers),
            'matches': 0, 'catalog_sha256': artifacts.digest(canonical(catalog)),
            'host_memory_and_vm_paging': 'NOT TESTED'}

    def execution_faults(self):
        observations = []
        for version, name, source, expected in (
            (2, 'output_limit', b'READ_OWN_CODE=SOURCE_BYTES\ndef main():\n print("X"*20000)\n return {}\n',
             'artifact runtime output exceeds bound'),
            (3, 'deadline', b'READ_OWN_CODE=SOURCE_BYTES\ndef main():\n while True: pass\n',
             'artifact runtime deadline exceeded')):
            envelope = lab.build(self.manifest, 'b', version, source, {})
            started = time.monotonic(); reached = False
            try:
                lab.launch(self.manifest, envelope)
            except runtime.RuntimeFailure as exc:
                reached = str(exc) == expected
            elapsed = time.monotonic() - started
            containers = runtime.run('docker', 'ps', '-aq', '--filter',
                'label=io.chakravyuh.instance=' + self.manifest['instance'], '--filter',
                'label=io.chakravyuh.component=artifact-runtime').split()
            custody = store.roots(self.project)[1]
            entries = store.verify_audit(custody / 'audit.jsonl', (custody / 'signing.pub').read_bytes())
            last = entries[-1]['value']
            self.check('runtime_' + name + '_bounded_and_cleaned', reached and elapsed < 30 and not containers
                and last['action'] == 'artifact_launch_rejected'
                and not any(e['value']['action'] == 'artifact_launch_completed'
                    and e['value']['correlation'] == last['correlation'] for e in entries))
            observations.append({'fault': name, 'intended_limit_reached': reached, 'elapsed_s': elapsed,
                'remaining_artifact_containers': len(containers), 'audit_action': last['action']})
        self.report['runtime_faults'] = observations
        return self.build('b', 4)

    def run(self):
        try:
            self.manifest = lab.bootstrap(self.project); self.projects.append(self.project)
            self.report['phase'] = 'prepare'; backup_lab.prepare(self.manifest)
            self.build_observer = BuildObserver(self.manifest)
            positive = self.build_observer.positive_control()
            self.check('build_observer_real_positive_control', len(positive['subprocess_events']) == 1
                and len(positive['write_open_events']) == 1 and not positive['connection_events'])
            self.report['build_observer_positive_control'] = positive
            before_cache = runtime.run('docker', 'buildx', 'du', '--format=json')
            releases = {scope: self.build(scope, 1) for scope in artifacts.SCOPES}
            self.report['phase'] = 'acl'; self.access(releases)
            self.report['phase'] = 'launch'
            for scope in artifacts.SCOPES: self.launch(self.manifest, releases[scope])
            # Let Docker event timestamps move past the valid launches before
            # observing rejection's no-create window (daemon timestamps seconds).
            time.sleep(1.1)
            self.report['phase'] = 'reject'
            changed = copy.deepcopy(releases['a']); changed['value']['objects']['build']['ciphertext'] += 'A'
            self.reject('modified_ciphertext_denied_before_create', changed)
            changed = copy.deepcopy(releases['a']); changed['claimed_verified'] = True
            self.reject('unsigned_metadata_denied_before_create', changed)
            changed = copy.deepcopy(releases['a'])
            changed['signature'] = Ed25519PrivateKey.generate().sign(artifacts.DOMAIN + canonical(changed['value'])).hex()
            self.reject('foreign_signer_denied_before_create', changed)
            self.authenticated_corruption(releases['a'])
            self.audit_failure(releases['a'])
            releases['b'] = self.execution_faults()
            self.at_rest(); self.image_scan()
            after_cache = runtime.run('docker', 'buildx', 'du', '--format=json')
            self.report['build_cache'] = {'before_sha256': artifacts.digest(before_cache.encode()),
                'after_sha256': artifacts.digest(after_cache.encode()),
                'observed_build_subprocess_count': sum(len(v['subprocess_events']) for v in self.report['observed_builds']),
                'metadata_identical': before_cache == after_cache,
                'unrelated_cache_content_scan': 'NOT PERFORMED; observed artifact builds use no Docker cache'}
            self.report['phase'] = 'capture-v1'; backup_lab.start(self.manifest)
            self.application_paths()
            first = backup_lab.capture(self.manifest); backup_lab.resume(self.manifest)
            self.legacy_backup_rejection(first)
            operator = Client(self.manifest); operator.login('vault-operator')
            rotations = {}
            for scope in artifacts.SCOPES:
                for kind in artifacts.KINDS:
                    name = artifact_vault.key_name(scope, kind)
                    operator.require('POST', 'transit/keys/' + name + '/rotate')
                    rotations[name] = operator.require('GET', 'transit/keys/' + name)['data']['latest_version']
            self.check('six_artifact_keys_rotated_natively', set(rotations.values()) == {2})
            self.report['native_key_rotation'] = rotations
            releases['a'] = self.build('a', 2)
            self.check('new_and_previous_key_ciphertexts_coexist',
                all(v['ciphertext'].startswith('vault:v2:') for v in releases['a']['value']['objects'].values())
                and all(v['ciphertext'].startswith('vault:v1:') for v in releases['b']['value']['objects'].values()))
            time.sleep(1.1)
            old = json.loads((Path(self.manifest['state_dir']) / ('backup-payload-' + first['backup_id']) / 'artifacts.json').read_text())
            self.reject('valid_signed_old_release_denied_before_create', old['releases']['a'])
            self.report['phase'] = 'reject-old-backup'
            rollback_project = self.project + '-rollback'
            try:
                backup_lab.recover(backup_lab.recovery_context(self.project), first['snapshot'], rollback_project)
                denied = False
            except runtime.RuntimeFailure: denied = True
            self.check('old_backup_cannot_lower_external_version_policy', denied and not (runtime.ROOT / '.local' / rollback_project).exists())
            self.report['phase'] = 'capture-current'
            stale = Client(self.manifest, 'artifact-deployer-a'); auth = stale.login('artifact-deployer-a')
            stale_started = time.monotonic()
            self.check('artifact_token_valid_before_snapshot', stale.call('GET', 'auth/token/lookup-self')[0] == 200)
            current = backup_lab.capture(self.manifest)
            self.report['phase'] = 'restore-current'
            target = self.project + '-restored'; self.projects.append(target)
            restored = backup_lab.recover(backup_lab.recovery_context(self.project), current['snapshot'], target)
            self.check('old_artifact_token_denied_after_recovery', Client(restored, token=auth['client_token']).call(
                'POST', 'transit/decrypt/artifact-a-build', {'ciphertext': releases['a']['value']['objects']['build']['ciphertext']})[0] == 403)
            self.check('snapshot_token_still_live_on_source_at_recovery_denial',
                time.monotonic() - stale_started < auth['lease_duration']
                and stale.call('GET', 'auth/token/lookup-self')[0] == 200)
            old_context = ssl.create_default_context(cafile=str(Path(restored['state_dir']) / 'pki/ca.crt'))
            old_context.minimum_version = old_context.maximum_version = ssl.TLSVersion.TLSv1_3
            old_pki = Path(self.manifest['state_dir']) / 'pki'
            old_context.load_cert_chain(old_pki / 'artifact-deployer-a.crt', old_pki / 'artifact-deployer-a.key')
            old_tls_reason = None
            try:
                Client(restored, context=old_context).call('POST', 'auth/cert/login', {'name': 'artifact-deployer-a'})
                old_tls_denied = False
            except ssl.SSLError as exc:
                old_tls_reason = getattr(exc, 'reason', '')
                old_tls_denied = old_tls_reason == 'TLSV1_ALERT_UNKNOWN_CA'
            self.report['old_artifact_client_tls_reason'] = old_tls_reason
            self.check('old_artifact_certificate_cannot_reauthenticate', old_tls_denied)
            stale.require('POST', 'auth/token/revoke-self')
            catalog = artifacts.verify_catalog((Path(restored['state_dir']) / 'artifacts.json').read_bytes(), restored)
            self.check('restored_catalog_matches_exact_ciphertext', catalog['releases'] == releases)
            for scope in artifacts.SCOPES:
                self.launch(restored, catalog['releases'][scope])
                client = Client(restored, 'artifact-deployer-' + scope); client.login('artifact-deployer-' + scope)
                try:
                    for kind in artifacts.KINDS:
                        value = artifacts.plaintext(client, scope, kind, catalog['releases'][scope]['value']['objects'][kind])
                        self.check('restored_native_decrypt_' + scope + kind,
                            artifacts.digest(value) == catalog['releases'][scope]['value']['objects'][kind]['plain_sha256'])
                finally:
                    client.require('POST', 'auth/token/revoke-self')
            recovery = json.loads((Path(restored['state_dir']) / 'recovery-receipt.json').read_text())
            self.check('restored_six_native_artifact_keys', recovery['artifact_key_versions'] == rotations and recovery['root_revoked'])
            self.report['recovery'] = recovery
            self.at_rest()
            self.image_scan()
            self.report['phase'] = 'audit'
            audits = {}
            for m in (self.manifest, restored):
                custody = store.roots(m['project'])[1]
                entries = store.verify_audit(custody / 'audit.jsonl', (custody / 'signing.pub').read_bytes())
                audits[m['project']] = {'entries': entries, 'public_key_hex': (custody / 'signing.pub').read_bytes().hex()}
            self.report['audit'] = audits
            self.check('all_source_inputs_unchanged', self.report['source_inputs'] == inputs())
            self.check('public_report_has_no_private_artifact_markers', not any(v in canonical(self.report) for v in self.markers))
            self.report['component_result'] = 'PASS'; self.report['phase'] = 'complete'
        except Exception as exc:
            self.report['error_type'] = type(exc).__name__
            self.report['error_frames'] = [{'file': Path(f.filename).name, 'function': f.name, 'line': f.lineno}
                for f in traceback.extract_tb(exc.__traceback__)]
        finally:
            cleanup = []
            for project in reversed(self.projects):
                try:
                    business_lab.stop(runtime.load_manifest(project)); cleanup.append({'project': project, 'removed': True})
                except Exception as exc:
                    cleanup.append({'project': project, 'removed': False, 'error_type': type(exc).__name__})
                    self.report['component_result'] = 'FAIL'
            self.report['cleanup'] = cleanup
        return self.report


class _PrefixReader(io.RawIOBase):
    def __init__(self, prefix, stream): self.prefix, self.stream = prefix, stream
    def readable(self): return True
    def readinto(self, buffer):
        data = self.prefix[:len(buffer)]
        self.prefix = self.prefix[len(data):]
        if len(data) < len(buffer): data += self.stream.read(len(buffer)-len(data))
        buffer[:len(data)] = data
        return len(data)


if __name__ == '__main__':
    result = Probe().run()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['component_result'] == 'PASS' else 1)
