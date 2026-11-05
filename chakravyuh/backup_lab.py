"""Explicit owner backup/recovery workflow. No public backup or restore endpoint."""

import argparse
import fcntl
import hashlib
import json
import os
import re
import secrets
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import backup_store as store, backup_vault, business_lab, resource_lab, runtime, session_lab
from chakravyuh.evidence import canonical
from chakravyuh.vault import KEYS

QUIESCE = ('edge', 'authorizer', 'business-a', 'business-b')
CONFIGURATION = {'schema': 'encrypted-company-v1', 'resources': list(KEYS),
    'authentication_restore': 'fresh-epoch-only', 'artifact_recovery': 'PR10-not-implemented'}
ARTIFACT_CONFIGURATION = dict(CONFIGURATION, schema='encrypted-company-v2', artifact_recovery='signed-finite-v1')
ESCAPE_CONFIGURATION = dict(ARTIFACT_CONFIGURATION, network_boundary='guarded-company-v1')
PRESSURE_CONFIGURATION = dict(ESCAPE_CONFIGURATION, pressure_boundary='bounded-executor-v1')


def require_ciphertext_rows(rows):
    if (not isinstance(rows, dict) or not set(rows) <= set(KEYS)
            or any(not isinstance(value, dict) or set(value) != {'ciphertext'}
                   or not isinstance(value.get('ciphertext'), str)
                   or not re.fullmatch(r'vault:v[0-9]+:[A-Za-z0-9+/=]{1,16384}', value['ciphertext'])
                   for value in rows.values())):
        raise runtime.RuntimeFailure('invalid encrypted recovery records')


@contextmanager
def owner_lock(manifest):
    _, custody = store.roots(manifest['project'])
    path = store.private(custody, directory=True) / 'owner.lock'
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        store.private(path)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def recovery_context(project):
    """No original application directory or running source service required."""
    _, custody = store.roots(project)
    source = json.loads(store.private(custody / 'source.json').read_text())
    if (set(source) != {'schema', 'project', 'instance'} or source['schema'] != 'backup-source-v1'
            or source['project'] != project or not isinstance(source['instance'], str)
            or not re.fullmatch(r'[a-f0-9]{32}', source['instance'])):
        raise runtime.RuntimeFailure('invalid recovery source binding')
    parent = runtime.ROOT / '.local/recovery-staging'
    parent.mkdir(mode=0o700, exist_ok=True)
    store.private(parent, directory=True)
    state = parent / project
    state.mkdir(mode=0o700, exist_ok=True)
    store.private(state, directory=True)
    return {'project': project, 'instance': source['instance'], 'state_dir': str(state),
            'uid': os.getuid(), 'gid': os.getgid()}


def choose_desktop_ports(manifest):
    """Observe real daemon/host publication, not just WSL socket availability.

    This is a short-lived owned startup check, not a network-defense test or a
    permanent reservation. A later bind race must still fail visibly.
    """
    names = ['port', 'session_port', 'vault_port', *sorted(manifest['ports'])]
    observations = []
    for attempt in range(3):
        cid = None
        phase = 'create'
        try:
            command = ['docker', 'create', '--network', 'bridge', '--read-only', '--cap-drop', 'ALL',
                '--security-opt', 'no-new-privileges:true', '--user', f"{os.getuid()}:{os.getgid()}",
                # The pinned image's init failed in 3/3 local 32 MiB trials;
                # 64 MiB was the smallest tested limit that started in 3/3.
                # This limit belongs only to the short-lived port checker.
                '--pids-limit', '8', '--memory', '64m', '--memory-swap', '64m', '--cpus', '0.1',
                '--label', 'io.chakravyuh.owner=' + runtime.OWNER,
                '--label', 'io.chakravyuh.instance=' + manifest['instance'], '--entrypoint', '/bin/sh']
            for index in range(len(names)):
                command += ['-p', f'127.0.0.1::{20000 + index}']
            cid = runtime.run(*command, store.IMAGE, '-c', 'sleep 60')
            runtime.ensure_owned(manifest, cid)
            phase = 'start'
            runtime.run('docker', 'start', cid)
            phase = 'binding_readback'
            info = runtime.ensure_owned(manifest, cid)
            ports = []
            for index in range(len(names)):
                mappings = info['NetworkSettings']['Ports'][str(20000 + index) + '/tcp']
                if len(mappings) != 1 or mappings[0]['HostIp'] != '127.0.0.1':
                    raise runtime.RuntimeFailure('unexpected host port binding')
                ports.append(int(mappings[0]['HostPort']))
            if not info['State']['Running'] or len(set(ports)) != len(names):
                raise runtime.RuntimeFailure('host port availability unverified')
            observations.append({'attempt': attempt + 1, 'status': 'bound', 'container_id': cid,
                'image_id': info['Image'], 'host_ports': ports, 'permanent_reservation': False,
                'containment_test': False})
            for name, port in zip(names, ports):
                if name in ('port', 'session_port', 'vault_port'): manifest[name] = port
                else: manifest['ports'][name] = port
            state = Path(manifest['state_dir'])
            config = json.loads((state / 'session.json').read_text())
            config['origin'] = f"https://localhost:{manifest['session_port']}"
            store.replace_private(state / 'session.json', canonical(config))
            store.replace_private(state / 'manifest.json', canonical(manifest))
            store.write(state / 'desktop-port-check.json', {'observations': observations})
            return
        except runtime.RuntimeFailure as error:
            failure = {'attempt': attempt + 1, 'status': 'failed', 'phase': phase}
            if getattr(error, 'diagnostic', None):
                failure['command_failure'] = error.diagnostic
            if cid:
                native = runtime.ensure_owned(manifest, cid)['State']
                failure.update(runtime_status=native['Status'], runtime_exit_code=native['ExitCode'],
                    runtime_reported_init_oom='container init was OOM-killed' in native.get('Error', ''))
            observations.append(failure)
        finally:
            if cid:
                runtime.ensure_owned(manifest, cid)
                runtime.run('docker', 'rm', '-f', cid)
    store.write(Path(manifest['state_dir']) / 'desktop-port-check.json', {'observations': observations})
    raise runtime.RuntimeFailure('actual host port publication unavailable')


def bootstrap(project, *, artifacts=False, artifact_custody=None):
    manifest = resource_lab.bootstrap(project)
    previous = os.umask(0o077)
    try:
        state = Path(manifest['state_dir'])
        backup_vault.certificate(manifest)
        store.write(state / 'backup-reader.password', secrets.token_hex(32).encode())
        manifest.update(component='encrypted-backup-recovery', backup_enabled=True)
        (state / 'manifest.json').write_bytes(canonical(manifest))
        store.initialize(manifest)
        if artifacts:
            from chakravyuh import artifact_store, artifact_vault
            artifact_store.initialize(manifest, source=artifact_custody)
            artifact_vault.certificates(manifest)
            manifest['artifacts_enabled'] = True
            store.replace_private(state / 'manifest.json', canonical(manifest))
        choose_desktop_ports(manifest)
    finally:
        os.umask(previous)
    return manifest


def reader_config(manifest):
    state = Path(manifest['state_dir'])
    return dict(business_lab.db_config(manifest), user='backup_reader',
        password=store.private(state / 'backup-reader.password').read_text())


def configure_reader(manifest):
    with psycopg.connect(**business_lab.db_config(manifest)) as db:
        present = db.execute("SELECT 1 FROM pg_roles WHERE rolname='backup_reader'").fetchone()
        if not present:
            password = store.private(Path(manifest['state_dir']) / 'backup-reader.password').read_text()
            db.execute(psycopg.sql.SQL('CREATE ROLE backup_reader LOGIN PASSWORD {} NOSUPERUSER '
                'NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS').format(psycopg.sql.Literal(password)))
            db.execute('GRANT CONNECT ON DATABASE company TO backup_reader')
            db.execute('GRANT USAGE ON SCHEMA business TO backup_reader')
            db.execute('GRANT SELECT ON business.records TO backup_reader')
            db.execute('CREATE POLICY backup_ciphertext ON business.records TO backup_reader USING (true)')
    # Existing role state is verified, not silently repaired to broader grants.
    with psycopg.connect(**reader_config(manifest)) as db:
        db.execute('SELECT resource,payload FROM business.records LIMIT 0')


def prepare(manifest):
    def configure(fixture, root):
        backup_vault.configure(fixture, root)
        if fixture.get('artifacts_enabled'):
            from chakravyuh import artifact_vault
            artifact_vault.configure(fixture, root)
    resource_lab.prepare(manifest, configure_extra=configure)
    _, custody = store.roots(manifest['project'])
    shares = json.loads((Path(manifest['state_dir']) / 'operator-custody.json').read_text())['keys_base64']
    store.write(custody / 'unseal-shares.json', {'keys_base64': shares})


def start(manifest):
    if (Path(manifest['state_dir']) / 'backup-maintenance.json').exists():
        raise runtime.RuntimeFailure('explicit backup resume required')
    if manifest.get('escape_enabled'):
        from chakravyuh import escape_lab
        escape_lab.start(manifest)
    else:
        resource_lab.start(manifest)
    configure_reader(manifest)


def freeze(manifest):
    state = Path(manifest['state_dir'])
    runtime.ensure_project_owned(manifest)
    from chakravyuh import escape_lab
    from chakravyuh import pressure_lab
    pressure_lab.require(manifest)
    escape_lab.require(manifest, workloads=bool(manifest.get('escape_enabled')))
    ids = {}
    for name in QUIESCE:
        cid = business_lab.compose(manifest, 'ps', '-q', name)
        if not cid or not runtime.ensure_owned(manifest, cid)['State']['Running']:
            raise runtime.RuntimeFailure('backup requires running owned application deployment')
        ids[name] = cid
    store.write(state / 'backup-maintenance.json', {'instance': manifest['instance'], 'containers': ids})
    for cid in ids.values():
        runtime.run('docker', 'stop', '--time', '3', cid)
        if runtime.ensure_owned(manifest, cid)['State']['Running']:
            raise runtime.RuntimeFailure('backup quiescence unverified')
    with session_lab.registry(manifest).connect() as db:
        if db.execute('SELECT count(*) AS n FROM sessions.operations WHERE closed_at IS NULL').fetchone()['n']:
            raise runtime.RuntimeFailure('pending operations require independent reconciliation before backup')
    if manifest.get('credential_protocol'):
        from chakravyuh.credential_inventory import CredentialManager, PROTOCOL
        if manifest['credential_protocol'] != PROTOCOL:
            raise runtime.RuntimeFailure('unsupported credential backup protocol')
        # Exact executor was stopped above; the same OS lease also rejects any
        # unexpected surviving manager. Construction runs recover(), which is
        # the control that closes live rows; this re-read only confirms none
        # survived before the snapshot.
        issuers = resource_lab.issuer(manifest)
        manager = None
        try:
            manager = CredentialManager(session_lab.registry(manifest), issuers,
                                        state/'credential-runtime/executor.lock')
            if manager.live():
                raise runtime.RuntimeFailure('credential inventory not closed before backup')
        finally:
            if manager is not None:
                manager.close()
            issuers.close()
    return ids


def resume(manifest):
    with owner_lock(manifest):
        path = store.private(Path(manifest['state_dir']) / 'backup-maintenance.json')
        marker = json.loads(path.read_text())
        if marker.get('instance') != manifest['instance'] or set(marker['containers']) != set(QUIESCE):
            raise runtime.RuntimeFailure('invalid backup maintenance state')
        for cid in marker['containers'].values():
            if not isinstance(cid, str) or not re.fullmatch(r'[a-f0-9]{64}', cid):
                raise runtime.RuntimeFailure('invalid maintenance runtime identity')
            # Explicit down may already have removed the exact stopped object.
            # A successful daemon inventory proves absence; a failed daemon
            # call is unknown and must not be interpreted as a removed object.
            present = runtime.run('docker', 'ps', '-aq', '--no-trunc', '--filter', 'id=' + cid).split()
            if present:
                runtime.ensure_owned(manifest, cid)
        # Authorization is durable before exposure; completion is recorded only
        # after actual startup. A failed resume must never leave live apps hidden
        # behind a maintenance marker. Cleanup failure remains an explicit error.
        correlation = uuid.uuid4().hex
        try:
            store.audit(manifest, 'source_resume_authorized', correlation)
            # This resumes existing identities, never restores session state.
            if manifest.get('escape_enabled'):
                from chakravyuh import escape_lab
                escape_lab.start(manifest, maintenance_resume=True)
            else:
                resource_lab.start(manifest)
            configure_reader(manifest)
            store.audit(manifest, 'source_resumed', correlation)
            path.unlink()
            store.sync_directory(path.parent)
        except Exception:
            business_lab.stop(manifest)
            if not path.exists():
                store.write(path, marker)
            raise


def capture(manifest):
    started = time.monotonic_ns()
    with owner_lock(manifest):
        state = Path(manifest['state_dir'])
        freeze(manifest)
        backup_id = uuid.uuid4().hex
        directory = state / ('backup-payload-' + backup_id)
        directory.mkdir(mode=0o700)
        # Native locks prevent a stolen direct DB connection changing data
        # between the ciphertext dump and the later Raft key snapshot. A key
        # version already used by a row exists before its ciphertext commits.
        with psycopg.connect(**business_lab.db_config(manifest),
                options='-c lock_timeout=2000 -c statement_timeout=5000') as fence:
            fence.execute('LOCK TABLE business.records, business.capabilities IN SHARE MODE')
            with psycopg.connect(**reader_config(manifest)) as reader:
                rows = dict(reader.execute('SELECT resource,payload FROM business.records ORDER BY resource').fetchall())
            require_ciphertext_rows(rows)
            store.write(directory / 'records.json', rows)
            enabled = manifest.get('artifacts_enabled', False)
            configuration = PRESSURE_CONFIGURATION if manifest.get('pressure_enabled') else ESCAPE_CONFIGURATION if manifest.get('escape_enabled') else ARTIFACT_CONFIGURATION if enabled else CONFIGURATION
            if manifest.get('escape_enabled') and not enabled:
                raise runtime.RuntimeFailure('guarded company requires artifact-aware backup')
            store.write(directory / 'configuration.json', configuration)
            if enabled:
                from chakravyuh import artifact_store
                raw = store.private(state / 'artifacts.json').read_bytes()
                artifact_store.verify_catalog(raw, manifest)
                store.write(directory / 'artifacts.json', raw)
            store.write(directory / 'vault.snap', backup_vault.snapshot(manifest))
        _, custody = store.roots(manifest['project'])
        key = Ed25519PrivateKey.from_private_bytes(store.private(custody / 'signing.key').read_bytes())
        envelope = store.seal_payload(directory, {'backup_id': backup_id, 'source_instance': manifest['instance'],
            'source_project': manifest['project'], 'record_count': len(rows), 'created_at_unix_ns': time.time_ns(),
            'independent_storage': 'NOT TESTED'}, key, artifacts=enabled)
        snapshot = store.backup(manifest, directory)
        audit = store.audit(manifest, 'backup_created', backup_id, snapshot=snapshot)
        receipt = {'backup_id': backup_id, 'snapshot': snapshot, 'manifest_sha256': hashlib.sha256(canonical(envelope)).hexdigest(),
            'record_count': len(rows), 'elapsed_ms': (time.monotonic_ns() - started) / 1e6,
            'source_quiesced': True, 'resume_required': True, 'independent_storage': 'NOT TESTED',
            'signed_audit': audit}
        store.write(state / ('backup-receipt-' + backup_id + '.json'), receipt)
        return receipt


def recover(source, snapshot, project):
    """A fresh instance/CA/DB/session registry, never an in-place rollback."""
    started = time.monotonic_ns()
    with owner_lock(source):
        source_state = Path(source['state_dir'])
        destination = source_state / ('restore-staging-' + uuid.uuid4().hex)
        destination.mkdir(mode=0o700)
        payload = store.restore(source, snapshot, destination)
        _, custody = store.roots(source['project'])
        meta = store.verify_payload(payload, store.private(custody / 'signing.pub').read_bytes())
        if meta['source_instance'] != source['instance'] or meta['source_project'] != source['project']:
            raise runtime.RuntimeFailure('backup source binding mismatch')
        configuration = json.loads((payload / 'configuration.json').read_text())
        pressure = configuration == PRESSURE_CONFIGURATION
        escape = configuration in (ESCAPE_CONFIGURATION, PRESSURE_CONFIGURATION)
        enabled = configuration in (ARTIFACT_CONFIGURATION, ESCAPE_CONFIGURATION, PRESSURE_CONFIGURATION) and meta['schema'] == 'chakravyuh-backup-v2'
        if not enabled and (configuration != CONFIGURATION or meta['schema'] != 'chakravyuh-backup-v1'):
            raise runtime.RuntimeFailure('unsupported backup configuration')
        if not enabled and (custody / 'artifacts').exists():
            raise runtime.RuntimeFailure('artifact custody requires artifact-aware backup')
        if not escape and (custody / 'escape-required.json').exists():
            raise runtime.RuntimeFailure('required network boundary missing from backup')
        if not pressure and (custody / 'pressure-required.json').exists():
            raise runtime.RuntimeFailure('required pressure boundary missing from backup')
        artifact_custody = None
        if enabled:
            from chakravyuh import artifact_store
            artifact_store.verify_catalog((payload / 'artifacts.json').read_bytes(), source)
            artifact_custody = artifact_store.custody(source)
        rows = json.loads((payload / 'records.json').read_text())
        require_ciphertext_rows(rows)
        if len(rows) != meta['record_count']:
            raise runtime.RuntimeFailure('recovered record count differs from signed manifest')
        shares = json.loads(store.private(custody / 'unseal-shares.json').read_text())['keys_base64']
        if not isinstance(shares, list) or len(shares) != 3 or any(not isinstance(v, str) for v in shares):
            raise runtime.RuntimeFailure('invalid unseal custody')
        restored = bootstrap(project, artifacts=enabled, artifact_custody=artifact_custody)
        try:
            if escape:
                from chakravyuh import escape_lab
                escape_lab.enable(restored)
            if pressure:
                from chakravyuh import pressure_lab
                pressure_lab.enable(restored)
            state = Path(restored['state_dir'])
            # Source authentication files, session rows and old operation grants
            # are deliberately absent from the payload. All are fresh here.
            result = backup_vault.restore(restored, (payload / 'vault.snap').read_bytes(), shares)
            store.replace_private(state / 'records.json', canonical(rows))
            if enabled:
                from chakravyuh import artifact_lab
                store.write(state / 'artifacts.json', (payload / 'artifacts.json').read_bytes())
                catalog = artifact_store.verify_catalog((state / 'artifacts.json').read_bytes(), restored)
                for envelope in catalog['releases'].values():
                    artifact_lab.verified_build(restored, envelope)
            _, new_custody = store.roots(project)
            store.write(new_custody / 'unseal-shares.json', {'keys_base64': shares})
            audit = store.audit(source, 'restore_auth_fenced', meta['backup_id'], snapshot=snapshot,
                                destination=restored['instance'])
            store.write(state / 'recovery-receipt.json', dict(result, backup_id=meta['backup_id'],
                snapshot=snapshot, source_instance=source['instance'], new_instance=restored['instance'],
                elapsed_ms=(time.monotonic_ns() - started) / 1e6, application_started=False,
                independent_storage='NOT TESTED', product_acceptance='NOT TESTED', signed_audit=audit))
            store.write(state / 'resource-prepared.json', {'component': 'encrypted-resource-access',
                'seed_mode': 'restored-subset', 'backup_id': meta['backup_id'], 'product_acceptance': 'NOT TESTED'})
            resource_lab.require_encrypted_seed(restored)
            # Application start is an explicit subsequent step, after native auth
            # reset. This method's success is not a claim about post-start tests.
            return restored
        except Exception:
            business_lab.stop(restored)
            raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=('bootstrap', 'prepare', 'up', 'down', 'capture', 'resume', 'recover'))
    parser.add_argument('--project', default='chakravyuh-backup')
    parser.add_argument('--snapshot')
    parser.add_argument('--destination-project')
    args = parser.parse_args()
    try:
        manifest = (bootstrap(args.project) if args.command == 'bootstrap' else
                    recovery_context(args.project) if args.command == 'recover' else runtime.load_manifest(args.project))
        result = {}
        if args.command == 'prepare': prepare(manifest)
        elif args.command == 'up': start(manifest)
        elif args.command == 'down': business_lab.stop(manifest)
        elif args.command == 'capture': result = capture(manifest)
        elif args.command == 'resume': resume(manifest)
        elif args.command == 'recover':
            recovered = recover(manifest, args.snapshot, args.destination_project)
            result = {'recovered_project': recovered['project'], 'application_started': False}
        print(json.dumps(dict(result, command=args.command, product_acceptance='NOT TESTED')))
    except Exception:
        print('{"component_result":"FAIL","error":"inspect private backup state; maintenance may remain active",'
              '"product_acceptance":"NOT TESTED"}')
        raise SystemExit(1)
