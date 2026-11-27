"""Capture and restore the same native Twenty database and attachment volume."""

from base64 import b64decode, b64encode
from datetime import datetime
from hashlib import sha256
import json
import re
import subprocess
import sys
import time
from uuid import uuid4
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import backup_store
from chakravyuh.adapters import docker, registry
from chakravyuh.adapters.workload import check as check_signature, sign
from chakravyuh.attempts import AttemptLedger
from chakravyuh.evidence import canonical, digest
from tools import qualify_twenty_data_transfer as transfer
from tools import twenty_origin_guard as guard
from tools.application_profiles import private_json
from tools.qualify_docker_observation import write
from tools.qualify_twenty_business_permissions import OBJECTS
from tools.qualify_twenty_ingress import check
from tools.qualify_twenty_principals import exact_record, identifier
from tools.qualify_workload_stop import IMAGE
from tools.twenty_guarded_enrollment import GuardedPrincipals, infrastructure
from tools.twenty_principal_lab import compose, compose_environment, prepare_fixture, run
from tools.twenty_recovery_payload import capture, restore
from tools.verify_twenty_response import verify as verify_response

DOMAIN = b'CHAKRAVYUH-TWENTY-NATIVE-RECOVERY-v1\0'
STORAGE = '/app/packages/twenty-server/.local-storage'
POSTGRES = '/var/lib/postgresql/data'
FILE_QUERIES = (transfer.ATTACHMENT_QUERY, transfer.CREATE_ATTACHMENT)
SIGNING_KEY_DATA = re.compile(rb'^\d+;\s+\d+\s+\d+\s+TABLE DATA core signingKey postgres\s*$')
READBACK_FIELDS = {'workspace', 'company', 'attachment', 'sha256', 'old_credential_denials',
                   'old_capability_denied', 'fresh_member_company_exact', 'fresh_member_attachment_exact',
                   'registration_sha256', 'snapshot', 'readback_attempt', 'recorded_ns', 'native_http',
                   'source_expiry_ns'}


def guarded_file_lab(directory, fixture, state, attempt, inspect):
    return GuardedPrincipals(directory, fixture, state, attempt, inspect,
                            workflow_queries=FILE_QUERIES, file_transfer=True)


def upload_file(lab, path, contents):
    status, _, raw, _ = lab.request('PUT', path, b64encode(contents).decode('ascii'))
    return status, raw


def seed_attachment(lab, enrollment, accounts, session):
    file_lab = guarded_file_lab(lab.directory, lab.fixture, lab.bindings, lab.attempt, lab.inspect)
    owner = file_lab.login(accounts['owner'])['token']
    metadata = file_lab.metadata('objects', OBJECTS, token=owner)
    fields = [field for edge in metadata['edges'] if edge['node']['nameSingular'] == 'attachment'
              for field in edge['node']['fieldsList'] if field['name'] == 'file' and field['type'] == 'FILES']
    field, = fields
    company = enrollment['company']
    attachment = transfer.add_attachment(file_lab, session['token'], company['id'], identifier(field['id']),
                                         upload=upload_file)
    link = transfer.attachment_link(file_lab, attachment, session['token'])
    transfer.transfer_read(file_lab, 'source_recovery_attachment_exact', link, attachment['contents'])
    contents = attachment.pop('contents')
    return {'company': company, 'attachment': attachment, 'contents': b64encode(contents).decode('ascii'),
            'sha256': sha256(contents).hexdigest(), 'old_link': link, 'workspace': enrollment['workspace_id']}


def bind_workload(engine, fixture, expected):
    info = engine.inspect('workload', expected['id'])
    check(docker.binding('workload', info, fixture) == expected, 'native recovery workload binding differs')
    return info['State']['Running']


def bound_storage(engine, fixture, volume, consumers):
    check(docker.binding('storage', engine.inspect('storage', volume['id']), fixture) == volume,
          'native recovery volume binding differs')
    attached = set(run(*guard.ENGINE, 'ps', '-aq', '--no-trunc', '--filter', 'volume=' + volume['id']).splitlines())
    check(attached == consumers, 'unexpected recovery volume consumer')


def dump_to_file(command, path):
    backup_store.write(path, b'')
    with path.open('wb') as output:
        subprocess.run(command, stdout=output, stderr=subprocess.PIPE, timeout=90, check=True)


def source_payload(fixture, signed, staging):
    """Stop only the signed disposable writers before capturing DB and storage."""
    engine = docker.Engine()
    rows = {row['id']: row['binding'] for row in signed['components']}
    server, worker, db, storage = (rows[name] for name in ('server', 'worker', 'db', 'server-local-data'))
    database_volume = rows['db-data']
    for bound in (server, worker, db):
        check(bind_workload(engine, fixture, bound), 'source recovery workload is unavailable')
    consumers = {server['id'], worker['id']}
    bound_storage(engine, fixture, storage, consumers)
    check([mount for mount in db['mounts'] if mount[2] == POSTGRES] ==
          [['volume', database_volume['id'], POSTGRES, True]], 'source database mount differs from registration')
    bound_storage(engine, fixture, database_volume, {db['id']})
    identity = run(*guard.ENGINE, 'exec', server['id'], 'sh', '-ec', 'id -u; id -g').splitlines()
    check(len(identity) == 2 and all(re.fullmatch('[0-9]{1,10}', part) for part in identity),
          'native application file owner unavailable')
    for bound in (worker, server):
        check(bind_workload(engine, fixture, bound), 'source writer changed before stop')
        run(*guard.ENGINE, 'stop', '--time', '10', bound['id'], timeout=35)
        check(not bind_workload(engine, fixture, bound), 'source writer did not stop')
    check(bind_workload(engine, fixture, db), 'source database changed before dump')
    bound_storage(engine, fixture, database_volume, {db['id']})
    dump_to_file([*guard.ENGINE, 'exec', db['id'], 'pg_dump', '-h', '/var/run/postgresql', '-U', 'postgres', '-d', 'default',
                  '--format=custom', '--no-owner', '--no-acl', '--lock-wait-timeout=5s'], staging / 'database.dump')
    dump_to_file([*guard.ENGINE, 'run', '--rm', '--pull=never', '--network', 'none', '--cap-drop', 'ALL',
                  '--security-opt', 'no-new-privileges:true', '--read-only', '--user', ':'.join(identity),
                  '--label', 'io.chakravyuh.owner=' + fixture['owner'],
                  '--label', 'io.chakravyuh.instance=' + fixture['deployment_id'],
                  '--label', 'com.docker.compose.project=' + fixture['project'],
                  '--label', 'com.docker.compose.service=recovery-storage-capture',
                  '--mount', 'type=volume,src=' + storage['id'] + ',dst=/storage,readonly',
                  '--entrypoint', 'tar', IMAGE, '-C', '/storage', '-cf', '-', '.'], staging / 'storage.tar')
    bound_storage(engine, fixture, storage, consumers)
    bound_storage(engine, fixture, database_volume, {db['id']})
    check(not bind_workload(engine, fixture, server) and not bind_workload(engine, fixture, worker)
          and bind_workload(engine, fixture, db), 'source application changed during paired capture')


def settings(path):
    return dict(line.split('=', 1) for line in backup_store.private(path).read_text().splitlines())


def retain_application_custody(source, holder):
    original = settings(source)
    check(re.fullmatch('[A-Za-z0-9_-]{32,}', original['ENCRYPTION_KEY']) is not None,
          'expected a local Twenty encryption key')
    backup_store.write(holder / 'application-data.key', original['ENCRYPTION_KEY'].encode('ascii'))
    backup_store.write(holder / 'source-auth-digests.json', {
        slot: sha256(original[slot].encode()).hexdigest() for slot in ('APP_SECRET', 'PG_DATABASE_PASSWORD')})


def recovery_environment(holder, destination):
    restored = settings(destination)
    known = private_json(holder / 'source-auth-digests.json')
    check(set(known) == {'APP_SECRET', 'PG_DATABASE_PASSWORD'}
          and all(sha256(restored[slot].encode()).hexdigest() != previous for slot, previous in known.items()),
          'fresh recovery authentication and database credentials are required')
    restored['ENCRYPTION_KEY'] = backup_store.private(holder / 'application-data.key').read_text()
    backup_store.replace_private(destination, ''.join(f'{name}={value}\n' for name, value in restored.items()).encode())


def pipe_file(path, *command):
    with backup_store.private(path).open('rb') as stream:
        subprocess.run(command, stdin=stream, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, check=True)


def retire_source_signers(toc):
    """Keep the native signing-key schema and omit only its restored data rows."""
    check(len(toc) <= 512 * 1024, 'recovery catalog exceeds bound')
    rows = toc.splitlines(keepends=True)
    matches = [index for index, row in enumerate(rows) if SIGNING_KEY_DATA.fullmatch(row)]
    check(len(matches) == 1, 'exact native signing-key data entry required')
    rows[matches[0]] = b';' + rows[matches[0]]
    return b''.join(rows)


def import_database(validated, db, before_write):
    dump = backup_store.private(validated / 'database.dump')
    with dump.open('rb') as stream:
        toc = subprocess.run([*guard.ENGINE, 'exec', '-i', db, 'pg_restore', '--list'], stdin=stream,
                             capture_output=True, timeout=30, check=True).stdout
    filtered = retire_source_signers(toc)
    local_toc = '/tmp/twenty-recovery-' + uuid4().hex + '.toc'
    before_write()
    try:
        subprocess.run([*guard.ENGINE, 'exec', '-i', db, 'sh', '-ceu', 'umask 077; set -C; cat > "$1"',
                        'recovery-catalog', local_toc], input=filtered, capture_output=True, timeout=20, check=True)
        before_write()
        pipe_file(dump, *guard.ENGINE, 'exec', '-i', db, 'pg_restore', '-h', '/var/run/postgresql', '-U', 'postgres',
                  '-d', 'default', '--clean', '--if-exists', '--no-owner', '--no-acl', '--exit-on-error',
                  '--use-list', local_toc)
        before_write()
        count = run(*guard.ENGINE, 'exec', db, 'psql', '-X', '-h', '/var/run/postgresql', '-U', 'postgres',
                    '-d', 'default', '-At', '-v', 'ON_ERROR_STOP=1', '-c', 'SELECT count(*) FROM core."signingKey";')
        check(count == '0', 'source signing keys remained on the restored destination')
    finally:
        before_write()
        run(*guard.ENGINE, 'exec', db, 'rm', '-f', '--', local_toc)
    return {'filtered_catalog_sha256': sha256(filtered).hexdigest(), 'restored_source_signing_rows': 0}


def destination_mounts(fixture, state, excluded, *, engine=None):
    engine = engine or docker.Engine()
    volumes = {}
    for role, path, alias in (('db', POSTGRES, 'db-data'), ('server', STORAGE, 'server-local-data')):
        row = state['services'][role]
        info = engine.inspect('workload', row['id'])
        binding = docker.binding('workload', info, fixture)
        check(digest(binding) == row['binding_sha256'] and binding['id'] == row['id'] and info['State']['Running'],
              'restore import target workload differs')
        mounts = [mount for mount in binding['mounts'] if mount[2] == path]
        check(len(mounts) == 1, 'exact destination data mount required')
        kind, name, _, writable = mounts[0]
        check(kind == 'volume' and writable and name not in excluded and name not in volumes.values(),
              'restore target contains a source or shared volume')
        detail = engine.inspect('storage', name)
        volume = docker.binding('storage', detail, fixture)
        check(volume['id'] == name and detail['Labels']['com.docker.compose.volume'] == alias,
              'destination data mount does not match its owned volume')
        bound_storage(engine, fixture, volume, {row['id']})
        volumes[role] = name
    return volumes


def start_destination(directory, fixture, validated, excluded, attempt):
    from tools.qualify_twenty_segmented_origin import inspect_layout, layout, NETWORKS

    overlay = directory / 'segmented.json'
    write(overlay, layout(fixture, guarded=True, peer='provisioner'))
    command = [*compose(directory, fixture), '-f', str(overlay)]
    env = compose_environment((directory / 'compose.yml').read_bytes())
    info = json.loads(subprocess.check_output([*command, 'config', '--format', 'json'], env=env,
                                              stderr=subprocess.DEVNULL, timeout=20))
    check(info['name'] == fixture['project'] and set(info['services']) == (set(NETWORKS) - {'readback'} | {'provisioner'})
          and all(network.get('internal') for network in info['networks'].values())
          and not any(service.get('ports') for service in info['services'].values()), 'unpublished recovery topology required')

    def up(*options):
        with (directory / 'startup.log').open('ab') as stream:
            subprocess.run([*command, 'up', '-d', *options], env=env, stdout=stream,
                           stderr=subprocess.STDOUT, timeout=330, check=True)

    up('--wait', 'db', 'redis', 'provisioner')
    up('--no-deps', 'server')
    initial = inspect_layout(fixture, before_worker=True, peer='provisioner')
    proof = guard.verify_and_install(fixture, initial, peer='provisioner')
    server, db = [initial['services'][role]['id'] for role in ('server', 'db')]
    volumes = destination_mounts(fixture, initial, excluded)
    check(inspect_layout(fixture, before_worker=True, peer='provisioner') == initial,
          'destination changed before import')
    def before_write():
        check(destination_mounts(fixture, initial, excluded) == volumes, 'destination changed before database import')

    attempt.update(signing_key_import=import_database(validated, db, before_write))
    check(not run(*guard.ENGINE, 'exec', server, 'find', STORAGE, '-mindepth', '1', '-print', '-quit'),
          'recovery file volume is not empty')
    check(destination_mounts(fixture, initial, excluded) == volumes, 'destination changed before file import')
    pipe_file(validated / 'storage.tar', *guard.ENGINE, 'exec', '-i', server, 'tar', '-xf', '-',
              '--no-same-owner', '--no-same-permissions', '-C', STORAGE)
    check(inspect_layout(fixture, before_worker=True, peer='provisioner') == initial
          and destination_mounts(fixture, initial, excluded) == volumes
          and run(*guard.ENGINE, 'exec', server, 'readlink', '/proc/self/ns/net') == proof['namespace'],
          'recovery guard changed before activation')
    run(*guard.ENGINE, 'exec', server, 'sh', '-ec', f'echo start > {guard.GATE}', timeout=5)
    up('--wait', '--wait-timeout', '300')
    return initial


def prove_restored(lab, seed, account, old, old_expiry):
    contents = b64decode(seed['contents'], validate=True)
    company = seed['company']
    path = '/rest/companies/' + company['id']
    old_until = {label: int(datetime.fromisoformat(expiry).timestamp() * 1_000_000_000)
                 for label, expiry in old_expiry.items()}
    token, = parse_qs(urlsplit(seed['old_link']).query, strict_parsing=True, max_num_fields=1)['token']
    claims = token.split('.')[1]
    expiry = json.loads(b64decode(claims + '=' * (-len(claims) % 4), altchars=b'-_', validate=True))['exp']
    check(type(expiry) is int and set(old_until) == set(old), 'source qualification expiry evidence differs')
    old_until['file_capability'] = expiry * 1_000_000_000
    failures = {}
    for label, token in old.items():
        status, body, raw, _ = lab.request('GET', path, token=token)
        failures[label] = status
        lab.attempt.update(old_credential_denials=failures)
        check(status in (401, 403) and not exact_record(body, 'company', company['id'], company['name'])
              and company['name'].encode() not in raw, 'source credential gained recovery access')
    previous = transfer.transfer_read(lab, 'source_capability_on_recovered_file', seed['old_link'], contents, denied=(401, 403))
    member = lab.login(account)['token']
    workspace = lab.metadata('currentWorkspace', 'query {currentWorkspace{id}}', token=member)
    check(workspace == {'id': seed['workspace']}, 'recovered workspace identity differs')
    status, body = lab.rest('GET', path, member)
    check(status == 200 and exact_record(body, 'company', company['id'], company['name']),
          'restored Company differs from its native source')
    file_path = transfer.attachment_link(lab, seed['attachment'], member)
    observed = transfer.transfer_read(lab, 'restored_recovery_attachment_exact', file_path, contents)
    check(lab.native_bindings() == lab.bindings, 'recovery origin changed during native readback')
    check(time.time_ns() < min(old_until.values()), 'source credential expired during recovery verification')
    return {'workspace': seed['workspace'], 'company': company['id'], 'attachment': seed['attachment']['id'],
            'sha256': observed['receipt_sha256'], 'old_credential_denials': failures, 'old_capability_denied': True,
            'fresh_member_company_exact': True, 'fresh_member_attachment_exact': True,
            'source_expiry_ns': old_until,
            'native_http': {'company': status, 'attachment': observed['http'],
                            'attachment_bytes': observed['exact_bytes'], 'old_capability': previous['http']}}


def independent_readback(directory, target, state, enrollment, owner, snapshot, inputs, attempt, witness_key, public):
    request = {'directory': str(directory), 'target': target, 'state': state, 'registration': enrollment,
               'owner': owner.public_bytes_raw().hex(), 'snapshot': snapshot, 'inputs': inputs,
               'witness_key': str(witness_key), 'witness': public.hex(),
               'source_revision': attempt.value['source_revision'], 'source_dirty': attempt.value['source_dirty']}
    result = subprocess.run([sys.executable, '-m', 'tools.verify_twenty_recovery_native'], input=canonical(request),
                            capture_output=True, timeout=120, check=False)
    if result.returncode:
        raise RuntimeError('independent native Twenty recovery verifier failed')
    bundle = json.loads(result.stdout)
    check(bundle['witness'] == public.hex(), 'recovery verifier signer changed')
    key = Ed25519PublicKey.from_public_bytes(public)
    value = check_signature(bundle['receipt'], key, DOMAIN, READBACK_FIELDS)
    seed = inputs['seed']
    check(value['registration_sha256'] == digest(enrollment) and value['snapshot'] == snapshot
          and value['workspace'] == seed['workspace'] and value['company'] == seed['company']['id']
          and value['attachment'] == seed['attachment']['id'] and value['sha256'] == seed['sha256']
          and set(value['old_credential_denials']) == set(inputs['old'])
          and all(status in (401, 403) for status in value['old_credential_denials'].values())
          and all(value[name] is True for name in ('old_capability_denied', 'fresh_member_company_exact',
                                                   'fresh_member_attachment_exact'))
          and value['native_http'] in ({'company': 200, 'attachment': 200,
                                      'attachment_bytes': len(b64decode(seed['contents'], validate=True)),
                                      'old_capability': denial} for denial in (401, 403))
          and set(value['source_expiry_ns']) == (set(inputs['old']) | {'file_capability'})
          and all(type(expiry) is int and expiry > value['recorded_ns'] for expiry in value['source_expiry_ns'].values())
          and type(value['recorded_ns']) is int and 0 <= time.time_ns() - value['recorded_ns'] <= 30_000_000_000,
          'independent recovery readback differs from the enrolled request')
    return bundle


def source_archive_binding(archive, expected, owner):
    registration = private_json(archive / 'registration.json')
    origin = private_json(archive / 'origin.json')
    trial = private_json(archive / 'credential-trial.json')
    trust = private_json(archive / 'owner-trust.json')
    check({'trust': digest(trust), 'trial': digest(trial), 'registration': digest(registration),
           'origin': digest(origin)} == expected
          and trust['keys']['owner'] == owner.public_bytes_raw().hex() and verify_response(trial, trust),
          'verified Twenty recovery source archive differs')
    return registration, origin, trial


def qualify_recovery(directory, fixture, upstream, attempt, owner, inputs):
    from tools.qualify_twenty_segmented_origin import inspect_layout, qualify, retire

    archive = directory / 'response'
    registration, origin, trial = source_archive_binding(archive, inputs['verified_archive'], owner.public_key())
    signed = registry.verified(registration, owner.public_key())
    source = {'deployment': fixture['deployment_id'], 'registration_sha256': digest(registration),
              'origin_sha256': digest(origin), 'checkpoint_sha256': digest(trial['checkpoint'])}
    check(signed['system_id'] == source['deployment'] and signed['revision'] == 2
          and origin['registration_sha256'] == source['registration_sha256']
          and trial['grant']['value']['origin_sha256'] == source['origin_sha256']
          and inspect_layout(fixture, peer=None) == origin['application'], 'qualified recovery source differs')
    stage = directory / 'recovery'
    stage.mkdir(mode=0o700)
    payload = stage / 'capture'
    payload.mkdir(mode=0o700)
    unpacked = stage / 'unpacked'
    unpacked.mkdir(mode=0o700)
    custody = {'project': 'chakravyuh-twenty-recovery-' + uuid4().hex[:10], 'instance': uuid4().hex, 'state_dir': str(stage)}
    source_payload(fixture, signed, payload)
    snapshot, sealed = capture(custody, payload, source)
    _, holding = backup_store.roots(custody['project'])
    retain_application_custody(directory / 'deployment.env', holding)
    key = Ed25519PublicKey.from_public_bytes(backup_store.private(holding / 'signing.pub').read_bytes())
    validated, verified = restore(custody, snapshot, unpacked, source, key)
    check(verified == sealed['value'], 'verified recovery pair differs')
    attempt.update(twenty_recovery_snapshot=snapshot, twenty_recovery_manifest_sha256=digest(sealed))

    destination = stage / 'destination'
    child = AttemptLedger('twenty-restore-destination', source_revision=attempt.value['source_revision'],
                          source_dirty=attempt.value['source_dirty'], command='qualify_twenty_recovery', directory=stage/'attempts')
    target = None
    result = 'FAIL'
    error_name = None
    try:
        target = prepare_fixture(destination, upstream, 23031, child, publish_origin=False, private_loopback_issuer=True)
        recovery_environment(holding, destination / 'deployment.env')
        witness_key = destination / 'readback.key'
        output = subprocess.check_output([sys.executable, '-m', 'tools.verify_twenty_recovery_native',
                                          '--issue', str(witness_key)], timeout=15)
        public = bytes.fromhex(output.decode('ascii').strip())
        Ed25519PublicKey.from_public_bytes(public)
        write(stage / 'readback.pub', public)
        excluded = {row['native_id'] for row in signed['components'] if row['kind'] == 'storage'}
        initial = start_destination(destination, target, validated, excluded, child)
        state = qualify(target, child, initial, 'provisioner')
        check(state is not None and not set(state['networks'].values()).intersection(origin['application']['networks'].values()),
              'restored deployment is not independently isolated')
        check(set(row['id'] for row in state['services'].values()).isdisjoint(
              row['id'] for row in origin['application']['services'].values()), 'recovery reused a source workload')
        engine = docker.Engine()
        components, relationships = infrastructure(target, state, engine)
        destination_owner = Ed25519PrivateKey.generate()
        control = registry.Registry(destination / 'registry.sqlite', destination_owner.public_key())
        scope = {field: target[field] for field in ('owner', 'project', 'deployment_id')}
        enrollment = docker.enroll(control, engine=engine, owner_key=destination_owner, system_id=target['deployment_id'],
                                   adapter_id=uuid4().hex, revision=1, scope=scope, components=components,
                                   relationships=relationships)
        try:
            bundle = independent_readback(destination, target, state, enrollment, destination_owner.public_key(),
                                          snapshot, inputs, child, witness_key, public)
            native = bundle['receipt']
            envelope = sign({'schema': 'twenty-native-recovery-v1', 'source': source,
                             'destination': target['deployment_id'], 'registration_sha256': digest(enrollment),
                             'snapshot': snapshot, 'manifest_sha256': digest(sealed), 'readback_sha256': digest(native),
                             'witness': bundle['witness'],
                             'destination_owner': destination_owner.public_key().public_bytes_raw().hex()}, owner, DOMAIN)
            write(stage/'destination-registration.json', enrollment)
            write(stage/'native-readback.json', native)
            write(stage/'source-recovery.json', envelope)
            attempt.update(twenty_recovery_sha256=digest(envelope), twenty_recovery_readback_verified=True)
        finally:
            control.retire(target['deployment_id'], 1)
            try:
                control.current(target['deployment_id'])
            except registry.RegistrationDenied as error:
                if str(error) != 'system inactive':
                    raise
                child.update(registration_retired=True)
            else:
                raise RuntimeError('recovery destination registration still active')
        result = 'PASS'
    except Exception as error:
        error_name = type(error).__name__
        raise
    finally:
        try:
            remaining = retire(target) if target is not None else None
        except Exception as error:
            cleanup_error = type(error).__name__
            child.finish('INCOMPLETE', error_type=error_name, cleanup_errors=[cleanup_error])
            attempt.update(twenty_recovery_destination_cleanup=None,
                           twenty_recovery_destination_cleanup_error=cleanup_error)
            raise
        else:
            child.finish(result, error_type=error_name,
                         cleanup_remaining={'destination': remaining} if remaining is not None else None)
            attempt.update(twenty_recovery_destination_cleanup=remaining)
            if result == 'PASS':
                attempt.update(twenty_recovery_verified=True)
