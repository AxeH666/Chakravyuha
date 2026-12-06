"""Run ordinary native agent reads through an isolated telemetry outage."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
from http.client import HTTPException
import json
import os
from pathlib import Path
import secrets
import sqlite3
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import agent_authority, demo_native, runtime
from chakravyuh.adapters import docker, registry
from chakravyuh.agent_authority_runtime import AgentJournal
from chakravyuh.agent_monitor import AgentFeedCollector, AgentSourceEvidence, _checkpoint
from chakravyuh.attempts import AttemptLedger
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.decision_log import STATE_DOMAIN
from chakravyuh.evidence import authentic, canonical, digest, signed
from chakravyuh.feed_health import DOMAIN, Feed, FeedHealth
from chakravyuh.incident_report import verify_stream
from tools import qualify_docker_observation as fixture
from tools.qualification_clock import preflight


PHASES = ('before', 'during', 'after')


def wait_for(path, seconds=20):
    deadline = time.monotonic() + seconds
    while not path.is_file():
        if time.monotonic() >= deadline:
            raise TimeoutError('scoped continuity phase did not complete')
        time.sleep(.05)


def publish(path, value):
    partial = path.with_suffix('.pending')
    fixture.write(partial, value)
    partial.rename(path)


def receive(config):
    """Run in the isolated telemetry process without a daemon socket."""
    root = Path('/journal')
    signer = Ed25519PrivateKey.generate()
    feed = Feed(config['owner_id'], config['system'], config['source_id'], signer.public_key())
    context = docker.client_context(Path('/keys'))
    collector = AgentFeedCollector(registration=config['registration'], component='authorizer', feed=feed,
        owner_public=Ed25519PublicKey.from_public_bytes(bytes.fromhex(config['owner'])),
        observation_public=Ed25519PublicKey.from_public_bytes(bytes.fromhex(config['producer'])),
        journal_public=Ed25519PublicKey.from_public_bytes(bytes.fromhex(config['native_witness'])),
        task_configuration='/task-config/agent-grants.json', task_pin=config['task_pin'],
        journal_path='/task-journal/decisions.sqlite', source_evidence_path=root / 'source-evidence.sqlite',
        signer=signer, host='adapter-host', port=8443, context=context)
    journal = FeedHealth(root / 'feeds.sqlite', [feed])
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            status, _ = docker.request('adapter-host', 8443, context, 'describe')
            if status == 200:
                break
        except (OSError, HTTPException):
            pass
        time.sleep(.05)
    else:
        raise TimeoutError('scoped monitor did not become ready')
    publish(root / 'signer.json', {'public': feed.key.public_bytes_raw().hex()})
    for sequence, phase in enumerate(PHASES, start=1):
        wait_for(root / (phase + '.request'), seconds=45)
        receipt = collector.sample(1, sequence)
        outcome = journal.record(receipt)
        publish(root / (phase + '.json'), dict(receipt=receipt, outcome=outcome,
            health=journal.describe(feed.identity[:2], config['task_pin'])))
    publish(root / 'source-evidence.json', collector.source_evidence.entries())


def ordinary_read(native, label):
    actor = 'service-a'
    binding = native.workers[actor]
    key = native.keys[actor]
    nonce = secrets.token_hex(16)
    call = signed(dict(execution=binding['execution'], task=binding['task'], nonce=nonce,
        note='Ordinary monitored fixture read', resource=binding['resource'], action='read'), key)
    packet = signed(dict(schema='agent-pipe-v1', binding=digest(binding), execution=binding['execution'],
        task=binding['task'], nonce=nonce, sequence=3, kind='tool', payload=call), key)
    proof = agent_authority.header(binding['task'], packet)
    receipt = native.request(label, actor, binding['resource'], proof)['observation']
    value = authentic(receipt, native.observer.public_key())
    if value['status'] != 200 or value['record'] != digest(native.records[binding['resource']]):
        raise ValueError('legitimate native workflow did not return the expected record')
    return value


def prepare_monitor(native, scope):
    for name in ('owner', 'pki', 'helper', 'observer', 'task-config'):
        (scope / name).mkdir(mode=0o700)
    fixture.pki(scope / 'pki', roles=('server', 'observer'))
    signer = Ed25519PrivateKey.generate()
    fixture.write(scope / 'pki/server/observation.key', signer.private_bytes_raw())
    fixture.write(scope / 'owner/owner.pub', native.owner.public_key().public_bytes_raw())
    fixture.write(scope / 'task-config/agent-grants.json', (native.policy / 'agent-grants.json').read_bytes())
    owner = native.owner.public_key()
    deployment = native.manifest['instance']
    authority = registry.Registry(scope / 'owner/registry.sqlite', owner)
    enrollment = docker.enroll(authority, engine=docker.Engine(), owner_key=native.owner,
        system_id=deployment, adapter_id=uuid.uuid4().hex, revision=1,
        scope=dict(owner=runtime.OWNER, deployment_id=deployment, project=native.manifest['project']),
        components=[dict(id='authorizer', kind='workload', native_id=native.cid('authorizer'))], relationships=[])
    labels = ['--label', 'io.chakravyuh.owner=local-poc', '--label', 'io.chakravyuh.instance=' + scope.name]
    isolate = ['--pull', 'never', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
               '--user', f'{os.getuid()}:{os.getgid()}', '--pids-limit', '32', '--memory', '128m', '--memory-swap', '128m']

    def mount(source, dest, *, writable=False):
        return ['--mount', f'type=bind,src={source},dst={dest}' + ('' if writable else ',readonly')]

    code = [*mount(runtime.ROOT / 'chakravyuh', '/opt/chakra/chakravyuh'),
            *mount(runtime.ROOT / 'runtime', '/opt/chakra/runtime')]
    network = fixture.run('docker', 'network', 'create', '--internal', *labels, 'stage4-active-' + scope.name[:12])
    helper = fixture.run('docker', 'run', '-d', *isolate, *labels, *code, '--network', network,
        '--network-alias', 'adapter-host', '--group-add', str(os.stat('/var/run/docker.sock').st_gid),
        *mount('/var/run/docker.sock', '/var/run/docker.sock'), *mount(scope / 'owner', '/owner'),
        *mount(scope / 'pki/server', '/keys'), *mount(scope / 'helper', '/state', writable=True),
        '--entrypoint', 'python', fixture.IMAGE, '-m', 'runtime.docker_adapter_host',
        '--registry', '/owner/registry.sqlite', '--owner-public', '/owner/owner.pub',
        '--system', deployment, '--keys', '/keys', '--state', '/state')
    observer = fixture.run('docker', 'run', '-d', *isolate, *labels, *code, '--network', network,
        *mount(runtime.ROOT / 'tools', '/opt/chakra/tools'), *mount(scope / 'pki/observer', '/keys'),
        *mount(scope / 'task-config', '/task-config'), *mount(native.journal, '/task-journal'),
        *mount(scope / 'observer', '/journal', writable=True), '--entrypoint', 'python', fixture.IMAGE,
        '-c', 'import time; time.sleep(180)')
    fixture.owned(helper, scope.name)
    actual = fixture.owned(observer, scope.name)
    if any(row['RW'] != (row['Destination'] == '/journal') for row in actual['Mounts']) or {
            row['Destination'] for row in actual['Mounts']} != {
                '/opt/chakra/chakravyuh', '/opt/chakra/runtime', '/opt/chakra/tools', '/keys',
                '/task-config', '/task-journal', '/journal'}:
        raise ValueError('continuity observer privileges differ')
    config = dict(owner=owner.public_bytes_raw().hex(), owner_id=sha256(owner.public_bytes_raw()).hexdigest(),
        producer=signer.public_key().public_bytes_raw().hex(), registration=enrollment, system=deployment,
        source_id=uuid.uuid4().hex, task_pin=digest(native.root_registry),
        native_witness=native.witness.public_key().public_bytes_raw().hex())
    fixture.write(scope / 'observer-config.json', config)
    return network, observer, config


def verify_owned_network(network, instance):
    info, = json.loads(fixture.run('docker', 'network', 'inspect', network))
    if (info['Id'] != network or not info['Internal'] or info['Labels'].get('io.chakravyuh.owner') != 'local-poc'
            or info['Labels'].get('io.chakravyuh.instance') != instance):
        raise ValueError('continuity network scope differs')


def records(path, statement):
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=1)) as db:
        db.execute('PRAGMA query_only=ON')
        return db.execute(statement).fetchall()


def readback(scope, config, feed_key, native):
    """Reconcile persisted monitor records and the independent source journals."""
    root = scope / 'observer'
    observations = {}
    raw_rows = records(root / 'feeds.sqlite', 'SELECT envelope,digest,received_ns FROM observation ORDER BY sequence')
    if len(raw_rows) != len(PHASES):
        raise ValueError('persisted active feed case count differs')
    for sequence, (phase, (raw, reference, received)) in enumerate(zip(PHASES, raw_rows), start=1):
        frame = json.loads(raw)
        view = json.loads((root / f'{phase}.json').read_bytes())
        value = authentic(frame, feed_key, domain=DOMAIN)
        if (canonical(frame).decode() != raw or digest(frame) != reference or view['receipt'] != frame
                or value['epoch'] != 1 or value['sequence'] != sequence
                or view['health']['feeds'][0]['received_ns'] != received):
            raise ValueError('persisted active feed receipt differs')
        observations[phase] = value, received

    producer = Ed25519PublicKey.from_public_bytes(bytes.fromhex(config['producer']))
    db = scope / 'helper/observations.sqlite'
    rows = [json.loads(row[0]) for row in records(db, 'SELECT envelope FROM journal ORDER BY sequence')]
    raw_tip, = records(db, 'SELECT envelope FROM tip WHERE id=1')[0]
    tip = authentic(json.loads(raw_tip), producer, domain=STATE_DOMAIN)
    verify_stream(rows, producer, docker.OBSERVATION_DOMAIN, {'count': tip['sequence'], 'head': tip['tail']})
    native_observations = {digest(row): row for row in rows}

    sources = json.loads((root / 'source-evidence.json').read_bytes())
    verify_stream(sources, feed_key, AgentSourceEvidence.domain, {'count': 2, 'head': digest(sources[-1])})
    archived = {digest(row['value']['decision']): row['value']['decision'] for row in sources}
    checkpoints = {}
    used = set()
    for phase in ('before', 'after'):
        value, received = observations[phase]
        evidence = archived[value['evidence_sha256']]
        reference = evidence['issuer_observation']
        observation = docker.verify_observation(native_observations[reference], producer, config['registration'],
                                                now_ns=received, max_age_seconds=5)
        if (reference in used or evidence['task_configuration'] != config['task_pin']
                or observation['component_id'] != 'authorizer' or observation['identity'] != 'matched'
                or observation['state'] != 'running' or observation['recorded_ns'] < value['observed_ns']):
            raise ValueError('native active source readback differs')
        used.add(reference)
        checkpoints[phase] = authentic(evidence['native_checkpoint'], native.witness.public_key(), domain=STATE_DOMAIN)
    if used != native_observations.keys():
        raise ValueError('native active source observation set differs')
    return checkpoints


def collect(native, scope):
    network, observer, config = prepare_monitor(native, scope)
    root = scope / 'observer'
    code = ('import json,sys; from tools.qualify_stage4_live_agent import receive; '
            'receive(json.load(sys.stdin))')
    result = {}
    bounds = {}
    with ThreadPoolExecutor(1) as supervisor:
        worker = supervisor.submit(fixture.run, 'docker', 'exec', '-i', observer, 'python', '-c', code,
                                   input=json.dumps(config).encode(), timeout=150)
        wait_for(root / 'signer.json')
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(json.loads((root / 'signer.json').read_bytes())['public']))

        def measure(phase, expected):
            business = ordinary_read(native, phase)
            publish(root / (phase + '.request'), {'phase': phase})
            path = root / (phase + '.json')
            wait_for(path)
            report = json.loads(path.read_bytes())
            receipt = authentic(report['receipt'], key, domain=DOMAIN)
            health, = report['health']['feeds']
            if (report['outcome'] != 'recorded' or receipt['state'] != expected
                    or receipt['system_id'] != config['system'] or receipt['owner_id'] != config['owner_id']
                    or receipt['source_id'] != config['source_id'] or receipt['binding_sha256'] != config['task_pin']
                    or report['health']['current_protection'] != 'unknown'
                    or health['state'] != ('healthy' if expected == 'ready' else 'unknown')):
                raise ValueError('continuity sample differed')
            result[phase] = {'native_status': business['status'], 'monitor_state': health['state'],
                             'correlation': business['correlation'], 'evidence_sha256': receipt['evidence_sha256']}
            bounds[phase] = (business['start_ns'], business['end_ns'])

        measure('before', 'ready')
        fixture.owned(observer, scope.name)
        verify_owned_network(network, scope.name)
        fixture.run('docker', 'network', 'disconnect', network, observer)
        disconnected = time.monotonic_ns()
        detached_wall = time.time_ns()
        publish(root / 'link-down.json', dict(wall_ns=detached_wall, monotonic_ns=disconnected))
        try:
            time.sleep(15)
            measure('during', 'unavailable')
            time.sleep(max(0, 30 - (time.monotonic_ns() - disconnected) / 1e9))
        finally:
            fixture.owned(observer, scope.name)
            verify_owned_network(network, scope.name)
            fixture.run('docker', 'network', 'connect', network, observer)
        restored = time.monotonic_ns()
        restored_wall = time.time_ns()
        publish(root / 'link-up.json', dict(wall_ns=restored_wall, monotonic_ns=restored))
        measure('after', 'ready')
        recovery = time.monotonic_ns() - restored
        worker.result()
    entries = AgentJournal(native.journal / 'decisions.sqlite', native.witness).entries()
    binding = native.workers['service-a']
    authenticated_outputs = {entry['value']['decision']['correlation']: entry['value']['sequence'] for entry in entries
        if entry['value']['decision']['stage'] == 'output' and entry['value']['decision']['verdict'] == 'allowed'
        and entry['value']['decision']['principal'] == binding['principal']
        and entry['value']['decision']['resource'] == binding['resource']
        and entry['value']['decision']['context']['task'] == binding['task']}
    checkpoints = readback(scope, config, key, native)
    retained = {phase: authenticated_outputs[result[phase]['correlation']] for phase in PHASES}
    for phase in ('before', 'after'):
        checkpoint = checkpoints[phase]
        head = checkpoint['sequence']
        _, verified = _checkpoint(native.journal / 'decisions.sqlite', native.witness.public_key(),
                                  config['system'], (head, checkpoint['tail']))
        if head < retained[phase] or verified[0] < head or digest(entries[head - 1]) != checkpoint['tail']:
            raise ValueError('monitor did not retain current native workflow evidence')
    if (recovery > 15_000_000_000 or restored - disconnected < 30_000_000_000
            or not bounds['before'][1] <= detached_wall <= bounds['during'][0] <= bounds['during'][1]
            <= restored_wall <= bounds['after'][0]):
        raise ValueError('workflow evidence or recovery budget differs')
    return dict(phases=result, recovery_ns=recovery, disconnected_ns=restored - disconnected,
                signed_native_records=len(entries))


def cleanup_observer(scope):
    selector = 'label=io.chakravyuh.instance=' + scope.name
    for container in fixture.run('docker', 'ps', '-aq', '--no-trunc', '--filter', selector).split():
        fixture.owned(container, scope.name)
        fixture.run('docker', 'rm', '-f', container)
    for network in fixture.run('docker', 'network', 'ls', '-q', '--no-trunc', '--filter', selector).split():
        verify_owned_network(network, scope.name)
        fixture.run('docker', 'network', 'rm', network)
    return dict(containers=fixture.run('docker', 'ps', '-aq', '--filter', selector).split(),
                networks=fixture.run('docker', 'network', 'ls', '-q', '--filter', selector).split())


def main():
    from tools.agent_api_lab import Native
    from tools.application_profiles import save_private

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--clock-preflight', type=Path, required=True)
    parser.add_argument('--packages', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to(runtime.ROOT / '.local'):
        raise ValueError('private continuity output must be under .local')
    image = 'sha256:d42f4912610156e8c1a165307d81b1085b6c500b8cf9a709df6ef6e6d20a5469'
    pin = preflight(args.clock_preflight)
    output.mkdir(mode=0o700)
    telemetry = output / uuid.uuid4().hex
    telemetry.mkdir(mode=0o700)
    fixture.FAILURES = output
    attempt = AttemptLedger('stage4-agent-monitor-continuity', source_revision=fixture.run('git', 'rev-parse', 'HEAD'),
        source_dirty=bool(fixture.run('git', 'status', '--porcelain')), command='qualify_stage4_live_agent',
        directory=output / 'attempts')
    os.environ.pop('DOCKER_CONTEXT', None)
    os.environ['DOCKER_HOST'] = 'unix:///var/run/docker.sock'
    clock = DeadlineEpoch()
    native = None
    result = dict(status='INCOMPLETE', source=fixture.run('git', 'rev-parse', 'HEAD'),
                  clock_preflight_sha256=pin, image=image, remote_inference_calls=0)
    try:
        epoch = clock.challenge()
        deadline = time.time_ns() + 600_000_000_000
        native = Native(output, image, args.packages, lambda: clock.check(epoch, deadline), attempt)
        native.overlay['services']['authorizer']['image'] = 'chakravyuh-agent-reporting@' + image
        save_private(native.state / 'demo-compose.json', native.overlay)
        native.start()
        result.update(collect(native, telemetry), status='PASS')
    except Exception as error:
        result['error_type'] = type(error).__name__
        raise
    finally:
        errors = []
        remaining = {}
        try:
            remaining['observer'] = cleanup_observer(telemetry)
        except (OSError, ValueError, RuntimeError) as error:
            errors.append(type(error).__name__)
        try:
            if native is not None:
                native.export()
        except (OSError, ValueError, RuntimeError) as error:
            errors.append('evidence:' + type(error).__name__)
        try:
            manifest = attempt.value.get('fixture')
            if manifest is not None:
                demo_native.cleanup(manifest)
                remaining['native'] = {key: demo_native.owned_ids(manifest, key[:-1]) for key in ('containers', 'networks')}
        except (OSError, ValueError, RuntimeError) as error:
            errors.append(type(error).__name__)
        finally:
            clock.close()
            for actor in ('service-a', 'service-b', 'delegated-b'):
                (output / actor / 'dispatch.key').unlink(missing_ok=True)
            result['cleanup'] = dict(remaining=remaining, errors=errors)
            result['planned_phases'] = list(PHASES)
            result['attempted_phases'] = [phase for phase in PHASES if (output / (phase + '-request.json')).is_file()]
            if errors or any(items for scope in remaining.values() for items in scope.values()):
                result['status'] = 'INCOMPLETE'
            fixture.write(output / 'result.json', result)
            attempt.finish('PASS' if result['status'] == 'PASS' else 'FAIL', error_type=result.get('error_type'),
                           cleanup_errors=errors, cleanup_remaining=remaining)
    raise SystemExit(result['status'] != 'PASS')


if __name__ == '__main__':
    os.umask(0o077)
    main()
