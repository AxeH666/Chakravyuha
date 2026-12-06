"""Exercise native monitoring feeds on owned local Docker fixtures."""

import argparse
from hashlib import sha256
from http.client import HTTPException
import json
import multiprocessing
import os
from pathlib import Path
import statistics
import sys
from threading import Event, Thread
import time
import traceback
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import agent_authority
from chakravyuh.adapters import docker, registry
from chakravyuh.agent_monitor import AgentFeedCollector, AgentSourceEvidence, _checkpoint
from chakravyuh.decision_log import ZERO
from chakravyuh.evidence import authentic, digest, signed
from chakravyuh.feed_collector import DockerFeedCollector
from chakravyuh.feed_health import DOMAIN, Feed, FeedHealth
from chakravyuh.incident_report import verify_stream
from tools import qualify_docker_observation as fixture
from tools.qualify_feed_faults import check_faults, verify_fault_journals


WORKLOAD_IMAGE = 'chakravyuh-agent-qualified-evidence@' + fixture.IMAGE


def agent_profile(output, owner, deployment):
    """Prepare a quiet native task process with no session or business access."""
    journal = output / 'agent-journal'
    policy = output / 'agent-policy'
    for directory in journal, policy:
        directory.mkdir(mode=0o700)
    witness = Ed25519PrivateKey.generate()
    now = time.time_ns()
    rows = []
    for name, resource in (('service-a', 'customer_a'), ('service-b', 'billing_b')):
        rows.append(dict(agent=name, key=Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
            principal=name, initiating_principal=owner.public_key().public_bytes_raw().hex(),
            execution=uuid.uuid4().hex, session=uuid.uuid4().hex, family=uuid.uuid4().hex, epoch=1,
            task=uuid.uuid4().hex, resource=resource, deployment=deployment, audience=agent_authority.AUDIENCE,
            issued_ns=now, expires_ns=now + 600_000_000_000, delegates=[]))
    configuration = signed(dict(schema='agent-task-roots-v1', deployment=deployment, audience=agent_authority.AUDIENCE,
        agents={row['agent']: row['key'] for row in rows}, roots={row['task']: row for row in rows}),
        owner, domain=agent_authority.ROOT_DOMAIN)
    fixture.write(policy / 'agent-owner.pub', owner.public_key().public_bytes_raw())
    fixture.write(policy / 'agent-witness.key', witness.private_bytes_raw())
    fixture.write(policy / 'agent-grants.json', configuration)
    return {'task_pin': digest(configuration), 'journal_public': witness.public_key().public_bytes_raw().hex()}


def observe(config):
    registration = config['registration']
    owner = Ed25519PublicKey.from_public_bytes(bytes.fromhex(config['owner']))
    producer = Ed25519PublicKey.from_public_bytes(bytes.fromhex(config['producer']))
    signer = Ed25519PrivateKey.generate()
    feed = Feed(config['owner_id'], registration['value']['system_id'], config['source_id'], signer.public_key())
    fixture.write(Path('/journal/feed-public.json'), {'public': feed.key.public_bytes_raw().hex()})
    journal = FeedHealth(Path('/journal/feeds.sqlite'), [feed])
    binding = config.get('task_pin', digest(registration))

    def client(role):
        arguments = dict(registration=registration, owner_public=owner, observation_public=producer,
            component=config['component'], feed=feed, signer=signer, host='adapter-host', port=8443,
            context=docker.client_context(Path('/keys') / role))
        if 'task_pin' in config:
            return AgentFeedCollector(**arguments, task_configuration='/task-config/agent-grants.json',
                task_pin=binding, journal_path='/task-journal/decisions.sqlite',
                source_evidence_path='/journal/source-evidence.sqlite', journal_public=
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(config['journal_public'])))
        return DockerFeedCollector(**arguments)

    observer, outsider = client('observer'), client('outsider')
    context = docker.client_context(Path('/keys/observer'))
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            status, description = docker.request('adapter-host', 8443, context, 'describe')
            if status == 200 and description['registration_sha256'] == digest(registration):
                break
        except (OSError, HTTPException):
            pass
        time.sleep(0.2)
    else:
        raise RuntimeError('native monitoring prerequisites unavailable')
    responses = []
    delay = (config['scheduled_ns'] - time.time_ns()) / 1e9 if config.get('scheduled_ns') else 0
    if delay < 0:
        raise RuntimeError('source missed the frozen observation window')
    started = time.monotonic() + delay
    for sequence in range(1, config['samples'] + 1):
        target = started + 5 * (sequence - 1)
        time.sleep(max(0, target - time.monotonic()))
        offset = time.monotonic() - target
        receipt = observer.sample(1, sequence)
        status = journal.record(receipt)
        view = journal.describe(feed.identity[:2], binding)
        responses.append({'receipt': receipt, 'record': status, 'view': view, 'schedule_lag_s': offset})
    for offset, collector in enumerate((outsider, observer), start=1):
        receipt = collector.sample(1, config['samples'] + offset)
        status = journal.record(receipt)
        view = journal.describe(feed.identity[:2], binding)
        responses.append({'receipt': receipt, 'record': status, 'view': view})
    result = {'feed_public': feed.key.public_bytes_raw().hex(), 'responses': responses}
    if config.get('faults'):
        result['faults'] = check_faults(client, feed, signer, binding)
    if 'task_pin' in config:
        result['source_evidence'] = observer.source_evidence.entries()
    return result


def toggle_fixture_network(output, network, observer, instance, cancelled, errors):
    """Disconnect only this qualification observer from its private network."""
    deadline = time.monotonic() + 420
    control = output / 'observer'

    def signal(name):
        pending = control / (name + '.tmp')
        fixture.write(pending, {'wall_ns': time.time_ns(), 'monotonic_ns': time.monotonic_ns()})
        return pending.rename(control / name)

    try:
        while not (control / 'disconnect-request').exists():
            if cancelled.wait(.05):
                return
            if time.monotonic() >= deadline:
                raise TimeoutError('fixture disconnect was not requested')
        fixture.owned(observer, instance)
        info = json.loads(fixture.run('docker', 'network', 'inspect', network))[0]
        labels = info['Labels']
        if (info['Id'] != network or not info['Internal'] or labels.get('io.chakravyuh.owner') != 'local-poc'
                or labels.get('io.chakravyuh.instance') != instance):
            raise ValueError('fixture network scope differs')
        fixture.run('docker', 'network', 'disconnect', network, observer)
        signal('link-down')
        cancelled.wait(30)
        fixture.owned(observer, instance)
        fixture.run('docker', 'network', 'connect', network, observer)
        signal('link-up')
    except (OSError, ValueError, RuntimeError) as error:
        errors.append(type(error).__name__)


def qualify(samples, report, *, agent=False, owner=None, scheduled_ns=None, faults=False, reservation=None):
    if report.exists():
        raise FileExistsError('fresh qualification output required')
    if reservation is None:
        instance = uuid.uuid4().hex
        system = instance if agent else uuid.uuid4().hex
    else:
        instance, system = reservation
    if not registry.identifier(instance) or not registry.identifier(system) or (agent and instance != system):
        raise ValueError('invalid fixture reservation')
    output = report.parent / instance
    output.mkdir(mode=0o700)
    fixture.FAILURES = output
    run = fixture.run
    owner, producer = owner or Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    private_dirs = ('pki', 'config', 'helper', 'observer')
    for directory in private_dirs:
        (output / directory).mkdir(mode=0o700)
    fixture.pki(output / 'pki', roles=('server', 'observer', 'outsider'))
    fixture.write(output / 'pki/server/observation.key', producer.private_bytes_raw())
    fixture.write(output / 'config/owner.pub', owner.public_key().public_bytes_raw())
    registry_path = output / 'config/registry.sqlite'
    control = registry.Registry(registry_path, owner.public_key())
    component = 'authorizer' if agent else 'workload'
    result = {'status': 'INCOMPLETE', 'source_revision': run('git', 'rev-parse', 'HEAD'),
              'source_dirty': bool(run('git', 'status', '--porcelain')), 'image': WORKLOAD_IMAGE,
              'requested_steady': samples, 'checks': {}, 'profile': 'quiet-native-agent' if agent else 'software-workload',
              'scheduled_ns': scheduled_ns, 'owner_sha256': sha256(owner.public_key().public_bytes_raw()).hexdigest()}
    labels = ['--label', 'io.chakravyuh.owner=local-poc', '--label', 'io.chakravyuh.instance=' + instance]
    isolation = ['--pull', 'never', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
                 '--user', '1000:1000', '--pids-limit', '32', '--memory', '128m', '--memory-swap', '128m']

    def mount(source, destination, read_only=True):
        return ['--mount', f'type=bind,src={source},dst={destination}' + (',readonly' if read_only else '')]

    try:
        network = run('docker', 'network', 'create', '--internal', *labels, 'stage4-feed-' + instance[:12])
        code = [*mount(fixture.ROOT / 'chakravyuh', '/opt/chakra/chakravyuh'),
                *mount(fixture.ROOT / 'runtime', '/opt/chakra/runtime')]
        command = 'import time; time.sleep(900)'
        mounts, observer_mounts, profile = [], [], {}
        if agent:
            profile = agent_profile(output, owner, instance)
            mounts = [*code, *mount(output / 'agent-policy', '/run/agent-policy'),
                      *mount(output / 'agent-journal', '/run/agent-journal', False)]
            safe_config = output / 'agent-read-config'
            safe_config.mkdir(mode=0o700)
            fixture.write(safe_config / 'agent-grants.json', (output / 'agent-policy/agent-grants.json').read_bytes())
            observer_mounts = [*mount(safe_config, '/task-config'), *mount(output / 'agent-journal', '/task-journal')]
            command = ('import sys,time; from chakravyuh.agent_authority_runtime import TaskAuthority; '
                       'authority=TaskAuthority("/run/agent-policy",sys.argv[1],'
                       '"/run/agent-journal/decisions.sqlite", registry=None); time.sleep(900)')
        workload = run('docker', 'run', '-d', *isolation, *labels, '--network', 'none',
            '--label', 'com.docker.compose.project=stage4-feed', '--label', 'com.docker.compose.service=' + component,
            *mounts, '--entrypoint', 'python', WORKLOAD_IMAGE, '-c', command, instance)
        fixture.owned(workload, instance)
        if agent:
            limit = time.monotonic() + 10
            while not (output / 'agent-journal/decisions.sqlite').is_file() and time.monotonic() < limit:
                time.sleep(.05)
        registration = docker.enroll(control, engine=docker.Engine(), owner_key=owner,
            system_id=system, adapter_id=uuid.uuid4().hex, revision=1,
            scope={'owner': 'local-poc', 'deployment_id': instance, 'project': 'stage4-feed'},
            components=[{'id': component, 'kind': 'workload', 'native_id': workload}], relationships=[])
        helper = run('docker', 'run', '-d', *isolation, *labels, *code, '--network', network,
            '--network-alias', 'adapter-host', '--group-add', str(os.stat('/var/run/docker.sock').st_gid),
            *mount('/var/run/docker.sock', '/var/run/docker.sock'), *mount(output / 'config', '/config'),
            *mount(output / 'pki/server', '/keys'), *mount(output / 'helper', '/state', False),
            '--entrypoint', 'python', fixture.IMAGE, '-m', 'runtime.docker_adapter_host',
            '--registry', '/config/registry.sqlite', '--owner-public', '/config/owner.pub',
            '--system', system, '--keys', '/keys', '--state', '/state')
        observer = run('docker', 'run', '-d', *isolation, *labels, *code, *observer_mounts, '--network', network,
            *mount(fixture.ROOT / 'tools', '/opt/chakra/tools'), *mount(output / 'pki/observer', '/keys/observer'),
            *mount(output / 'pki/outsider', '/keys/outsider'), *mount(output / 'observer', '/journal', False),
            '--entrypoint', 'python', fixture.IMAGE, '-c', 'import time; time.sleep(900)')
        helper_info, observer_info = fixture.owned(helper, instance), fixture.owned(observer, instance)
        config = {'registration': registration, 'owner': owner.public_key().public_bytes_raw().hex(),
                  'producer': producer.public_key().public_bytes_raw().hex(), 'source_id': uuid.uuid4().hex,
                  'owner_id': sha256(owner.public_key().public_bytes_raw()).hexdigest(), 'samples': samples,
                  'component': component, 'scheduled_ns': scheduled_ns, 'faults': faults, **profile}
        if reservation is not None:
            fixture.write(output / 'observer-config.json', config)
        command = ('import json,sys; from tools.qualify_docker_feed import observe; '
                   'print(json.dumps(observe(json.load(sys.stdin))))')
        wait = max(0, (scheduled_ns - time.time_ns()) / 1e9) if scheduled_ns is not None else 0
        if faults:
            cancelled, link_errors = Event(), []
            helper_thread = Thread(target=toggle_fixture_network,
                args=(output, network, observer, instance, cancelled, link_errors))
            helper_thread.start()
        try:
            observed = json.loads(run('docker', 'exec', '-i', observer, 'python', '-c', command,
                                      input=json.dumps(config).encode(), timeout=samples * 5 + (210 if faults else 25) + wait))
        finally:
            if faults:
                cancelled.set()
                helper_thread.join()
        if faults:
            result['checks']['owned_network_fault_driver'] = not link_errors
        fixture.write(output / 'collector-private.json', observed)
        native_log = docker.ObservationLog(output / 'helper/observations.sqlite', producer)
        native = {digest(item): item for item in native_log.entries()}
        binding = profile.get('task_pin', digest(registration))
        feed_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(observed['feed_public']))
        if agent:
            tip, head = _checkpoint(output / 'agent-journal/decisions.sqlite',
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(profile['journal_public'])), system, (0, ZERO))
            result['checks']['intentionally_quiet_native_journal'] = head == (0, ZERO)
            native = {digest({'issuer_observation': reference, 'task_configuration': binding,
                              'native_checkpoint': tip}): item for reference, item in native.items()}
            sources = observed['source_evidence']
            verify_stream(sources, feed_key, AgentSourceEvidence.domain,
                          {'count': len(sources), 'head': digest(sources[-1]) if sources else ZERO})
            references = [digest(row['value']['decision']) for row in sources]
            result['checks']['source_evidence_retained'] = len(references) == len(native) and set(references) == native.keys()
        result['steady'] = []
        expected_mounts = {'/opt/chakra/chakravyuh', '/opt/chakra/runtime', '/opt/chakra/tools',
                           '/keys/observer', '/keys/outsider', '/journal'}
        if agent:
            expected_mounts.update({'/task-config', '/task-journal'})
        result['checks']['observer_no_authority_mounts'] = (
            {m['Destination'] for m in observer_info['Mounts']} == expected_mounts
            and all(m['RW'] == (m['Destination'] == '/journal') for m in observer_info['Mounts']))
        result['checks']['helper_read_only'] = '--enable-stop' not in helper_info['Args']
        result['checks']['native_journal_verified'] = native_log.verify(producer.public_key())
        result['checks']['all_opportunities_retained'] = len(observed['responses']) == samples + 2
        used_references = set()
        for index, response in enumerate(observed['responses'], start=1):
            value = authentic(response['receipt'], feed_key, domain=DOMAIN)
            health = response['view']['feeds'][0]
            reference = value['evidence_sha256']
            valid = (response['record'] == 'recorded' and response['view']['current_protection'] == 'unknown'
                     and value['epoch'] == 1 and value['sequence'] == index
                     and (value['owner_id'], value['system_id'], value['source_id']) ==
                     (config['owner_id'], system, config['source_id']) and value['binding_sha256'] == binding)
            reason = 'permission_denied' if index == samples + 1 else None
            if reason is None and reference in native:
                native_value = docker.verify_observation(native[reference], producer.public_key(), registration,
                    now_ns=health['received_ns'], max_age_seconds=5)
                valid &= (reference not in used_references and native_value['component_id'] == component
                          and native_value['state'] == 'running' and native_value['identity'] == 'matched'
                          and value['observed_ns'] <= native_value['recorded_ns']
                          <= native_value['received_ns'] <= health['received_ns'])
                used_references.add(reference)
            else:
                valid &= reason is not None and reference is None
            valid &= health['reason'] == reason and health['state'] == ('healthy' if reason is None else 'unknown')
            if index <= samples:
                lag_ms = (health['received_ns'] - value['observed_ns']) / 1_000_000
                schedule_lag_s = response['schedule_lag_s']
                valid &= 0 <= schedule_lag_s < 5 and 0 <= lag_ms <= 5000
                if scheduled_ns is not None:
                    target_ns = scheduled_ns + (index - 1) * 5_000_000_000
                    valid &= 0 <= value['observed_ns'] - target_ns < 5_000_000_000
                result['steady'].append({'sequence': index, 'lag_ms': lag_ms,
                                         'signed_observed_ns': value['observed_ns'],
                                         'schedule_lag_ms': schedule_lag_s * 1000, 'verified': valid})
            else:
                result['checks']['role_denial' if reason else 'observer_recovery'] = valid
        lags = sorted(item['lag_ms'] for item in result['steady'])
        result['lag_ms'] = {'p50': statistics.median(lags), 'p95': lags[(95 * len(lags) + 99) // 100 - 1], 'max': max(lags)}
        result['checks']['steady_verified'] = len(lags) == samples and all(item['verified'] for item in result['steady'])
        fault_ready = 0
        if faults:
            cases = observed['faults']['cases']
            cases['quiet_healthy'] = {'passed': result['checks']['steady_verified']}
            cases['permission_denial'] = {'passed': result['checks']['role_denial'] and result['checks']['observer_recovery']}
            result['fault_cases'] = cases
            result['checks']['fault_cases_verified'] = len(cases) == 9 and all(case['passed'] for case in cases.values())
            result['reconciled_fault_journal_entries'] = verify_fault_journals(output / 'observer', feed_key,
                (config['owner_id'], system, config['source_id']), binding, observed['faults'])
            for receipt in observed['faults']['receipts']:
                value = authentic(receipt, feed_key, domain=DOMAIN)
                if value['state'] != 'ready':
                    continue
                reference = value['evidence_sha256']
                row = native[reference]
                decision = row['value']['decision']
                valid = docker.verify_observation(row, producer.public_key(), registration,
                    now_ns=decision['received_ns'], max_age_seconds=5)
                if (reference in used_references or valid['component_id'] != component
                        or valid['identity'] != 'matched' or valid['state'] != 'running'
                        or not 0 <= valid['recorded_ns'] - value['observed_ns'] <= 5_000_000_000
                        or value['binding_sha256'] != binding
                        or (value['owner_id'], value['system_id'], value['source_id']) !=
                           (config['owner_id'], system, config['source_id'])):
                    raise ValueError('fault receipt does not match its native source')
                used_references.add(reference)
                fault_ready += 1
        result['checks']['one_native_observation_per_ready_sample'] = (
            len(used_references) == samples + 1 + fault_ready and used_references == native.keys())
        result['status'] = 'PASS' if all(result['checks'].values()) else 'FAIL'
    except Exception as error:
        result['error_type'] = type(error).__name__
        fixture.write(output / 'qualification-failure.txt', traceback.format_exc().encode())
    finally:
        errors = []
        for cid in run('docker', 'ps', '-aq', '--no-trunc', '--filter', 'label=io.chakravyuh.instance=' + instance).split():
            try:
                fixture.owned(cid, instance)
                run('docker', 'rm', '-f', cid)
            except RuntimeError:
                errors.append('container_cleanup')
        for network_id in run('docker', 'network', 'ls', '-q', '--no-trunc',
                              '--filter', 'label=io.chakravyuh.instance=' + instance).split():
            try:
                info = json.loads(run('docker', 'network', 'inspect', network_id))[0]
                if info['Id'] != network_id or info['Labels'].get('io.chakravyuh.instance') != instance \
                        or info['Labels'].get('io.chakravyuh.owner') != 'local-poc':
                    raise RuntimeError('network ownership differs')
                run('docker', 'network', 'rm', network_id)
            except RuntimeError:
                errors.append('network_cleanup')
        counts = {key: len(run('docker', *args, '--filter', 'label=io.chakravyuh.instance=' + instance).split())
                  for key, args in {'containers': ('ps', '-aq'), 'networks': ('network', 'ls', '-q')}.items()}
        result['cleanup'] = {'errors': errors, **counts}
        if errors or any(counts.values()):
            result['status'] = 'INCOMPLETE'
        fixture.write(report, result)
    return result['status'] == 'PASS'


def run_source(samples, report, *, agent, owner, scheduled_ns, faults):
    sys.exit(not qualify(samples, report, agent=agent, owner=owner, scheduled_ns=scheduled_ns, faults=faults))


def cohort(samples, report, *, faults=False):
    """Use two owner scopes and one common frozen start for their four feeds."""
    if report.exists():
        raise FileExistsError('fresh qualification output required')
    output = report.parent / uuid.uuid4().hex
    output.mkdir(mode=0o700)
    scheduled_ns = time.time_ns() + 40_000_000_000
    context = multiprocessing.get_context('fork')
    workers = {}
    for owner_index in (1, 2):
        owner = Ed25519PrivateKey.generate()
        for agent in (False, True):
            profile = 'agent' if agent else 'software'
            path = output / f'owner-{owner_index}-{profile}.json'
            worker = context.Process(target=run_source, args=(samples, path), kwargs=dict(
                agent=agent, owner=owner, scheduled_ns=scheduled_ns, faults=faults))
            workers[path] = worker
            worker.start()
    for worker in workers.values():
        worker.join()
    feeds = {path.stem: dict(exit_code=worker.exitcode, result=json.loads(path.read_bytes()) if path.exists() else None)
             for path, worker in workers.items()}
    verified = sum(sum(sample['verified'] for sample in item['result'].get('steady', []))
                   for item in feeds.values() if item['result'] is not None)
    pairs = [{item['result']['owner_sha256'] for name, item in feeds.items()
              if name.startswith(f'owner-{owner}-') and item['result']} for owner in (1, 2)]
    correctly_scoped = all(len(pair) == 1 for pair in pairs) and pairs[0].isdisjoint(pairs[1])
    passed = (correctly_scoped and verified == 4 * samples
              and all(item['exit_code'] == 0 for item in feeds.values()))
    fault_count = sum(sum(case['passed'] for case in item['result'].get('fault_cases', {}).values())
                      for item in feeds.values() if item['result'] is not None)
    scope = 'synchronized samples and monitoring fault controls' if faults else 'synchronized steady samples and role controls'
    fixture.write(report, dict(status='PASS' if passed else 'INCOMPLETE', scope=scope,
        scheduled_ns=scheduled_ns, requested_steady=4 * samples, verified_steady=verified,
        requested_fault_cases=36 if faults else None, verified_fault_cases=fault_count if faults else None,
        two_distinct_owner_pairs=correctly_scoped, sources=feeds))
    return passed


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--samples', type=int, choices=range(1, 61), default=60)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--faults', action='store_true', help='execute the nine monitoring fault and control cases per feed')
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument('--agent-feed', action='store_true', help='observe a native quiet task-authority process')
    profile.add_argument('--cohort', action='store_true', help='observe two software and two quiet agent feeds together')
    args = parser.parse_args()
    report = args.output.resolve()
    sys.exit(not (cohort(args.samples, report, faults=args.faults) if args.cohort
                  else qualify(args.samples, report, agent=args.agent_feed, faults=args.faults)))
