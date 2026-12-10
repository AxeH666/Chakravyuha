"""Qualify the network boundary on a fresh, unpublished, credential-free Twenty fixture."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import time
import uuid

from chakravyuh.adapters import docker
from chakravyuh.attempts import AttemptLedger
from chakravyuh.evidence import digest
from tools import twenty_origin_guard as guard
from tools.twenty_guarded_enrollment import enroll
from tools.qualify_workload_stop import IMAGE
from tools.qualify_docker_observation import ROOT, write
from tools.twenty_principal_lab import BASELINE, compose, compose_environment, prepare_fixture, run

ENGINE = ('docker', '--host', 'unix:///var/run/docker.sock')
NETWORKS = {'server': ['origin', 'server-data'], 'worker': ['worker-data'],
            'db': ['server-data', 'worker-data'], 'redis': ['server-data', 'worker-data'],
            'readback': ['origin']}
PROBE = """
import errno
import http.client
import json
import socket
import sys

checks = {}
for name, ip, port, mode in json.loads(sys.argv[1]):
    try:
        conn = socket.create_connection((ip, port), timeout=3)
    except OSError as error:
        if not isinstance(error, TimeoutError) and error.errno not in {
            errno.ECONNREFUSED, errno.ETIMEDOUT, errno.ENETUNREACH, errno.EHOSTUNREACH,
        }:
            raise
        checks[name] = {'connected': False, 'error': type(error).__name__, 'errno': error.errno}
        continue
    with conn:
        checks[name] = {'connected': True}
        if mode == 'health':
            client = http.client.HTTPConnection(ip, port, timeout=3)
            client.sock = conn
            try:
                client.request('GET', '/healthz')
                checks[name]['status'] = client.getresponse().status
            except (http.client.HTTPException, OSError) as error:
                checks[name]['http_error'] = type(error).__name__
            finally:
                client.close()
print(json.dumps(checks))
"""


def layout(fixture, *, guarded=False, peer='readback', worker_pressure=False):
    labels = {'io.chakravyuh.owner': fixture['owner'], 'io.chakravyuh.instance': fixture['deployment_id']}
    services = {role: {'networks': nets} for role, nets in NETWORKS.items()}
    if guarded:
        # Compose interpolates dollar signs in entrypoint strings.
        services['server']['entrypoint'] = [value.replace('$', '$$') for value in guard.START]
    if worker_pressure:
        services['worker']['cpus'] = 0.25
    services['redis']['volumes'] = ['redis-data:/data']
    services['readback'].update(image=IMAGE, entrypoint=['python', '-c', 'import time;time.sleep(1800)'],
                                labels=labels, read_only=True, cap_drop=['ALL'], user='65534:65534',
                                security_opt=['no-new-privileges:true'], restart='no')
    if peer == 'provisioner':
        services[peer] = services.pop('readback')
    return {'services': services, 'volumes': {'redis-data': {'labels': labels}},
            'networks': {k: {'internal': True, 'labels': labels} for k in ('origin', 'server-data', 'worker-data')}}


def owned_objects(fixture):
    filters = ['--filter', 'label=io.chakravyuh.owner=' + fixture['owner'],
               '--filter', 'label=io.chakravyuh.instance=' + fixture['deployment_id']]
    return {kind: run(*ENGINE, *cmd, *filters).splitlines() for kind, cmd in
            {'workload': ['ps', '-aq', '--no-trunc'], 'network': ['network', 'ls', '-q', '--no-trunc'],
             'storage': ['volume', 'ls', '-q']}.items()}


def retire(fixture):
    engine = docker.Engine()
    owned = owned_objects(fixture)
    for kind, items in owned.items():
        for identity in items:
            info = engine.inspect(kind, identity)
            docker.binding(kind, info, fixture)
            if kind == 'network' and not set(info['Containers'] or {}) <= set(owned['workload']):
                raise RuntimeError('foreign endpoint on owned network')
            if kind == 'storage':
                consumers = run(*ENGINE, 'ps', '-aq', '--no-trunc', '--filter', 'volume=' + identity).splitlines()
                if not set(consumers) <= set(owned['workload']):
                    raise RuntimeError('foreign consumer of owned storage')
    for kind, cmd in [('workload', ('rm', '-fv')), ('network', ('network', 'rm')), ('storage', ('volume', 'rm'))]:
        for identity in owned[kind]:
            docker.binding(kind, engine.inspect(kind, identity), fixture)
            run(*ENGINE, *cmd, identity, timeout=60)
    remaining = owned_objects(fixture)
    if any(remaining.values()):
        raise RuntimeError('owned fixture cleanup incomplete')
    return remaining


def inspect_layout(fixture, *, before_worker=False, peer='readback', response_peers=()):
    roles = {r: nets for r, nets in NETWORKS.items() if not (before_worker and r == 'worker')}
    if peer is None:
        del roles['readback']
    elif peer == 'provisioner':
        roles[peer] = roles.pop('readback')
    engine = docker.Engine()
    owned = owned_objects(fixture)
    networks, members, services, addresses = {}, {}, {}, {}
    for nid in owned['network']:
        info = engine.inspect('network', nid)
        native = docker.binding('network', info, fixture)
        alias = info['Labels']['com.docker.compose.network']
        if (native['id'] != nid or native['driver'] != 'bridge' or native['ipv6']
                or not native['internal'] or alias in networks):
            raise RuntimeError('unexpected network scope')
        networks[alias] = nid
        members[alias] = set(info['Containers'])
    if set(networks) != {'origin', 'server-data', 'worker-data'}:
        raise RuntimeError('network layout differs')
    baseline = json.loads(BASELINE.read_bytes())['deployment']['compose_override']['services']
    images = {role: details['image'] for role, details in baseline.items()}
    images[peer] = IMAGE
    for role, net_names in roles.items():
        ids = engine.instances(fixture, role)
        if len(ids) != 1:
            raise RuntimeError('expected one instance for each service')
        info = engine.inspect('workload', ids[0])
        binding = docker.binding('workload', info, fixture)
        if (binding['id'] != ids[0] or binding['service'] != role or not info['State']['Running']
                or binding['privileged'] or binding['cap_add']
                or binding['restart']['Name'] != 'no' or binding['image_reference'] != images[role]
                or any(info['NetworkSettings']['Ports'].values())
                or set(binding['networks']) != {networks[n] for n in net_names}):
            raise RuntimeError('runtime identity, attachment or publication differs')
        if role == peer and (binding['user'] != '65534:65534' or not binding['read_only']
                                   or binding['cap_drop'] != ['ALL'] or binding['mounts']
                                   or binding['security_opt'] != ['no-new-privileges:true']):
            raise RuntimeError('readback confinement differs')
        services[role] = {'id': ids[0], 'binding_sha256': digest(binding)}
        addresses[role] = {n: next(v['IPAddress'] for v in info['NetworkSettings']['Networks'].values()
                                   if v['NetworkID'] == networks[n]) for n in net_names}
    if set(owned['workload']) != {service['id'] for service in services.values()}:
        raise RuntimeError('unexpected owned workload')
    for alias, peers in members.items():
        expected = {services[r]['id'] for r, nets in roles.items() if alias in nets}
        if alias == 'origin':
            expected.update(response_peers)
        if peers != expected:
            raise RuntimeError('unexpected endpoint on private network')
    return {'networks': networks, 'services': services, 'addresses': addresses}


def probe(fixture, state, role, checks):
    cid = state['services'][role]['id']
    binding = docker.binding('workload', docker.Engine().inspect('workload', cid), fixture)
    if digest(binding) != state['services'][role]['binding_sha256']:
        raise RuntimeError('source namespace binding changed')
    # No service credentials or volumes enter this process. It shares only the exact network namespace.
    return json.loads(run(*ENGINE, 'run', '--rm', '--network', 'container:' + cid, '--read-only',
                          '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--user', '65534:65534',
                          '--label', 'io.chakravyuh.owner=' + fixture['owner'],
                          '--label', 'io.chakravyuh.instance=' + fixture['deployment_id'],
                          '--label', 'com.docker.compose.project=' + fixture['project'],
                          '--label', 'com.docker.compose.service=qualification-probe',
                          '--entrypoint', 'python', IMAGE, '-c', PROBE, json.dumps(checks), timeout=25))


def qualify(fixture, attempt, initial=None, peer='readback', response_peers=()):
    state = inspect_layout(fixture, peer=peer, response_peers=response_peers)
    if initial and (initial['networks'] != state['networks'] or any(
        state[field][role] != value for field in ('services', 'addresses')
        for role, value in initial[field].items()
    )):
        raise RuntimeError('guarded native bindings changed during application startup')
    attempt.update(topology=state)
    ips = state['addresses']
    tests = {
        'server': [('db', ips['db']['server-data'], 5432, 'tcp'), ('redis', ips['redis']['server-data'], 6379, 'tcp')],
        'worker': [('db', ips['db']['worker-data'], 5432, 'tcp'), ('redis', ips['redis']['worker-data'], 6379, 'tcp'),
                   ('forbidden_origin', ips['server']['origin'], 3000, 'health'),
                   ('forbidden_data', ips['server']['server-data'], 3000, 'health')],
        'db': [('positive', '127.0.0.1', 5432, 'tcp'),
               ('forbidden_origin', ips['server']['origin'], 3000, 'health'),
               ('forbidden_data', ips['server']['server-data'], 3000, 'health')],
        'redis': [('positive', '127.0.0.1', 6379, 'tcp'),
               ('forbidden_origin', ips['server']['origin'], 3000, 'health'),
                  ('forbidden_data', ips['server']['server-data'], 3000, 'health')],
    }
    if peer:
        tests[peer] = [('crm', ips['server']['origin'], 3000, 'health')]
    results = {}
    for role, checks in tests.items():
        results[role] = probe(fixture, state, role, checks)
        if set(results[role]) != {check[0] for check in checks}:
            raise RuntimeError('probe results incomplete')
        attempt.update(probes=results)
    if state != inspect_layout(fixture, peer=peer, response_peers=response_peers):
        raise RuntimeError('native bindings changed during qualification')
    passed = ((peer is None or results[peer]['crm'].get('status') == 200)
            and all(row['connected'] == (not key.startswith('forbidden'))
                    for group in results.values() for key, row in group.items()))
    return state if passed else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--upstream', required=True, type=Path)
    parser.add_argument('--guarded', action='store_true', help='install the authorized one-shot private ingress guard')
    parser.add_argument('--enroll-workspace', action='store_true',
                        help='bootstrap and verify synthetic principals through an isolated owner provisioner')
    parser.add_argument('--response', action='store_true', help='qualify exact-key response on this guarded workspace')
    parser.add_argument('--site-response', action='store_true', help='bind the synthetic response to a signed installed site')
    parser.add_argument('--treasury', action='store_true',
                        help='verify a scoped Vault reference on the guarded response workspace')
    parser.add_argument('--world-isolation', action='store_true',
                        help='qualify the existing synthetic world beside the guarded response and Vault')
    parser.add_argument('--world-routing', action='store_true',
                        help='qualify eligible Twenty session routing and synthetic reconnects')
    parser.add_argument('--worker-pressure', action='store_true',
                        help='qualify bounded workflows at a fixed worker CPU cap on the guarded deployment')
    parser.add_argument('--recovery', action='store_true',
                        help='verify a consistent Twenty database and file restore in an isolated deployment')
    args = parser.parse_args()
    if args.site_response and (not args.response or any((args.treasury, args.world_isolation, args.world_routing,
                                                        args.worker_pressure, args.recovery))):
        parser.error('--site-response requires the single guarded response')
    if args.recovery and not args.response:
        parser.error('--recovery requires --response')
    if args.worker_pressure and not args.response:
        parser.error('--worker-pressure requires --response')
    if args.world_routing and not args.world_isolation:
        parser.error('--world-routing requires --world-isolation')
    if args.world_isolation and not args.treasury:
        parser.error('--world-isolation requires --treasury')
    if args.treasury and not args.response:
        parser.error('--treasury requires --response')
    if args.response:
        args.enroll_workspace = args.guarded = True
    if args.enroll_workspace and not args.guarded:
        parser.error('--enroll-workspace requires --guarded')
    peer = 'provisioner' if args.enroll_workspace else 'readback'
    base = ROOT / '.local/twenty-segmented'
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = base / uuid.uuid4().hex
    attempt = AttemptLedger('twenty-segmented-origin', source_revision=run('git', 'rev-parse', 'HEAD'),
                            source_dirty=bool(run('git', 'status', '--porcelain')), command='qualify_twenty_segmented_origin',
                            directory=base / 'attempts')
    fixture = None
    error_type = None
    status = 'FAIL'
    try:
        fixture = prepare_fixture(directory, args.upstream, 23031, attempt, publish_origin=False,
                                  private_loopback_issuer=args.response)
        overlay = directory / 'segmented.json'
        write(overlay, layout(fixture, guarded=args.guarded, peer=peer, worker_pressure=args.worker_pressure))
        command = [*compose(directory, fixture), '-f', str(overlay)]
        env = compose_environment((directory / 'compose.yml').read_bytes())
        config = json.loads(subprocess.check_output([*command, 'config', '--format', 'json'],
                                                    env=env, stderr=subprocess.DEVNULL, timeout=20))
        if (set(config['services']) != (set(NETWORKS) - {'readback'} | {peer}) or config['name'] != fixture['project']
                or any(s.get('ports') for s in config['services'].values())
                or any(not n.get('internal') for n in config['networks'].values())):
            raise RuntimeError('unpublished scoped project required')
        started = time.monotonic()
        write(directory / 'startup.log', b'')
        initial = None
        def up(*options):
            with (directory / 'startup.log').open('ab') as stream:
                subprocess.run([*command, 'up', '-d', *options], env=env, stdout=stream,
                               stderr=subprocess.STDOUT, timeout=330, check=True)

        if args.guarded:
            up('--wait', 'db', 'redis', peer)
            up('--no-deps', 'server')
            initial = inspect_layout(fixture, before_worker=True, peer=peer)
            observed = guard.verify_and_install(fixture, initial, peer=peer)
            attempt.update(guard=observed, bootstrap_peers=initial)
            if inspect_layout(fixture, before_worker=True, peer=peer) != initial:
                raise RuntimeError('native bindings changed before releasing startup')
            cid = initial['services']['server']['id']
            if run(*ENGINE, 'exec', cid, 'readlink', '/proc/self/ns/net') != observed['namespace']:
                raise RuntimeError('server namespace changed after bootstrap')
            run(*ENGINE, 'exec', cid, 'sh', '-ec', f'echo start > {guard.GATE}', timeout=5)
        up('--wait', '--wait-timeout', '300')
        attempt.update(startup_seconds=time.monotonic() - started,
                       profile_sha256=sha256(overlay.read_bytes()).hexdigest())
        qualified_state = qualify(fixture, attempt, initial, peer)
        if qualified_state is not None:
            if args.enroll_workspace:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
                owner = Ed25519PrivateKey.generate()
                registered = enroll(directory, fixture, qualified_state, attempt,
                                    lambda: inspect_layout(fixture, peer=peer), owner=owner,
                                    routing_member=args.world_routing)
                if args.response:
                    from tools.twenty_guarded_response import exercise
                    attempt.update(bootstrap_checks=attempt.value['checks'], bootstrap_probes=attempt.value['probes'],
                                   bootstrap_topology=qualified_state)
                    recovery = exercise(directory, fixture, qualified_state, attempt, up, owner, registered,
                                        treasury=args.treasury, world_isolation=args.world_isolation,
                                        worker_pressure=args.worker_pressure, world_routing=args.world_routing,
                                        recovery=args.recovery, site_response=args.site_response)
                    if args.recovery:
                        from tools.twenty_guarded_recovery import qualify_recovery
                        qualify_recovery(directory, fixture, args.upstream, attempt, owner, recovery)
            status = 'PASS'
    except Exception as error:
        error_type = type(error).__name__
        raise
    finally:
        try:
            remaining = retire(fixture) if fixture is not None else None
        except Exception as error:
            attempt.finish('INCOMPLETE', error_type=error_type, cleanup_errors=[type(error).__name__])
            raise
        attempt.finish(status, error_type=error_type,
                       cleanup_remaining={'project': remaining} if remaining is not None else None)
        print(json.dumps({'status': status, 'attempt': attempt.attempt_id}))
    return int(status != 'PASS')


if __name__ == '__main__':
    raise SystemExit(main())
