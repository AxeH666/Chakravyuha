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
from tools.qualify_workload_stop import IMAGE
from tools.qualify_docker_observation import ROOT, write
from tools.twenty_principal_lab import compose, compose_environment, prepare_fixture, run

ENGINE = ('docker', '--host', 'unix:///var/run/docker.sock')
NETWORKS = {'server': ['origin', 'server-data'], 'worker': ['worker-data'],
            'db': ['server-data', 'worker-data'], 'redis': ['server-data', 'worker-data'],
            'readback': ['origin']}
PROBE = """
import http.client,json,socket,sys
checks={}
for name,ip,port,mode in json.loads(sys.argv[1]):
    try:
        if mode=='health':
            client=http.client.HTTPConnection(ip,port,timeout=3)
            client.request('GET','/healthz')
            response=client.getresponse()
            checks[name]={'connected':True,'status':response.status}
            client.close()
        else:
            socket.create_connection((ip,port),3).close()
            checks[name]={'connected':True}
    except OSError as error:
        checks[name]={'connected':False,'error':type(error).__name__}
print(json.dumps(checks))
"""


def layout(fixture):
    labels = {'io.chakravyuh.owner': fixture['owner'], 'io.chakravyuh.instance': fixture['deployment_id']}
    services = {role: {'networks': nets} for role, nets in NETWORKS.items()}
    services['redis']['volumes'] = ['redis-data:/data']
    services['readback'].update(image=IMAGE, entrypoint=['python', '-c', 'import time;time.sleep(1800)'],
                                labels=labels, read_only=True, cap_drop=['ALL'], user='65534:65534',
                                security_opt=['no-new-privileges:true'], restart='no')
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
    for kind, cmd in [('workload', ('rm', '-f')), ('network', ('network', 'rm')), ('storage', ('volume', 'rm'))]:
        for identity in owned[kind]:
            docker.binding(kind, engine.inspect(kind, identity), fixture)
            run(*ENGINE, *cmd, identity, timeout=60)
    remaining = owned_objects(fixture)
    if any(remaining.values()):
        raise RuntimeError('owned fixture cleanup incomplete')
    return remaining


def inspect_layout(fixture):
    engine = docker.Engine()
    owned = owned_objects(fixture)
    networks, members, services, addresses = {}, {}, {}, {}
    for nid in owned['network']:
        info = engine.inspect('network', nid)
        native = docker.binding('network', info, fixture)
        alias = info['Labels']['com.docker.compose.network']
        if not native['internal'] or alias in networks:
            raise RuntimeError('unexpected network scope')
        networks[alias] = nid
        members[alias] = set(info['Containers'])
    if set(networks) != {'origin', 'server-data', 'worker-data'}:
        raise RuntimeError('network layout differs')
    for role, net_names in NETWORKS.items():
        ids = engine.instances(fixture, role)
        if len(ids) != 1:
            raise RuntimeError('expected one instance for each service')
        info = engine.inspect('workload', ids[0])
        binding = docker.binding('workload', info, fixture)
        if (not info['State']['Running'] or any(info['NetworkSettings']['Ports'].values())
                or set(binding['networks']) != {networks[n] for n in net_names}):
            raise RuntimeError('runtime identity, attachment or publication differs')
        services[role] = {'id': ids[0], 'binding_sha256': digest(binding)}
        addresses[role] = {n: next(v['IPAddress'] for v in info['NetworkSettings']['Networks'].values()
                                   if v['NetworkID'] == networks[n]) for n in net_names}
    for alias, peers in members.items():
        if peers != {services[r]['id'] for r, nets in NETWORKS.items() if alias in nets}:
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


def qualify(fixture, attempt):
    state = inspect_layout(fixture)
    attempt.update(topology=state)
    ips = state['addresses']
    tests = {
        'readback': [('crm', ips['server']['origin'], 3000, 'health')],
        'server': [('db', ips['db']['server-data'], 5432, 'tcp'), ('redis', ips['redis']['server-data'], 6379, 'tcp')],
        'worker': [('db', ips['db']['worker-data'], 5432, 'tcp'), ('redis', ips['redis']['worker-data'], 6379, 'tcp'),
                   ('forbidden_origin', ips['server']['origin'], 3000, 'health'),
                   ('forbidden_data', ips['server']['server-data'], 3000, 'health')],
        'db': [('positive', '127.0.0.1', 5432, 'tcp'),
               ('forbidden_data', ips['server']['server-data'], 3000, 'health')],
        'redis': [('positive', '127.0.0.1', 6379, 'tcp'),
                  ('forbidden_data', ips['server']['server-data'], 3000, 'health')],
    }
    results = {}
    for role, checks in tests.items():
        results[role] = probe(fixture, state, role, checks)
        attempt.update(probes=results)
    if state != inspect_layout(fixture):
        raise RuntimeError('native bindings changed during qualification')
    return (results['readback']['crm'].get('status') == 200
            and all(row['connected'] == (not key.startswith('forbidden'))
                    for group in results.values() for key, row in group.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--upstream', required=True, type=Path)
    args = parser.parse_args()
    base = ROOT / '.local/twenty-segmented'
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = base / uuid.uuid4().hex
    attempt = AttemptLedger('twenty-segmented-origin', source_revision=run('git', 'rev-parse', 'HEAD'),
                            source_dirty=bool(run('git', 'status', '--porcelain')), command='qualify_twenty_segmented_origin',
                            directory=base / 'attempts')
    fixture = prepare_fixture(directory, args.upstream, 23031, attempt)
    overlay = directory / 'segmented.json'
    write(overlay, layout(fixture))
    # This owner-only override supersedes the stock publication before Compose runs.
    private = directory / 'unpublished.yml'
    write(private, b'services:\n  server:\n    ports: !override []\n')
    command = [*compose(directory, fixture), '-f', str(overlay), '-f', str(private)]
    env = compose_environment(args.upstream.read_bytes())
    status = 'FAIL'
    try:
        config = json.loads(subprocess.check_output([*command, 'config', '--format', 'json'], env=env))
        if (set(config['services']) != set(NETWORKS) or config['name'] != fixture['project']
                or any(s.get('ports') for s in config['services'].values())
                or any(not n.get('internal') for n in config['networks'].values())):
            raise RuntimeError('unpublished scoped project required')
        started = time.monotonic()
        with (directory / 'startup.log').open('xb') as stream:
            subprocess.run([*command, 'up', '-d', '--wait', '--wait-timeout', '300'], env=env,
                           stdout=stream, stderr=subprocess.STDOUT, timeout=330, check=True)
        attempt.update(startup_seconds=time.monotonic() - started,
                       profile_sha256=sha256(overlay.read_bytes()).hexdigest())
        status = 'PASS' if qualify(fixture, attempt) else 'FAIL'
    finally:
        try:
            remaining = retire(fixture)
        except Exception as error:
            attempt.finish('INCOMPLETE', cleanup_errors=[type(error).__name__])
            raise
        attempt.finish(status, cleanup_remaining={'project': remaining})
        print(json.dumps({'status': status, 'attempt': attempt.attempt_id}))
    return int(status != 'PASS')


if __name__ == '__main__':
    raise SystemExit(main())
