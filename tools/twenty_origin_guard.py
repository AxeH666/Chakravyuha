"""Owner-only provisioning of the fixture-scoped CRM ingress filter."""
import json
import re

from chakravyuh.adapters import docker
from chakravyuh.escape_policy import normalized
from chakravyuh.evidence import digest
from tools.qualify_docker_observation import ROOT
from tools.twenty_principal_lab import run

GUARD_IMAGE = 'chakravyuh-network-guard@sha256:37479b14b3c6c89001176dfa47e607a1e4c3a9d90e6b1fb6aa88eacd73609865'
ENGINE = ('docker', '--host', 'unix:///var/run/docker.sock')
GATE = '/tmp/twenty-owner-start.fifo'
START = ['sh', '-ec', f'umask 077; mkfifo {GATE}; read -r permit < {GATE}; '
         f'test "$permit" = start; rm {GATE}; exec /app/entrypoint.sh node dist/main']


RESPONSE_ROLES = ('edge', 'writer', 'business', 'verifier', 'readback')


def expected(interface, server, sources):
    table = {'family': 'inet', 'table': 'twenty_origin'}

    def match(left, right):
        return {'match': {'op': '==', 'left': left, 'right': right}}

    def rule(expressions):
        return {'rule': dict(table, chain='input', expr=expressions)}

    def payload(proto, field, value):
        return match({'payload': {'protocol': proto, 'field': field}}, value)

    iif = {'meta': {'key': 'iifname'}}
    port = payload('tcp', 'dport', 3000)
    return [
        {'table': {'family': 'inet', 'name': 'twenty_origin'}},
        {'chain': dict(table, name='input', type='filter', hook='input', prio=-150, policy='accept')},
        rule([match(iif, 'lo'), port, {'accept': None}]),
        *(rule([match(iif, interface), payload('ip', 'saddr', source), payload('ip', 'daddr', server),
                port, {'accept': None}]) for source in sources),
        rule([port, {'reject': {'type': 'tcp reset'}}]),
    ]


def verify_and_install(fixture, state, *, peer='readback', response_roles=None):
    if response_roles is not None and (set(response_roles) != set(RESPONSE_ROLES) or peer is not None):
        raise ValueError('exact response role set required')
    if response_roles is None and peer not in ('readback', 'provisioner'):
        raise ValueError('unsupported CRM origin peer')
    cid = state['services']['server']['id']
    engine = docker.Engine()
    info = engine.inspect('workload', cid)
    binding = docker.binding('workload', info, fixture)
    if (not info['State']['Running'] or digest(binding) != state['services']['server']['binding_sha256']
            or binding['id'] != cid or binding['service'] != 'server'
            or binding['network_mode'] not in {fixture['project'] + '_origin', fixture['project'] + '_server-data'}
            or set(binding['networks']) != {state['networks']['origin'], state['networks']['server-data']}
            or info['Config']['Entrypoint'] != START or info['Config']['User'] != '1000'
            or binding['cap_add'] or binding['privileged'] or binding['restart']['Name'] != 'no'):
        raise RuntimeError('server namespace is outside the authorized fixture')
    run(*ENGINE, 'exec', cid, 'test', '-p', GATE)
    ns = run(*ENGINE, 'exec', cid, 'readlink', '/proc/self/ns/net')
    if not re.fullmatch(r'net:\[\d+\]', ns):
        raise RuntimeError('invalid network namespace identity')
    addresses = state['addresses']
    server = addresses['server']['origin']
    sources = ([response_roles[role]['address'] for role in RESPONSE_ROLES]
               if response_roles is not None else [addresses[peer]['origin']])
    program = (ROOT / 'runtime/twenty_origin_guard.py').read_text()
    observed = json.loads(run(
        *ENGINE, 'run', '--rm', '--pull=never', '--network', 'container:' + cid,
        '--read-only', '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN',
        '--security-opt', 'no-new-privileges:true', '--user', '0:0', '--pids-limit', '24',
        '--memory', '64m', '--memory-swap', '64m', '--cpus', '0.25', '--ipc', 'private',
        '--label', 'io.chakravyuh.owner=' + fixture['owner'],
        '--label', 'io.chakravyuh.instance=' + fixture['deployment_id'],
        '--label', 'com.docker.compose.project=' + fixture['project'],
        '--label', 'com.docker.compose.service=origin-bootstrap',
        '--entrypoint', 'python', GUARD_IMAGE, '-I', '-B', '-c', program, ns, server, *sources, timeout=20))
    if (observed['namespace'] != ns
            or normalized(observed['snapshot']) != expected(observed['interface'], server, sources)):
        raise RuntimeError('native CRM ingress policy differs')
    return observed
