"""Verify the isolated synthetic world beside the guarded Twenty workspace."""

import errno
import json
from uuid import uuid4

from chakravyuh import runtime, trap_lab, vault_lab, world_lab
from chakravyuh.adapters.workload import check as check_signature, sign
from chakravyuh.evidence import digest
from runtime.world_server import generate
from tools.application_profiles import private_json
from tools.qualify_docker_observation import IMAGE, write
from tools.qualify_twenty_ingress import check
from tools.qualify_twenty_segmented_origin import ENGINE, PROBE
from tools.twenty_guarded_treasury import READBACK_FIELDS
from tools.twenty_response_probe import TREASURY_READBACK_DOMAIN

NO_ROUTE = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM}
DOMAIN = b'CHAKRAVYUH-TWENTY-WORLD-ISOLATION-v1\0'


def vault_endpoint(manifest):
    cid = vault_lab.compose(manifest, 'ps', '-q', 'vault')
    check(len(cid.split()) == 1, 'exact Vault container required')
    info = runtime.ensure_owned(manifest, cid)
    networks = info['NetworkSettings']['Networks']
    check(info['Id'].startswith(cid) and info['State']['Running'] and len(networks) == 1,
          'Vault attachment changed')
    endpoint, = networks.values()
    return info['Id'], endpoint['NetworkID'], endpoint['EndpointID'], endpoint['IPAddress'], info['State']['StartedAt']


def live_control(manifest, cid, check_spec):
    raw = runtime.run(*ENGINE, 'run', '--rm', '--pull=never', '--network', 'container:' + cid,
        '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--user', '65534:65534',
        '--label', 'io.chakravyuh.owner=' + runtime.OWNER,
        '--label', 'io.chakravyuh.instance=' + manifest['instance'],
        '--entrypoint', 'python', IMAGE, '-I', '-c', PROBE, json.dumps([check_spec]), timeout=15)
    return json.loads(raw)[check_spec[0]]


def bound_origin(response, treasury, vault_instance):
    origin = response.current_origin()
    value = treasury['value']
    check(origin == response.origin and digest(treasury) == response.attempt.value['treasury_sha256']
          and value['origin_sha256'] == digest(origin) and value['workspace'] == response.enrollment['workspace_id']
          and value['registration_sha256'] == origin['registration_sha256'] and value['vault_instance'] == vault_instance,
          'qualified Treasury and world probe origin differ')
    return origin


def running_sandbox(manifest, descriptor):
    state = trap_lab.observe(manifest, descriptor)['State']
    check(state['Running'] and type(state['Pid']) is int and state['Pid'] > 0 and state['StartedAt'],
          'synthetic world process is unavailable')
    return {'id': descriptor['container_id'], 'start': state['StartedAt'], 'pid': state['Pid']}


def qualify_world(response, vault_manifest, *, route_tokens=None):
    treasury = private_json(response.state / 'treasury.json')
    origin = bound_origin(response, treasury, vault_manifest['instance'])
    vault = vault_endpoint(vault_manifest)
    manifest = world_lab.bootstrap('chakravyuh-twenty-world-' + uuid4().hex[:12])
    response.attempt.update(world_instance=manifest['instance'])
    descriptor = world_lab.create(manifest)
    try:
        sandbox = running_sandbox(manifest, descriptor)
        spec = world_lab.require(manifest)
        expected = generate(spec)
        base = '/worlds/' + spec['world_version']
        paths = (base + '/company', base + '/people/0', base + '/company')
        for path in paths:
            status, observed = world_lab.request(manifest, descriptor, 'GET', path)
            check(status == 200 and observed['data'] == expected[path]['data']
                  and observed['links'] == expected[path]['links'], 'synthetic world read differs')
        crm = ['twenty', origin['server_ip'], 3000, 'health']
        vault_probe = ['vault', vault[3], 8200, 'tcp']
        readback_id = origin['roles']['readback']['id']
        allowed = {'twenty': live_control(manifest, readback_id, crm),
                   'vault': live_control(manifest, vault[0], vault_probe)}
        check(running_sandbox(manifest, descriptor) == sandbox, 'synthetic world process changed')
        raw = runtime.run(*ENGINE, 'exec', descriptor['container_id'], 'python', '-I', '-c',
                          PROBE, json.dumps([crm, vault_probe]), timeout=15)
        denied = json.loads(raw)
        response.attempt.update(world_paths={'allowed': allowed, 'sandbox': denied})
        check(allowed['twenty'].get('status') == 200 and allowed['vault']['connected']
              and set(denied) == set(allowed) and all(not d['connected'] and d['errno'] in NO_ROUTE
                                                       for d in denied.values()),
              'synthetic world network controls failed')
        readback = response.native_call('readback', 'treasury-readback')
        public = response.response_keys['verifier'].public_key()
        value = check_signature(readback, public, TREASURY_READBACK_DOMAIN, READBACK_FIELDS)
        before = check_signature(treasury['value']['readback'], public, TREASURY_READBACK_DOMAIN, READBACK_FIELDS)
        check(type(value['recorded_ns']) is int and 0 <= value['recorded_ns'] - before['recorded_ns'] <= 120_000_000_000
              and value == before | {'recorded_ns': value['recorded_ns']}
              and value['origin_sha256'] == digest(origin) and value['registration_sha256'] == origin['registration_sha256'],
              'guarded CRM continuity unverified')
        check(bound_origin(response, treasury, vault_manifest['instance']) == origin
              and vault_endpoint(vault_manifest) == vault and running_sandbox(manifest, descriptor) == sandbox,
              'protected endpoints changed during world qualification')
        destinations = {
            'twenty': {'address': crm[1], 'port': crm[2], 'listener': origin['application']['services']['server']['id'],
                       'network': origin['network'], 'control_namespace': origin['roles']['readback']},
            'vault': dict(zip(('listener', 'network', 'endpoint', 'address', 'start'), vault)) | {
                'port': vault_probe[2], 'control_namespace': vault[0]},
        }
        record = sign({
            'schema': 'twenty-guarded-world-isolation-v1', 'origin_sha256': digest(origin),
            'registration_sha256': origin['registration_sha256'], 'vault_instance': vault_manifest['instance'],
            'world_instance': manifest['instance'], 'reads': len(paths), 'paths': {'allowed': allowed, 'sandbox': denied},
            'destinations': destinations, 'sandbox': sandbox,
            'synthetic_chain': world_lab.verify_events(manifest), 'crm_readback': readback, 'treasury_sha256': digest(treasury),
        }, response.owner, DOMAIN)
        write(response.state / 'world-isolation.json', record)
        response.attempt.update(world_isolation_sha256=digest(record))
        if route_tokens is not None:
            from tools.twenty_guarded_routing import exercise_routes
            exercise_routes(response, manifest, descriptor, route_tokens, record)
            check(running_sandbox(manifest, descriptor) == sandbox and vault_endpoint(vault_manifest) == vault,
                  'protected endpoints changed during routed world qualification')
    finally:
        trap_lab.stop(manifest, 'decoy', descriptor['id'])
        trap_lab.remove(manifest, 'decoy', descriptor['id'])
        check(not runtime.run(*ENGINE, 'ps', '-aq', '--filter',
                              'label=io.chakravyuh.instance=' + manifest['instance']), 'world cleanup unverified')
        response.attempt.update(world_cleanup_verified=True)
