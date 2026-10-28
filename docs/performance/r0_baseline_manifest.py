"""Extract a redacted R0 baseline from verified captures and retained fixtures.

Native observations, source-declared limits and retrospective oracle digests
have distinct provenance. This reads evidence only; it starts no workload.
"""
import argparse
import ast
import collections
import hashlib
import json
from pathlib import Path
import re
import subprocess

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from r0_capture_index import comparison, summarize as comparison_index
from r0_lifecycle_verify import verify as lifecycle_verify
from r0_diagnostic_summary import calibration

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
LIMIT_SOURCES = ('chakravyuh/sessions.py', 'chakravyuh/resource_access.py',
    'chakravyuh/evidence.py', 'chakravyuh/authorization.py', 'chakravyuh/transport_budget.py',
    'runtime/authorization_server.py', 'runtime/business_server.py', 'runtime/session_server.py',
    'runtime/evidence_server.py', 'runtime/transport.py', 'runtime/resource-init.sql')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def source(revision, name):
    return subprocess.check_output(['git', '-C', str(REPO), 'show', revision+':'+name])


def literal(node):
    try:
        return ast.literal_eval(node)
    except (ValueError, TypeError):
        return dict(expression=ast.unparse(node))


def declared_limits(plan):
    files = {}
    pools, sites, semaphores, defaults = [], [], [], []
    role_limits = []
    transport_defaults, transport_calls = [], []
    credential_bounds = {}
    names = list(LIMIT_SOURCES)
    if 'chakravyuh/credential_inventory.py' in plan['source_inputs']:
        names.append('chakravyuh/credential_inventory.py')
    for name in names:
        raw = source(plan['revision'], name)
        if sha(raw) != plan['source_inputs'][name]:
            raise ValueError('declared limits do not match captured source')
        files[name] = sha(raw)
        if name.endswith('.sql'):
            role_limits = [dict(role=role, connection_limit=int(n)) for role, n in
                re.findall(r'ALTER ROLE (\w+) CONNECTION LIMIT (\d+);', raw.decode())]
            continue
        tree = ast.parse(raw)
        if name.endswith('credential_inventory.py'):
            for item in tree.body:
                if isinstance(item, ast.Assign) and len(item.targets)==1 and isinstance(item.targets[0], ast.Name):
                    if item.targets[0].id in ('MAX_FAMILIES','MAX_HANDLES','MAX_HISTORY','MAX_WAITERS','REMAINING_BUDGET'):
                        credential_bounds[item.targets[0].id]=literal(item.value)
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                args = node.args
                values = list(zip((args.posonlyargs + args.args)[-len(args.defaults):], args.defaults)) if args.defaults else []
                values += list(zip(args.kwonlyargs, args.kw_defaults))
                safe = {arg.arg: literal(value) for arg, value in values if value is not None and
                    arg.arg in ('timeout', 'max_size', 'idle_seconds', 'max_age', 'max_uses', 'pool_size')}
                if safe:
                    transport_defaults.append(dict(file=name, line=node.lineno, function=node.name, parameters=safe))
            if isinstance(node, ast.ClassDef) and node.name == 'TLSServer':
                for item in node.body:
                    if isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
                        if item.targets[0].id in ('request_queue_size', 'max_workers', 'request_seconds',
                                'max_connections', 'max_idle_connections', 'idle_seconds', 'connection_seconds', 'max_requests'):
                            defaults.append(dict(name=item.targets[0].id, value=literal(item.value), file=name, line=item.lineno))
            if not isinstance(node, ast.Call):
                continue
            called = ast.unparse(node.func).split('.')[-1]
            safe = {k.arg: literal(k.value) for k in node.keywords if k.arg in
                    ('timeout', 'max_size', 'idle_seconds', 'max_age', 'max_uses')}
            if safe and called != 'ConnectionPool':
                transport_calls.append(dict(file=name, line=node.lineno, call=ast.unparse(node.func), parameters=safe))
            if called == 'ConnectionPool':
                safe = {k.arg: literal(k.value) for k in node.keywords if k.arg in
                        ('min_size', 'max_size', 'timeout', 'max_waiting', 'max_lifetime', 'max_idle', 'reconnect_timeout')}
                pools.append(dict(file=name, line=node.lineno, parameters=safe))
            elif called in ('Registry', 'Recorder'):
                size = next((literal(k.value) for k in node.keywords if k.arg == 'pool_size'), 0)
                sites.append(dict(file=name, line=node.lineno, constructor=called, pool_size=size,
                                  zero_means='unpooled, not unlimited pooled connections'))
            elif called == 'BoundedSemaphore':
                semaphores.append(dict(file=name, line=node.lineno,
                    capacity=literal(node.args[0]) if node.args else None))
    def one(values):
        if len(values)!=1:raise ValueError('ambiguous source pool configuration')
        return values[0]
    def pool_size(name):return one([p['parameters']['max_size'] for p in pools if p['file']==name])
    authorizer=one([s['pool_size'] for s in sites if s['file']=='runtime/authorization_server.py'])
    recorder=one([s['pool_size'] for s in sites if s['file']=='runtime/evidence_server.py'])
    delivery=one([s['pool_size'] for s in sites if s['file']=='runtime/session_server.py' and s['pool_size']!=0])
    http=one([s['pool_size'] for s in sites if s['file']=='runtime/session_server.py' and s['pool_size']==0])
    business=pool_size('runtime/business_server.py')
    return dict(source_file_sha256=files, pool_constructors=pools, pool_call_sites=sites,
        admission_semaphores=semaphores, shared_server_defaults=defaults,
        protected_db_role_connection_limits=role_limits,
        credential_manager_bounds=credential_bounds or 'legacy one-use; no reusable manager',
        timeout_and_transport_defaults=transport_defaults, timeout_and_transport_call_sites=transport_calls,
        resource_topology_effective_pools=dict(authorizer_registry=authorizer,
            authorizer_resources=pool_size('chakravyuh/resource_access.py'),
            business_a=business, business_b=business, baseline_a=business, baseline_b=business,
            evidence=recorder, session_delivery=delivery, session_http='unpooled' if http==0 else http),
        topology_note='Source declarations, not measurements of all background workers. '
            'The resource cohorts have no Pressure attribution/executor pools. Pressure-only observations '
            '(attribution1, registry8, resource4, per-scope executor2 and observed waiters) remain separately '
            'bound in r0-diagnostics.json. No Pressure limits are imported into resource measurements.')


def services(manifest, compose):
    if set(manifest['owned_images']) != set(compose['services']):
        raise ValueError('native/effective service inventory differs')
    result = {}
    for name, native in manifest['owned_images'].items():
        configured = compose['services'][name]
        nano = round(float(configured.get('cpus', 0))*1_000_000_000)
        memory = int(configured.get('mem_limit', 0))
        if native['nano_cpus'] != nano or native['memory'] != memory:
            raise ValueError('native/effective resource allocation differs')
        if not re.fullmatch(r'sha256:[a-f0-9]{64}', native['image_id']):
            raise ValueError('immutable native image identity missing')
        settings = {}
        for value in configured.get('command') or []:
            if isinstance(value, str) and value.startswith('max_connections='):
                settings['max_connections'] = int(value.split('=', 1)[1])
        result[name] = dict(image_id=native['image_id'], configured_image=configured['image'],
            native_nano_cpus=nano, native_memory_bytes=memory,
            declared_pids_limit=configured.get('pids_limit'), declared_database_settings=settings)
    return result


def envoy_timers(value, path=''):
    found = []
    if isinstance(value, dict):
        for key, item in value.items():
            if 'timeout' in key and isinstance(item, (str, int, float)):
                found.append(dict(path=path+'/'+key, value=item))
            found.extend(envoy_timers(item, path+'/'+key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(envoy_timers(item, path+'/'+str(index)))
    return found


def build(coordinator, archive_index):
    paired = comparison_index(coordinator)
    public = json.loads((HERE/'comparison/r0-credential-comparison.json').read_text())
    if paired != public:
        raise ValueError('published comparison differs from verified captures')
    archive = json.loads(archive_index.read_text())
    Ed25519PublicKey.from_public_bytes(archive_index.with_suffix('.pub').read_bytes()).verify(
        bytes.fromhex(archive['signature']), b'CHAKRA-R0-ARCHIVE-v1\0'+comparison.canonical(archive['value']))
    archive = archive['value']
    by_original = {r['original']: r for r in archive['fixtures']}
    states = json.loads((coordinator/'comparison-aggregate.json').read_text())['steps']
    limits, captures = {}, []
    for state in states:
        directory = Path(state['summary']['capture'])
        plan, manifest = comparison.verified_capture(directory)
        if plan['revision'] not in limits:
            limits[plan['revision']] = declared_limits(plan)
        compose = json.loads((directory/'effective-compose.private.json').read_text())
        allocation = services(manifest, compose)
        fixture = Path(manifest['fixture']['state_dir'])
        archived = by_original[str(fixture)]
        data = {}
        for name in ('plaintext-oracle.json', 'baseline-records.json'):
            raw = (fixture/name).read_bytes()
            digest = sha(raw)
            if digest != archive['files'][archived['archive_prefix']+'/'+name]['sha256']:
                raise ValueError('retained oracle differs from verified preservation copy')
            data[name] = dict(sha256=digest, bytes=len(raw), resource_count=len(json.loads(raw)),
                provenance='retrospective retained-file hash, matched to post-run preservation archive; '
                           'not recorded in original signed worker plan/artifact list')
        counts = collections.Counter(r['label'] for r in manifest['rows'])
        if counts != {'measured': 1200, 'first_route': 12, 'warmup': 60}:
            raise ValueError('ordinary cohort schedule changed')
        snapshot = json.loads((directory/'snapshot-before.json').read_text())
        machine = {k: v for k, v in manifest['environment']['host'].items() if k != 'node'}
        machine['logical_cpu_count'] = len(re.findall(r'^cpu\d+ ', snapshot['host']['/proc/stat'], re.M))
        machine['mem_total_kib'] = int(re.search(r'^MemTotal:\s+(\d+)', snapshot['host']['/proc/meminfo'], re.M)[1])
        captures.append(dict(capture=directory.name, manifest_sha256=sha((directory/'manifest.json').read_bytes()),
            source_revision=plan['revision'], source_inputs_sha256=sha(comparison.canonical(plan['source_inputs'])),
            source_declared_limits_ref=plan['revision'], workload=plan['arguments'],
            contract_sha256=plan['source_inputs']['contracts/business-baseline-v1.json'],
            warmups_per_route_variant=plan['warmups_per_route_variant'], observed_counts=dict(counts),
            observed_failures=sum(not(r['status']==200 and r['exact'] and r['response_complete']) for r in manifest['rows']),
            seed=plan['arguments']['seed'], seed_scope='route ordering only; synthetic credentials/data remain fixture-specific',
            services=allocation, total_declared_cpu_quota=sum(s['native_nano_cpus'] for s in allocation.values())/1e9,
            total_declared_memory_bytes=sum(s['native_memory_bytes'] for s in allocation.values()),
            total_scope='whole fixture including both baseline and protected services; not measured consumption',
            effective_compose_sha256=manifest['artifact_sha256']['effective-compose.private.json'],
            data_sha256=data, timers=dict(client_request_timeout_s=4, measurement=plan['timings'],
                source='signed plan and frozen comparison worker at e1bbb63; client closes/JSON validation after body timer',
                gateway=envoy_timers(json.loads((directory/'diagnostic-envoy.json').read_text()))),
            native_database_settings={n: dict(d['settings']) for n,d in snapshot['databases'].items()},
            machine=machine, docker_runtime=manifest['environment']['runtime'],
            worker_sha256=plan['harness_sha256'], wrapper_sha256=plan['wrapper_sha256'],
            cleanup_verified=manifest['cleanup_verified'], source_unchanged=manifest['source_unchanged']))
    common = coordinator.parent
    diagnostics = json.loads((HERE/'r0-diagnostics.json').read_text())
    if calibration(common/'r0-calibration-1') != diagnostics['calibration']:
        raise ValueError('calibration summary no longer matches its captures')
    lifecycle = json.loads((HERE/'comparison/r0-lifecycle-comparison.json').read_text())
    capture_root = Path(states[0]['summary']['capture']).parent
    for side in ('before', 'after'):
        if lifecycle_verify(capture_root/lifecycle[side]['capture']) != lifecycle[side]:
            raise ValueError('lifecycle summary no longer matches its capture')
    pressure = next(d for d in diagnostics['diagnostics'] if d['arguments']['topology']=='pressure')
    _, pm = comparison.verified_capture(capture_root/pressure['capture'])
    if comparison.report(capture_root/pressure['capture']) != pressure['report']:
        raise ValueError('Pressure report differs from signed observations')
    reconcile = dict(comparison=dict(measured=paired['executed'], retained=paired['total_observations']-paired['executed']),
        calibration=dict(measured=sum(s['measured']['executed'] for s in diagnostics['calibration']['steps']),
                         retained=sum(s['retained']['executed'] for s in diagnostics['calibration']['steps'])),
        pressure=dict(measured=pm['executed_measured'], retained=len(pm['rows'])-pm['executed_measured']),
        lifecycle={side:dict(total=lifecycle[side]['all_client_observations'], lifecycle=lifecycle[side]['lifecycle_requests'],
                            smoke=lifecycle[side]['concurrency_smoke']['executed'],
                            retained=lifecycle[side]['all_client_observations']-lifecycle[side]['lifecycle_requests']-
                                lifecycle[side]['concurrency_smoke']['executed']) for side in ('before','after')})
    if reconcile != dict(comparison=dict(measured=7200,retained=432), calibration=dict(measured=1920,retained=288),
        pressure=dict(measured=960,retained=144), lifecycle={s:dict(total=444,lifecycle=252,smoke=48,retained=144) for s in ('before','after')}):
        raise ValueError('cross-cohort counts do not reconcile')
    frozen_worker_hash = sha(source('e1bbb63faa44b064170f5b29afe3296978072f0a','docs/performance/comparison/worker_v2.py'))
    if any(c['worker_sha256'] != frozen_worker_hash for c in captures):
        raise ValueError('public frozen worker differs from measured worker')
    return dict(schema='r0-expanded-baseline-v1', generator_sha256=sha(Path(__file__).read_bytes()),
        captures=captures, source_declared_limits_by_revision=limits, cross_cohort_counts=reconcile,
        supporting_summaries_sha256={str(p.relative_to(HERE)):sha(p.read_bytes()) for p in
            (HERE/'r0-diagnostics.json', HERE/'comparison/r0-credential-comparison.json',
             HERE/'comparison/r0-lifecycle-comparison.json')},
        preservation_archive_sha256=archive['archive_sha256'],
        frozen_worker=dict(revision='e1bbb63faa44b064170f5b29afe3296978072f0a',
            path='docs/performance/comparison/worker_v2.py',
            sha256=frozen_worker_hash,
            current_sha256=sha((HERE/'comparison/worker_v2.py').read_bytes())),
        limits='Source limits are declarations bound to recorded source hashes; Engine CPU/memory and image IDs '
               'are contemporaneous signed observations. Data-file hashes are retrospective and local archive '
               'verification is not independent custody or a pre-run data digest. Current values support '
               'the local evidence contract, not full acceptance. No native workload was rerun.')


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--coordinator',type=Path,required=True)
    parser.add_argument('--archive-index',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    value=build(args.coordinator,args.archive_index)
    with args.output.open('x') as stream:json.dump(value,stream,indent=2);stream.write('\n')
    print(json.dumps(dict(captures=len(value['captures']),counts=value['cross_cohort_counts'])))
