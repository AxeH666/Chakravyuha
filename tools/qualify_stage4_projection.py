"""Measure the operator's maximum supported signed projection fixture locally."""

import argparse
from hashlib import sha256
import http.client
import json
import math
import os
from pathlib import Path
import resource
import secrets
import ssl
import statistics
import time
import traceback
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import registry
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.evidence import digest
from chakravyuh.inventory import MAX_SYSTEMS, Inventory, registered_docker
from chakravyuh.ontology import RESULT_LIMIT
from chakravyuh.operator_api import Account, OperatorAPI
from tools import qualify_docker_observation as fixture


MEMORY_LIMIT = 256 * 1024 * 1024
DISK_LIMIT = 64 * 1024 * 1024
READ_DEADLINE = 2
P95_LIMIT_MS = 250
BATCHES = 3
ROUTES_PER_OWNER = 32


def registration(system):
    def component(index):
        binding = {'id': f'n{index}'}
        if index == 0:
            binding['private'] = 'STAGE4_PROJECTED_DATA_CANARY'
        native_id = (int(system, 16) << 8) + index
        return dict(id=binding['id'], kind='workload', native_id=f'n{native_id:x}',
                    binding=binding, binding_sha256=digest(binding))

    return dict(schema=registry.SCHEMA, technology='docker', system_id=system, adapter_id='c' * 32, revision=1,
        engine=dict(id='fixture-engine', version='29.9.3', api='1.56'),
        scope=dict(owner='fixture', deployment_id=system, project='projection'),
        components=[component(index) for index in range(64)],
        relationships=[dict(subject=f'n{source}', relation='depends_on',
                            object=f'n{target}', provenance='configured')
                       for source in range(4) for target in range(64)])


def measure(api, context, route, token, owner, other_owner):
    started = time.monotonic_ns()
    connection = http.client.HTTPSConnection('localhost', api.port, context=context, timeout=READ_DEADLINE)
    try:
        connection.request('GET', route, headers={'Authorization': 'Bearer ' + token})
        response = connection.getresponse()
        raw = response.read()
        data = json.loads(raw)
        status = response.status
    finally:
        connection.close()
    if status != 200 or other_owner in raw.decode() or b'STAGE4_PROJECTED_DATA_CANARY' in raw:
        raise ValueError('unexpected, cross-owner or private projection result')
    if 'systems' in data:
        if len(data['systems']) != ROUTES_PER_OWNER or any(row['owner_id'] != owner for row in data['systems']):
            raise ValueError('inventory scope or count differs')
    elif (data['owner_id'] != owner or data['current_authority'] != 'unknown' or not data['truncated']
            or len(data['relationships']) + len(data['nodes']) > RESULT_LIMIT
            or len(data['relationships']) < 1):
        raise ValueError('relationship scope or bounds differ')
    return (time.monotonic_ns() - started) / 1e6


def peak_resident_bytes():
    """Use the Linux process image high-water mark, which resets at exec."""
    with Path('/proc/self/status').open() as status:
        for line in status:
            if line.startswith('VmHWM:'):
                _, value, unit = line.split()
                if unit == 'kB':
                    return int(value) * 1024
    raise RuntimeError('Linux worker resident high-water mark unavailable')


def run(directory, result):
    resident_limit = Path('/sys/fs/cgroup/memory.max').read_text().strip()
    if resident_limit != str(MEMORY_LIMIT):
        raise ValueError('projection worker requires the exact cgroup memory cap')

    data_path = directory / 'projection'
    data_path.mkdir(mode=0o700)
    sources, accounts, owners, tokens = [], [], [], []
    for index in range(2):
        signer = Ed25519PrivateKey.generate()
        control = registry.Registry(data_path / f'owner-{index}.sqlite', signer.public_key())
        owner_sources = []
        for number in range(ROUTES_PER_OWNER):
            system = f'{number + 1:032x}'
            control.enroll(registry.signed(registration(system), signer))
            owner_sources.append(registered_docker(control, system, 'Projection fixture'))
        token = secrets.token_hex(32)
        tokens.append(token)
        owners.append(owner_sources[0].owner)
        accounts.append(Account(f'viewer-{index}', sha256(token.encode()).hexdigest(), 'viewer', frozenset(),
                                time.time_ns() + 120_000_000_000,
                                frozenset(value.identity for value in owner_sources)))
        sources.extend(owner_sources)
    if len(sources) != MAX_SYSTEMS:
        raise ValueError('fixture no longer fills inventory capacity')

    pki = browser_pki(directory)
    context = ssl.create_default_context(cafile=str(pki / 'ca.crt'))
    service = OperatorAPI(data_path, accounts=accounts, inventory=Inventory(sources), incidents=[],
                          audit_key=Ed25519PrivateKey.generate(), certificate=pki / 'server.crt',
                          private_key=pki / 'server.key')
    service.start()
    usage_start = resource.getrusage(resource.RUSAGE_SELF)
    try:
        for _ in range(BATCHES):
            for index, owner in enumerate(owners):
                endpoints = ['/api/inventory'] + [
                    f'/api/inventory/{owner}/{number + 1:032x}/relationships'
                    for number in range(ROUTES_PER_OWNER)]
                for route in endpoints:
                    duration = measure(service, context, route, tokens[index], owner, owners[1 - index])
                    category = 'inventory' if route == '/api/inventory' else 'relationships'
                    result['read_ms'][category].append(duration)
    finally:
        usage_end = resource.getrusage(resource.RUSAGE_SELF)
        result['projection_live_disk_bytes'] = sum(p.stat().st_size for p in data_path.iterdir() if p.is_file())
        service.close()
    expected = {'inventory': BATCHES * 2, 'relationships': BATCHES * 2 * ROUTES_PER_OWNER}
    latencies = {category: sorted(durations) for category, durations in result['read_ms'].items()}
    by_category = {category: dict(p50=statistics.median(reads), p95=reads[math.ceil(.95 * len(reads)) - 1],
                                  max=reads[-1]) for category, reads in latencies.items()}
    result.update(expected_reads=expected, completed_reads={category: len(reads) for category, reads in latencies.items()},
                  latency_ms=by_category, resident_limit_bytes=MEMORY_LIMIT,
                  projection_disk_limit_bytes=DISK_LIMIT,
                  worker_peak_rss_bytes=peak_resident_bytes(),
                  worker_cpu_seconds=usage_end.ru_utime + usage_end.ru_stime - usage_start.ru_utime - usage_start.ru_stime,
                  source_systems=len(sources), source_components_per_system=64, source_assertions_per_system=256,
                  request_concurrency=1)
    if (result['completed_reads'] != expected
            or any(item['p95'] > P95_LIMIT_MS or item['max'] > 1000 * READ_DEADLINE for item in by_category.values())
            or result['projection_live_disk_bytes'] > DISK_LIMIT
            or result['worker_peak_rss_bytes'] > MEMORY_LIMIT):
        raise ValueError('projection resource or deadline envelope exceeded')
    result['status'] = 'PASS'


def worker(output, revision):
    result = {'status': 'INCOMPLETE', 'read_ms': {'inventory': [], 'relationships': []},
              'source_revision': revision}
    try:
        run(output, result)
    except Exception as error:
        result['error_type'] = type(error).__name__
        fixture.write(output / 'failure.txt', traceback.format_exc().encode())
    finally:
        fixture.write(output / 'report.json', result)
    return result['status'] != 'PASS'


def launch(output):
    if fixture.run('git', 'status', '--porcelain'):
        raise ValueError('a clean source checkout is required')
    revision = fixture.run('git', 'rev-parse', 'HEAD')
    output.mkdir(mode=0o700)
    instance = uuid.uuid4().hex
    suffix = 'stage4-projection-' + instance[:12]
    image = fixture.IMAGE
    code = []
    for name in ('chakravyuh', 'runtime', 'tools'):
        code.extend(('--mount', f'type=bind,src={fixture.ROOT / name},dst=/opt/chakra/{name},readonly'))
    container = fixture.run('docker', 'create', '--pull', 'never', '--name', suffix, '--network', 'none',
        '--label', 'io.chakravyuh.owner=local-poc', '--label', 'io.chakravyuh.instance=' + instance,
        '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--read-only', '--pids-limit', '32',
        '--memory', str(MEMORY_LIMIT), '--memory-swap', str(MEMORY_LIMIT),
        '--user', f'{os.getuid()}:{os.getgid()}', '--workdir', '/opt/chakra', *code,
        '--mount', f'type=bind,src={output},dst=/opt/chakra/.local', '--entrypoint', 'python', image,
        '-m', 'tools.qualify_stage4_projection', '--worker-revision', revision, '--output', '/opt/chakra/.local')
    fixture.owned(container, instance)
    fixture.FAILURES = output
    try:
        fixture.run('docker', 'start', '-a', container, timeout=180)
    finally:
        fixture.owned(container, instance)
        fixture.run('docker', 'rm', '-f', container)
        leftovers = fixture.run('docker', 'ps', '-aq', '--no-trunc',
            '--filter', 'label=io.chakravyuh.instance=' + instance).split()
        fixture.write(output / 'launcher.json', dict(source_revision=revision, image=image,
                                                     limits_bytes=MEMORY_LIMIT, owned_containers=len(leftovers)))
    return bool(leftovers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--worker-revision', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker_revision is not None:
        return worker(args.output, args.worker_revision)
    return launch(args.output.absolute())


if __name__ == '__main__':
    raise SystemExit(main())
