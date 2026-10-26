"""Plan/run three serialized paired cohorts; summarize signed worker captures.

No acceptance verdict is inferred from fast failures or incomplete cohorts.
Run from the tooling checkout, using the owner's pinned Python interpreter.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
PYTHON = Path('/home/axehe/chakravyuha/.venv/bin/python')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode('ascii')


def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args], text=True).strip()


def plan(before, after, topology, count, concurrency, seed):
    sources = {}
    for side, root in [('before', before), ('after', after)]:
        root = root.resolve()
        if git(root, 'status', '--porcelain'):
            raise ValueError('source worktrees must be clean')
        sources[side] = {'directory': str(root), 'revision': git(root, 'rev-parse', 'HEAD')}
    common = {git(Path(s['directory']), 'rev-parse', '--path-format=absolute', '--git-common-dir')
              for s in sources.values()}
    if len(common) != 1:
        raise ValueError('both worktrees must share the repository native-suite lease')
    steps = []
    for block in range(3):
        for side in (['before', 'after'] if block % 2 == 0 else ['after', 'before']):
            source = sources[side]
            steps.append({'side': side, 'block': block, **source,
                          'argv': [str(PYTHON), str(HERE / 'worker_v1.py'), '--mode', 'ordinary',
                                   '--revision', source['revision'], '--side', side, '--block', str(block),
                                   '--seed', str(seed), '--topology', topology, '--count', str(count),
                                   '--concurrency', *map(str, concurrency)]})
    return {'schema': 'latency-paired-comparison-v1', 'sources': sources,
            'topology': topology, 'count_per_route_variant': count, 'concurrency': concurrency,
            'seed': seed, 'planned_measured': 3 * 2 * 6 * 2 * count * len(concurrency),
            'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'worker_sha256': hashlib.sha256((HERE / 'worker_v1.py').read_bytes()).hexdigest(),
            'steps': steps, 'product_acceptance': 'INCOMPLETE'}


def percentiles(values):
    values = sorted(values)
    return {name: values[math.ceil(q * len(values)) - 1] if values else None
            for name, q in [('p50', .5), ('p95', .95), ('p99', .99), ('max', 1)]}


def summarize(rows, planned):
    if len(rows) > planned or any(not math.isfinite(r['latency_ms']) or r['latency_ms'] < 0 for r in rows):
        raise ValueError('invalid denominator or latency')
    success = [r for r in rows if r['status'] == 200 and r['exact'] and r['response_complete']]
    failed = [r for r in rows if not (r['status'] == 200 and r['exact'] and r['response_complete'])]
    return {'planned': planned, 'executed': len(rows), 'unexecuted': planned - len(rows),
            'successful': len(success), 'failed': len(failed),
            'completion_fraction': len(success) / planned if planned else None,
            'all_latency_ms': percentiles([r['latency_ms'] for r in rows]),
            'successful_latency_ms': percentiles([r['latency_ms'] for r in success]),
            'failed_latency_ms': percentiles([r['latency_ms'] for r in failed])}


def verified_capture(directory):
    key = Ed25519PublicKey.from_public_bytes((directory / 'signing.pub').read_bytes())
    values = []
    for name, domain in [('plan', b'CHAKRA-DEEP-LATENCY-PLAN-v1\0'),
                         ('manifest', b'CHAKRA-DEEP-LATENCY-RUN-v1\0')]:
        doc = json.loads((directory / (name + '.json')).read_bytes())
        key.verify(bytes.fromhex(doc['signature']), domain + canonical(doc['value']))
        values.append(doc['value'])
    p, m = values
    for name, digest in m['artifact_sha256'].items():
        if Path(name).name != name:
            raise ValueError('unsafe artifact name')
        if hashlib.sha256((directory / name).read_bytes()).hexdigest() != digest:
            raise ValueError('artifact hash mismatch')
    if m['plan_sha256'] != hashlib.sha256((directory / 'plan.json').read_bytes()).hexdigest():
        raise ValueError('plan hash mismatch')
    if m['source_revision'] != p['revision'] or m['source_inputs'] != p['source_inputs']:
        raise ValueError('plan/source mismatch')
    return p, m


def report(directory):
    p, m = verified_capture(directory)
    measured = [r for r in m['rows'] if r['label'] == 'measured']
    identities = {(r['workload'], r['variant'], r['concurrency'], r['index']) for r in measured}
    if len(identities) != len(measured):
        raise ValueError('duplicate measured attempts')
    groups = {}
    for concurrency in p['arguments']['concurrency']:
        for variant in ['baseline', 'protected']:
            for route in ['customer_read', 'billing_read', 'config_read',
                          'customer_update', 'billing_update', 'config_update', 'mixed']:
                selected = [r for r in measured if r['variant'] == variant and
                            r['concurrency'] == concurrency and (route == 'mixed' or r['workload'] == route)]
                denominator = p['arguments']['count'] * (6 if route == 'mixed' else 1)
                summary = summarize(selected, denominator)
                blocks = [b for b in m['blocks'] if b['variant'] == variant and
                          b['concurrency'] == concurrency and (route == 'mixed' or b['workload'] == route)]
                seconds = sum((b['end_ns'] - b['start_ns']) / 1e9 for b in blocks)
                summary['successful_throughput_per_second'] = summary['successful'] / seconds if seconds else None
                groups[f'{concurrency}/{variant}/{route}'] = summary
    return {'source_revision': p['revision'], 'arguments': p['arguments'],
            'run_result': m['result'], 'cleanup_verified': m['cleanup_verified'],
            'source_unchanged': m['source_unchanged'], 'groups': groups,
            'retained_non_measured': len(m['rows']) - len(measured),
            'product_acceptance': 'INCOMPLETE',
            'limits': 'Mixed is equal-count routes only when complete; closed-loop throughput excludes setup. '
                      'Report blocks separately; no full qualification, security or improvement verdict.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    for name in ['plan', 'run']:
        p = sub.add_parser(name)
        p.add_argument('--before', type=Path, required=True)
        p.add_argument('--after', type=Path, required=True)
        p.add_argument('--output', type=Path, required=True)
        p.add_argument('--topology', choices=['resource', 'pressure'], required=True)
        p.add_argument('--count', type=int, choices=range(1, 1001), default=100)
        p.add_argument('--concurrency', type=int, nargs='+', choices=[1, 2, 4], default=[1])
        p.add_argument('--seed', type=int, default=20261026)
    p = sub.add_parser('report')
    p.add_argument('directory', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == 'report':
        print(json.dumps(report(args.directory), indent=2))
        return
    if len(set(args.concurrency)) != len(args.concurrency):
        parser.error('duplicate concurrency cohorts')
    value = plan(args.before, args.after, args.topology, args.count, args.concurrency, args.seed)
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (args.output / 'comparison-plan.json').write_bytes(canonical(value))
    if args.command == 'plan':
        print(json.dumps({'plan': str(args.output / 'comparison-plan.json'), 'native_started': False}))
        return
    for index, step in enumerate(value['steps']):
        if hashlib.sha256((HERE / 'worker_v1.py').read_bytes()).hexdigest() != value['worker_sha256']:
            raise RuntimeError('comparison worker changed')
        with (args.output / f'step-{index}.stdout').open('xb') as out, (args.output / f'step-{index}.stderr').open('xb') as err:
            # Worker holds the shared lease; no next cohort after incomplete cleanup.
            result = subprocess.run(step['argv'], cwd=step['directory'], stdout=out, stderr=err)
        (args.output / f'step-{index}.exit.json').write_bytes(canonical({'exit_code': result.returncode}))
        if result.returncode:
            raise SystemExit('Comparison stopped; preserve this and all unexecuted planned steps.')


if __name__ == '__main__':
    main()
