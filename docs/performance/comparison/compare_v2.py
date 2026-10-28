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
        sources[side] = {'directory': str(root), 'revision': git(root, 'rev-parse', 'HEAD'),
                        'workload_contract_sha256': hashlib.sha256(
                            (root / 'contracts/business-baseline-v1.json').read_bytes()).hexdigest()}
    if len({s['directory'] for s in sources.values()}) != 2 or len({s['revision'] for s in sources.values()}) != 2:
        raise ValueError('paired comparison requires distinct source directories and revisions')
    if len({s['workload_contract_sha256'] for s in sources.values()}) != 1:
        raise ValueError('before/after workload contracts differ')
    common = {git(Path(s['directory']), 'rev-parse', '--path-format=absolute', '--git-common-dir')
              for s in sources.values()}
    if len(common) != 1:
        raise ValueError('both worktrees must share the repository native-suite lease')
    steps = []
    for block in range(3):
        for side in (['before', 'after'] if block % 2 == 0 else ['after', 'before']):
            source = sources[side]
            steps.append({'side': side, 'block': block, **source,
                          'argv': [str(PYTHON), str(HERE / 'worker_v2.py'), '--mode', 'ordinary',
                                   '--revision', source['revision'], '--side', side, '--block', str(block),
                                   '--seed', str(seed), '--topology', topology, '--count', str(count),
                                   '--concurrency', *map(str, concurrency)]})
    return {'schema': 'latency-paired-comparison-v1', 'sources': sources,
            'topology': topology, 'count_per_route_variant': count, 'concurrency': concurrency,
            'seed': seed, 'planned_measured': 3 * 2 * 6 * 2 * count * len(concurrency),
            'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'worker_sha256': hashlib.sha256((HERE / 'worker_v2.py').read_bytes()).hexdigest(),
            'steps': steps, 'product_acceptance': 'INCOMPLETE'}


def percentiles(values):
    values = sorted(values)
    return {name: values[math.ceil(q * len(values)) - 1] if values else None
            for name, q in [('p50', .5), ('p95', .95), ('p99', .99), ('max', 1)]}


ROUTES = ['customer_read', 'billing_read', 'config_read',
          'customer_update', 'billing_update', 'config_update']


def plan_identities(arguments):
    return {(route, variant, concurrency, index)
            for route in ROUTES for variant in ['protected', 'baseline']
            for concurrency in arguments['concurrency'] for index in range(arguments['count'])}


def measured_rows(rows, arguments):
    measured = [r for r in rows if r['label'] == 'measured']
    identities = [(r['workload'], r['variant'], r['concurrency'], r['index']) for r in measured]
    if len(set(identities)) != len(identities):
        raise ValueError('duplicate measured attempts')
    if not set(identities) <= plan_identities(arguments):
        raise ValueError('measured schedule outside signed plan')
    return measured


def summarize(rows, planned):
    if len(rows) > planned or any(not math.isfinite(r['latency_ms']) or r['latency_ms'] < 0 for r in rows):
        raise ValueError('invalid denominator or latency')
    success = [r for r in rows if r['status'] == 200 and r['exact'] and r['response_complete']]
    failed = [r for r in rows if not (r['status'] == 200 and r['exact'] and r['response_complete'])]
    return {'planned': planned, 'executed': len(rows), 'unexecuted': planned - len(rows),
            'complete': len(rows) == planned,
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
    arguments = p['arguments']
    measured = measured_rows(m['rows'], arguments)
    groups = {}
    for concurrency in arguments['concurrency']:
        for variant in ['baseline', 'protected']:
            for route in [*ROUTES, 'mixed']:
                selected = [r for r in measured if r['variant'] == variant and
                            r['concurrency'] == concurrency and (route == 'mixed' or r['workload'] == route)]
                denominator = arguments['count'] * (6 if route == 'mixed' else 1)
                summary = summarize(selected, denominator)
                summary['equal_weight_mixed_valid'] = (route == 'mixed' and
                    all(sum(r['workload'] == name for r in selected) == arguments['count']
                        for name in ROUTES))
                blocks = [b for b in m['blocks'] if b['variant'] == variant and
                          b['concurrency'] == concurrency and (route == 'mixed' or b['workload'] == route)]
                seconds = sum((b['end_ns'] - b['start_ns']) / 1e9 for b in blocks)
                summary['successful_throughput_per_second'] = summary['successful'] / seconds if seconds else None
                groups[f'{concurrency}/{variant}/{route}'] = summary
    return {'source_revision': p['revision'], 'arguments': arguments,
            'run_result': m['result'], 'cleanup_verified': m['cleanup_verified'],
            'source_unchanged': m['source_unchanged'], 'groups': groups,
            'retained_non_measured': len(m['rows']) - len(measured),
            'product_acceptance': 'INCOMPLETE',
            'limits': 'Mixed is equal-count routes only when complete; closed-loop throughput excludes setup. '
                      'Report blocks separately; no full qualification, security or improvement verdict.'}


def verify_step(step, capture):
    """Bind a self-signed capture to the exact planned step before using counts."""
    p, m = verified_capture(capture)
    argv = step['argv']
    expected = {'revision': step['revision'], 'side': step['side'], 'block': step['block'],
                'mode': 'ordinary', 'internal': False, 'cold_cycles': 0,
                'lifecycle_cycles': 0}
    for name in ['count', 'seed']:
        expected[name] = int(argv[argv.index('--' + name) + 1])
    expected['topology'] = argv[argv.index('--topology') + 1]
    expected['concurrency'] = list(map(int, argv[argv.index('--concurrency') + 1:]))
    if p['arguments'] != expected or p['revision'] != step['revision']:
        raise ValueError('capture does not match planned step')
    if p['source_inputs'].get('contracts/business-baseline-v1.json') != step['workload_contract_sha256']:
        raise ValueError('capture workload contract mismatch')
    n = 12 * expected['count'] * len(expected['concurrency'])
    if p['planned_measured'] != n or m['planned_measured'] != n:
        raise ValueError('capture planned denominator mismatch')
    if m['result'] not in ('COLLECTED', 'COLLECTED_WITH_FAILURES'):
        raise ValueError('capture did not complete')
    measured = measured_rows(m['rows'], expected)
    # Retained first/warmup observations are part of the signed protocol; a
    # worker regression that drops or duplicates them must fail verification.
    retained = [r for r in m['rows'] if r['label'] != 'measured']
    require_retained = 72 * len(expected['concurrency'])
    if len(retained) != require_retained or not all(r['label'] in ('first_route', 'warmup') for r in retained):
        raise ValueError('capture retained observation count mismatch')
    if len(m['blocks']) != 12 * len(expected['concurrency']):
        raise ValueError('capture block count mismatch')
    # Missing logs/metrics or discovery failures make the capture incomplete
    # even when every request row succeeded.
    for key in ('capture_errors', 'discovery_error_type', 'error_type'):
        if m.get(key):
            raise ValueError('capture diagnostics incomplete: ' + key)
    summary = summarize(measured, n)
    if m['executed_measured'] != summary['executed'] or m['unexecuted_measured'] != summary['unexecuted']:
        raise ValueError('capture executed denominator mismatch')
    non_measured_failures = sum(not (r['status'] == 200 and r['exact'] and r['response_complete'])
                                for r in retained)
    return {'capture': str(capture), 'manifest_sha256': hashlib.sha256((capture / 'manifest.json').read_bytes()).hexdigest(),
            'result': m['result'], 'source_unchanged': m['source_unchanged'],
            'cleanup_verified': m['cleanup_verified'], 'non_measured_failures': non_measured_failures, **summary}


def aggregate(value, states):
    n = value['planned_measured'] // len(value['steps'])
    result = dict(planned=value['planned_measured'], executed_verified=0, unexecuted_verified=0,
                  unknown=0, not_started=0, successful_verified=0, failed_verified=0,
                  failed_non_measured=0)
    for state in states:
        if state['state'] == 'verified':
            s = state['summary']
            for key, name in [('executed_verified', 'executed'), ('unexecuted_verified', 'unexecuted'),
                              ('successful_verified', 'successful'), ('failed_verified', 'failed')]:
                result[key] += s[name]
            result['failed_non_measured'] += s.get('non_measured_failures', 0)
        else:
            result['not_started' if state['state'] == 'not_started' else 'unknown'] += n
    if sum(result[k] for k in ['executed_verified', 'unexecuted_verified', 'unknown', 'not_started']) != result['planned']:
        raise ValueError('aggregate denominator mismatch')
    return {'schema': 'latency-comparison-aggregate-v1', 'counts': result, 'steps': states,
            'product_acceptance': 'INCOMPLETE',
            'limits': 'Unknown means a started step lacks a verified capture; never call it unexecuted. '
                      'Non-measured failures are retained separately and are unknown for unverified steps. '
                      'Aggregate latency is intentionally not pooled across source revisions/blocks.'}


def run_one(step, output, index, states, save, worker_sha256, timeout=1800):
    """Run one planned step; a timeout/error preserves unknown state and marker."""
    states[index]['state'] = 'started_unverified'
    save()
    stdout = output / f'step-{index}.stdout'
    try:
        with stdout.open('xb') as out, (output / f'step-{index}.stderr').open('xb') as err:
            # A timeout preserves the marker/state for exact owned recovery. No next step.
            result = subprocess.run(step['argv'], cwd=step['directory'], stdout=out, stderr=err, timeout=timeout)
        states[index]['exit_code'] = result.returncode
        events = []
        for line in stdout.read_text().splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict):
                events.append(event)
        runs = {e['run'] for e in events if 'run' in e}
        if len(runs) != 1:
            raise ValueError('missing or ambiguous capture path')
        capture = Path(runs.pop())
        shared = Path(git(Path(step['directory']), 'rev-parse', '--path-format=absolute', '--git-common-dir')).parent
        if capture.parent != shared / '.local/latency-program-20261026' or not capture.name.startswith('compare-'):
            raise ValueError('unexpected capture path')
        summary = verify_step(step, capture)
        if verified_capture(capture)[0]['harness_sha256'] != worker_sha256:
            raise ValueError('worker hash mismatch')
        if result.returncode or not summary['cleanup_verified'] or not summary['source_unchanged'] or not summary['complete']:
            # Stay started_unverified/unknown; never label a rejected step verified.
            raise RuntimeError('incomplete step; comparison stopped')
        states[index].update(state='verified', summary=summary)
        save()
    except BaseException as error:
        states[index]['error_type'] = type(error).__name__
        save()
        raise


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
    states = [dict(state='not_started', side=s['side'], block=s['block']) for s in value['steps']]
    def save_aggregate():
        destination = args.output / 'comparison-aggregate.json'
        temporary = destination.with_suffix('.tmp')
        temporary.write_bytes(canonical(aggregate(value, states)))
        temporary.replace(destination)
    save_aggregate()
    for index, step in enumerate(value['steps']):
        if hashlib.sha256((HERE / 'worker_v2.py').read_bytes()).hexdigest() != value['worker_sha256']:
            raise RuntimeError('comparison worker changed')
        run_one(step, args.output, index, states, save_aggregate, value['worker_sha256'])


if __name__ == '__main__':
    main()
