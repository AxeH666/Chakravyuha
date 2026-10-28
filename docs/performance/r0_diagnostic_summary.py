"""Replay signed calibration/diagnostic captures into a redacted cost summary.

Exclusive partitions describe instrumented requests. PostgreSQL samples are
linked observations, never an estimate of total WAL time or a latency floor.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import statistics
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE / 'comparison'), str(HERE / 'diagnostics')]
from compare_v2 import verified_capture, report, measured_rows, summarize
from critical_path_v3 import analyze
from link_pg_waits import correlate


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def distribution(values):
    from compare_v2 import percentiles
    return dict(n=len(values), mean=statistics.mean(values) if values else None,
                **percentiles(values))


def diagnostic(directory):
    plan, manifest = verified_capture(directory)
    costs = analyze(directory)  # Validates every per-message span and clock.
    selected = {r['trace_id']: r for r in measured_rows(manifest['rows'], plan['arguments'])}
    pools = {}
    operations = collections.Counter()
    for path in directory.glob('spans-*.jsonl'):
        for line in path.read_text().splitlines():
            trace = json.loads(line)
            row = selected.get(trace['trace_id'])
            if row is None:
                continue
            for span in trace['spans']:
                name = span['name']
                if name.startswith('db.'):
                    operations[row['variant'], row['concurrency'], trace['service'], name] += 1
                if 'pool_id' not in span:
                    continue
                key = trace['service'], trace['pid'], span['pool_id'], row['concurrency']
                pool = pools.setdefault(key, dict(service=trace['service'], creator=span['pool_creator'],
                    concurrency=row['concurrency'], roles=set(), waits=[], holds=[], errors=collections.Counter(),
                    max_pending_observed=0))
                if 'role' in span:
                    pool['roles'].add(span['role'])
                if name == 'db.pool_acquire':
                    pool['waits'].append((span['end_ns']-span['start_ns']) / 1e6)
                    pool['maximum_connections'] = span['pool_max']
                    pool['checkout_timeout_s'] = span['pool_timeout']
                    for stats in (span.get('pool_stats', {}), span.get('pool_stats_after', {})):
                        pool['max_pending_observed'] = max(pool['max_pending_observed'], stats.get('requests_waiting', 0))
                if name == 'db.pool_release' and 'hold_ns' in span:
                    pool['holds'].append(span['hold_ns'] / 1e6)
                if span.get('error_type'):
                    pool['errors'][name + ':' + span['error_type']] += 1
    public_pools = []
    for pool in pools.values():
        public_pools.append(dict(**{k: v for k, v in pool.items() if k not in ('roles', 'waits', 'holds', 'errors')},
            roles=sorted(pool['roles']), checkout_ms=distribution(pool['waits']),
            hold_ms=distribution(pool['holds']), errors=dict(pool['errors'])))
    # Signature/artifact validation above precedes reading the PG samples.
    samples = correlate(directory, directory.name)
    waits = collections.Counter((r['database'], r['operation'], r['wait_type'], r['wait_event']) for r in samples)
    return dict(capture=directory.name, manifest_sha256=digest(directory/'manifest.json'),
        source_revision=plan['revision'], arguments=plan['arguments'],
        worker_sha256=plan['harness_sha256'], wrapper_sha256=plan['wrapper_sha256'],
        report=report(directory), message_coverage_complete=costs['attribution_complete'],
        server_messages=costs['message_validation']['messages'],
        partitions=[{k: v for k, v in group.items() if k != 'slowest'} for group in costs['summary']],
        pools=public_pools,
        operation_counts=[dict(variant=k[0], concurrency=k[1], service=k[2], operation=k[3], count=v)
                          for k, v in sorted(operations.items())],
        linked_pg_samples=len(samples), linked_pg_requests=len({r['trace_id'] for r in samples}),
        pg_samples=[dict(database=k[0], operation=k[1], wait_type=k[2], wait_event=k[3], count=v)
                    for k, v in sorted(waits.items(), key=lambda x: str(x[0]))],
        limits='Instrumented exclusive wall intervals, not native operation CPU time or an uninstrumented floor. '
               'When message_coverage_complete is false, partial partitions must not be used for successful-path cost attribution. '
               'Pool samples cover traced handlers only; background delivery and idle connection admission are not exhaustively observed. '
               'PG polling is non-exhaustive; sample counts do not quantify total WAL/lock cost.')


def calibration(root):
    contract = json.loads((root/'plan.json').read_text())
    states = json.loads((root/'state.json').read_text())
    if contract['order'] != ['ordinary', 'traced', 'traced', 'ordinary'] or len(states) != 4:
        raise ValueError('incomplete ABBA calibration schedule')
    driver_hashes = [v for k, v in contract['hashes'].items() if Path(k).name == 'r0_calibrate.py']
    if driver_hashes != [digest(HERE/'r0_calibrate.py')]:
        raise ValueError('calibration driver differs from recorded version')
    results = []
    for index, state in enumerate(states):
        directory = Path(state['capture'])
        plan, manifest = verified_capture(directory)
        expected = dict(mode=contract['order'][index], count=40, concurrency=[1], topology='resource',
            internal=contract['order'][index]=='traced', cold_cycles=0, lifecycle_cycles=0,
            revision=contract['revision'], side='smoke', block=0, seed=20261026)
        if state['index'] != index or state['state'] != 'verified' or state['exit_code'] != 0 or plan['arguments'] != expected:
            raise ValueError('calibration step differs from contract')
        if state['manifest_sha256'] != digest(directory/'manifest.json'):
            raise ValueError('calibration capture substituted')
        for name, field in [('worker_v2.py', 'harness_sha256'), ('trace_wrapper_v5.py', 'wrapper_sha256')]:
            hashes = [v for k, v in contract['hashes'].items() if Path(k).name == name]
            if hashes != [plan[field]]:
                raise ValueError('calibration tool hashes differ')
        if not manifest['cleanup_verified'] or not manifest['source_unchanged'] or any(
                manifest.get(k) for k in ('capture_errors', 'discovery_error_type', 'error_type')):
            raise ValueError('calibration incomplete source/cleanup/artifacts')
        measured = measured_rows(manifest['rows'], expected)
        retained = [r for r in manifest['rows'] if r['label'] != 'measured']
        if len(measured) != 480 or len(retained) != 72:
            raise ValueError('calibration count mismatch')
        results.append(dict(index=index, mode=expected['mode'], capture=directory.name,
            manifest_sha256=state['manifest_sha256'], report=report(directory),
            measured=summarize(measured, 480), retained=summarize(retained, 72)))
    return dict(contract_sha256=digest(root/'plan.json'), state_sha256=digest(root/'state.json'),
        source_revision=contract['revision'], planned_measured=1920, steps=results,
        limits='Four fresh fixtures, ABBA order. Full observer bundle includes tracing, PG sampling and Vault profiling. '
               'Two runs per mode describe variation, not a confidence interval or portable correction factor. '
               'No pooled percentile, performance qualification or security verdict.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--calibration', type=Path)
    parser.add_argument('--diagnostic', type=Path, action='append', default=[])
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if not args.calibration and not args.diagnostic:
        parser.error('at least one capture set is required')
    result = dict(schema='r0-diagnostic-summary-v1', generator_sha256=digest(Path(__file__)),
        calibration=calibration(args.calibration) if args.calibration else None,
        diagnostics=[diagnostic(p) for p in args.diagnostic], product_acceptance='INCOMPLETE')
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2); stream.write('\n')
    print(json.dumps(dict(output=str(args.output), diagnostics=len(result['diagnostics']))))
