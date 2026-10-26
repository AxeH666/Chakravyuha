"""Frozen PR06 paired workloads through the actual encrypted PR08 boundary."""

import json
import math
import sys
import time
import uuid

from chakravyuh import runtime
from chakravyuh.authorization import PATHS
from chakravyuh.resource_validation import drain


def benchmark(p, samples):
    p.report['phase'] = 'paired_encrypted_benchmark'
    specification = json.loads((runtime.ROOT / 'contracts/business-baseline-v1.json').read_text())
    measurements = {w['name']: {'protected': [], 'baseline': []} for w in specification['workloads']}
    drains = []
    report = p.report['benchmark'] = {'samples_per_workload_variant': samples, 'workloads': measurements,
        'state': 'incomplete', 'planned_measured_requests': len(measurements) * 2 * samples,
        'completed_measured_requests': 0,
        'audit_drains_between_blocks': drains, 'summaries': {}, 'complete_G16': 'NOT TESTED; protected exports/final workload absent',
        'scope': 'frozen six CRUD workloads; encryption enabled only in protected variant',
        'timing': 'fresh HTTPS request including observation reservation through bounded response and connection close; SSL context prepared before timer; no retries or sample filtering'}
    # Restore the authorized mutation to the frozen workload's initial values.
    p.login('user-a')
    status, value, _ = p.call('user-a', 'customer_a', method='PUT', body=p.original_oracle['customer_a'], test='benchmark_setup')
    if status != 200 or value.get('record') != p.original_oracle['customer_a']:
        raise runtime.RuntimeFailure('benchmark initial record restoration failed')
    p.oracle['customer_a'] = dict(p.original_oracle['customer_a'])
    for workload in specification['workloads']:
        subject, target, method = workload['subject'], PATHS[workload['path']], workload['method']
        p.login(subject)
        rows = measurements[workload['name']]
        def invoke(variant, kind, observation_id=None):
            body = (p.original_oracle if variant == 'protected' else p.baseline)[target] if method == 'PUT' else None
            return p.call(subject, target, method=method, body=body, variant=variant, test=kind, observation_id=observation_id)
        for variant in rows:
            for _ in range(specification['benchmark']['warmup_per_workload_per_variant']):
                status, value, _ = invoke(variant, 'benchmark_warmup')
                expected = (p.original_oracle if variant == 'protected' else p.baseline)[target]
                if status != 200 or value.get('record') != expected:
                    raise runtime.RuntimeFailure('encrypted benchmark warmup failed')
        for block in range(math.ceil(samples / 100)):
            p.login(subject)
            for variant in (('protected', 'baseline') if block % 2 else ('baseline', 'protected')):
                started = time.monotonic_ns()
                drain(p)
                drains.append({'workload': workload['name'], 'block': block, 'before_variant': variant,
                    'drain_ms': (time.monotonic_ns() - started) / 1e6, 'pending_after': 0})
                for offset in range(min(100, samples - block * 100)):
                    row = {'sample_index': block * 100 + offset, 'observation_id': uuid.uuid4().hex,
                        'state': 'attempted', 'latency_ms': None, 'status': None,
                        'record_correct': None, 'response_complete': False, 'error_type': None}
                    rows[variant].append(row)
                    began = time.monotonic_ns()
                    try:
                        status, value, elapsed = invoke(variant, 'benchmark_measured', row['observation_id'])
                        expected = (p.original_oracle if variant == 'protected' else p.baseline)[target]
                        row.update(state='completed', latency_ms=elapsed, status=status,
                            record_correct=value.get('record') == expected, response_complete=True)
                        report['completed_measured_requests'] += 1
                    except (Exception, KeyboardInterrupt) as error:
                        observation = next((o for o in reversed(p.report['observations'])
                            if o['observation_id'] == row['observation_id']), None)
                        row.update(state='failed', error_type=type(error).__name__,
                            latency_ms=observation['latency_ms'] if observation else (time.monotonic_ns() - began) / 1e6,
                            status=observation['status'] if observation else None,
                            response_complete=observation['response_complete'] if observation else False)
                        raise
        print(json.dumps({'completed_encrypted_workload': workload['name'], 'measured_per_variant': samples}), file=sys.stderr, flush=True)
    def summary(rows):
        p95 = {variant: sorted(r['latency_ms'] for r in values)[math.ceil(.95 * len(values))-1] for variant, values in rows.items()}
        overhead = (p95['protected'] / p95['baseline'] - 1) * 100
        return {'p95_ms': p95, 'overhead_percent': overhead, 'target_result': 'PASS' if overhead <= 20 else 'FAIL'}
    report['summaries'] = {name: summary(rows) for name, rows in measurements.items()}
    report['equal_weight_mix'] = summary({variant: [r for rows in measurements.values() for r in rows[variant]] for variant in ('protected', 'baseline')})
    p.checks['every_measured_benign_request_succeeds_with_exact_record'] = all(r['status'] == 200 and r['record_correct'] for rows in measurements.values() for values in rows.values() for r in values)
    report['state'] = 'completed'
    # Performance is a separate gate; an accurately measured FAIL is retained.
