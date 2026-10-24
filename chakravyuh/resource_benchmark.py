"""Frozen PR06 paired workloads through the actual encrypted PR08 boundary."""

import json
import math
import sys
import time

from chakravyuh import runtime
from chakravyuh.authorization import PATHS
from chakravyuh.resource_validation import drain


def benchmark(p, samples):
    p.report['phase'] = 'paired_encrypted_benchmark'
    specification = json.loads((runtime.ROOT / 'contracts/business-baseline-v1.json').read_text())
    # Restore the authorized mutation to the frozen workload's initial values.
    p.login('user-a')
    status, value, _ = p.call('user-a', 'customer_a', method='PUT', body=p.original_oracle['customer_a'], test='benchmark_setup')
    if status != 200 or value.get('record') != p.original_oracle['customer_a']:
        raise runtime.RuntimeFailure('benchmark initial record restoration failed')
    p.oracle['customer_a'] = dict(p.original_oracle['customer_a'])
    measurements, drains = {}, []
    report = p.report['benchmark'] = {'samples_per_workload_variant': samples, 'workloads': measurements,
        'audit_drains_between_blocks': drains, 'summaries': {}, 'complete_G16': 'NOT TESTED; protected exports/final workload absent',
        'scope': 'frozen six CRUD workloads; encryption enabled only in protected variant',
        'timing': 'fresh HTTPS request through complete bounded response; SSL context prepared before timer; no retries or sample filtering'}
    for workload in specification['workloads']:
        subject, target, method = workload['subject'], PATHS[workload['path']], workload['method']
        p.login(subject)
        rows = measurements[workload['name']] = {'protected': [], 'baseline': []}
        def invoke(variant, kind):
            body = (p.original_oracle if variant == 'protected' else p.baseline)[target] if method == 'PUT' else None
            return p.call(subject, target, method=method, body=body, variant=variant, test=kind)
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
                for _ in range(min(100, samples - block * 100)):
                    status, value, elapsed = invoke(variant, 'benchmark_measured')
                    expected = (p.original_oracle if variant == 'protected' else p.baseline)[target]
                    rows[variant].append({'latency_ms': elapsed, 'status': status, 'record_correct': value.get('record') == expected})
        print(json.dumps({'completed_encrypted_workload': workload['name'], 'measured_per_variant': samples}), file=sys.stderr, flush=True)
    def summary(rows):
        p95 = {variant: sorted(r['latency_ms'] for r in values)[math.ceil(.95 * len(values))-1] for variant, values in rows.items()}
        overhead = (p95['protected'] / p95['baseline'] - 1) * 100
        return {'p95_ms': p95, 'overhead_percent': overhead, 'target_result': 'PASS' if overhead <= 20 else 'FAIL'}
    report['summaries'] = {name: summary(rows) for name, rows in measurements.items()}
    report['equal_weight_mix'] = summary({variant: [r for rows in measurements.values() for r in rows[variant]] for variant in ('protected', 'baseline')})
    p.checks['every_measured_benign_request_succeeds_with_exact_record'] = all(r['status'] == 200 and r['record_correct'] for rows in measurements.values() for values in rows.values() for r in values)
    # Performance is a separate gate; an accurately measured FAIL is retained.
