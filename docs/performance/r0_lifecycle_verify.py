"""Verify paired lifecycle schedules and native closure; do not pool p95s."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import statistics
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent/'comparison'))
from compare_v2 import verified_capture, measured_rows, summarize, ROUTES


def schedule():
    expected=set()
    for cycle in range(6):
        for route in ROUTES:
            for variant in ('baseline','protected'):
                for label in ('lifecycle_first' if cycle==0 else 'lifecycle_refresh',
                              'lifecycle_warm','lifecycle_low_rate'):
                    expected.add((label,variant,route,1,cycle))
            expected.add(('lifecycle_new_family','protected',route,1,cycle))
    return expected


def verify(directory):
    plan,manifest=verified_capture(directory)
    arguments=plan['arguments']
    if arguments['mode']!='ordinary' or arguments['internal'] or arguments.get('lifecycle_cycles')!=5:
        raise ValueError('requires ordinary five-lifetime cohort')
    if not manifest['cleanup_verified'] or not manifest['source_unchanged']:
        raise ValueError('unverified source/cleanup')
    if any(manifest.get(k) for k in ('capture_errors','discovery_error_type','error_type')):
        raise ValueError('incomplete native capture')
    if arguments['concurrency']!=[1,2] or arguments['count']!=2 or arguments['topology']!='resource':
        raise ValueError('unexpected separate concurrency smoke contract')
    measured=measured_rows(manifest['rows'],arguments)
    if (len(measured)!=48 or plan['planned_measured']!=48 or manifest['planned_measured']!=48
            or manifest['executed_measured']!=48 or manifest['unexecuted_measured']!=0):
        raise ValueError('concurrency smoke denominator mismatch')
    lifecycle=[r for r in manifest['rows'] if r['label'].startswith('lifecycle_')]
    identities=[tuple(r[k] for k in ('label','variant','workload','concurrency','index')) for r in lifecycle]
    if len(set(identities))!=len(identities) or set(identities)!=schedule():
        raise ValueError('missing/duplicate/unplanned lifecycle observations')
    if plan['planned_lifecycle_requests']!=252 or manifest['executed_lifecycle_requests']!=252:
        raise ValueError('lifecycle denominator mismatch')
    retained=[r for r in manifest['rows'] if r['label'] in ('first_route','warmup')]
    expected_retained={(label,variant,route,concurrency,index)
        for label,indices in [('first_route',[-1]),('warmup',range(5))]
        for variant in ('baseline','protected') for route in ROUTES
        for concurrency in (1,2) for index in indices}
    retained_ids=[tuple(r[k] for k in ('label','variant','workload','concurrency','index')) for r in retained]
    if len(retained_ids)!=144 or len(set(retained_ids))!=144 or set(retained_ids)!=expected_retained or len(manifest['rows'])!=444:
        raise ValueError('retained observation schedule mismatch')
    cycles=manifest['lifecycle_cycles']
    if [c['index'] for c in cycles]!=list(range(6)):
        raise ValueError('six complete cycle records required')
    for cycle in cycles:
        if cycle['end_ns']<cycle['start_ns']:
            raise ValueError('invalid cycle interval')
        if any(not cycle['start_ns']<=r['start_ns']<=r['end_ns']<=cycle['end_ns']
               for r in lifecycle if r['index']==cycle['index']):
            raise ValueError('observation outside its lifecycle interval')
    gaps=[(b['start_ns']-a['end_ns'])/1e9 for a,b in zip(cycles,cycles[1:])]
    if any(gap<31 for gap in gaps):raise ValueError('native lifetime separation shortened')
    closures=manifest['lifecycle_closure']
    keys=[(r['cycle'],r['workload']) for r in closures]
    if len(keys)!=36 or set(keys)!={(cycle,route) for cycle in range(6) for route in ROUTES}:
        raise ValueError('missing/duplicate family closure')
    terminal=manifest['lifecycle_terminal_closure']
    if len(terminal)!=3 or {r['subject'] for r in terminal}!={'user-a','service-a','service-b'}:
        raise ValueError('missing terminal family closure')
    all_closures=closures+terminal
    if len({r['family'] for r in all_closures})!=39:
        raise ValueError('family reuse substituted for fresh-family cohort')
    closure_pass=all(r['status']==200 and r['registry_state']=='revoked' and not r.get('error_type')
        and all(r['native'].get(k) is True for k in
                ('registry_revoked','protected_denied','resource_handles_fenced','vault_lookup_controls'))
        and r['native']['native_open_capabilities']==0 for r in all_closures)
    groups={}
    for label in sorted({r['label'] for r in lifecycle}):
        for variant in ('baseline','protected'):
            selected=[r for r in lifecycle if (r['label'],r['variant'])==(label,variant)]
            if selected:groups[label+'/'+variant]=summarize(selected,len(selected))
    protected=[r for r in lifecycle if r['variant']=='protected']
    total_closure=sum(r['elapsed_ms'] for r in all_closures)
    failed=sum(not (r['status']==200 and r['exact'] and r['response_complete']) for r in manifest['rows'])
    return dict(capture=directory.name,manifest_sha256=hashlib.sha256((directory/'manifest.json').read_bytes()).hexdigest(),
        source_revision=plan['revision'],side=arguments['side'],worker_sha256=plan['harness_sha256'],
        wrapper_sha256=plan['wrapper_sha256'],result=manifest['result'],
        lifecycle_requests=252,all_client_observations=444,failed_observations=failed,
        concurrency_smoke=summarize(measured,48),groups=groups,
        cycle_gaps_s=gaps,cycle_wall_s=(cycles[-1]['end_ns']-cycles[0]['start_ns'])/1e9,
        native_closures=len(all_closures),native_closure_pass=closure_pass,
        closure_total_ms=total_closure,protected_lifecycle_requests=len(protected),
        allocated_closure_mean_ms=total_closure/len(protected),
        protected_request_plus_allocated_closure_mean_ms=statistics.mean(r['latency_ms'] for r in protected)+total_closure/len(protected),
        source_unchanged=manifest['source_unchanged'],cleanup_verified=manifest['cleanup_verified'],
        complete=manifest['result']=='COLLECTED' and failed==0 and closure_pass,
        limits='Separate lifecycle cohort with intentional idle gaps and native verifier work. '
               'Allocated closure is a mean, not additive to p95. Session login/setup is retained '
               'in native logs/cohort wall time, not separately timed. C1/C2 count2 is smoke, not capacity qualification.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--before',type=Path,required=True)
    parser.add_argument('--after',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    before,after=verify(args.before),verify(args.after)
    if before['side']!='before' or after['side']!='after' or before['source_revision']==after['source_revision']:
        raise ValueError('wrong paired protocol/source identities')
    if before['worker_sha256']!=after['worker_sha256'] or before['wrapper_sha256']!=after['wrapper_sha256']:
        raise ValueError('lifecycle observers differ between sides')
    result=dict(schema='r0-lifecycle-comparison-v1',before=before,after=after,
                complete=before['complete'] and after['complete'],product_acceptance='INCOMPLETE')
    with args.output.open('x') as f:json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps({k:v for k,v in result.items() if k not in ('before','after')}))
