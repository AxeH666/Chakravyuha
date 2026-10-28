"""Verify and summarize a completed paired cohort without rewriting raw evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent/'comparison'))
import compare_v2 as comparison


def summarize(directory):
    plan_path=directory/'comparison-plan.json'
    plan=json.loads(plan_path.read_text())
    aggregate=json.loads((directory/'comparison-aggregate.json').read_text())
    if plan['driver_sha256']!=hashlib.sha256(Path(comparison.__file__).read_bytes()).hexdigest():
        raise ValueError('coordinator differs from frozen driver; use its recorded version')
    if len(plan['steps'])!=6 or len(aggregate['steps'])!=6:
        raise ValueError('six alternating steps required')
    expected_order=[('before',0),('after',0),('after',1),('before',1),('before',2),('after',2)]
    if [(s['side'],s['block']) for s in plan['steps']]!=expected_order:
        raise ValueError('wrong paired source order')
    output=[]
    for step,state in zip(plan['steps'],aggregate['steps']):
        if state['state']!='verified':raise ValueError('unverified step')
        capture=Path(state['summary']['capture'])
        checked=comparison.verify_step(step,capture)
        p,m=comparison.verified_capture(capture)
        if p['harness_sha256']!=plan['worker_sha256']:
            raise ValueError('worker differs from frozen coordinator plan')
        if not m['source_unchanged'] or not m['cleanup_verified']:
            raise ValueError('source or exact cleanup not verified')
        report=comparison.report(capture)
        groups={k:v for k,v in report['groups'].items() if 'mixed' in k}
        output.append(dict(side=step['side'],block=step['block'],revision=step['revision'],
            capture=capture.name,manifest_sha256=checked['manifest_sha256'],
            worker_sha256=p['harness_sha256'],wrapper_sha256=p['wrapper_sha256'],
            cleanup_verified=m['cleanup_verified'],source_unchanged=m['source_unchanged'],
            successful=checked['successful'],failed=checked['failed'],
            executed=checked['executed'],planned=checked['planned'],
            non_measured_failures=checked['non_measured_failures'],
            total_observations=len(m['rows']),mixed_groups=groups))
    if sum(s['planned'] for s in output)!=7200 or plan['count_per_route_variant']!=100 or plan['concurrency']!=[1]:
        raise ValueError('not the required 7200-attempt C1 cohort')
    return dict(schema='r0-verified-comparison-v1',
        coordinator_plan_sha256=hashlib.sha256(plan_path.read_bytes()).hexdigest(),
        topology=plan['topology'],planned=7200,executed=sum(s['executed'] for s in output),
        successful=sum(s['successful'] for s in output),failed=sum(s['failed'] for s in output),
        non_measured_failures=sum(s['non_measured_failures'] for s in output),
        total_observations=sum(s['total_observations'] for s in output),steps=output,
        product_acceptance='INCOMPLETE',
        limits='Whole integration comparison, not token-only causal isolation; no pooled block percentiles, '
               'no full 12000-attempt G16 qualification, no independent custody or security-equivalence claim.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    result=summarize(args.directory)
    with args.output.open('x') as out:json.dump(result,out,indent=2);out.write('\n')
    print(json.dumps({k:v for k,v in result.items() if k!='steps'}))
