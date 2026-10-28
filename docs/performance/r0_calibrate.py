"""Serialize ABBA observation calibration using the existing native worker."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent/'comparison'))
from compare_v2 import git, verified_capture, report, canonical


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();os.umask(0o077)
    source=args.source.resolve();output=args.output.resolve()
    common=Path(git(source,'rev-parse','--path-format=absolute','--git-common-dir'))
    if git(source,'status','--porcelain') or not output.is_relative_to(common.parent/'.local'):
        raise ValueError('clean product source and private common output required')
    here=Path(__file__).resolve().parent
    worker=here/'comparison/worker_v2.py';wrapper=here/'diagnostics/trace_wrapper_v5.py'
    hashes={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in (Path(__file__),worker,wrapper)}
    revision=git(source,'rev-parse','HEAD')
    plan=dict(schema='r0-observation-calibration-v1',revision=revision,source=str(source),
              order=['ordinary','traced','traced','ordinary'],count=40,concurrency=[1],
              planned_measured=1920,hashes=hashes,
              comparison='ordinary counters versus full trace+PG sampling+Vault profile bundle; four fresh fixtures')
    output.mkdir(mode=0o700,parents=True,exist_ok=False)
    (output/'plan.json').write_bytes(canonical(plan))
    results=[]
    for index,mode in enumerate(plan['order']):
        if any(hashlib.sha256(Path(p).read_bytes()).hexdigest()!=digest for p,digest in hashes.items()):
            raise RuntimeError('calibration tooling changed')
        argv=[sys.executable,'-B',str(worker),'--mode',mode,'--count','40',
              '--topology','resource','--revision',revision,'--side','smoke','--concurrency','1']
        if mode=='traced':argv.append('--internal')
        row=dict(index=index,mode=mode,state='started_unverified',argv=argv)
        results.append(row)
        (output/'state.json').write_bytes(canonical(results))
        with (output/f'step-{index}.stdout').open('wb') as out,(output/f'step-{index}.stderr').open('wb') as err:
            child=subprocess.Popen(argv,cwd=source,stdout=out,stderr=err,start_new_session=True)
            row['pid']=child.pid
            (output/'state.json').write_bytes(canonical(results))
            print(json.dumps(dict(step=index,mode=mode,pid=child.pid)),flush=True)
            # On timeout the live child/marker must be reconciled explicitly;
            # do not retry, claim cleanup or launch another fixture.
            code=child.wait(timeout=1800)
        row['exit_code']=code
        (output/'state.json').write_bytes(canonical(results))
        lines=(output/f'step-{index}.stdout').read_text().splitlines()
        captures={json.loads(line)['run'] for line in lines if line.startswith('{') and '"run"' in line}
        if len(captures)!=1:raise ValueError('ambiguous worker capture')
        capture=Path(captures.pop()).resolve()
        if not capture.is_relative_to(common.parent/'.local/latency-program-20261026'):
            raise ValueError('capture outside private owned run root')
        p,m=verified_capture(capture)
        expected=dict(mode=mode,count=40,concurrency=[1],topology='resource',internal=mode=='traced',
                      cold_cycles=0,lifecycle_cycles=0,revision=revision,side='smoke',block=0,seed=20261026)
        if code or p['arguments']!=expected or p['harness_sha256']!=hashes[str(worker)] or p['wrapper_sha256']!=hashes[str(wrapper)]:
            raise ValueError('worker source/contract failure')
        if not m['cleanup_verified'] or not m['source_unchanged'] or m['executed_measured']!=480:
            raise ValueError('incomplete native calibration')
        if any(m.get(k) for k in ('capture_errors','discovery_error_type','error_type')):
            raise ValueError('incomplete calibration artifacts')
        row.update(state='verified',capture=str(capture),manifest_sha256=hashlib.sha256((capture/'manifest.json').read_bytes()).hexdigest(),
                   report=report(capture))
        (output/'state.json').write_bytes(canonical(results))
        print(json.dumps(dict(step=index,mode=mode,state='verified',capture=capture.name)),flush=True)
    return 0


if __name__=='__main__':raise SystemExit(main())
