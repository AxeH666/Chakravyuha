"""D6 stock application baseline first, then unchanged D5 generic qualification."""

import argparse
import hashlib
import json
from pathlib import Path
import time
import traceback
import uuid

from chakravyuh.attempts import AttemptLedger
from chakravyuh.evidence import digest
from tools import qualify_docker_observation as lab
from tools.application_adapter_lab import ROOT
from tools.application_pilot_common import Control,block
from tools.application_profiles import save_private
from tools.paperless_pilot import Paperless,deploy
from tools.qualify_application_adapter import CORE,TOOLS,fingerprints,qualify,performance

OWN_TOOLS=('tools/paperless_pilot.py','tools/qualify_paperless_adapter.py')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=('deploy','qualify'))
    parser.add_argument('--deployment',type=Path,required=True)
    parser.add_argument('--pins',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists() or args.output.is_symlink():parser.error('fresh output required')
    if args.mode=='deploy':
        if args.pins is None:parser.error('deploy requires explicit pins')
        result=deploy(args.deployment,json.loads(args.pins.read_bytes()));save_private(args.output,result)
        print(json.dumps({'status':result['status'],'attempt_id':result['attempt_id'],'error':result.get('error_type'),'directory':str(args.deployment)}))
        return int(result['status']!='PASS')
    state=ROOT/'.local'/'adapter-d6'/uuid.uuid4().hex;state.mkdir(mode=0o700)
    lab.FAILURES=state
    source=lab.run('git','rev-parse','HEAD')
    ledger=AttemptLedger('adapter-D6-application-reuse',source_revision=source,source_dirty=bool(lab.run('git','status','--porcelain')),
        command='Paperless baseline before generic D5 qualification; three native trials; three matched pairs',directory=state/'attempts')
    result={'schema':'application-adapter-pilot-v1','application':'paperless','status':'INCOMPLETE','attempt_id':ledger.attempt_id,
        'source_revision':source,'source_dirty':ledger.value['source_dirty'],'core_hashes':fingerprints(CORE),'tool_hashes':fingerprints(TOOLS),
        'application_tool_hashes':fingerprints(OWN_TOOLS),'independent_baseline':[]}
    control=None
    try:
        previous=json.loads((ROOT/'docs/evidence/adapter-d5-twenty-qualification.json').read_bytes())
        result['same_D5_production_build']=result['core_hashes']==previous['core_hashes']
        result['same_D5_generic_harness']=result['tool_hashes']==previous['tool_hashes']
        if not result['same_D5_production_build'] or not result['same_D5_generic_harness']:raise RuntimeError('D5 shared build changed')
        app=Paperless(args.deployment);result['ordinary_before_baseline']=app.workflows(5)
        result['before_baseline_inventory']=app.inventory()
        before=digest(app.profile['containers'])
        control=Control();result['control']={'binding':control.binding,'readiness':control.readiness}
        for index in range(3):
            arm=block(app,control)
            result['independent_baseline'].append(arm)
            save_private(state/'baseline-progress.json',result['independent_baseline'])
            print('Unattached Paperless baseline block completed',index+1,flush=True)
        app.refresh()
        result['baseline_bindings_unchanged']=before==digest(app.profile['containers'])
        baseline_pass=all(a['summary']['slots']==a['summary']['succeeded']==120 and a['control_summary']['slots']==a['control_summary']['succeeded']==120
            and all(len(a[name])==20 and all(r['ok'] for r in a[name]) for name in ('warmup','control_warmup'))
            and a['native_counters'] and all('error' not in r for r in a['native_counters']) for a in result['independent_baseline'])
        result['baseline_status']='PASS' if baseline_pass and result['baseline_bindings_unchanged'] else 'FAIL'
        if result['baseline_status']!='PASS':raise RuntimeError('unattached Paperless baseline incomplete')
        # No helper/registration exists until all three unattached blocks pass.
        result['qualification']=qualify(app,control,state/'qualification',3)
        (state/'performance').mkdir(mode=0o700)
        result['performance']=performance(app,control,state/'performance')
        result['status']='PASS' if result['qualification']['status']==result['performance']['status']=='PASS' else 'FAIL'
    except Exception as error:
        result.update(status='FAIL',error_type=type(error).__name__)
        if 'app' in locals():result['partial_workflows']=getattr(app,'last_workflows',[])
        lab.write(state/'exception.txt',(''.join(traceback.format_tb(error.__traceback__))+type(error).__name__).encode())
    finally:
        if control is not None:
            try:result['control_cleanup']=control.close()
            except Exception as error:result.update(status='INCOMPLETE',control_cleanup_error=type(error).__name__)
        for phase in ('qualification','performance'):
            path=state/(phase+'-progress.json')
            if phase not in result and path.exists():result[phase]=json.loads(path.read_bytes())
        result['core_unchanged']=result['core_hashes']==fingerprints(CORE)
        result['tools_unchanged']=result['tool_hashes']==fingerprints(TOOLS)
        result['application_tools_unchanged']=result['application_tool_hashes']==fingerprints(OWN_TOOLS)
        if not all(result[k] for k in ('core_unchanged','tools_unchanged','application_tools_unchanged')):result['status']='INCOMPLETE'
        result['private_state']=str(state);save_private(args.output,result)
        ledger.update(status=result['status'],finished_ns=time.time_ns(),evidence_sha256=digest(result))
    print(json.dumps({'status':result['status'],'attempt_id':ledger.attempt_id,'error':result.get('error_type'),'state':str(state)}))
    return int(result['status']!='PASS')


if __name__=='__main__':raise SystemExit(main())
