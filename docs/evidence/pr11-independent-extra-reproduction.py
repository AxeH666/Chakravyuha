import json
import uuid
from pathlib import Path
from chakravyuh import runtime, trap_lab as lab, trap_registry as reg

report={'head':runtime.run('git','rev-parse','HEAD'),'checks':{},'projects':[],'observations':[]}
checks=report['checks']
def check(name,value):
    checks[name]=bool(value)
    if not value: raise RuntimeError(name)
def denied(call):
    try: call(); return False
    except (runtime.RuntimeFailure,OSError,ValueError): return True
def ids(m):
    return runtime.run('docker','ps','-aq','--no-trunc','--filter','label=io.chakravyuh.instance='+m['instance']).split()
m=None
try:
    m=lab.bootstrap('chakravyuh-review11-'+uuid.uuid4().hex[:8]);report['projects'].append(m['project'])
    a=lab.create(m,'decoy');b=lab.create(m,'controlled-agent')
    check('cross_slot_expected_identity_rejected',denied(lambda:lab.stop(m,'controlled-agent',a['id'])))
    check('both_targets_remain_running',lab.observe(m,a)['State']['Running'] and lab.observe(m,b)['State']['Running'])
    check('caller_manifest_path_substitution_rejected',denied(lambda:lab.stop(dict(m,state_dir='/tmp'),'decoy',a['id'])))
    state,custody=reg.paths(m)
    checkpoint=custody/'checkpoint.json'; held=custody/'review-checkpoint.held'
    original=reg.append
    def test_after_effect(d,action,call,expected_state):
        observed=[]
        def append(manifest,event,descriptor,correlation):
            if event==action:
                if action=='stopped':
                    info=lab.observe(manifest,descriptor)
                    observed.append(not info['State']['Running'] and info['State']['Pid']==0 and info['State']['Status']=='exited')
                else:
                    observed.append(not runtime.run('docker','ps','-aq','--no-trunc','--filter','id='+descriptor['container_id']))
                checkpoint.rename(held);checkpoint.mkdir(mode=0o700)
            return original(manifest,event,descriptor,correlation)
        reg.append=append
        try: check(action+'_persistence_fault_reports_failure',denied(call))
        finally:
            reg.append=original
            if checkpoint.is_dir():checkpoint.rmdir();held.rename(checkpoint)
        check(action+'_native_effect_independently_observed',observed==[True])
        rows=reg.read(m)
        check(action+'_incomplete_authorization_retained',reg.latest(rows,d['slot'])['action']==expected_state)
        check(action+'_uncertain_generation_cannot_be_reused',denied(lambda:lab.create(m,d['slot'])))
        report['observations'].append({'slot':d['slot'],'action':action,'registry_action':reg.latest(rows,d['slot'])['action'],'native_effect':observed})
    test_after_effect(a,'stopped',lambda:lab.stop(m,'decoy',a['id']),'stop_authorized')
    lab.stop(m,'controlled-agent',b['id'])
    test_after_effect(b,'removed',lambda:lab.remove(m,'controlled-agent',b['id']),'remove_authorized')
    check('removed_target_is_absent',b['container_id'] not in ids(m))
    check('stopped_target_does_not_auto_restart',not runtime.ensure_owned(m,a['container_id'])['State']['Running'])
    report['registry_records']=reg.read(m)
    report['result']='PASS'
except Exception as e:
    report['result']='FAIL';report['error_type']=type(e).__name__;report['error']=str(e)
finally:
    if m:
        live=ids(m)
        for cid in live:
            runtime.ensure_owned(m,cid);runtime.run('docker','rm','-f',cid)
        report['cleanup']={'exact_owned_emergency_removals':len(live),'remaining':ids(m)}
    Path('/tmp/pr11-independent-extra.json').write_text(json.dumps(report,indent=2))
print(json.dumps({k:v for k,v in report.items() if k!='registry_records'},indent=2))
