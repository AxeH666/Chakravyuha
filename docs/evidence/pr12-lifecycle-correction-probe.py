"""Native targeted proof for immediate lifecycle positive controls (no security mocks)."""
import json,time,traceback
from pathlib import Path
from chakravyuh import artifact_lab,backup_lab,backup_store,business_lab,runtime
from chakravyuh import escape_lab as lab,escape_registry as registry
from chakravyuh.escape_probe import Probe
from chakravyuh.resource_probe import inputs

class Targeted(Probe):
    def __init__(self,dead):
        super().__init__();self.dead=dead;self.injected=False;self.injection=None
    def connections(self,cid,*args,**kwargs):
        if (self.dead and not self.injected and cid==getattr(self,'positive',None)
                and not runtime.ensure_owned(self.manifest,self.guard_id)['State']['Running']):
            before=runtime.ensure_owned(self.manifest,self.sink)
            runtime.run('docker','stop','--time','1',self.sink,timeout=10)
            after=runtime.ensure_owned(self.manifest,self.sink)
            self.injected=True
            self.injection={'sink_id':self.sink,'before_running':before['State']['Running'],'after':after['State']}
        return super().connections(cid,*args,**kwargs)

def run(dead):
    p=Targeted(dead)
    report={'component':'escape-lifecycle-positive-control-correction','dead_listener_injection':dead,
            'project':p.project,'component_result':'FAIL','source_inputs':inputs(),'product_acceptance':'NOT TESTED'}
    try:
        m=p.manifest=lab.bootstrap(p.project);backup_lab.prepare(m);artifact_lab.seed(m);lab.start(m)
        p.legitimate('before');p.setup_matrix()
        try:
            p.lifecycle()
            if dead:raise AssertionError('dead listener was not rejected')
        except runtime.RuntimeFailure as error:
            if not dead or not p.injected or str(error)!='network proof failed: guard_exit_sink_positive_before_denial':raise
            assert p.injection['before_running'] and not p.injection['after']['Running'] and p.injection['after']['Pid']==0
            assert p.report['checks']['guard_process_exited_workload_still_running']
            assert p.report['checks']['guard_exit_sink_positive_before_denial'] is False
            assert 'kernel_denial_survives_guard_process_exit' not in p.report['checks']
            report['expected_failure_verified']='dead positive destination rejects the proof before any guard-exit denial claim'
        if not dead:assert all(p.report['checks'].values())
        assert inputs()==report['source_inputs']
        report['lifecycle_observations']={k:v for k,v in p.report.items() if k in ('checks','runtime','legitimate','quarantine','restart','recreation')}
        report['injection']=p.injection
        _,custody=registry.paths(m)
        report['registry']={'records':registry.read(m),'instance':m['instance'],
            'public_key':(custody/'signing.pub').read_bytes().hex(),
            'checkpoint':json.loads((custody/'checkpoint.json').read_text())}
        report['component_result']='PASS'
    except Exception as error:
        report['error_type']=type(error).__name__
        if p.manifest:backup_store.write(Path(p.manifest['state_dir'])/'lifecycle-correction-error.txt',traceback.format_exc().encode())
    finally:
        p.cleanup();report['cleanup_verified']=p.report.get('cleanup_verified',False)
    return report

if __name__=='__main__':
    import sys
    value=run('--dead' in sys.argv);print(json.dumps(value,indent=2))
    raise SystemExit(0 if value['component_result']=='PASS' and value['cleanup_verified'] else 1)
