"""Supplemental reproducible differential, not the missing initial raw test trace."""
import http.client,json,subprocess,types
from pathlib import Path
from unittest.mock import patch
from chakravyuh import resource_probe,resource_benchmark
from tests.test_resource_observation import probe,response_fixture,message
BASE='211f544a9b0f2837bdc2c2268f8fb3edf738bab0'
old={}
for name in ('resource_probe','resource_benchmark'):
    module=types.ModuleType('old_'+name)
    source=subprocess.check_output(['git','show',BASE+':chakravyuh/'+name+'.py'])
    exec(compile(source,'git:'+BASE+':'+name,'exec'),module.__dict__)
    old[name]=module
result={'base_revision':BASE,'current_revision':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),'scope':'Supplemental parser/fault-isolation reproduction; no TLS/native acceptance','timeout':{},'benchmark':{}}
assert not subprocess.check_output(['git','status','--porcelain'])
for label,cls in [('old',old['resource_probe'].Probe),('current',resource_probe.Probe)]:
    p=cls.__new__(cls);p.__dict__.update(probe().__dict__)
    with response_fixture(b'',eof=False):
        try:p.call('user-a','customer_a')
        except TimeoutError:pass
        else:raise AssertionError('timeout expected')
    result['timeout'][label]={'observations':len(p.report['observations'])}
for label,module in [('old',old['resource_benchmark']),('current',resource_benchmark)]:
    p=probe();original=p.call;counts=[0]
    def call(*args,**kwargs):
        if kwargs.get('test')=='benchmark_measured':counts[0]+=1
        body=json.dumps({'record':p.original_oracle['customer_a']}).encode()
        with response_fixture(message(body,length=1000 if counts[0]==2 else len(body))):
            return original(*args,**kwargs)
    with patch.object(p,'login'),patch.object(p,'call',side_effect=call),patch.object(module,'drain'):
        try:module.benchmark(p,3)
        except http.client.IncompleteRead:pass
        else:raise AssertionError('truncation expected')
    result['benchmark'][label]={'attempted_measured':counts[0],'retained_rows':len(p.report['benchmark']['workloads']['customer_read']['baseline'])}
assert result['timeout']=={'old':{'observations':0},'current':{'observations':1}}
assert result['benchmark']['old']['retained_rows']==1 and result['benchmark']['current']['retained_rows']==2
print(json.dumps(result,indent=2))
