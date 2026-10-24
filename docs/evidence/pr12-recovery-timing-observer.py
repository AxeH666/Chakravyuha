import json,time
from chakravyuh import business_lab
from chakravyuh.escape_recovery_probe import verify
original=business_lab.call
observations=[]
def observed(manifest,*args,**kwargs):
 start=time.time_ns(); result=original(manifest,*args,**kwargs)
 observations.append({'project':manifest['project'],'method':args[0] if args else None,'path':args[1] if len(args)>1 else None,'status':result[0],'started_ns':start,'ended_ns':time.time_ns()})
 return result
business_lab.call=observed
report=verify();report['independent_call_timing_observations']=observations
print(json.dumps(report,indent=2))
raise SystemExit(0 if report['component_result']=='PASS' else 1)
