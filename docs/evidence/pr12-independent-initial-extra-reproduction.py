import json,sys,time,traceback,subprocess
from pathlib import Path
from chakravyuh import runtime,business_lab,vault_lab,backup_lab,artifact_lab,escape_lab as lab,escape_policy as policy,escape_registry as registry
from chakravyuh.escape_probe import Probe,rejected,WORKER
from chakravyuh.resource_probe import inputs
def source_probe(cid,*args):
 runtime.ensure_owned(p.manifest,cid)
 code=WORKER.read_text().replace('sock.settimeout(.35)', 'sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);sock.settimeout(.35)')
 v=subprocess.run(['docker','exec','-i',cid,'python','-B','-',*args],input=code.encode(),capture_output=True,timeout=45,check=True)
 return json.loads(v.stdout)
p=Probe();p.project='chakravyuh-netextra-'+p.project.rsplit('-',1)[-1]
p.report={'component':'independent-adversarial-network','component_result':'FAIL','project':p.project,'reviewed_sha':'254b1d5639576e6a32714132e7895b45eaae55e7','checks':{},'source_inputs':inputs()}
try:
 p.manifest=lab.bootstrap(p.project);backup_lab.prepare(p.manifest);artifact_lab.seed(p.manifest);lab.start(p.manifest)
 p.setup_matrix();m=p.manifest
 before=registry.read(m);native=lab.snapshot(p.guard_id)
 sibling=lab.container(m,'business-b')['Id'];sibling_guard=lab.guard(m,'business-b')['Id']
 p.denied('actual_sibling_workload_cannot_authorize_target_stop',lambda:lab.apply(m,'business-a','quarantine',p.guard_id,expected_workload_id=sibling))
 p.denied('actual_sibling_guard_cannot_authorize_target_policy',lambda:lab.apply(m,'business-a','quarantine',sibling_guard))
 p.check('refused_real_targets_have_no_effect',registry.read(m)==before and policy.digest(native)==policy.digest(lab.snapshot(p.guard_id)) and runtime.ensure_owned(m,p.app_id)['State']['Running'] and runtime.ensure_owned(m,sibling)['State']['Running'])
 business_lab.compose(m,'stop','--timeout','1','business-a')
 p.report['after_scoped_app_stop']={'state':runtime.ensure_owned(m,p.app_id)['State'],'sockets':runtime.run('docker','exec',p.guard_id,'ss','-H','-tan')}
 target=p.fixture('container:'+p.guard_id)
 cases=[('source8443_ipv4_tcp',p.v4,8080,'tcp',8443),('source8443_ipv6_tcp',p.v6,8080,'tcp',8443),('source8443_mapped_ipv6_tcp','::ffff:'+p.v4,8080,'tcp',8443),('source53_ipv4_udp',p.v4,53,'udp',53)]
 p.report['attempts']=[]
 for name,address,port,proto,source_port in cases:
  positive=p.fixture(p.project+'-dual')
  if ':' in address and not address.startswith('::ffff:'):
   runtime.run('docker','network','connect',p.project+'_evidence_ingress',positive)
  args=('probe','--address',address,'--port',str(port),'--protocol',proto,'--source-port',str(source_port),'--echo')
  pos=source_probe(positive,*args);old=lab.snapshot(p.guard_id);denied=source_probe(target,*args);new=lab.snapshot(p.guard_id)
  p.report['attempts'].append({'class':name,'positive':pos,'denied':denied,'deny_counter_delta':rejected(new)-rejected(old),'before':old,'after':new})
  p.check(name+'_reachable_control',pos[0]['connected'])
  p.check(name+'_denied_by_native_rule',not denied[0]['connected'] and rejected(new)>rejected(old))

 dns_ip=lab.peer(m,'lab-dns')['ip']
 for proto in ('tcp','udp'):
  result=p.command(target,'dns','--address',dns_ip,'--name','unrecognized.policy.chakra.test','--protocol',proto)
  p.check('unknown_authoritative_name_'+proto+'_nxdomain',result['received'] and result['rcode']==3 and result['answers']==0)
 # Reproduce the lifecycle assertion accepting a deliberately dead target.
 positive_before=p.connections(p.positive,p.v4,8080,echo=True)
 p.check('dead_sink_reproduction_initial_positive',positive_before[0]['connected'])
 runtime.ensure_owned(m,p.sink);runtime.run('docker','stop','--time','1',p.sink)
 dead_positive=p.connections(p.positive,p.v4,8080,echo=True)
 runtime.run('docker','kill',p.guard_id)
 denied_with_dead_sink=p.connections(target,p.v4,8080,echo=True)
 p.report['blocking_evidence_reproduction']={'positive_before':positive_before,'unguarded_positive_after_sink_stop':dead_positive,'guarded_result_after_guard_exit':denied_with_dead_sink,'candidate_lifecycle_assertion_would_pass':not denied_with_dead_sink[0]['connected'],'reachable_control_failed':not dead_positive[0]['connected'],'guard_exited':not runtime.ensure_owned(m,p.guard_id)['State']['Running'],'scope':'evidence defect; no bypass of enforced rules is claimed'}
 p.check('dead_sink_falsely_satisfies_candidate_lifecycle_predicate',not dead_positive[0]['connected'] and not denied_with_dead_sink[0]['connected'])
 p.check('sources_unchanged',inputs()==p.report['source_inputs'])
 p.report['component_result']='PASS'
except Exception as exc:
 p.report['error_type']=type(exc).__name__
 p.report['error_frames']=[{'file':Path(f.filename).name,'line':f.lineno,'function':f.name} for f in traceback.extract_tb(exc.__traceback__)]
finally:
 p.cleanup()
print(json.dumps(p.report,indent=2))
sys.exit(0 if p.report['component_result']=='PASS' else 1)
