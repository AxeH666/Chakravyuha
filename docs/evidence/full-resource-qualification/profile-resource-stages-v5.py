"""Private native diagnostic: ordinary timings and separately instrumented stages."""
import fcntl,hashlib,json,os,sys,time,uuid,math
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import runtime,backup_store as files,resource_lab,business_lab,backup_lab
from chakravyuh.resource_probe import Probe
from chakravyuh.authorization import tls_context,PATHS
from chakravyuh.resource_validation import drain
from chakravyuh.resource_probe import inputs
from chakravyuh.evidence import canonical
os.umask(0o077)
base=runtime.ROOT/'.local/stabilization-20261026';directory=base/('request-stage-diagnostic-'+uuid.uuid4().hex);directory.mkdir(mode=0o700)
lock=open(runtime.ROOT/'.local/native-suite.lock','a+b');os.chmod(lock.name,0o600);fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
marker=runtime.ROOT/'.local/native-suite-active.json'
if marker.exists() or runtime.run('git','status','--porcelain'):raise RuntimeError('native lease/clean source required')
run_id=uuid.uuid4().hex;files.write(marker,{'run_id':run_id,'directory':str(directory),'kind':'request-stage-diagnostic','pid':os.getpid()})
report={'scope':'Current resource component topology matching the completed full resource run, fresh fixture; single-active TCP-handler profiler. Previous pressure topology profiles remain separate. Instrumented timings are not acceptance latency or causal speedup proof.',
 'source_revision':runtime.run('git','rev-parse','HEAD'),'source_inputs':inputs(),'harness_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
 'started_ns':time.time_ns(),'external_provider_calls':0,'samples_per_workload_variant':0,'warmups_per_workload_variant':0,
 'client_connections':'fresh TLS in both variants; full bounded response; same declared workload',
 'rows':[],'profiled_rows':[],'readiness_rows':[],'cleanup_verified':False,'product_acceptance':'INCOMPLETE'}
p=None;original_compose=business_lab.compose
wrapper='''import cProfile,json,runpy,threading,time,socket
from runtime.transport import TLSServer
original=TLSServer.process_request_thread
lock=threading.Lock()
profile_slot=threading.Lock()
counter=0
def profiled(self,request,address):
 global counter
 with lock:
  counter+=1
  number=counter
 if number>100 or self.address_family==socket.AF_UNIX or not profile_slot.acquire(blocking=False):return original(self,request,address)
 profiler=cProfile.Profile();started=time.monotonic_ns()
 try:return profiler.runcall(original,self,request,address)
 finally:
  rows=[]
  for entry in profiler.getstats():
   code=entry.code
   label=code if isinstance(code,str) else code.co_filename+':'+str(code.co_firstlineno)+':'+code.co_name
   rows.append({'function':label,'calls':entry.callcount,'recursive_calls':entry.reccallcount,'self_seconds':entry.inlinetime,'cumulative_seconds':entry.totaltime})
  rows.sort(key=lambda r:r['cumulative_seconds'],reverse=True)
  value={'event':'owner_stage_profile','number':number,'server':type(self).__name__,'wall_ns':time.monotonic_ns()-started,'function_count':len(rows),'retained_functions':rows[:120],'truncated':len(rows)>120}
  profile_slot.release()
  with lock:print(json.dumps(value,separators=(',',':')),flush=True)
TLSServer.process_request_thread=profiled
runpy.run_module('runtime.authorization_server',run_name='__main__')
'''
report['profile_wrapper_sha256']=hashlib.sha256(wrapper.encode()).hexdigest();files.write(directory/'profile-wrapper.py',wrapper.encode())
key=Ed25519PrivateKey.generate()
files.write(directory/'plan.pub',key.public_key().public_bytes_raw())
plan={'source_revision':report['source_revision'],'source_inputs':report['source_inputs'],'harness_sha256':report['harness_sha256'],'wrapper_sha256':report['profile_wrapper_sha256'],'topology':'resource_lab','requests':18,'readiness_max_attempts':20,'scope':report['scope'],'prior_full_run':'full-resource-qualification-eab6e26b7ab949deb601f8c607eaad79','provider_calls':0,'port_selection':'existing backup_lab.choose_desktop_ports; actual short-lived owned daemon publication, not a permanent reservation','prior_failed_profile':'request-stage-diagnostic-37a050b89016470abe19b1d7bd3bdbbb','prior_failure_scope':'Vault startup rejected WSL-selected port57169; zero application attempts; separate fresh fixture, no measured retry'}
files.write(directory/'plan.json',{'value':plan,'signature':key.sign(b'CHAKRAVYUH-RESOURCE-PROFILE-PLAN-v1\0'+canonical(plan)).hex()})
report['plan_sha256']=hashlib.sha256((directory/'plan.json').read_bytes()).hexdigest()
original_run=__import__('subprocess').run
def captured(*args,**kwargs):
 result=original_run(*args,**kwargs)
 if result.returncode:
  with (directory/'failed-commands-private.jsonl').open('a') as stream:stream.write(json.dumps({'args':result.args,'returncode':result.returncode,'stdout':result.stdout,'stderr':result.stderr},default=str)+'\n')
 return result
__import__('subprocess').run=captured
def phase(name):
 report['phase']=name;print(json.dumps({'directory':str(directory),'phase':name}),flush=True)
def call(w,variant,label):
 subject,target,method=w['subject'],PATHS[w['path']],w['method']
 body=(p.original_oracle if variant=='protected' else p.baseline)[target] if method=='PUT' else None
 start=time.monotonic_ns();row={'workload':w['name'],'variant':variant,'label':label}
 try:
  status,value,elapsed=p.call(subject,target,method=method,body=body,variant=variant,test=label)
  row.update(status=status,latency_ms=elapsed,exact=value.get('record')==(p.original_oracle if variant=='protected' else p.baseline)[target],operation=value.get('operation_id'),correlation=value.get('evidence_correlation_id'))
 except Exception as e:row.update(error_type=type(e).__name__,elapsed_until_error_ms=(time.monotonic_ns()-start)/1e6,exact=False)
 return row
try:
 phase('bootstrap');p=Probe(samples=0,trials=0);p.project=p.manifest['project']
 phase('owned_daemon_port_preflight');backup_lab.choose_desktop_ports(p.manifest)
 files.write(directory/'desktop-port-check.json',(p.state/'desktop-port-check.json').read_bytes())
 for attr,name in (('bootstraps','bootstrap-credentials.json'),('baseline_tokens','baseline-credentials.json'),('oracle','plaintext-oracle.json'),('baseline','baseline-records.json')):setattr(p,attr,json.loads((p.state/name).read_text()))
 p.original_oracle=json.loads(json.dumps(p.oracle));p.contexts={n:tls_context(p.state/'pki',n) for n in ('client','service-a','service-b')}
 resource_lab.prepare(p.manifest)
 phase('fresh_profiled_fixture_configuration')
 before=json.loads(original_compose(p.manifest,'config','--format','json'))
 override=p.state/'stage-profile-override.json';files.write(override,{'services':{'authorizer':{'command':['python','-B','-c',wrapper]}}})
 def instrumented(m,*args):
  if m['instance']!=p.manifest['instance']:raise RuntimeError('unexpected fixture')
  return original_compose(m,'-f',str(override),*args)
 business_lab.compose=instrumented
 after=json.loads(instrumented(p.manifest,'config','--format','json'))
 before['services']['authorizer']['command']=after['services']['authorizer']['command']
 report['only_command_changed']=before==after
 if not report['only_command_changed']:raise RuntimeError('diagnostic changed other configuration')
 phase('startup');resource_lab.start(p.manifest)
 workloads=json.loads((runtime.ROOT/'contracts/business-baseline-v1.json').read_text())['workloads']
 p.login('user-a')
 for _ in range(20):
  row=call(workloads[0],'protected','readiness');report['readiness_rows'].append(row)
  if row.get('status')==200 and row['exact']:break
  time.sleep(.2)
 else:raise RuntimeError('profiled authorizer unavailable')
 phase('profiled_diagnostic_requests')
 for w in workloads:
  p.login(w['subject'])
  for _ in range(3):report['profiled_rows'].append(call(w,'protected','profiled_diagnostic'))
 time.sleep(.3)
 cid=instrumented(p.manifest,'ps','-q','authorizer');owned=runtime.ensure_owned(p.manifest,cid);report['authorizer_image_id']=owned['Image']
 raw=runtime.run('docker','logs','--tail','200',cid,include_stderr=True).encode()
 files.write(directory/'authorizer-profile.log',raw)
 report['profile_log_sha256']=hashlib.sha256(raw).hexdigest()
 profiles=[]
 for line in raw.splitlines():
  try:v=json.loads(line)
  except ValueError:continue
  if v.get('event')=='owner_stage_profile':profiles.append(v)
 report['profiles']=profiles
 report['observations']=p.report['observations']
 report['all_unprofiled_measured_exact']=all(r.get('status')==200 and r['exact'] for r in report['rows'] if r['label']=='measured')
 report['profiled_exact']=all(r.get('status')==200 and r['exact'] for r in report['profiled_rows'])
 report['diagnostic_result']='COLLECTED' if report['profiled_exact'] and len(profiles)>0 else 'INCOMPLETE'
 phase('complete')
except Exception as e:
 report['error_type']=type(e).__name__
 import traceback
 files.write(directory/'private-error.txt',traceback.format_exc().encode())
 if p is not None and p.manifest:
  evidence=[]
  for service in ('authorizer','business-a','edge'):
   try:
    cid=business_lab.compose(p.manifest,'ps','-aq',service)
    if not cid:continue
    observed=runtime.ensure_owned(p.manifest,cid)
    log=runtime.run('docker','logs','--tail','200',cid,include_stderr=True,timeout=10).encode()
    files.write(directory/(service+'-failure.log'),log)
    evidence.append({'service':service,'id':cid,'state':observed['State'],'log_sha256':hashlib.sha256(log).hexdigest()})
   except Exception as capture_error:evidence.append({'service':service,'capture_error_type':type(capture_error).__name__})
  report['failure_diagnostics']=evidence

finally:
 try:
  if p is not None and p.manifest:
   business_lab.stop(p.manifest)
   remaining={kind:runtime.run('docker',kind,'ls','-aq' if kind=='container' else '-q','--filter','label=io.chakravyuh.instance='+p.manifest['instance']).split() for kind in ('container','network')}
   report['fixture']={'project':p.project,'instance':p.manifest['instance'],'remaining':remaining}
   report['cleanup_verified']=not any(remaining.values())
 except Exception as e:report['cleanup_error_type']=type(e).__name__
 business_lab.compose=original_compose
 report['source_unchanged']=inputs()==report['source_inputs'] and runtime.run('git','rev-parse','HEAD')==report['source_revision'] and not runtime.run('git','status','--porcelain');report['finished_ns']=time.time_ns()
 report['artifact_sha256']={f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in directory.iterdir() if f.is_file()}
 files.write(directory/'signing.pub',key.public_key().public_bytes_raw())
 files.write(directory/'manifest.json',{'value':report,'signature':key.sign(b'CHAKRAVYUH-STAGE-DIAGNOSTIC-v1\0'+canonical(report)).hex()})
 if report['cleanup_verified'] and json.loads(files.private(marker).read_text())['run_id']==run_id:marker.unlink();files.sync_directory(marker.parent)
 fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
 print(json.dumps({'directory':str(directory),'result':report.get('diagnostic_result'),'error_type':report.get('error_type'),'rows':len(report['rows']),'profiled_rows':len(report['profiled_rows']),'profiles':len(report.get('profiles',[])),'cleanup_verified':report['cleanup_verified']}),flush=True)
