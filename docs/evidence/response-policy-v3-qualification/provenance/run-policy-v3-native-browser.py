"""Owner-only serialized regression wrapper; private evidence, no provider use."""
import fcntl,hashlib,json,os,signal,subprocess,sys,time,uuid
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import runtime,backup_store as files
from chakravyuh.resource_probe import inputs
from chakravyuh.evidence import canonical
os.umask(0o077)
base=runtime.ROOT/'.local/stabilization-20261026'
module='dashboard_probe'
# This parent fixture exercises the real Runner, which must acquire the shared
# native lease itself. Orchestrator runs no other suite until this wrapper ends.
preflight=open(runtime.ROOT/'.local/native-suite.lock','a+b')
fcntl.flock(preflight,fcntl.LOCK_EX|fcntl.LOCK_NB)
if (runtime.ROOT/'.local/native-suite-active.json').exists():raise RuntimeError('unreconciled native suite')
fcntl.flock(preflight,fcntl.LOCK_UN);preflight.close()
if module not in {'scenario_prerequisite_probe','response_probe','operator_probe','drona_probe','supervisor_probe','dashboard_probe'}:raise ValueError('fixed offline module required')
directory=base/('policy-v3-'+module+'-'+uuid.uuid4().hex);directory.mkdir(mode=0o700)
lock=open(runtime.ROOT/'.local/policy-v3-browser.lock','a+b');os.chmod(lock.name,0o600)
fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
marker=runtime.ROOT/'.local/policy-v3-browser-active.json'
if marker.exists():raise RuntimeError('unreconciled native suite')
if runtime.run('git','status','--porcelain'):raise RuntimeError('clean source required')
if runtime.run('git','branch','--show-current')!='fix/explicit-revocation-approval':raise RuntimeError('frozen feature branch required')
if runtime.run('git','rev-parse','HEAD')!='be7f2de1f14fc23535bb66e491710e46e003451e':raise RuntimeError('frozen merged revision required')
run_id=uuid.uuid4().hex
files.write(marker,{'run_id':run_id,'directory':str(directory),'kind':'policy-v3-'+module,'pid':os.getpid()})
before=set((runtime.ROOT/'.local').glob('*/manifest.json'))
report={'source_revision':runtime.run('git','rev-parse','HEAD'),'source_inputs':inputs(),
 'scope':'Native response policy v3 regression at frozen source; operator approval is explicit, not unattended G01 qualification; no provider calls',
 'harness_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'instrumentation_sha256':hashlib.sha256((base/'policy-v3-native.py').read_bytes()).hexdigest(),'module':module,'started_ns':time.time_ns(),
 'external_provider_calls':0,'existing_demo_unchanged':True,'cleanup_verified':False,'product_acceptance':'INCOMPLETE'}
key=Ed25519PrivateKey.generate()
plan={'schema':'response-policy-v3-native-plan-v1','source_revision':report['source_revision'],'source_inputs':report['source_inputs'],
 'module':'chakravyuh.'+module,'arguments':[],'harness_sha256':report['harness_sha256'],'instrumentation_sha256':report['instrumentation_sha256'],
 'counts':'Original module defaults and full assertions. Supervisor:100local/100remote/500benign; response:500benign; DRONA:200crafted offline model replies and200direct malicious requests. Prerequisite: actual mistakes, signature controls, admin across customer/billing. Browser/operator: original complete integration.',
 'no_business_retry':True,'external_provider_calls':0,'native_linux':'NOT TESTED','independent_custody':'NOT TESTED',
 'environment':'WSL2 / existing shared Docker Desktop; orchestrator serializes this browser integration, private browser wrapper lease prevents duplicate wrapper; actual embedded Runner owns shared native lease; existing CEO demo unchanged',
 'lease_scope':'Parent browser fixture deliberately has no outer native-suite lease. Preflight checked shared lease free; actual Runner acquires shared lock and marker. Not a latency benchmark or cross-process exclusivity claim for the parent fixture.',
 'started_ns':report['started_ns'],'deadline_seconds':1800,'product_acceptance':'INCOMPLETE',
 'G01':'NOT TESTED: owner fixture signature timing is not a human decision or an unattended trigger',
 'purpose':'Verify real approval boundary and preserve positive authorized containment; no weakened assertions or quantitative targets'}
files.write(directory/'plan.pub',key.public_key().public_bytes_raw())
files.write(directory/'plan.json',{'value':plan,'signature':key.sign(b'CHAKRAVYUH-STABILIZATION-POLICY-V3-PLAN-v1\0'+canonical(plan)).hex()})
report['plan_sha256']=hashlib.sha256((directory/'plan.json').read_bytes()).hexdigest()
try:
 with (directory/'child.json').open('xb') as out,(directory/'child.stderr').open('xb') as err:
  child=subprocess.Popen([str(runtime.ROOT/'.venv/bin/python'),str(base/'policy-v3-native.py'),str(directory),module],stdout=out,stderr=err,start_new_session=True)
  print(json.dumps({'directory':str(directory),'pid':child.pid}),flush=True)
  try:report['exit_code']=child.wait(timeout=1800)
  except subprocess.TimeoutExpired:
   report['timeout']=True;os.killpg(child.pid,signal.SIGTERM)
   try:child.wait(timeout=10)
   except subprocess.TimeoutExpired:os.killpg(child.pid,signal.SIGKILL);child.wait()
   report['exit_code']=child.returncode
 raw=(directory/'child.json').read_bytes()
 report['child_sha256']=hashlib.sha256(raw).hexdigest()
 report['stderr_sha256']=hashlib.sha256((directory/'child.stderr').read_bytes()).hexdigest()
 images=directory/'owned-runtime-images.jsonl'
 report['owned_runtime_images_sha256']=hashlib.sha256(images.read_bytes()).hexdigest() if images.exists() else None
 try:
  d=json.loads(raw);report.update(native_result=d.get('component_result'),phase=d.get('phase'),checks=d.get('checks',{}),modes=d.get('modes',{}))
 except ValueError:report['native_result']='UNKNOWN'
except Exception as e:report['error_type']=type(e).__name__
finally:
 observations=[]
 try:
  for path in sorted(set((runtime.ROOT/'.local').glob('*/manifest.json'))-before):
   m=json.loads(files.private(path).read_text());instance=m['instance']
   if not m.get('project','').startswith('chakravyuh-') or len(instance)!=32 or any(c not in '0123456789abcdef' for c in instance):raise RuntimeError('fixture identity')
   remaining={kind:runtime.run('docker',kind,'ls','-aq' if kind=='container' else '-q','--filter','label=io.chakravyuh.instance='+instance).split() for kind in ('container','network')}
   observations.append({'project':m['project'],'instance':instance,'remaining':remaining})
  report['cleanup_observations']=observations
  report['cleanup_verified']=bool(observations) and all(not ids for row in observations for ids in row['remaining'].values())
 except Exception as e:report['cleanup_error_type']=type(e).__name__
 report['source_unchanged']=inputs()==report['source_inputs'];report['instrumentation_unchanged']=hashlib.sha256((base/'policy-v3-native.py').read_bytes()).hexdigest()==report['instrumentation_sha256'] and (directory/'diagnostic-launcher.sha256').is_file() and (directory/'diagnostic-launcher.sha256').read_text().strip()==report['instrumentation_sha256'];report['finished_ns']=time.time_ns()
 files.write(directory/'signing.pub',key.public_key().public_bytes_raw())
 files.write(directory/'manifest.json',{'value':report,'signature':key.sign(b'CHAKRAVYUH-STABILIZATION-REGRESSION-v1\0'+canonical(report)).hex()})
 if report['cleanup_verified'] and json.loads(files.private(marker).read_text())['run_id']==run_id:marker.unlink();files.sync_directory(marker.parent)
 fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
 print(json.dumps({'directory':str(directory),'result':report.get('native_result'),'exit_code':report.get('exit_code'),
  'checks':len(report.get('checks',{})),'failed_checks':[k for k,v in report.get('checks',{}).items() if v is not True],
  'cleanup_verified':report['cleanup_verified'],'source_unchanged':report['source_unchanged']}),flush=True)
