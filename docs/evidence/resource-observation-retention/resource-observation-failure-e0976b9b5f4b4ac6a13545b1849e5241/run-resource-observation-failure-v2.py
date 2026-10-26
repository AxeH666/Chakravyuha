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
directory=base/('resource-observation-failure-'+uuid.uuid4().hex);directory.mkdir(mode=0o700)
lock=open(runtime.ROOT/'.local/native-suite.lock','a+b');os.chmod(lock.name,0o600)
fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
marker=runtime.ROOT/'.local/native-suite-active.json'
if marker.exists():raise RuntimeError('unreconciled native suite')
if runtime.run('git','status','--porcelain'):raise RuntimeError('clean source required')
if runtime.run('git','branch','--show-current')!='main':raise RuntimeError('merged main required')
if runtime.run('git','rev-parse','HEAD')!='9a47c9a60a3ab67e176610aa63983bdce227612f':raise RuntimeError('frozen merged revision required')
run_id=uuid.uuid4().hex
files.write(marker,{'run_id':run_id,'directory':str(directory),'kind':'resource-observation-failure','pid':os.getpid()})
before=set((runtime.ROOT/'.local').glob('*/manifest.json'))
report={'source_revision':runtime.run('git','rev-parse','HEAD'),'source_inputs':inputs(),
 'scope':'Three actual reads: before, during one owned edge pause, after resume. No replacement of failed attempt. Diagnostic PASS means failure evidence defect reproduced.',
 'harness_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'started_ns':time.time_ns(),
 'external_provider_calls':0,'existing_demo_unchanged':True,'cleanup_verified':False,'product_acceptance':'INCOMPLETE'}
key=Ed25519PrivateKey.generate()
plan={'schema':'resource-observation-failure-plan-v1','source_revision':report['source_revision'],'source_inputs':report['source_inputs'],
 'planned_attempts':['positive_before_pause','paused_edge_timeout','positive_after_unpause'],'planned_edge_pauses':1,'no_business_retry':True,
 'external_provider_calls':0,'native_linux':'NOT TESTED','independent_custody':'NOT TESTED','started_ns':report['started_ns'],
 'environment':'WSL2 / existing shared Docker Desktop; owned exact edge only; no simultaneous native suite','deadline_seconds':1800,
 'prior_failed_run':'resource-observation-failure-6beedba82c284603969cea0098aa0bc1; Compose startup failure before attempted reads, stderr unavailable; retained separately','product_acceptance':'INCOMPLETE','interpretation':'Reproduced measurement defect is FAIL, not an availability or complete acceptance pass.'}
files.write(directory/'plan.pub',key.public_key().public_bytes_raw())
files.write(directory/'plan.json',{'value':plan,'signature':key.sign(b'CHAKRAVYUH-STABILIZATION-RESOURCE-OBSERVATION-PLAN-v1\0'+canonical(plan)).hex()})
report['plan_sha256']=hashlib.sha256((directory/'plan.json').read_bytes()).hexdigest()
try:
 with (directory/'child.json').open('xb') as out,(directory/'child.stderr').open('xb') as err:
  child=subprocess.Popen([str(runtime.ROOT/'.venv/bin/python'),str(base/'resource-observation-failure-native-v2.py'),str(directory)],stdout=out,stderr=err,start_new_session=True)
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
 report['source_unchanged']=inputs()==report['source_inputs'];report['finished_ns']=time.time_ns()
 files.write(directory/'signing.pub',key.public_key().public_bytes_raw())
 files.write(directory/'manifest.json',{'value':report,'signature':key.sign(b'CHAKRAVYUH-STABILIZATION-REGRESSION-v1\0'+canonical(report)).hex()})
 if report['cleanup_verified'] and json.loads(files.private(marker).read_text())['run_id']==run_id:marker.unlink();files.sync_directory(marker.parent)
 fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
 print(json.dumps({'directory':str(directory),'result':report.get('native_result'),'exit_code':report.get('exit_code'),
  'checks':len(report.get('checks',{})),'failed_checks':[k for k,v in report.get('checks',{}).items() if v is not True],
  'cleanup_verified':report['cleanup_verified'],'source_unchanged':report['source_unchanged']}),flush=True)
