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
module='resource_probe'
directory=base/('full-resource-qualification-'+uuid.uuid4().hex);directory.mkdir(mode=0o700)
lock=open(runtime.ROOT/'.local/native-suite.lock','a+b');os.chmod(lock.name,0o600)
fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
marker=runtime.ROOT/'.local/native-suite-active.json'
if marker.exists():raise RuntimeError('unreconciled native suite')
if runtime.run('git','status','--porcelain'):raise RuntimeError('clean source required')
if runtime.run('git','branch','--show-current')!='main':raise RuntimeError('merged main required')
if len(sys.argv)!=2 or runtime.run('git','rev-parse','HEAD')!=sys.argv[1]:raise RuntimeError('exact merged revision required')
pr=json.loads(runtime.run('gh','pr','view','37','--json','state,mergeCommit'));
if pr['state']!='MERGED' or pr['mergeCommit']['oid']!=sys.argv[1]:raise RuntimeError('PR37 reviewed merge required')
run_id=uuid.uuid4().hex
files.write(marker,{'run_id':run_id,'directory':str(directory),'kind':'full-resource-qualification','pid':os.getpid()})
before=set((runtime.ROOT/'.local').glob('*/manifest.json'))
report={'source_revision':runtime.run('git','rev-parse','HEAD'),'source_inputs':inputs(),
 'scope':'Original full resource component:1000 measured pairs per six CRUD routes,100revocation/100tamper trials, full original checks; not formal benchmark/full G16; no provider calls',
 'harness_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'instrumentation_sha256':hashlib.sha256((base/'full-resource-qualification-native.py').read_bytes()).hexdigest(),'module':module,'started_ns':time.time_ns(),
 'external_provider_calls':0,'existing_demo_unchanged':True,'cleanup_verified':False,'product_acceptance':'INCOMPLETE'}
key=Ed25519PrivateKey.generate()
plan={'schema':'full-resource-qualification-plan-v1','source_revision':report['source_revision'],'source_inputs':report['source_inputs'],
 'module':'chakravyuh.'+module,'arguments':['--samples','1000','--trials','100'],'harness_sha256':report['harness_sha256'],'instrumentation_sha256':report['instrumentation_sha256'],
 'counts':{'measured_samples_per_workload_variant':1000,'workloads':6,'variants':2,'planned_measured_requests':12000,'warmups_per_workload_variant':10,'revocation_trials':100,'tamper_trials':100},
 'measured_request_retries':False,'readiness_retries':'Original bounded readiness loops retained; every failed/successful attempt remains visible',
 'prior_startup_failure':{'directory':'full-resource-qualification-a643f570ec1346b4b1264ff4c3b44f3e','manifest_sha256':'45ea2c3645c17b503b3af2c7ead043e996af747fb00e89673bfd8c6072205b91','application_attempts':0,'cross_host_port_observation_sha256':'b41f7c7fc813e8d055a4067eb42c85c9f36bcce0eb89c81366fc9714044e66c5','disposition':'Separate fresh-fixture full-count rerun, unchanged product source/configuration/thresholds; no pooling or replacement of failed measured samples; no global host changes'},
 'external_provider_calls':0,'native_linux':'NOT TESTED','independent_custody':'NOT TESTED',
 'environment':'WSL2 / existing shared Docker Desktop; native suites serialized; existing CEO demo unchanged',
 'started_ns':report['started_ns'],'deadline_seconds':7200,'product_acceptance':'INCOMPLETE',
 'G16':'NOT TESTED full workload: protected exports/final contract absent; original CRUD overhead target <=20% preserved',
 'purpose':'Verify resource isolation, native in-flight revocation, tamper/failures/recovery/telemetry and measure frozen matched CRUD requests; retain all failures without retry or filtering'}
files.write(directory/'plan.pub',key.public_key().public_bytes_raw())
files.write(directory/'plan.json',{'value':plan,'signature':key.sign(b'CHAKRAVYUH-STABILIZATION-FULL-RESOURCE-PLAN-v1\0'+canonical(plan)).hex()})
report['plan_sha256']=hashlib.sha256((directory/'plan.json').read_bytes()).hexdigest()
try:
 with (directory/'child.json').open('xb') as out,(directory/'child.stderr').open('xb') as err:
  child=subprocess.Popen([str(runtime.ROOT/'.venv/bin/python'),str(base/'full-resource-qualification-native.py'),str(directory),module],stdout=out,stderr=err,start_new_session=True)
  print(json.dumps({'directory':str(directory),'pid':child.pid}),flush=True)
  try:report['exit_code']=child.wait(timeout=7200)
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
   if not m.get('project','').startswith('chakravyuh-resource-') or len(instance)!=32 or any(c not in '0123456789abcdef' for c in instance):raise RuntimeError('fixture identity')
   remaining={kind:runtime.run('docker',kind,'ls','-aq' if kind=='container' else '-q','--filter','label=io.chakravyuh.instance='+instance).split() for kind in ('container','network')}
   observations.append({'project':m['project'],'instance':instance,'remaining':remaining})
  report['cleanup_observations']=observations
  report['cleanup_verified']=bool(observations) and all(not ids for row in observations for ids in row['remaining'].values())
 except Exception as e:report['cleanup_error_type']=type(e).__name__
 report['source_unchanged']=inputs()==report['source_inputs'] and runtime.run('git','rev-parse','HEAD')==report['source_revision'] and not runtime.run('git','status','--porcelain');
 report['artifact_sha256']={str(p.relative_to(directory)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(directory.iterdir()) if p.is_file() and p.name not in ('manifest.json','signing.pub')};report['instrumentation_unchanged']=hashlib.sha256((base/'full-resource-qualification-native.py').read_bytes()).hexdigest()==report['instrumentation_sha256'] and (directory/'diagnostic-launcher.sha256').is_file() and (directory/'diagnostic-launcher.sha256').read_text().strip()==report['instrumentation_sha256'];report['finished_ns']=time.time_ns()
 files.write(directory/'signing.pub',key.public_key().public_bytes_raw())
 files.write(directory/'manifest.json',{'value':report,'signature':key.sign(b'CHAKRAVYUH-STABILIZATION-REGRESSION-v1\0'+canonical(report)).hex()})
 if report['cleanup_verified'] and json.loads(files.private(marker).read_text())['run_id']==run_id:marker.unlink();files.sync_directory(marker.parent)
 fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
 print(json.dumps({'directory':str(directory),'result':report.get('native_result'),'exit_code':report.get('exit_code'),
  'checks':len(report.get('checks',{})),'failed_checks':[k for k,v in report.get('checks',{}).items() if v is not True],
  'cleanup_verified':report['cleanup_verified'],'source_unchanged':report['source_unchanged']}),flush=True)
