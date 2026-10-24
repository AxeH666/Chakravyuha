import concurrent.futures, hashlib, json, subprocess, time, traceback, uuid
from pathlib import Path
import psycopg
from chakravyuh import escape_lab as lab, backup_lab, artifact_lab, business_lab, runtime, session_lab
from chakravyuh.resource_probe import inputs
m=None
report={'component':'pressure-prechange-risk','component_result':'OBSERVATION','project':'chakravyuh-pressure-risk-'+uuid.uuid4().hex[:8], 'source_inputs':inputs(), 'probe_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), 'product_acceptance':'NOT TESTED','phase':'bootstrap'}
worker='''import json,time,psycopg\nfrom pathlib import Path\nstart=time.monotonic()\ntry:\n with psycopg.connect(host="/run/business-pg",dbname="company",user="app_a",password=Path("/run/keys/business.password").read_text(),connect_timeout=2) as db:\n  db.execute("SET statement_timeout=0; SET lock_timeout=0")\n  row=db.execute("SELECT octet_length(repeat('x',160*1024*1024)||repeat('y',160*1024*1024))").fetchone()\n print(json.dumps({"completed":True,"bytes":row[0],"elapsed_ms":(time.monotonic()-start)*1000}))\nexcept Exception as e:\n print(json.dumps({"completed":False,"error_type":type(e).__name__,"elapsed_ms":(time.monotonic()-start)*1000}))\n'''
def counters(cid):
 return runtime.run('docker','exec',cid,'sh','-c','cat /sys/fs/cgroup/memory.events; cat /sys/fs/cgroup/memory.max; cat /sys/fs/cgroup/memory.swap.max',timeout=10)
def start_time():
 with psycopg.connect(**business_lab.db_config(m)) as db: return str(db.execute('SELECT pg_postmaster_start_time()').fetchone()[0])
try:
 m=lab.bootstrap(report['project']); state=Path(m['state_dir']); backup_lab.prepare(m); artifact_lab.seed(m); lab.start(m)
 report['phase']='bounded_shared_database_memory_test'
 app=business_lab.compose(m,'ps','-q','business-a'); cid=business_lab.compose(m,'ps','-q','protected-db')
 for owned in (app,cid): runtime.ensure_owned(m,owned)
 report['before']={'memory':counters(cid),'postmaster_start':start_time()}
 boot=json.loads((state/'bootstrap-credentials.json').read_text()); token=session_lab.registry(m).login(boot['synthetic-admin'])['token']
 expected=json.loads((state/'plaintext-oracle.json').read_text())['billing_a']
 def benign():
  rows=[]
  for _ in range(20):
   begin=time.monotonic_ns()
   try:
    status,value,_=business_lab.call(m,'GET','/billing/a',token=token)
    rows.append({'status':status,'exact':value.get('record')==expected,'elapsed_ms':(time.monotonic_ns()-begin)/1e6})
   except Exception as e: rows.append({'error_type':type(e).__name__,'elapsed_ms':(time.monotonic_ns()-begin)/1e6})
   time.sleep(.025)
  return rows
 with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
  legit=pool.submit(benign); attack=pool.submit(subprocess.run,['docker','exec','-i',app,'python','-B','-'],input=worker.encode(),capture_output=True,timeout=30)
  result=attack.result(); report['attack']={'exit':result.returncode,'output':json.loads(result.stdout) if result.stdout else None,'stderr_bytes':len(result.stderr)}
  report['benign']=legit.result()
 report['after']={'memory':counters(cid),'postmaster_start':start_time()}
 report['sibling_available_all']=all(r.get('status')==200 and r.get('exact') for r in report['benign'])
 report['sources_unchanged']=inputs()==report['source_inputs']
except Exception as e:
 report['error_type']=type(e).__name__
 if m: (Path(m['state_dir'])/'pressure-risk-error.txt').write_text(traceback.format_exc())
finally:
 if m:
  business_lab.stop(m)
  report['cleanup_remaining']=runtime.run('docker','ps','-aq','--filter','label=io.chakravyuh.instance='+m['instance']).split()
print(json.dumps(report,indent=2))
