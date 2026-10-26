"""Original router suite plus native cleanup controls; corrected printed-report capture contract."""
import fcntl,hashlib,json,os,signal,subprocess,sys,time,uuid
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import runtime,backup_store as files
from chakravyuh.evidence import canonical
os.umask(0o077)
w=Path('/home/axehe/chakravyuha-pr43');expected='49108a19a43e983ce164692a046fdf24dd79bbb2'
if subprocess.check_output(['git','rev-parse','HEAD'],cwd=w,text=True).strip()!=expected or subprocess.check_output(['git','status','--porcelain'],cwd=w):raise ValueError('frozen clean helper revision required')
lock=open(runtime.ROOT/'.local/native-suite.lock','a+b');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
marker=runtime.ROOT/'.local/native-suite-active.json'
if marker.exists():raise ValueError('unreconciled native suite')
run_id=uuid.uuid4().hex;directory=runtime.ROOT/'.local/stabilization-20261026'/('router-cleanup-regression-v2-'+run_id);directory.mkdir(mode=0o700)
key=Ed25519PrivateKey.generate();files.write(directory/'signing.pub',key.public_key().public_bytes_raw())
plan={'schema':'helper-regressions-v1','source_revision':expected,'modules':['router_probe'],
      'arguments':[],'counts':'Original module defaults and assertions, no reductions or automatic repeats',
      'harness_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
      'child_harness_sha256':hashlib.sha256((w/'.local/router-cleanup-native.py').read_bytes()).hexdigest(),
      'started_ns':time.time_ns(),'environment':runtime.preflight(),'deadline_per_module_seconds':1800,
      'scope':'Original router assertions plus owned leftover and unrelated same-owner positive controls; failures retained, not full acceptance or benchmark'}
files.write(directory/'plan.json',{'value':plan,'signature':key.sign(b'CHAKRAVYUH-HELPER-REGRESSIONS-PLAN-v1\0'+canonical(plan)).hex()})
files.write(marker,{'run_id':run_id,'pid':os.getpid(),'directory':str(directory),'worktree':str(w),'kind':'router-cleanup-native-regression'})
rows=[];cleanup=True
try:
    for module in plan['modules']:
        evidence=w/'.local'/(module+'-observed-'+uuid.uuid4().hex);evidence.mkdir(mode=0o700)
        before=set((w/'.local').glob('*/manifest.json'))
        row={'module':module,'directory':str(evidence),'started_ns':time.time_ns()};rows.append(row)
        with (evidence/'stdout').open('xb') as out,(evidence/'stderr').open('xb') as err:
            child=subprocess.Popen([sys.executable,str(w/'.local/router-cleanup-native.py'),str(evidence),module],cwd=w,stdout=out,stderr=err,start_new_session=True)
            print(json.dumps({'module':module,'pid':child.pid,'directory':str(evidence)}),flush=True)
            try:row['exit_code']=child.wait(timeout=1800)
            except subprocess.TimeoutExpired:
                row['timeout']=True;os.killpg(child.pid,signal.SIGTERM)
                try:child.wait(timeout=10)
                except subprocess.TimeoutExpired:os.killpg(child.pid,signal.SIGKILL);child.wait()
                row['exit_code']=child.returncode
        try:
            native=json.loads((evidence/'stdout').read_bytes());row.update(component_result=native.get('component_result'),checks=native.get('checks',{}),error_type=native.get('error_type'))
            fingerprints=native.get('source_inputs',{});row['source_inputs_verified']=len(fingerprints)
            for name,digest in fingerprints.items():assert hashlib.sha256(subprocess.check_output(['git','show',expected+':'+name],cwd=w)).hexdigest()==digest
            assert fingerprints
        except Exception as error:row['verification_error_type']=type(error).__name__
        observations=[]
        for path in sorted(set((w/'.local').glob('*/manifest.json'))-before):
            m=json.loads(path.read_bytes());instance=m['instance'];assert m['project'].startswith('chakravyuh-') and len(instance)==32 and all(c in '0123456789abcdef' for c in instance)
            remaining={kind:runtime.run('docker',kind,'ls','-aq' if kind=='container' else '-q','--filter','label=io.chakravyuh.instance='+instance).split() for kind in ['container','network']}
            observations.append({'project':m['project'],'instance':instance,'remaining':remaining})
        row['cleanup_observations']=observations;row['cleanup_verified']=bool(observations) and all(not ids for r in observations for ids in r['remaining'].values())
        cleanup=cleanup and row['cleanup_verified']
        row['source_unchanged']=subprocess.check_output(['git','rev-parse','HEAD'],cwd=w,text=True).strip()==expected and not subprocess.check_output(['git','status','--porcelain'],cwd=w)
        row['artifacts']={p.name:{'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size} for p in evidence.iterdir() if p.is_file()}
        row['finished_ns']=time.time_ns()
        files.write(directory/(module+'.json'),{'value':row,'signature':key.sign(b'CHAKRAVYUH-HELPER-REGRESSION-v1\0'+canonical(row)).hex()})
        print(json.dumps({'module':module,'component_result':row.get('component_result'),'checks':len(row.get('checks',{})),'failed_checks':[n for n,v in row.get('checks',{}).items() if v is not True],'cleanup_verified':row['cleanup_verified']}),flush=True)
        if not cleanup or not row['source_unchanged']:raise RuntimeError('cleanup/source unresolved; stop collection')
finally:
    report={'source_revision':expected,'rows':rows,'cleanup_verified':cleanup and bool(rows),
            'plan_sha256':hashlib.sha256((directory/'plan.json').read_bytes()).hexdigest(),'finished_ns':time.time_ns()}
    files.write(directory/'manifest.json',{'value':report,'signature':key.sign(b'CHAKRAVYUH-HELPER-REGRESSION-COLLECTION-v1\0'+canonical(report)).hex()})
    if report['cleanup_verified'] and len(rows)==1 and json.loads(marker.read_text())['run_id']==run_id:marker.unlink();files.sync_directory(marker.parent)
    fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
    print(json.dumps({'directory':str(directory),'cleanup_verified':report['cleanup_verified'],'completed':len(rows)}),flush=True)
raise SystemExit(0 if len(rows)==1 and cleanup and all(r.get('exit_code')==0 and r.get('component_result')=='PASS' and r.get('checks') and all(r['checks'].values()) and not r.get('verification_error_type') for r in rows) else 1)
