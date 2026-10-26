"""Primary serialized launcher for the committed helper qualification worktree."""
import fcntl,hashlib,json,os,signal,subprocess,sys,time,uuid
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from chakravyuh import runtime,backup_store as files
from chakravyuh.evidence import canonical
os.umask(0o077)
worktree=Path('/home/axehe/chakravyuha-pr42')
expected='ca6db40b4f5330093dd49f87116257f4b919ffd6'
head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=worktree,text=True).strip()
if head!=expected or subprocess.check_output(['git','status','--porcelain'],cwd=worktree):raise ValueError('exact committed helper correction required')
lock=open(runtime.ROOT/'.local/native-suite.lock','a+b');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
marker=runtime.ROOT/'.local/native-suite-active.json'
if marker.exists():raise ValueError('active or unreconciled native suite')
run_id=uuid.uuid4().hex
directory=runtime.ROOT/'.local/stabilization-20261026'/('port-helper-bootstrap-'+run_id);directory.mkdir(mode=0o700)
files.write(marker,{'run_id':run_id,'pid':os.getpid(),'kind':'port-helper-normal-bootstrap','worktree':str(worktree),'directory':str(directory)})
report={'source_revision':head,'harness_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'child_harness_sha256':hashlib.sha256((worktree/'.local/qualify-port-helper.py').read_bytes()).hexdigest(),'started_ns':time.time_ns(),'cleanup_verified':False}
try:
    with (directory/'stdout').open('xb') as out,(directory/'stderr').open('xb') as err:
        child=subprocess.Popen([sys.executable,str(worktree/'.local/qualify-port-helper.py')],cwd=worktree,stdout=out,stderr=err,start_new_session=True)
        print(json.dumps({'directory':str(directory),'pid':child.pid}),flush=True)
        try:report['exit_code']=child.wait(timeout=600)
        except subprocess.TimeoutExpired:
            report['timeout']=True;os.killpg(child.pid,signal.SIGTERM)
            try:child.wait(timeout=10)
            except subprocess.TimeoutExpired:os.killpg(child.pid,signal.SIGKILL);child.wait()
            report['exit_code']=child.returncode
    last=json.loads((directory/'stdout').read_text().splitlines()[-1]);native=Path(last['directory'])
    if native.parent!=worktree/'.local' or not native.name.startswith('normal-port-bootstrap-'):raise ValueError('child evidence path')
    key=Ed25519PublicKey.from_public_bytes((native/'signing.pub').read_bytes())
    def verify(name,domain):
        e=json.loads((native/name).read_bytes());key.verify(bytes.fromhex(e['signature']),domain+canonical(e['value']));return e['value']
    plan=verify('plan.json',b'CHAKRAVYUH-PORT-BOOTSTRAP-PLAN-v1\0');value=verify('report.json',b'CHAKRAVYUH-PORT-BOOTSTRAP-REPORT-v1\0')
    assert plan['source_revision']==head and plan['harness_sha256']==report['child_harness_sha256']
    assert value['plan_sha256']==hashlib.sha256((native/'plan.json').read_bytes()).hexdigest()
    for name,digest in plan['source_inputs'].items():
        assert hashlib.sha256(subprocess.check_output(['git','show',head+':'+name],cwd=worktree)).hexdigest()==digest
    assert len(value['rows'])==3
    for row in value['rows']:
        instance=row['instance'];assert len(instance)==32 and all(c in '0123456789abcdef' for c in instance)
        for kind in ['container','network']:
            assert not runtime.run('docker',kind,'ls','-aq' if kind=='container' else '-q','--filter','label=io.chakravyuh.instance='+instance)
    report.update(child_directory=str(native),child_plan_sha256=value['plan_sha256'],child_report_sha256=hashlib.sha256((native/'report.json').read_bytes()).hexdigest(),native_pass=value['pass'],source_inputs_verified=len(plan['source_inputs']),cleanup_verified=all(r['cleanup_verified'] for r in value['rows']),checks=[r['checks'] for r in value['rows']],signature_scope='Local embedded experiment key; no independent custody')
except Exception as error:report['error_type']=type(error).__name__
finally:
    report['finished_ns']=time.time_ns();report['logs']={n:hashlib.sha256((directory/n).read_bytes()).hexdigest() for n in ['stdout','stderr'] if (directory/n).exists()}
    files.write(directory/'verification.json',report)
    if report['cleanup_verified'] and json.loads(marker.read_text())['run_id']==run_id:marker.unlink();files.sync_directory(marker.parent)
    fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
    print(json.dumps({'directory':str(directory),'pass':report.get('native_pass'),'cleanup_verified':report['cleanup_verified'],'error_type':report.get('error_type')}),flush=True)
raise SystemExit(0 if report.get('exit_code')==0 and report.get('native_pass') and report['cleanup_verified'] else 1)
