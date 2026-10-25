"""Local CEO demonstration workflow over existing native controls and evidence."""
import argparse
from contextlib import contextmanager
import fcntl
import http.client
import json
import os
from pathlib import Path
import signal
import ssl
import subprocess
import sys
import time
from urllib.parse import urlsplit
import uuid
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import backup_store as files, demo_pack, runtime
from chakravyuh.evidence import canonical


def root():
    path=runtime.ROOT/'.local/demo';path.mkdir(mode=0o700,parents=True,exist_ok=True);files.private(path,directory=True)
    return path


def preflight():
    from chakravyuh.linux_profile import tooling
    result=dict(ready=False,product_acceptance='INCOMPLETE',live_provider='NOT TESTED',reasons=[])
    try:
        result['environment']=runtime.preflight();result['tooling']=tooling()
        if not result['tooling']['verified']:result['reasons'].append('Pinned runtime packages unavailable; use documented frozen setup')
        if runtime.run('git','status','--porcelain'):result['reasons'].append('Clean committed checkout required')
        result['source_revision']=runtime.run('git','rev-parse','HEAD')
        result['pqc_image']=runtime.run('docker','image','inspect','chakravyuh-pqc:pr24','--format','{{.Id}}')
        from playwright.sync_api import sync_playwright
        os.environ.setdefault('PLAYWRIGHT_BROWSERS_PATH',str(runtime.ROOT/'.local/playwright-browsers'))
        with sync_playwright() as playwright:result['browser_available']=Path(playwright.chromium.executable_path).is_file()
        if not result['browser_available']:result['reasons'].append('Pinned Chromium unavailable; follow dashboard setup')
        if (runtime.ROOT/'.local/native-suite-active.json').exists() or (runtime.ROOT/'.local/demo/active.json').exists():
            result['reasons'].append('Active or unreconciled native/demo run')
    except Exception as error:result['reasons'].append('Preflight dependency unavailable: '+type(error).__name__)
    result['ready']=not result['reasons'];return result


@contextmanager
def lease(kind):
    directory=root();lock=open(directory/'lease','a+b');os.chmod(directory/'lease',0o600)
    acquired=False;state={'cleaned':False};marker=directory/'active.json'
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);acquired=True
        if marker.exists() or (runtime.ROOT/'.local/native-suite-active.json').exists():raise ValueError('prior native/demo run requires reconciliation')
        run_id=uuid.uuid4().hex;files.write(marker,canonical(dict(run_id=run_id,kind=kind,pid=os.getpid())))
        state['run_id']=run_id
        yield state
    finally:
        if acquired and state['cleaned'] and 'run_id' in state:
            if json.loads(files.private(marker).read_text())['run_id']!=state['run_id']:raise ValueError('demo lease identity changed')
            marker.unlink()
        if acquired:fcntl.flock(lock,fcntl.LOCK_UN)
        lock.close()


def key():
    directory=root();path=directory/'signing.key'
    if not path.exists():files.write(path,Ed25519PrivateKey.generate().private_bytes_raw())
    signing=Ed25519PrivateKey.from_private_bytes(files.private(path).read_bytes());public=signing.public_key().public_bytes_raw()
    pub=directory/'signing.pub'
    if pub.exists():demo_pack.require(files.private(pub).read_bytes()==public,'demo signing identity changed')
    else:files.write(pub,public)
    return signing


def child(module,directory,name):
    output=directory/(name+'.json');log=directory/(name+'.log')
    before=set((runtime.ROOT/'.local').glob('*/manifest.json'))
    with output.open('xb') as stdout,log.open('xb') as stderr:
        os.chmod(output,0o600);os.chmod(log,0o600)
        process=subprocess.Popen([str(runtime.ROOT/'.venv/bin/python'),'-m','chakravyuh.'+module],cwd=runtime.ROOT,
            stdout=stdout,stderr=stderr,start_new_session=True)
        try:code=process.wait(timeout=5400)
        except (subprocess.TimeoutExpired,KeyboardInterrupt):
            os.killpg(process.pid,signal.SIGTERM)
            try:process.wait(timeout=10)
            except subprocess.TimeoutExpired:os.killpg(process.pid,signal.SIGKILL);process.wait()
            # Child scenario groups may still be running: preserve the marker.
            raise ValueError('demo child interrupted; exact native cleanup reconciliation required')
    if output.stat().st_size>32*1024*1024:raise ValueError('native report exceeds bound')
    report=json.loads(output.read_bytes());observations=[]
    for path in sorted(set((runtime.ROOT/'.local').glob('*/manifest.json'))-before):
        manifest=json.loads(files.private(path).read_text());runtime.load_manifest(manifest['project'])
        observations.append(dict(project=manifest['project'],instance=manifest['instance'],remaining={kind:runtime.run('docker',kind,'ls','-aq' if kind=='container' else '-q','--filter','label=io.chakravyuh.instance='+manifest['instance']).split() for kind in ('container','network')}))
    cleaned=bool(observations) and all(not ids for row in observations for ids in row['remaining'].values())
    return report,dict(exit_code=code,native_cleanup=observations,cleanup_verified=cleaned,
                       stdout_sha256=demo_pack.sha(output.read_bytes()),stderr_sha256=demo_pack.sha(log.read_bytes()))


def run():
    ready=preflight()
    if not ready['ready']:print(canonical(ready).decode());return 2
    with lease('walkthrough') as state:
        run_id=state['run_id'];directory=root()/'runs'/run_id;directory.mkdir(mode=0o700,parents=True)
        files.private(directory,directory=True);raw=directory/'private';raw.mkdir(mode=0o700)
        files.write(raw/'preflight.json',canonical(ready))
        native,browser_collection=child('dashboard_probe',raw,'dashboard')
        if not browser_collection['cleanup_verified']:raise ValueError('dashboard cleanup unknown; PQC not started')
        pqc,pqc_collection=child('pqc_probe',raw,'pqc')
        state['cleaned']=pqc_collection['cleanup_verified'] and not (runtime.ROOT/'.local/native-suite-active.json').exists()
        files.write(raw/'collection.json',canonical({'browser':browser_collection,'pqc':pqc_collection}))
        if not state['cleaned']:raise ValueError('PQC cleanup unknown')
        # Exit codes are part of the observations, never discarded by PASS text.
        if browser_collection['exit_code']!=0:native['component_result']='FAIL'
        if pqc_collection['exit_code']!=0:pqc['component_result']='FAIL'
        from chakravyuh.scorecard import build
        score=build();images={}
        demo_pack.require(runtime.run('git','rev-parse','HEAD')==ready['source_revision'] and not runtime.run('git','status','--porcelain'),'source changed during walkthrough')
        if demo_pack.walkthrough(native)['result']=='PASS':
            browser_dir=Path(native['private_browser_artifacts']);files.private(browser_dir,directory=True)
            for name in ('desktop.png','outcomes.png'):images[name]=files.private(browser_dir/name).read_bytes()
        package=directory/'pack';package.mkdir(mode=0o700)
        value=demo_pack.publish(package,run_id,native,pqc,score,key=key(),runbook=(runtime.ROOT/'docs/ceo-demo.md').read_bytes(),collection={'browser':browser_collection,'pqc':pqc_collection},images=images)
        verification=demo_pack.verify(package,files.private(root()/'signing.pub').read_bytes(),run_id)
        print(canonical(dict(run_id=run_id,pack=str(package),public_key=str(root()/'signing.pub'),public_key_sha256=value['signing_key_sha256'],verification=verification,collection={'browser':browser_collection,'pqc':pqc_collection})).decode())
        return 0 if value['walkthrough_result']==value['pqc_result']=='PASS' else 1


def reset_live(state):
    state=Path(state).absolute();files.private(state,directory=True)
    metadata=json.loads(files.private(state/'demo.json').read_text());tokens=json.loads(files.private(state/'credentials.json').read_text())
    endpoint=urlsplit(metadata['endpoint'])
    demo_pack.require(endpoint.scheme=='https' and endpoint.hostname in {'localhost','127.0.0.1'} and endpoint.port and not endpoint.username and not endpoint.password and endpoint.path in ('','/') and not endpoint.query and not endpoint.fragment,'local HTTPS endpoint required')
    incident=demo_pack.identity(metadata['incident']);context=ssl.create_default_context(cafile=str(files.private(Path(metadata['ca']))))
    context.minimum_version=context.maximum_version=ssl.TLSVersion.TLSv1_3
    def request(method,path,body=None):
        connection=http.client.HTTPSConnection(endpoint.hostname,endpoint.port,context=context,timeout=40)
        try:
            connection.request(method,path,body=canonical(body) if body else None,headers={'Authorization':'Bearer '+tokens['operator'],'Content-Type':'application/json','Origin':metadata['endpoint'],'X-Chakra-Request':'1'})
            response=connection.getresponse();raw=response.read(8*1024*1024+1)
            demo_pack.require(response.status==200 and len(raw)<=8*1024*1024,'operator request refused')
            return json.loads(raw)
        finally:connection.close()
    base='/api/incidents/'+incident
    view=request('GET',base+'/view');expected=view['controls']['reset_expected_instance']
    return request('POST',base+'/reset',{'operation_id':uuid.uuid4().hex,'expected_instance':expected})


def start():
    ready=preflight()
    if not ready['ready']:print(canonical(ready).decode());return 2
    from chakravyuh.dashboard_lab import DashboardLab
    with lease('interactive') as state:
        lab=DashboardLab()
        try:
            print(canonical(lab.start()).decode(),flush=True)
            while True:time.sleep(1)
        except KeyboardInterrupt:pass
        finally:
            cleanup=lab.close();state['cleaned']=cleanup['verified'];print(canonical({'cleanup':cleanup}).decode(),flush=True)
    return 0 if state['cleaned'] else 1


def export(run_id):
    run_id=demo_pack.identity(run_id);directory=root()/'runs'/run_id/'pack';public=files.private(root()/'signing.pub').read_bytes()
    verified=demo_pack.verify(directory,public,run_id)
    destination=root()/'exports'/run_id;destination.mkdir(mode=0o700,parents=True)
    files.private(destination,directory=True)
    for name in sorted(demo_pack.BASE_FILES|demo_pack.OPTIONAL_FILES|{'manifest.json'}):
        path=directory/name
        if path.exists():files.write(destination/name,files.private(path).read_bytes())
    demo_pack.verify(destination,public,run_id)
    return dict(directory=str(destination),pinned_public_key=str(root()/'signing.pub'),verification=verified,
                excluded='Private credentials, keys, raw native logs and authenticated browser traces')


def main():
    os.umask(0o077);parser=argparse.ArgumentParser();sub=parser.add_subparsers(dest='command',required=True)
    for name in ('preflight','start','run'):sub.add_parser(name)
    reset=sub.add_parser('reset');reset.add_argument('--state',type=Path,required=True)
    for name in ('export','verify'):
        p=sub.add_parser(name);p.add_argument('--run-id',required=True)
    args=parser.parse_args()
    try:
        if args.command=='preflight':result=preflight();print(canonical(result).decode());return 0 if result['ready'] else 2
        if args.command=='start':return start()
        if args.command=='run':return run()
        if args.command=='reset':result=reset_live(args.state);print(canonical(result).decode());return 0 if result.get('state')=='reset_observed' else 2
        if args.command=='export':print(canonical(export(args.run_id)).decode());return 0
        run_id=demo_pack.identity(args.run_id)
        print(canonical(demo_pack.verify(root()/'runs'/run_id/'pack',files.private(root()/'signing.pub').read_bytes(),run_id)).decode());return 0
    except Exception as error:
        print(canonical({'state':'UNKNOWN_OR_REFUSED','error_type':type(error).__name__,'product_acceptance':'INCOMPLETE','reason':'Inspect retained private evidence; no success inferred. Reconcile any active marker before retry.'}).decode());return 2


if __name__=='__main__':sys.exit(main())
