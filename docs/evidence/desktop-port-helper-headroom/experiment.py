"""Nine fixed serialized startup observations; no application security changes."""
import fcntl, hashlib, json, os, sys, time, uuid
from pathlib import Path
sys.path.insert(0, str(Path.cwd()))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import runtime, backup_store as files
from chakravyuh.evidence import canonical

os.umask(0o077)
base = runtime.ROOT / '.local/stabilization-20261026'
directory = base / ('port-helper-memory-' + uuid.uuid4().hex)
directory.mkdir(mode=0o700)
lock = open(runtime.ROOT / '.local/native-suite.lock', 'a+b')
fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
marker = runtime.ROOT / '.local/native-suite-active.json'
if marker.exists() or runtime.run('git','status','--porcelain'):
    raise RuntimeError('exclusive clean-source experiment required')
key = Ed25519PrivateKey.generate()
run_id = uuid.uuid4().hex
manifest = {'project':'chakravyuh-port-memory-'+run_id[:8], 'instance':run_id}
files.write(marker, {'run_id':run_id,'pid':os.getpid(),'directory':str(directory)})
plan = {'schema':'port-helper-memory-v1','source':runtime.run('git','rev-parse','HEAD'),
        'harness_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'memory_mib':[32,64,128,64,128,32,128,32,64], 'ports':13,
        'image':files.IMAGE, 'environment':runtime.preflight(), 'manifest':manifest,
        'scope':'Bounded startup-helper diagnosis; not memory isolation acceptance or formal benchmark',
        'started_ns':time.time_ns()}
files.write(directory/'signing.pub',key.public_key().public_bytes_raw())
files.write(directory/'plan.json',{'value':plan,'signature':key.sign(b'CHAKRAVYUH-PORT-HELPER-PLAN-v1\0'+canonical(plan)).hex()})
rows=[]
cleanup=True
try:
    for trial,memory in enumerate(plan['memory_mib']):
        cid=None
        row={'trial':trial+1,'memory_mib':memory,'started_ns':time.time_ns()}
        rows.append(row)
        try:
            command=['docker','create','--network','bridge','--read-only','--cap-drop','ALL',
                '--security-opt','no-new-privileges:true','--user',f'{os.getuid()}:{os.getgid()}',
                '--pids-limit','8','--memory',f'{memory}m','--memory-swap',f'{memory}m','--cpus','0.1',
                '--label','io.chakravyuh.owner='+runtime.OWNER,
                '--label','io.chakravyuh.instance='+run_id,'--entrypoint','/bin/sh']
            for index in range(13): command += ['-p',f'127.0.0.1::{20000+index}']
            cid=runtime.run(*command,files.IMAGE,'-c','sleep 60')
            runtime.ensure_owned(manifest,cid)
            row['phase']='start'
            try: runtime.run('docker','start',cid)
            except runtime.RuntimeFailure: row['start_command_failed']=True
            info=runtime.ensure_owned(manifest,cid)
            mappings=info['NetworkSettings'].get('Ports') or {}
            valid=all(len(mappings.get(str(20000+i)+'/tcp') or [])==1 and
                mappings[str(20000+i)+'/tcp'][0]['HostIp']=='127.0.0.1' for i in range(13))
            ports=[int(mappings[str(20000+i)+'/tcp'][0]['HostPort']) for i in range(13)] if valid else []
            row.update(container_id=cid,image_id=info['Image'],state=info['State'],
                actual_memory=info['HostConfig']['Memory'],actual_memory_swap=info['HostConfig']['MemorySwap'],
                actual_pids_limit=info['HostConfig']['PidsLimit'],actual_nano_cpus=info['HostConfig']['NanoCpus'],
                published_loopback_ports=ports,
                bound=bool(info['State']['Running'] and valid and len(set(ports))==13))
        except Exception as error: row['error_type']=type(error).__name__
        finally:
            if cid:
                runtime.ensure_owned(manifest,cid)
                runtime.run('docker','rm','-f',cid)
            remaining=runtime.run('docker','ps','-aq','--filter','label=io.chakravyuh.instance='+run_id).split()
            row['cleanup_verified']=not remaining
            cleanup=cleanup and not remaining
            row['finished_ns']=time.time_ns()
            files.write(directory/f'trial-{trial+1}.json',{'value':row,'signature':key.sign(b'CHAKRAVYUH-PORT-HELPER-TRIAL-v1\0'+canonical(row)).hex()})
            print(json.dumps({'trial':trial+1,'memory_mib':memory,'bound':row.get('bound'),'cleanup':row['cleanup_verified']}),flush=True)
            if not cleanup: raise RuntimeError('owned fixture cleanup unresolved')
finally:
    remaining=runtime.run('docker','ps','-aq','--filter','label=io.chakravyuh.instance='+run_id).split()
    report={'plan_sha256':hashlib.sha256((directory/'plan.json').read_bytes()).hexdigest(),
            'rows':rows,'cleanup_verified':cleanup and not remaining,'remaining':remaining,
            'source_unchanged':runtime.run('git','rev-parse','HEAD')==plan['source'] and not runtime.run('git','status','--porcelain'),
            'finished_ns':time.time_ns(),'scope':plan['scope']}
    files.write(directory/'report.json',{'value':report,'signature':key.sign(b'CHAKRAVYUH-PORT-HELPER-REPORT-v1\0'+canonical(report)).hex()})
    if report['cleanup_verified'] and json.loads(marker.read_text())['run_id']==run_id: marker.unlink()
    fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
    print(json.dumps({'directory':str(directory),'cleanup_verified':report['cleanup_verified'],'trials':len(rows)}),flush=True)
