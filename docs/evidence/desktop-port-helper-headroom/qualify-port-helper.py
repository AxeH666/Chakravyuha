"""Run the actual bootstrap path three times; primary holds shared native lease."""
import hashlib,json,os,sys,time,uuid
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import backup_lab,backup_store as files,runtime
from chakravyuh.resource_probe import inputs
from chakravyuh.evidence import canonical
os.umask(0o077)
if runtime.run('git','status','--porcelain'):raise ValueError('clean committed source required')
shared=Path('/home/axehe/chakravyuha/.local/native-suite-active.json')
claim=json.loads(shared.read_text())
if claim.get('kind')!='port-helper-normal-bootstrap' or claim.get('worktree')!=str(runtime.ROOT):raise ValueError('primary shared lease marker required')
directory=runtime.ROOT/'.local'/('normal-port-bootstrap-'+uuid.uuid4().hex);directory.mkdir(mode=0o700)
key=Ed25519PrivateKey.generate();rows=[];captured={};original=runtime.ensure_owned
plan={'schema':'normal-port-bootstrap-v1','source_revision':runtime.run('git','rev-parse','HEAD'),'source_inputs':inputs(),
      'harness_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'trials':3,'artifact_modes':[False,True,False],
      'started_ns':time.time_ns(),'environment':runtime.preflight(),
      'scope':'Actual backup_lab.bootstrap with pinned native helper; no application defense or complete acceptance claim'}
files.write(directory/'signing.pub',key.public_key().public_bytes_raw())
files.write(directory/'plan.json',{'value':plan,'signature':key.sign(b'CHAKRAVYUH-PORT-BOOTSTRAP-PLAN-v1\0'+canonical(plan)).hex()})
def observe(manifest,cid):
    info=original(manifest,cid)
    captured.setdefault(manifest['instance'],[]).append({'container_id':info['Id'],'image_id':info['Image'],
        'state':info['State'],'ports':info['NetworkSettings']['Ports'],
        'configuration':{n:info['HostConfig'][n] for n in ['Memory','MemorySwap','PidsLimit','NanoCpus','ReadonlyRootfs','CapDrop','SecurityOpt','NetworkMode']},
        'user':info['Config']['User']})
    return info
runtime.ensure_owned=observe
try:
    for i,artifacts in enumerate(plan['artifact_modes']):
        project='chakravyuh-port64-'+uuid.uuid4().hex[:8]
        row={'trial':i+1,'project':project,'artifacts':artifacts,'started_ns':time.time_ns()};rows.append(row)
        try:
            manifest=backup_lab.bootstrap(project,artifacts=artifacts)
            state=Path(manifest['state_dir'])
            check=json.loads(files.private(state/'desktop-port-check.json').read_bytes())
            row.update(instance=manifest['instance'],port_checks=check['observations'],native=captured[manifest['instance']])
            successes=[v for v in row['native'] if v['state']['Running']]
            settings=all(v['configuration']['Memory']==64*1024*1024 and v['configuration']['MemorySwap']==64*1024*1024
                and v['configuration']['PidsLimit']==8 and v['configuration']['NanoCpus']==100000000
                and v['configuration']['ReadonlyRootfs'] is True and v['configuration']['CapDrop']==['ALL']
                and 'no-new-privileges:true' in v['configuration']['SecurityOpt']
                and v['configuration']['NetworkMode']=='bridge' and v['user']==f'{os.getuid()}:{os.getgid()}' for v in successes)
            ports=[manifest['port'],manifest['session_port'],manifest['vault_port'],*[manifest['ports'][n] for n in sorted(manifest['ports'])]]
            session=json.loads(files.private(state/'session.json').read_bytes())
            row['checks']={'started_first_attempt':len(check['observations'])==1 and check['observations'][0]['status']=='bound',
                'native_running_observed':bool(successes),'exact_limits_and_restrictions':settings and bool(successes),
                'manifest_matches_observed_ports':ports==check['observations'][-1]['host_ports'],
                'session_origin_matches_port':session['origin']==f"https://localhost:{manifest['session_port']}",
                'all_ports_distinct':len(set(ports))==len(ports)}
        except Exception as error:row['error_type']=type(error).__name__
        finally:
            path=runtime.ROOT/'.local'/project/'manifest.json'
            if path.exists():
                manifest=json.loads(files.private(path).read_bytes());instance=manifest['instance']
                row['instance']=instance
                row['remaining']={kind:runtime.run('docker',kind,'ls','-aq' if kind=='container' else '-q','--filter','label=io.chakravyuh.instance='+instance).split() for kind in ['container','network']}
                row['cleanup_verified']=all(not values for values in row['remaining'].values())
            else:row['cleanup_verified']=False
            row['finished_ns']=time.time_ns()
            print(json.dumps({'trial':i+1,'checks':row.get('checks'),'cleanup_verified':row['cleanup_verified'],'error_type':row.get('error_type')}),flush=True)
finally:
    runtime.ensure_owned=original
    report={'rows':rows,'source_unchanged':inputs()==plan['source_inputs'],'finished_ns':time.time_ns(),
            'plan_sha256':hashlib.sha256((directory/'plan.json').read_bytes()).hexdigest()}
    report['pass']=len(rows)==3 and report['source_unchanged'] and all(r.get('checks') and all(r['checks'].values()) and r['cleanup_verified'] and not r.get('error_type') for r in rows)
    files.write(directory/'report.json',{'value':report,'signature':key.sign(b'CHAKRAVYUH-PORT-BOOTSTRAP-REPORT-v1\0'+canonical(report)).hex()})
    print(json.dumps({'directory':str(directory),'pass':report['pass']}),flush=True)
raise SystemExit(0 if report['pass'] else 1)
