"""Recover supplemental receipts from an isolated clone; never replay workloads."""
import fcntl,hashlib,json,os,shutil,time,uuid,traceback
from pathlib import Path
import sys
sys.path.insert(0,str(Path.cwd()))
import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import backup_store as files,runtime,business_lab
from chakravyuh.evidence import canonical
os.umask(0o077)
base=runtime.ROOT/'.local/stabilization-20261026'
source_run=base/'full-resource-qualification-eab6e26b7ab949deb601f8c607eaad79'
source=json.loads((source_run/'manifest.json').read_text())['value']
assert source['cleanup_verified'] and source['source_unchanged']
original=runtime.load_manifest('chakravyuh-resource-e23ae9c2')
assert original['instance']=='7f7fc44fd54e415ca654863f26a3373f'
lock=open(runtime.ROOT/'.local/native-suite.lock','a+b');os.chmod(lock.name,0o600);fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
marker=runtime.ROOT/'.local/native-suite-active.json'
assert not marker.exists() and not runtime.run('git','status','--porcelain')
assert not runtime.run('docker','container','ls','-aq','--filter','label=io.chakravyuh.instance='+original['instance'])
project='chakravyuh-receipt-'+uuid.uuid4().hex[:8];state=runtime.ROOT/'.local'/project;state.mkdir(mode=0o700)
instance=uuid.uuid4().hex;m={'project':project,'instance':instance,'state_dir':str(state),'uid':os.getuid(),'gid':os.getgid()}
files.write(state/'manifest.json',m)
d=base/('resource-receipt-recovery-'+uuid.uuid4().hex);d.mkdir(mode=0o700)
files.write(marker,{'kind':'post-run-receipt-recovery','project':project,'instance':instance,'pid':os.getpid(),'directory':str(d)})
key=Ed25519PrivateKey.generate();cid=None;before=None
report={'scope':'POST-RUN supplemental native receipt observation from a private clone; not an original in-run export, rerun, independent custody or full acceptance',
 'source_run':source_run.name,'source_manifest_sha256':hashlib.sha256((source_run/'manifest.json').read_bytes()).hexdigest(),
 'source_revision':runtime.run('git','rev-parse','HEAD'),'project':project,'instance':instance,'existing_demo_unchanged':True,
 'source_run_missing_exports':['receipt-capture-failure-1.json','receipt-capture-failure-2.json'],'started_ns':time.time_ns(),
 'harness_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'result':'FAIL','cleanup_verified':False,'provider_calls':0}
def inventory(root):
    result={}
    for path in sorted(root.rglob('*')):
        if path.is_symlink():raise runtime.RuntimeFailure('unexpected symlink in owned database')
        if path.is_file():result[str(path.relative_to(root))]={'size':path.stat().st_size,'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}
    return result
original_data=files.private(Path(original['state_dir'])/'protected-pgdata',directory=True)
try:
    before=inventory(original_data);files.write(d/'original-file-inventory.json',before)
    shutil.copytree(original_data,state/'data',copy_function=shutil.copy2)
    assert inventory(state/'data')==before
    (state/'socket').mkdir(mode=0o700)
    rows=[json.loads(line) for line in (source_run/'owned-runtime-images.jsonl').read_text().splitlines()]
    images={c['image_id'] for row in rows for c in row['containers'] if c['name'].endswith('-protected-db-1')}
    assert len(images)==1;expected_image=next(iter(images))
    image=json.loads((runtime.ROOT/'runtime/business-compose.yaml').read_text())['services']['protected-db']['image']
    plan={'schema':'post-run-receipt-recovery-v1','source_run':source_run.name,'source_manifest_sha256':report['source_manifest_sha256'],
      'source_revision':report['source_revision'],'source_instance':original['instance'],'recovery_instance':instance,
      'original_inventory_sha256':hashlib.sha256((d/'original-file-inventory.json').read_bytes()).hexdigest(),
      'database_image':image,'expected_image_id':expected_image,'harness_sha256':report['harness_sha256'],
      'queries':['business.receipts ordered by operation'],'copy_before_start':True,'original_database_mounted':False,
      'network':'none','published_ports':[],'transactions':'read only','replay_business_requests':False,
      'scope':report['scope'],'started_ns':report['started_ns']}
    files.write(d/'signing.pub',key.public_key().public_bytes_raw())
    files.write(d/'plan.json',{'value':plan,'signature':key.sign(b'CHAKRAVYUH-POST-RUN-RECEIPTS-PLAN-v1\0'+canonical(plan)).hex()})
    report['plan_sha256']=hashlib.sha256((d/'plan.json').read_bytes()).hexdigest()
    cidfile=state/'container.cid'
    args=['docker','run','-d','--pull','never','--name',project+'-db','--cidfile',str(cidfile),
      '--network','none','--user',str(m['uid'])+':'+str(m['gid']),'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true',
      '--pids-limit','64','--memory','256m','--memory-swap','256m','--cpus','0.5',
      '--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777',
      '--label','io.chakravyuh.owner='+runtime.OWNER,'--label','io.chakravyuh.instance='+instance,
      '--label','com.docker.compose.project='+project,'--log-opt','max-size=2m','--log-opt','max-file=2',
      '--mount','type=bind,src='+str(state/'data')+',dst=/var/lib/postgresql/data',
      '--mount','type=bind,src='+str(state/'socket')+',dst=/var/run/postgresql',
      '--entrypoint','postgres',image,'-D','/var/lib/postgresql/data','-c','listen_addresses=',
      '-c','unix_socket_directories=/var/run/postgresql','-c','unix_socket_permissions=0700',
      '-c','max_connections=20','-c','default_transaction_read_only=on']
    cid=runtime.run(*args);info=runtime.ensure_owned(m,cid)
    assert info['Image']==expected_image and info['HostConfig']['NetworkMode']=='none' and not info['HostConfig'].get('PortBindings')
    assert all(x['Source'] not in (str(original_data),original['state_dir']) for x in info['Mounts'])
    report['runtime']={'container_id':cid,'image_id':info['Image'],'network_mode':info['HostConfig']['NetworkMode'],'published_ports':info['HostConfig'].get('PortBindings'),'mounts':[{'source':x['Source'],'destination':x['Destination']} for x in info['Mounts']]}
    config=business_lab.db_config(original);config.update(host=str(state/'socket'),connect_timeout=2,options='-c default_transaction_read_only=on -c statement_timeout=5000')
    deadline=time.monotonic()+30
    while True:
        try:db=psycopg.connect(**config);break
        except psycopg.OperationalError:
            if time.monotonic()>=deadline:raise
            time.sleep(.1)
    with db:
        assert db.execute('SHOW transaction_read_only').fetchone()[0]=='on'
        receipts=[list(r) for r in db.execute('SELECT operation,resource,action,status,payload_digest FROM business.receipts ORDER BY operation')]
    files.write(d/'post-run-native-business-receipts.json',receipts)
    report['receipt_rows']=len(receipts);report['receipt_sha256']=hashlib.sha256((d/'post-run-native-business-receipts.json').read_bytes()).hexdigest()
    child=json.loads((source_run/'child.json').read_text());byid={r[0]:r[1:] for r in receipts}
    positives=[o for o in child['observations'] if o['variant']=='protected' and o['status']==200]
    unmatched=[o['observation_id'] for o in positives if o['operation_id'] not in byid or byid[o['operation_id']][:3]!=[o['resource'],{'GET':'read','PUT':'write','DELETE':'delete'}[o['method']],200]]
    report.update(positive_observations=len(positives),unmatched_observations=unmatched)
    report['result']='PASS' if not unmatched else 'FAIL'
except Exception as e:
    report['error_type']=type(e).__name__;files.write(d/'error-private.txt',traceback.format_exc().encode())
finally:
    if cid is None and (state/'container.cid').exists():cid=(state/'container.cid').read_text().strip()
    if cid:
        try:
            runtime.ensure_owned(m,cid)
            files.write(d/'runtime-private.log',runtime.run('docker','logs','--tail','200',cid,include_stderr=True).encode())
            runtime.run('docker','stop','--time','10',cid);runtime.ensure_owned(m,cid);runtime.run('docker','rm',cid)
        except Exception as e:report['cleanup_error_type']=type(e).__name__
    remaining=runtime.run('docker','container','ls','-aq','--filter','label=io.chakravyuh.instance='+instance).split()
    report['cleanup_verified']=not remaining;report['remaining_containers']=remaining
    report['original_database_files_unchanged']=before is not None and inventory(original_data)==before
    report['source_unchanged']=runtime.run('git','rev-parse','HEAD')==report['source_revision'] and not runtime.run('git','status','--porcelain')
    report['finished_ns']=time.time_ns()
    if not report['cleanup_verified'] or not report['original_database_files_unchanged'] or not report['source_unchanged']:report['result']='FAIL'
    if not (d/'signing.pub').exists():files.write(d/'signing.pub',key.public_key().public_bytes_raw())
    report['artifact_sha256']={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir() if p.is_file()}
    files.write(d/'manifest.json',{'value':report,'signature':key.sign(b'CHAKRAVYUH-POST-RUN-RECEIPTS-v1\0'+canonical(report)).hex()})
    if report['cleanup_verified'] and json.loads(marker.read_text()).get('instance')==instance:marker.unlink()
    fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
    print(json.dumps({'directory':str(d),'result':report['result'],'error_type':report.get('error_type'),'receipt_rows':report.get('receipt_rows'),'positive_observations':report.get('positive_observations'),'unmatched_count':len(report.get('unmatched_observations',[])),'cleanup_verified':report['cleanup_verified'],'original_database_files_unchanged':report['original_database_files_unchanged']}))
raise SystemExit(0 if report['result']=='PASS' else 1)
