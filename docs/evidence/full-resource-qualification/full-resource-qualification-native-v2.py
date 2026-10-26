"""Run existing native component unchanged, retaining exact owned image receipts."""
import hashlib,json,os,runpy,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path.cwd()));os.umask(0o077)
from chakravyuh import backup_store as files,runtime
directory=files.private(Path(sys.argv[1]).absolute(),directory=True)
module='resource_probe'
(directory/'diagnostic-launcher.sha256').write_text(hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
original_run=subprocess.run;original_owned=runtime.ensure_owned;images={}
def observed(*args,**kwargs):
    result=original_run(*args,**kwargs)
    if result.returncode:
        with (directory/'failed-commands-private.jsonl').open('a') as stream:
            stream.write(json.dumps({'args':result.args,'returncode':result.returncode,'stdout':result.stdout,'stderr':result.stderr},default=str)+'\n')
    return result
def owned(manifest,cid,*args,**kwargs):
    info=original_owned(manifest,cid,*args,**kwargs)
    row=images.setdefault(manifest['instance'],{'project':manifest['project'],'instance':manifest['instance'],'status':'CAPTURED','containers':{}})
    row['containers'][info['Id']]={'id':info['Id'],'name':info['Name'],'image_id':info['Image'],'configured_image':info['Config']['Image']}
    return info
subprocess.run=observed;runtime.ensure_owned=owned
# Retain actual exported control bundles without extra requests or changes to
# measured paths. Snapshot DB receipts only when the suite already stops its
# own fixture (lifecycle/end), outside measured benchmark requests.
from chakravyuh import evidence_lab,business_lab
import psycopg
original_request=evidence_lab.request;original_stop=business_lab.stop
export_number=0;stop_number=0
def request(*args,**kwargs):
    global export_number
    result=original_request(*args,**kwargs)
    if len(args)>=3 and args[1:3]==('GET','/bundle'):
        export_number+=1
        files.write(directory/('control-export-'+str(export_number)+'.json'),result[1])
        state=Path(args[0]['state_dir'])
        files.write(directory/('control-export-'+str(export_number)+'.pub'),(state/'signing.pub').read_bytes())
    return result
def stop(manifest,*args,**kwargs):
    global stop_number
    stop_number+=1
    try:
        if not manifest['project'].startswith('chakravyuh-resource-'):
            raise runtime.RuntimeFailure('unexpected fixture')
        config = dict(business_lab.db_config(manifest), connect_timeout=5)
        with psycopg.connect(**config) as db:
            rows=list(db.execute('SELECT operation,resource,action,status,payload_digest FROM business.receipts'))
        files.write(directory/('native-business-receipts-'+str(stop_number)+'.json'),rows)
    except Exception as error:
        files.write(directory/('receipt-capture-failure-'+str(stop_number)+'.json'),{'error_type':type(error).__name__})
    return original_stop(manifest,*args,**kwargs)
evidence_lab.request=request;business_lab.stop=stop
sys.argv=['chakravyuh.'+module,'--samples','1000','--trials','100']
try:runpy.run_module('chakravyuh.'+module,run_name='__main__')
finally:
    rows=[dict(r,containers=list(r['containers'].values())) for r in images.values()]
    (directory/'owned-runtime-images.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
