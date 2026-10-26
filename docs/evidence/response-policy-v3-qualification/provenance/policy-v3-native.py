"""Run existing native component unchanged, retaining exact owned image receipts."""
import hashlib,json,os,runpy,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path.cwd()));os.umask(0o077)
from chakravyuh import backup_store as files,runtime
directory=files.private(Path(sys.argv[1]).absolute(),directory=True)
module=sys.argv[2]
if module not in {'scenario_prerequisite_probe','response_probe','operator_probe','drona_probe','supervisor_probe','dashboard_probe'}:raise ValueError('fixed offline component required')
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
sys.argv=['chakravyuh.'+module]
try:runpy.run_module('chakravyuh.'+module,run_name='__main__')
finally:
    rows=[dict(r,containers=list(r['containers'].values())) for r in images.values()]
    (directory/'owned-runtime-images.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
