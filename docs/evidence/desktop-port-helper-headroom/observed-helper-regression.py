"""Run existing native component unchanged, retaining exact owned image receipts."""
import hashlib,json,os,runpy,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path.cwd()));os.umask(0o077)
from chakravyuh import backup_store as files,runtime
directory=files.private(Path(sys.argv[1]).absolute(),directory=True)
module=sys.argv[2]
if module not in {'authorization_probe','vault_probe','escape_recovery_probe','resource_fault_probe','session_pressure_probe','response_probe','operator_probe','dashboard_probe','drona_protocol_probe','trap_probe','artifact_probe','pressure_probe'}:raise ValueError('fixed offline component required')
(directory/'diagnostic-launcher.sha256').write_text(hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
original_run=subprocess.run;original_owned=runtime.ensure_owned;images={}
def bounded(value):
    if value is None:return None
    raw=value if isinstance(value,bytes) else str(value).encode()
    limit=32768
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'truncated':len(raw)>limit,
            'head':raw[:limit//2].decode('utf-8','replace'),
            'tail':raw[limit//2:].decode('utf-8','replace') if len(raw)<=limit else raw[-limit//2:].decode('utf-8','replace')}
failures=0
def observed(*args,**kwargs):
    global failures
    try:result=original_run(*args,**kwargs)
    except (OSError,subprocess.TimeoutExpired) as error:
        failures+=1
        if failures<=32:
            with (directory/'failed-commands-private.jsonl').open('a') as stream:
                stream.write(json.dumps({'sequence':failures,'error_type':type(error).__name__,
                    'args':bounded(args[0] if args else kwargs.get('args')),
                    'stdout':bounded(getattr(error,'stdout',None)),
                    'stderr':bounded(getattr(error,'stderr',None))})+'\n')
        raise
    if result.returncode:
        failures+=1
        if failures<=32:
            with (directory/'failed-commands-private.jsonl').open('a') as stream:
                stream.write(json.dumps({'sequence':failures,'args':bounded(result.args),
                    'returncode':result.returncode,'stdout':bounded(result.stdout),'stderr':bounded(result.stderr)})+'\n')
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
    (directory/'failure-capture-summary.json').write_text(json.dumps({'failures':failures,'recorded':min(failures,32),'record_limit':32,'field_byte_limit':32768,'environment_logged':False}))
    rows=[dict(r,containers=list(r['containers'].values())) for r in images.values()]
    (directory/'owned-runtime-images.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
