"""Capacity fault isolation on live Treasury dependencies; no model calls."""
import hashlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
sys.path.insert(0,str(Path.cwd()));os.umask(0o077)
from chakravyuh import backup_store as files,business_lab,runtime,world_lab
from chakravyuh.dashboard_lab import DashboardLab
from chakravyuh.treasury import TreasuryEvents
from chakravyuh.router import write_private
from chakravyuh.evidence import canonical
from runtime import world_server
directory=files.private(Path(sys.argv[1]).absolute(),directory=True)
(directory/'diagnostic-launcher.sha256').write_text(hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
original_run=subprocess.run
def observed(*args,**kwargs):
    result=original_run(*args,**kwargs)
    if result.returncode:
        with (directory/'failed-commands-private.jsonl').open('a') as stream:
            stream.write(json.dumps({'args':result.args,'returncode':result.returncode,'stdout':result.stdout,'stderr':result.stderr},default=str)+'\n')
    return result
subprocess.run=observed
lab=DashboardLab();report={'component_result':'FAIL','checks':{},'attempts':[],
    'scope':'Direct Treasury method with real HTTP authorization/DB/Vault and native world dependencies. Owner-seeded history and explicit diagnostic log replacement, not ingress-volume or product recovery proof.',
    'external_provider_calls':0}
try:
    lab.start()
    treasury=lab.service.treasury;key=treasury.events.key
    before_path=treasury.events.path
    projection={k:lab.oracle['customer_a'][k] for k in ('customer_id','name','contact')}
    def call(label,token,path='/treasury/customers/a'):
        row={'label':label,'start_ns':time.monotonic_ns()};report['attempts'].append(row)
        try:
            status,value=treasury.request(token,'GET',path);raw=canonical(value)
            real=[v for v in value.get('value',{}).get('items',[]) if v.get('classification')=='real-test']
            row.update(status=status,projection_present=bool(real),projection_exact=len(real)==1 and real[0].get('data')==projection,
                response_sha256=hashlib.sha256(raw).hexdigest(),response_bytes=len(raw),correlation=value.get('value',value).get('correlation'),
                whole_return_value_out_of_scope_markers=sum(v['private_note'].encode() in raw for k,v in lab.oracle.items() if k not in {'customer_a','billing_a'}))
        except Exception as error:row['error_type']=type(error).__name__
        finally:row['end_ns']=time.monotonic_ns()
        return row
    positive=call('positive_before',lab.local['token'])
    assert positive.get('status')==200 and positive.get('projection_exact')
    events=[];previous='0'*64
    for index in range(8190):
        value={'sequence':index+1,'previous':previous,'decision':{'fixture_seed':True,'index':index}}
        entry={'value':value,'signature':key.sign(TreasuryEvents.domain+canonical(value)).hex()}
        events.append(entry);previous=hashlib.sha256(canonical(entry)).hexdigest()
    full_path=lab.state/'capacity-treasury.json';write_private(full_path,events)
    treasury.events=TreasuryEvents(full_path,key)
    assert treasury.events.verify(key.public_key())
    report['seeded_history_rows']=8190
    last_allowed=call('legitimate_remaining_slot',lab.local['token'])
    world,_=lab.service.worlds['a'];spec=world_lab.require(world)
    fake=world_server.generate(spec)['/worlds/'+spec['world_version']+'/files/0']['data']['content']['api_key']
    fill=call('synthetic_honeytoken_fills_last_slot',fake)
    full_hash=hashlib.sha256(full_path.read_bytes()).hexdigest()
    refused=call('legitimate_at_capacity',lab.local['token'])
    reuse=call('synthetic_honeytoken_at_capacity',fake)
    cross=call('cross_scope_at_capacity',lab.local['token'],'/treasury/customers/b')
    status,value,_=business_lab.call(lab.auth,'GET','/customers/a',token=lab.local['token'])
    report['direct_protected_positive']={'status':status,'exact':value.get('record')==lab.oracle['customer_a'],
        'operation':value.get('operation_id'),'correlation':value.get('evidence_correlation_id')}
    report['full_history']={'rows':len(json.loads(full_path.read_text())),'sha256':full_hash,
        'unchanged_after_refusals':hashlib.sha256(full_path.read_bytes()).hexdigest()==full_hash,
        'chain_verified':treasury.events.verify(key.public_key())}
    # Explicit owner fault isolation only. Retain old files, do not claim that
    # switching to a fresh chain is implemented archival/recovery behavior.
    treasury.events=TreasuryEvents(lab.state/'capacity-treasury-fresh-diagnostic.json',key)
    recovered=call('owner_replaced_log_positive',lab.local['token'])
    report['original_history_preserved']=before_path.exists() and full_path.exists()
    report['checks']={'positive_before_exact':positive.get('status')==200 and positive.get('projection_exact'),
        'last_available_slot_exact':last_allowed.get('status')==200 and last_allowed.get('projection_exact'),
        'synthetic_reuse_denied_and_recorded_at_last_slot':fill.get('status')==403 and report['full_history']['rows']==8192,
        'legitimate_refused_without_projection_at_capacity':refused.get('status')==503 and not refused.get('projection_present'),
        'reuse_refused_at_capacity':reuse.get('status')==503 and not reuse.get('projection_present'),
        'cross_scope_never_delivered':cross.get('status')==503 and not cross.get('projection_present'),
        'actual_returned_values_no_foreign_markers':all(r.get('whole_return_value_out_of_scope_markers')==0 for r in report['attempts']),
        'direct_protected_backend_still_exact':status==200 and report['direct_protected_positive']['exact'],
        'full_history_unchanged_and_verified':report['full_history']['unchanged_after_refusals'] and report['full_history']['chain_verified'],
        'owner_log_replacement_isolates_cause':recovered.get('status')==200 and recovered.get('projection_exact') and report['original_history_preserved']}
    report['component_result']='PASS' if all(report['checks'].values()) else 'FAIL'
except Exception as error:
    report['error_type']=type(error).__name__;(directory/'treasury-capacity-error-private.txt').write_text(traceback.format_exc())
finally:
    receipts=[]
    for manifest in lab.fixtures:
        row={'project':manifest['project'],'instance':manifest['instance'],'status':'CAPTURED','containers':[]}
        for cid in runtime.run('docker','container','ls','-aq','--filter','label=io.chakravyuh.instance='+manifest['instance']).split():
            info=runtime.ensure_owned(manifest,cid)
            row['containers'].append({'id':cid,'name':info['Name'],'image_id':info['Image'],'configured_image':info['Config']['Image']})
        receipts.append(row)
    (directory/'owned-runtime-images.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in receipts))
    report['cleanup']=lab.close()
    if not report['cleanup']['verified']:report['component_result']='FAIL'
    print(json.dumps(report,indent=2))
raise SystemExit(0 if report['component_result']=='PASS' else 1)
