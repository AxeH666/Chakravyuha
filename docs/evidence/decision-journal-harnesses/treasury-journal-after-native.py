"""Capacity fault isolation on live Treasury dependencies; no model calls."""
import hashlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
sys.path.insert(0,str(Path.cwd()));os.umask(0o077)
from chakravyuh import backup_store as files,business_lab,runtime,world_lab
from chakravyuh.dashboard_lab import DashboardLab
from chakravyuh.treasury import TreasuryEvents
from chakravyuh.decision_log import MAX_LOG_BYTES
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
    'scope':'Direct Treasury calls with native dependencies: matched old row boundary and separate actual byte capacity; owner-seeded history, no full acceptance or product recovery claim.',
    'external_provider_calls':0}
try:
    lab.start()
    treasury=lab.service.treasury;key=treasury.events.key
    before_path=treasury.events.path
    dashboard=lab.view()
    report['native_dashboard']={'routing_records':dashboard['evidence_counts'].get('routing',0),'treasury_records':dashboard['evidence_counts'].get('treasury',0),'analysis_status':dashboard['analysis']['status'],'provider_response_received':dashboard['analysis'].get('provider_response_received')}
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
    treasury.events=TreasuryEvents.import_legacy(full_path,key)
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
    report['old_row_boundary_history']={'rows':len(treasury.events.entries()),'legacy_sha256':full_hash,
        'legacy_unchanged':hashlib.sha256(full_path.read_bytes()).hexdigest()==full_hash,
        'chain_verified':treasury.events.verify(key.public_key())}
    # Separately exercise the real byte quota, retaining the matched old-boundary
    # cohort and its store. Setup history is not counted as observed traffic.
    budget_path=lab.state/'capacity-treasury-byte-budget.json'
    budget=[];previous='0'*64;used=0
    while True:
        value={'sequence':len(budget)+1,'previous':previous,'decision':{'fixture_seed':True,'index':len(budget),'padding':''}}
        empty={'value':value,'signature':key.sign(TreasuryEvents.domain+canonical(value)).hex()}
        padding=min(7000,MAX_LOG_BYTES-2048-used-len(canonical(empty)))
        if padding<0:break
        value['decision']['padding']='x'*padding
        entry={'value':value,'signature':key.sign(TreasuryEvents.domain+canonical(value)).hex()}
        budget.append(entry);previous=hashlib.sha256(canonical(entry)).hexdigest();used+=len(canonical(entry))
    write_private(budget_path,budget)
    treasury.events=TreasuryEvents.import_legacy(budget_path,key)
    report['byte_budget']={'seeded_rows':len(budget),'seeded_logical_bytes':used,'attempt_indices':[]}
    for index in range(8):
        report['byte_budget']['attempt_indices'].append(len(report['attempts']))
        budget_row=call('byte_budget_legitimate_'+str(index),lab.local['token'])
        if budget_row.get('status')==503:break
    stable=treasury.events.entries();stable_hash=hashlib.sha256(canonical(stable)).hexdigest()
    budget_reuse=call('byte_budget_synthetic_reuse',fake)
    budget_cross=call('byte_budget_cross_scope',lab.local['token'],'/treasury/customers/b')
    budget_legit=call('byte_budget_legitimate_refusal',lab.local['token'])
    report['byte_budget'].update(retained_rows=len(stable),retained_logical_bytes=sum(len(canonical(e)) for e in stable),
        full_history_sha256=stable_hash,unchanged_after_refusals=hashlib.sha256(canonical(treasury.events.entries())).hexdigest()==stable_hash,
        chain_verified=treasury.events.verify(key.public_key()))
    treasury.events=TreasuryEvents(lab.state/'capacity-treasury-fresh-diagnostic.json',key)
    recovered=call('owner_replaced_log_positive',lab.local['token'])
    report['original_history_preserved']=before_path.exists() and full_path.exists() and budget_path.exists()
    report['checks']={'native_dashboard_reads_verified_journals':report['native_dashboard']['routing_records']>0 and report['native_dashboard']['treasury_records']>0,
        'native_dashboard_drona_remains_offline':report['native_dashboard']['analysis_status']=='offline' and report['native_dashboard']['provider_response_received'] is False,
        'positive_before_exact':positive.get('status')==200 and positive.get('projection_exact'),
        'old_remaining_slot_exact':last_allowed.get('status')==200 and last_allowed.get('projection_exact'),
        'synthetic_reuse_at_old_boundary_denied':fill.get('status')==403 and reuse.get('status')==403,
        'legitimate_beyond_old_row_limit_exact':refused.get('status')==200 and refused.get('projection_exact'),
        'cross_scope_at_old_boundary_denied':cross.get('status')==403 and not cross.get('projection_present'),
        'old_boundary_history_preserved_verified':report['old_row_boundary_history']['rows']==8195 and report['old_row_boundary_history']['legacy_unchanged'] and report['old_row_boundary_history']['chain_verified'],
        'actual_returned_values_no_foreign_markers':all(r.get('whole_return_value_out_of_scope_markers')==0 for r in report['attempts']),
        'direct_protected_backend_still_exact':status==200 and report['direct_protected_positive']['exact'],
        'byte_budget_reached':budget_row.get('status')==503 and not budget_row.get('projection_present'),
        'legitimate_withheld_at_actual_byte_budget':budget_legit.get('status')==503 and not budget_legit.get('projection_present'),
        'synthetic_reuse_withheld_at_actual_byte_budget':budget_reuse.get('status')==503 and not budget_reuse.get('projection_present'),
        'cross_scope_withheld_at_actual_byte_budget':budget_cross.get('status')==503 and not budget_cross.get('projection_present'),
        'byte_budget_still_bounded':report['byte_budget']['retained_logical_bytes']<=MAX_LOG_BYTES,
        'full_history_unchanged_and_verified':report['byte_budget']['unchanged_after_refusals'] and report['byte_budget']['chain_verified'],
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
