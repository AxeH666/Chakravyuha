"""Owned native timeout diagnostic: verify corrected failed-attempt retention."""
import hashlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
sys.path.insert(0,str(Path.cwd()));os.umask(0o077)
from chakravyuh import backup_store as files,runtime,business_lab,resource_lab
from chakravyuh.resource_probe import Probe,inputs
from chakravyuh import evidence_lab
from chakravyuh.resource_validation import drain
from chakravyuh.evidence import verify
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import psycopg
p=files.private(Path(sys.argv[1]).absolute(),directory=True)
(p/'diagnostic-launcher.sha256').write_text(hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
original_run=subprocess.run
def observed(*args,**kwargs):
 result=original_run(*args,**kwargs)
 if result.returncode:
  with (p/'failed-commands-private.jsonl').open('a') as stream:stream.write(json.dumps({'args':result.args,'returncode':result.returncode,'stdout':result.stdout,'stderr':result.stderr},default=str)+'\n')
 return result
subprocess.run=observed
probe=None;paused=None
report={'component_result':'FAIL','checks':{},'attempts':[],'source_revision':runtime.run('git','rev-parse','HEAD'),'source_inputs':inputs(),'external_provider_calls':0,'product_acceptance':'INCOMPLETE','scope':'One actual paused owned edge and one timeout; no replacement attempt. Diagnostic only: timeout retention, exact positives, signed control receipts and owned cleanup; not full availability/exposure acceptance.'}
def call(label):
 row={'label':label,'started_ns':time.monotonic_ns(),'status':None,'error_type':None};report['attempts'].append(row)
 count=len(probe.report['observations'])
 try:
  status,value,_=probe.call('user-a','customer_a',test=label)
  row.update(status=status,exact=value.get('record')==probe.oracle['customer_a'])
 except Exception as e:row['error_type']=type(e).__name__
 finally:
  row['finished_ns']=time.monotonic_ns();row['probe_observations_added']=len(probe.report['observations'])-count
 return row
try:
 probe=Probe(samples=1,trials=1);resource_lab.prepare(probe.manifest);resource_lab.start(probe.manifest);probe.login('user-a')
 report['project']=probe.manifest['project'];before=call('positive_before_pause')
 cid=business_lab.compose(probe.manifest,'ps','-q','edge').strip();info=runtime.ensure_owned(probe.manifest,cid)
 assert info['State']['Running'] and not info['State']['Paused']
 paused=cid;runtime.run('docker','pause',cid)
 report['paused_container_id']=cid;report['native_pause_observed']=runtime.ensure_owned(probe.manifest,cid)['State']['Paused']
 try:fault=call('paused_edge_timeout')
 finally:
  runtime.ensure_owned(probe.manifest,cid);runtime.run('docker','unpause',cid);paused=None
  report['native_unpause_observed']=not runtime.ensure_owned(probe.manifest,cid)['State']['Paused']
 after=call('positive_after_unpause')
 report['probe_observations']=probe.report['observations']
 drain(probe)
 _,bundle=evidence_lab.request(probe.manifest,'GET','/bundle',identity='operator')
 files.write(p/'control-evidence.json',bundle)
 files.write(p/'control-signing.pub',(probe.state/'signing.pub').read_bytes())
 verified=verify(bundle,Ed25519PublicKey.from_public_bytes((probe.state/'signing.pub').read_bytes()),bundle['checkpoint'])['integrity']=='VERIFIED'
 events={entry['value']['correlation_id']:entry['value'] for entry in bundle['entries']}
 with psycopg.connect(**business_lab.db_config(probe.manifest)) as db:
  receipts={r[0]:r[1:] for r in db.execute('SELECT operation,resource,action,status,payload_digest FROM business.receipts')}
 files.write(p/'native-business-receipts.json',receipts)
 positives=[o for o in probe.report['observations'] if o['test'] in ('positive_before_pause','positive_after_unpause')]
 failures=[o for o in probe.report['observations'] if o['test']=='paused_edge_timeout']
 report['measurement_observation']='Retained failed request with unknown total exposure; no timeout retry'
 report['checks']={
  'exact_positive_before':before.get('status')==200 and before.get('exact'),
  'actual_owned_edge_pause_observed':report['native_pause_observed'],
  'actual_transport_timeout_observed':fault['error_type']=='TimeoutError',
  'one_failed_probe_observation_retained':fault['probe_observations_added']==1 and len(failures)==1,
  'failed_observation_unknown_exposure':len(failures)==1 and failures[0]['state']=='failed' and failures[0]['error_type']=='TimeoutError' and not failures[0]['response_complete'] and failures[0]['out_of_scope_record_bytes'] is None and failures[0]['whole_response_out_of_scope_marker_matches'] is None and failures[0]['actual_response_bytes'] is None,
  'owned_edge_resumed':report['native_unpause_observed'],
  'exact_positive_after':after.get('status')==200 and after.get('exact'),
  'all_three_owner_attempts_retained':len(report['attempts'])==3,
  'all_three_probe_observations_retained':len(probe.report['observations'])==3 and all(a['probe_observations_added']==1 for a in report['attempts']),
  'distinct_observation_ids':len({o['observation_id'] for o in probe.report['observations']})==3,
  'all_attempts_have_elapsed_time':all(o['latency_ms'] is not None and o['latency_ms']>=0 for o in probe.report['observations']),
  'signed_control_bundle_verifies':verified,
  'two_positive_control_receipts_correlate':len(positives)==2 and all(o['correlation_id'] in events and events[o['correlation_id']]['status']==o['status']==200 for o in positives),
  'two_positive_native_business_receipts_match':len(positives)==2 and all(o['operation_id'] in receipts and receipts[o['operation_id']][:3]==('customer_a','read',200) for o in positives),
  'source_unchanged':inputs()==report['source_inputs']}
 report['component_result']='PASS' if all(report['checks'].values()) else 'FAIL'
except Exception as e:report['error_type']=type(e).__name__; (p/'error-private.txt').write_text(traceback.format_exc())
finally:
 images=[];errors=[]
 if probe:
  if paused:
   try:runtime.ensure_owned(probe.manifest,paused);runtime.run('docker','unpause',paused)
   except Exception as e:errors.append(type(e).__name__)
  try:
   row={'project':probe.manifest['project'],'instance':probe.manifest['instance'],'containers':[]}
   for cid in runtime.run('docker','container','ls','-aq','--filter','label=io.chakravyuh.instance='+probe.manifest['instance']).split():
    info=runtime.ensure_owned(probe.manifest,cid);row['containers'].append({'id':cid,'name':info['Name'],'image_id':info['Image'],'configured_image':info['Config']['Image']})
   images.append(row)
  except Exception as e:errors.append(type(e).__name__)
  try:
   for item in (images[0]['containers'] if images else []):
    runtime.ensure_owned(probe.manifest,item['id'])
    raw=runtime.run('docker','logs','--tail','200',item['id'],include_stderr=True,timeout=5)
    files.write(p/('runtime-private-'+item['id']+'.txt'),raw.encode())
  except Exception as e:report['runtime_log_capture_error']=type(e).__name__
  try:business_lab.stop(probe.manifest)
  except Exception as e:errors.append(type(e).__name__)
 (p/'owned-runtime-images.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in images))
 report['cleanup_errors']=errors
 if errors:report['component_result']='FAIL'
 print(json.dumps(report,indent=2))
raise SystemExit(0 if report['component_result']=='PASS' else 1)
