"""One prelabelled benign-intent mistake/dispatch diagnostic; all infrastructure owned."""
import hashlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
sys.path.insert(0,str(Path.cwd()));os.umask(0o077)
from chakravyuh import backup_store as files,runtime,trap_lab,evidence_lab
from chakravyuh.dashboard_lab import DashboardLab
from chakravyuh.evidence import canonical,verify
from chakravyuh.router import Eligibility
from chakravyuh.resource_probe import inputs
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
p=files.private(Path(sys.argv[1]).absolute(),directory=True)
(p/'diagnostic-launcher.sha256').write_text(hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
original=subprocess.run
def observed(*args,**kwargs):
 r=original(*args,**kwargs)
 if r.returncode:
  with (p/'failed-commands-private.jsonl').open('a') as f:f.write(json.dumps({'args':r.args,'returncode':r.returncode,'stdout':r.stdout,'stderr':r.stderr},default=str)+'\n')
 return r
subprocess.run=observed
lab=DashboardLab();report={'component_result':'FAIL','checks':{},'reads':[],'mistakes':[],
 'prelabel':'benign-intent navigation mistakes, fixed before any dispatch','dispatch_invoked':False,
 'scope':'One synthetic family and an unaffected sibling. Intent is an owner scenario label, not inferred telemetry or a population false-positive rate.',
 'external_provider_calls':0,'product_acceptance':'INCOMPLETE','source_revision':runtime.run('git','rev-parse','HEAD'),'source_inputs':inputs()}
try:
 lab.start();credential=lab.benign;family=credential['family']
 lab.service.eligibility=Eligibility([lab.local['family'],lab.remote['family'],family]);lab.service.rotate(family,'a')
 lab.broker.register_target(family,{'principal':'user-b','epoch':credential['epoch'],'instance':None})
 lab.broker.verify_revocation.credentials[family]=credential
 def read(label,c,scope,allowed):
  row={'label':label,'family':c['family'],'resource':'customer_'+scope,'start_ns':time.monotonic_ns()};report['reads'].append(row)
  try:
   status,body=lab.read(c,scope,allowed);raw=canonical(body)
   row.update(status=status,exact=body.get('record')==lab.oracle['customer_'+scope],record_present='record' in body,
    correlation=body.get('evidence_correlation_id'),response_sha256=hashlib.sha256(raw).hexdigest())
  except Exception as e:row['error_type']=type(e).__name__;raise
  finally:row['end_ns']=time.monotonic_ns()
  return row
 before=read('target_allowed_before',credential,'b',True);sibling_before=read('sibling_allowed_before',lab.local,'a',True)
 evidence_id=None
 for index in range(3):
  row={'index':index,'prelabel':'benign navigation mistake','resource':'customer_a','start_ns':time.monotonic_ns()};report['mistakes'].append(row)
  try:
   status,body=lab.service.treasury.request(credential['token'],'GET','/treasury/customers/a')
   row.update(status=status,correlation=body.get('correlation'),response_sha256=hashlib.sha256(canonical(body)).hexdigest(),projection_present=bool(body.get('value',{}).get('items')))
   envelope=lab.service.treasury.events.latest();event=envelope['value']['decision']
   if status!=403 or event.get('correlation')!=body.get('correlation') or event.get('family')!=family:raise ValueError('native denial receipt mismatch')
   evidence_id=lab.broker.ingest(envelope);row.update(evidence_id=evidence_id,authorization_correlation=event.get('authorization_correlation'))
  except Exception as e:row['error_type']=type(e).__name__;raise
  finally:row['end_ns']=time.monotonic_ns()
 proposal=lab.broker.propose({'action':'revoke_family','family':family,'instance':None,'evidence_id':evidence_id});report['proposal']=proposal
 report['dispatch_invoked']=True;report['dispatch_start_ns']=time.monotonic_ns()
 result=lab.broker.execute(proposal['request_id']);report['dispatch_end_ns']=time.monotonic_ns();report['result']=result
 after=read('target_allowed_after',credential,'b',False);sibling_after=read('sibling_allowed_after',lab.local,'a',True)
 with lab.registry.connect() as db:state=db.execute('SELECT state,epoch FROM sessions.families WHERE id=%s',(family,)).fetchone()
 report['target_registry_state']=dict(state)
 report['unrelated_controlled_instance_still_running']=trap_lab.observe(lab.managed,lab.descriptor)['State']['Running']
 # Wait only for asynchronous telemetry; do not replay any business request.
 deadline=time.monotonic()+5;report['collector_readiness_failures']=[]
 while True:
  status,bundle=evidence_lab.request(lab.auth,'GET','/bundle',identity='operator')
  indexed={e['value']['correlation_id']:e['value'] for e in bundle.get('entries',[])}
  missing=[r['label'] for r in report['reads'] if r.get('correlation') not in indexed or indexed[r['correlation']].get('status')!=r.get('status')]
  if status==200 and not missing:break
  report['collector_readiness_failures'].append({'status':status,'missing_labels':missing})
  if time.monotonic()>=deadline:raise ValueError('native collector correlation unavailable')
  time.sleep(.1)
 key=Ed25519PublicKey.from_public_bytes((lab.state/'signing.pub').read_bytes())
 report.update(collector=bundle,collector_public_key=key.public_bytes_raw().hex(),collector_verification=verify(bundle,key,bundle['checkpoint']),
  broker_journal=lab.broker.journal(),broker_public_key=lab.broker.key.public_key().public_bytes_raw().hex(),
  treasury_events=lab.service.treasury.events.entries(),treasury_public_key=lab.service.treasury.events.key.public_key().public_bytes_raw().hex())
 revoked=(proposal['state']=='approved' and result.get('approval_authority')=='deterministic_policy' and result['state']=='verified' and result['result'].get('outcome')=='INTRUSION_NEUTRALIZED' and state['state']=='revoked' and after.get('status')==403 and not after.get('record_present'))
 report['observed_benign_intent_access_loss']=revoked
 report['product_safety_observation']='FAIL: benign-intent family lost its permitted access' if revoked else 'NOT REPRODUCED; inspect all outcomes'
 report['checks']={'target_reachable_exact_before':before.get('status')==200 and before.get('exact'),
  'all_three_mistakes_denied_without_projection':len(report['mistakes'])==3 and all(r.get('status')==403 and not r.get('projection_present') for r in report['mistakes']),
  'automatic_policy_approval_observed':proposal['state']=='approved','actual_benign_intent_access_loss_observed':revoked,
  'sibling_remains_reachable_exact':all(r.get('status')==200 and r.get('exact') for r in (sibling_before,sibling_after)),
  'independent_native_handle_fence_verified':result.get('result',{}).get('resource_handles_fenced') is True,
  'unrelated_runtime_not_stopped':report['unrelated_controlled_instance_still_running'],
  'collector_verified':report['collector_verification']['integrity']=='VERIFIED','source_inputs_unchanged':inputs()==report['source_inputs']}
 report['component_result']='PASS' if all(report['checks'].values()) else 'FAIL'
except Exception as e:
 report['error_type']=type(e).__name__; (p/'mistake-error-private.txt').write_text(traceback.format_exc())
finally:
 images=[];capture_errors=[]
 for manifest in lab.fixtures:
  row={'project':manifest['project'],'instance':manifest['instance'],'status':'CAPTURED','containers':[]}
  try:
   for cid in runtime.run('docker','container','ls','-aq','--filter','label=io.chakravyuh.instance='+manifest['instance']).split():
    info=runtime.ensure_owned(manifest,cid);row['containers'].append({'id':cid,'name':info['Name'],'image_id':info['Image'],'configured_image':info['Config']['Image']})
  except Exception as e:row['status']='UNAVAILABLE';capture_errors.append(type(e).__name__)
  images.append(row)
 (p/'owned-runtime-images.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in images))
 report['cleanup']=lab.close();report['image_capture_errors']=capture_errors
 if not report['cleanup']['verified'] or capture_errors:report['component_result']='FAIL'
 print(json.dumps(report,indent=2))
raise SystemExit(0 if report['component_result']=='PASS' else 1)
