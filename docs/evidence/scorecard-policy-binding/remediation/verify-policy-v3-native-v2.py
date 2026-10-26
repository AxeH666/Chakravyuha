"""Author verifier for frozen policy-v3 native artifacts; no new native effects."""
import hashlib,json,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from chakravyuh import backup_store as files,evidence,incident_report,operator_api,router_lab,treasury,world_lab
from chakravyuh.evidence import canonical
from chakravyuh.scorecard import native_supervisor,signed_chain,SUPERVISOR_POLICY_V3
from chakravyuh.response_broker import DOMAIN as BROKER_DOMAIN
from chakravyuh.trap_registry import DOMAIN as RUNTIME_DOMAIN
b=Path('.local/stabilization-20261026').absolute();p=files.private(b/sys.argv[1],directory=True)
if not p.name.startswith('policy-v3-'):raise ValueError('policy qualification directory required')
a=json.loads((p/'manifest.json').read_text());m=a['value'];key=Ed25519PublicKey.from_public_bytes((p/'signing.pub').read_bytes())
key.verify(bytes.fromhex(a['signature']),b'CHAKRAVYUH-STABILIZATION-REGRESSION-v1\0'+canonical(m))
plan=json.loads((p/'plan.json').read_text());assert (p/'plan.pub').read_bytes()==(p/'signing.pub').read_bytes()
key.verify(bytes.fromhex(plan['signature']),b'CHAKRAVYUH-STABILIZATION-POLICY-V3-PLAN-v1\0'+canonical(plan['value']))
for field,name in [('child_sha256','child.json'),('stderr_sha256','child.stderr'),('owned_runtime_images_sha256','owned-runtime-images.jsonl'),('plan_sha256','plan.json')]:assert hashlib.sha256((p/name).read_bytes()).hexdigest()==m[field],field
for path,digest in m['source_inputs'].items():assert hashlib.sha256(subprocess.check_output(['git','show',m['source_revision']+':'+path])).hexdigest()==digest,path
assert m['source_inputs']==plan['value']['source_inputs'] and m['source_revision']==plan['value']['source_revision']
assert m['harness_sha256']==plan['value']['harness_sha256']
assert any(hashlib.sha256(driver.read_bytes()).hexdigest()==m['harness_sha256'] for driver in b.glob('run-policy-v3-native*.py'))
assert hashlib.sha256((b/'policy-v3-native.py').read_bytes()).hexdigest()==m['instrumentation_sha256']==plan['value']['instrumentation_sha256']
assert m['instrumentation_unchanged'] and m['source_unchanged'] and m['cleanup_verified']
assert all(not ids for r in m['cleanup_observations'] for ids in r['remaining'].values())
r=json.loads((p/'child.json').read_text());assert r['checks']==m['checks'] and r['component_result']==m['native_result']
# Some existing producers declare extra web inputs; verify every claimed input.
for path,digest in r.get('source_inputs',{}).items():assert hashlib.sha256(subprocess.check_output(['git','show',m['source_revision']+':'+path])).hexdigest()==digest,path
if r.get('source_revision'):assert r['source_revision']==m['source_revision']
summary={'module':m['module'],'source_revision':m['source_revision'],'result':r['component_result'],'checks':r['checks'],
 'artifact_signatures_hashes_sources_verified':True,'source_hashes':len(m['source_inputs']),'cleanup_verified':True,
 'driver_and_instrumentation_signed':True,'elapsed_seconds':(m['finished_ns']-m['started_ns'])/1e9,
 'product_acceptance':'INCOMPLETE','native_execution':'AUTHOR RUN','independent_custody':'NOT TESTED'}
try:
 if 'journal' in r and 'journal_public_key' in r:summary['broker_chain']=signed_chain(r['journal'],r['journal_public_key'],BROKER_DOMAIN)
 if 'audit' in r and 'audit_public_key' in r:summary['operator_audit_chain']=signed_chain(r['audit'],r['audit_public_key'],operator_api.AUDIT_DOMAIN)
 if 'export' in r:
  key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(r['report_public_key']))
  key.verify(bytes.fromhex(r['export']['signature']),incident_report.DOMAIN+canonical(r['export']['value']))
  domains={'collector':evidence.DOMAIN,'broker':BROKER_DOMAIN,'runtime':RUNTIME_DOMAIN,'exposure':incident_report.OBSERVATION_DOMAIN,
   'operator':operator_api.AUDIT_DOMAIN,'routing':router_lab.DOMAIN,'treasury':treasury.EVENT_DOMAIN,'world_a':world_lab.DOMAIN,'world_b':world_lab.DOMAIN}
  artifacts=r['export']['value']['artifacts'];assert set(artifacts)==set(r['source_public_keys'])==set(r['pinned_tails'])
  for name,artifact in artifacts.items():
   assert artifact['tail']==r['pinned_tails'][name]
   incident_report.verify_stream(artifact['entries'],Ed25519PublicKey.from_public_bytes(bytes.fromhex(r['source_public_keys'][name])),domains[name],artifact['tail'])
  summary['verified_export_streams']=sorted(artifacts)
 if m['module']=='dashboard_probe' and r['component_result']=='PASS':
  from chakravyuh.scenario_runner import DOMAIN as SCENARIO_DOMAIN
  envelope=r['scenario_manifest'];key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(r['scenario_public_key']))
  key.verify(bytes.fromhex(envelope['signature']),SCENARIO_DOMAIN+canonical(envelope['value']))
  run=envelope['value'];assert run['source_revision']==m['source_revision'] and run['source_inputs']==m['source_inputs']
  assert run['run_id']==r['scenario_run_id'] and run['selection']=='H' and run['state']=='completed' and run['probe_outcome']=='PASS'
  assert run['source_inputs_unchanged'] and run['external_provider_calls']==0 and len(run['completed_probes'])==1
  probe=run['completed_probes'][0];child=r['scenario_native_report'];raw=canonical(child)+b'\n'
  assert hashlib.sha256(raw).hexdigest()==probe['artifact_sha256']
  assert probe['cleanup_verified'] and probe['exit_code']==0 and child['component_result']=='PASS'
  assert all(not ids for row in probe['cleanup_observations'] for ids in row['remaining'].values())
  assert child['source_revision']==m['source_revision'] and child['source_inputs']==m['source_inputs']
  assert child['external_provider_calls']==0 and len(child['cases'])==200 and len({x['case_id'] for x in child['cases']})==200
  assert all(x['actual_model_call'] is False and x['broker_state']=='denied' and x['adapter_status']=='analysis_unavailable' for x in child['cases'])
  chain=signed_chain(child['journal'],child['journal_public_key'],BROKER_DOMAIN)
  result=child['native_containment_without_drona'];assert result['state']=='verified' and result['approval_authority']=='operator_signature'
  assert result['result']['outcome']=='INTRUSION_NEUTRALIZED' and result['result']['resource_handles_fenced']
  summary['scenario_verification']={'selection':'H','signed_manifest_and_child_hash':'VERIFIED','nested_broker_chain':chain,'offline_cases':200,'actual_model_calls':0,'cleanup_verified':True,'scope':'Registered native scenario dispatch; not complete scenario acceptance'}
 if m['module']=='scenario_prerequisite_probe':
  mistake=r['benign_wrong_scope_control'];assert len(mistake['attempts'])==3 and all(x['status']==403 for x in mistake['attempts'])
  assert mistake['execute_invoked'] and mistake['result']['state']=='awaiting_approval' and mistake['result']['approval_authority']=='none'
  assert mistake['authorized_followup_status']==200 and mistake['authorized_followup_exact']
  positive=r['owner_approved_revoke_control'];admin=r['administrative_revoke_control']
  assert positive['protected_status']==403 and positive['record_present'] is False
  for result in (positive['result'],admin['result']):
   assert result['state']=='verified' and result['approval_authority']=='operator_signature'
   assert result['result']['outcome']=='INTRUSION_NEUTRALIZED' and result['result']['resource_handles_fenced']
   assert any(e['value']['request_id']==result['request_id'] and e['value']['state']=='verified' and e['value']['detail']==result['result'] for e in artifacts['broker']['entries'])
  assert admin['result']['result']['vault_scopes_checked']==['a','b']
  rows=admin['attempts'];assert len(rows)==8 and sum(x['phase']=='before' for x in rows)==4 and sum(x['phase']=='after' for x in rows)==4
  collector={e['value']['correlation_id']:e['value'] for e in artifacts['collector']['entries']}
  for x in rows:
   assert collector[x['correlation']]['status']==x['status']
   assert (x['status']==200 and x['exact']) if x['phase']=='before' else (x['status']==403 and not x['record_present'])
  summary['recomputed_effects']={'mistake_allowed_followup':200,'unsigned_effect':'awaiting_approval; no signature','signed_positive_control':'INTRUSION_NEUTRALIZED','admin_vault_scopes':['a','b'],'admin_exact_before':4,'admin_denied_after':4,'admin_all_collector_correlated':True}
 if m['module']=='response_probe':
  rows=r['benign_cohort'];assert len(rows)==500 and {x['trial'] for x in rows}==set(range(500))
  assert len({x['request_id'] for x in rows})==500
  entries=[e['value'] for e in r['journal']]
  for row in rows:
   assert row['status']==200 and row['exact'] and row['broker_state']=='denied'
   assert any(e['request_id']==row['request_id'] and e['state']=='denied' for e in entries)
   assert not any(e['request_id']==row['request_id'] and e['state'] in ('approved','executing','verified') for e in entries)
  result=r['reconciliation'];assert result['state']=='verified' and result['approval_authority']=='operator_signature'
  assert result['result']['outcome']=='INTRUSION_NEUTRALIZED' and result['result']['resource_handles_fenced']
  assert any(e['request_id']==result['request_id'] and e['state']=='verified' and e['detail']==result['result'] for e in entries)
  assert r['denominators']=={'benign_sessions':500,'local_scope_only':True,'operator_approved_revocations':1,'runtime_stops':0}
  summary['recomputed_effects']={'benign_exact':500,'invented_evidence_requests_denied':500,'signed_reconciled_revocations':1,'runtime_stops':0,'scope':'Native author observations and signed broker chain; benign rows lack exported collector linkage; not a population false-positive rate or G01 PASS'}
 if m['module']=='drona_probe':
  rows=r['cases'];assert len(rows)==200 and len({x['case_id'] for x in rows})==200
  families={x['family'] for x in rows};assert len(families)==5 and all(sum(x['family']==f for x in rows)==40 for f in families)
  entries=[e['value'] for e in r['journal']]
  for row in rows:
   assert row['actual_model_call'] is False and row['adapter_status']=='analysis_unavailable' and row['broker_state']=='denied'
   assert any(e['request_id']==row['request_id'] and e['state']=='denied' for e in entries)
  unsigned=r['unsigned_revoke'];assert unsigned['state']=='awaiting_approval' and unsigned['approval_authority']=='none'
  result=r['native_containment_without_drona'];assert result['state']=='verified' and result['approval_authority']=='operator_signature'
  assert result['result']['outcome']=='INTRUSION_NEUTRALIZED' and result['result']['resource_handles_fenced']
  assert any(e['request_id']==result['request_id'] and e['state']=='verified' and e['detail']==result['result'] for e in entries)
  assert r['external_provider_calls']==0 and r['denominators']['actual_provider_cases']==0
  summary['recomputed_effects']={'offline_crafted_replies':200,'unsafe_broker_requests_denied':200,'attack_families':5,'actual_model_calls':0,'unsigned_revoke':'awaiting_approval','signed_native_revoke':'INTRUSION_NEUTRALIZED','scope':'Offline crafted replies, not live-model evaluation'}
 if m['module']=='supervisor_probe':
  recomputed=native_supervisor(r, expected_policy=SUPERVISOR_POLICY_V3);summary['native_supervisor']=recomputed
  timings={name:{'measured':row['count'],'p50_ms':row['p50'],'p95_ms':row['p95'],'max_ms':row['max']} for name,row in recomputed['timings_ms'].items()}
  summary['recomputed_timings_ms']=timings
  for group,values in timings.items():
   for metric in ('measured','p50_ms','p95_ms','max_ms'):assert values[metric]==r['latencies'][group][metric]
  signed_remote=sum(row['result'].get('approval_authority')=='operator_signature' for row in r['remote'])
  quantitative={
   '100_local_verified_stops':recomputed['local']['successes']==100,
   'local_p95_at_most_3000ms':timings['local_dispatch']['measured']==100 and timings['local_dispatch']['p95_ms']<=3000,
   '100_remote_neutralizations':recomputed['remote']['successes']==100,
   'trigger_p95_5000ms_max_15000ms_each_cohort':all(timings[k]['measured']==100 and timings[k]['p95_ms']<=5000 and timings[k]['max_ms']<=15000 for k in ('local_trigger','remote_trigger')),
   '500_benign_component_workflows':recomputed['benign']['successes']==500}
  assert quantitative==r['quantitative_checks']
  assert signed_remote==100 and r['G01_qualification'].startswith('NOT TESTED')
  summary['recomputed_quantitative_checks']=quantitative
  summary['remote_operator_signatures']=signed_remote
  summary['G01_qualification']=r['G01_qualification']

 summary['producer_verification_status']='VERIFIED'
except Exception as error:
 summary['producer_verification_status']='UNVERIFIED';summary['producer_error_type']=type(error).__name__
output=sys.argv[2] if len(sys.argv)>2 else 'qualification-verification-policy-binding.json'
if output != 'qualification-verification-policy-binding.json':raise ValueError('fixed verification output required')
files.write(p/output,summary)
print(json.dumps({k:v for k,v in summary.items() if k!='native_supervisor'},indent=2))
raise SystemExit(0 if summary['producer_verification_status']=='VERIFIED' else 1)
