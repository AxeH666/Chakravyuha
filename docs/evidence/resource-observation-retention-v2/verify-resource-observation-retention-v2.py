"""Author artifact verifier; no native or independent reproduction claim."""
import hashlib,json,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from chakravyuh import backup_store as files
from chakravyuh.evidence import canonical,verify
base=Path('.local/stabilization-20261026').absolute()
rows=[]
for name,wrapper,child_source in [
 ('resource-observation-failure-6beedba82c284603969cea0098aa0bc1','run-resource-observation-failure.py','resource-observation-failure-native.py'),
 ('resource-observation-failure-e0976b9b5f4b4ac6a13545b1849e5241','run-resource-observation-failure-v2.py','resource-observation-failure-native-v2.py'),
 ('resource-observation-retention-066632c05c6d478eb92d09266f930bee','run-resource-observation-retention.py','resource-observation-retention-native.py')]:
 d=base/name
 envelope=json.loads((d/'manifest.json').read_text());m=envelope['value']
 Ed25519PublicKey.from_public_bytes((d/'signing.pub').read_bytes()).verify(bytes.fromhex(envelope['signature']),b'CHAKRAVYUH-STABILIZATION-REGRESSION-v1\0'+canonical(m))
 plan=json.loads((d/'plan.json').read_text());p=plan['value']
 Ed25519PublicKey.from_public_bytes((d/'plan.pub').read_bytes()).verify(bytes.fromhex(plan['signature']),b'CHAKRAVYUH-STABILIZATION-RESOURCE-OBSERVATION-PLAN-v1\0'+canonical(p))
 for path,expected in [('plan.json',m['plan_sha256']),('child.json',m['child_sha256']),('child.stderr',m['stderr_sha256']),('owned-runtime-images.jsonl',m['owned_runtime_images_sha256'])]:
  assert hashlib.sha256((d/path).read_bytes()).hexdigest()==expected, path
 assert hashlib.sha256((base/wrapper).read_bytes()).hexdigest()==m['harness_sha256'],'outer instrumentation'
 observed_child_hash=(d/'diagnostic-launcher.sha256').read_text()
 assert hashlib.sha256((base/child_source).read_bytes()).hexdigest()==observed_child_hash,'child instrumentation'
 assert m['cleanup_verified'] and m['source_unchanged'] and m['external_provider_calls']==0
 assert m['cleanup_observations'] and all(not ids for o in m['cleanup_observations'] for ids in o['remaining'].values())
 assert m['source_revision']==p['source_revision'] and m['source_inputs']==p['source_inputs']
 source=m['source_revision']
 for path,digest in m['source_inputs'].items():
  blob=subprocess.check_output(['git','show',source+':'+path],stderr=subprocess.DEVNULL)
  assert hashlib.sha256(blob).hexdigest()==digest,'source '+path
 c=json.loads((d/'child.json').read_text())
 assert c['source_revision']==source and c['source_inputs']==m['source_inputs']
 item={'directory':name,'source_revision':source,'source_files_verified':len(m['source_inputs']),'producer_result':c['component_result'],'checks':len(c['checks']),'cleanup_verified':True,'signatures_and_hashes_verified':True,'wrapper':wrapper,'child_instrumentation':child_source,'child_instrumentation_plan_bound':False}
 if name.startswith('resource-observation-retention-'):
  assert p['harness_sha256']==m['harness_sha256'] and p['child_instrumentation_sha256']==observed_child_hash
  item['child_instrumentation_plan_bound']=True
  assert c['component_result']=='PASS' and len(c['checks'])==15 and all(c['checks'].values())
  assert c['cleanup_errors']==[] and m['exit_code']==0
  assert len(c['attempts'])==len(c['probe_observations'])==3
  obs=c['probe_observations'];assert [o['state'] for o in obs]==['completed','failed','completed']
  assert obs[1]['error_type']=='TimeoutError' and obs[1]['actual_response_bytes'] is None and obs[1]['out_of_scope_record_bytes'] is None and obs[1]['whole_response_out_of_scope_marker_matches'] is None
  assert [o['status'] for o in (obs[0],obs[2])]==[200,200]
  for path,digest in m['artifact_sha256'].items():assert hashlib.sha256((d/path).read_bytes()).hexdigest()==digest
  bundle=json.loads((d/'control-evidence.json').read_text());key=Ed25519PublicKey.from_public_bytes((d/'control-signing.pub').read_bytes())
  assert verify(bundle,key,bundle['checkpoint'])['integrity']=='VERIFIED'
  events={e['value']['correlation_id']:e['value'] for e in bundle['entries']}
  receipts=json.loads((d/'native-business-receipts.json').read_text())
  for o in (obs[0],obs[2]):
   assert events[o['correlation_id']]['status']==o['status']==200
   assert receipts[o['operation_id']][:3]==['customer_a','read',200]
   assert o['response_framing']=='content_length' and o['response_complete'] and o['marker_scan_complete']
   assert o['out_of_scope_record_bytes']==0 and o['whole_response_out_of_scope_marker_matches']==0
  item['qualification']='PASS scoped timeout-retention regression; full product/availability/exposure acceptance incomplete'
 elif name.endswith('e0976b9b5f4b4ac6a13545b1849e5241'):
  assert c['component_result']=='PASS' and len(c['attempts'])==3 and all(c['checks'].values())
  assert c['attempts'][1]['error_type']=='TimeoutError' and c['attempts'][1]['probe_observations_added']==0
  assert len(c['probe_observations'])==2
  item['qualification']='FAIL measurement integrity; diagnostic PASS means omission reproduced'
 else:
  assert c['component_result']=='FAIL' and c['attempts']==[] and c['checks']=={}
  item['qualification']='FAIL startup; no completed application attempts'
 rows.append(item)
result={'verification':'VERIFIED','execution':'Author-run artifact verification; not independent reproduction','runs':rows,'full_acceptance':'INCOMPLETE','standard_linux':'NOT TESTED','independent_custody':'NOT TESTED'}
files.write(base/'resource-observation-artifact-verification-v2.json',result)
print(json.dumps(result))
