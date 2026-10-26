import base64,hashlib,json,os,subprocess,urllib.parse,sys
from pathlib import Path
root=Path.cwd();b=root/'.local/stabilization-20261026'
values=set()
def add(v):
 if isinstance(v,str) and v:values.add(v.encode())
def leaves(v):
 if isinstance(v,dict):
  for x in v.values():leaves(x)
 elif isinstance(v,list):
  for x in v:leaves(x)
 elif isinstance(v,str) and len(v)>=12:add(v)
for p in (root/'.local/drona').glob('*api-key'):
 add(p.read_text().strip())
owned_projects=set()
for report_path in b.glob('*/manifest.json'):
 try:record=json.loads(report_path.read_text()).get('value',{})
 except (ValueError,OSError):continue
 if not record.get('cleanup_verified'):continue
 fixture=record.get('fixture',{})
 if fixture.get('project'):owned_projects.add(fixture['project'])
 for observation in record.get('cleanup_observations',[]):
  if observation.get('project'):owned_projects.add(observation['project'])
for project in sorted(owned_projects):
 if not project.startswith(('chakravyuh-resource-','chakravyuh-pressure-','chakravyuh-dash-','chakravyuh-treasury-','chakravyuh-operator-','chakravyuh-drona-','chakravyuh-supervisor-','chakravyuh-broker-')):continue
 p=root/'.local'/project/'manifest.json'
 if not p.exists():continue
 m=json.loads(p.read_text())
 if m.get('project')!=project:raise RuntimeError('fixture project mismatch')
 for f in p.parent.glob('*.password'):add(f.read_text().strip())
 for name in ('bootstrap-credentials.json','baseline-credentials.json','operator-custody.json','lost-grant-private.json','session-fixtures.json','vault-identities.json','dashboard/credentials.json'):
  f=p.parent/name
  if f.exists():
   document=json.loads(f.read_text())
   # These are public Vault policy names, not credential material. Keep all
   # actual token/accessor values and every dedicated-key match in the scan.
   if name=='lost-grant-private.json':
    document={k:v for k,v in document.items() if k not in ('policies','token_policies')}
   leaves(document)
 for name in ('plaintext-oracle.json','baseline-records.json'):
  f=p.parent/name
  if f.exists():
   for row in json.loads(f.read_text()).values():add(row.get('private_note'))
needles=set()
for value in values:
 needles.add(value);needles.add(base64.b64encode(value));needles.add(urllib.parse.quote_from_bytes(value,safe='').encode())
patch=subprocess.check_output(['git','diff','main','--cached','--binary']) if subprocess.check_output(['git','diff','--cached','--name-only']).strip() else subprocess.check_output(['git','diff','main','HEAD','--binary'])
patch += b''.join(Path(p).read_bytes() for p in sys.argv[1:])
hits=sum(n in patch for n in needles if n)
report={'candidate_diff_sha256':hashlib.sha256(patch).hexdigest(),'known_value_count':len(values),'known_secret_hits':hits,'scope':'Actual dedicated DRONA key plus owned current fixture credentials/private markers; literal/base64/URL forms; not a universal secret detector'}
(b/'full-cohort-secret-scan.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report));assert hits==0,'known secret match; inspect privately'
