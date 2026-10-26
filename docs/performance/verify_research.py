"""Read-only research consistency checks. Does not run Docker, APIs or workloads."""
import argparse,collections,gzip,hashlib,json,math,sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2];HERE=Path(__file__).resolve().parent;E=HERE/'evidence'
def read_rows(name):return [json.loads(line) for line in gzip.decompress((E/name).read_bytes()).splitlines()]
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def safe(name,nested=False):
    p=Path(name);assert name and not p.is_absolute() and '..' not in p.parts,name
    assert nested or len(p.parts)==1,name
    return p
P=argparse.ArgumentParser();P.add_argument('--private',action='store_true',help='also verify owner-side raw signatures/artifacts/source hashes; never display secrets')
P.add_argument('--source-root',type=Path,default=ROOT,help='frozen product checkout matching the historical source_inputs')
a=P.parse_args()
files=json.loads((E/'file-hashes.json').read_text())
for name,h in files.items():assert digest(HERE/safe(name,nested=True))==h,name
meta=json.loads((E/'measurements.json').read_text());rows=read_rows('request-timings.jsonl.gz');parts=read_rows('critical-path.jsonl.gz');waits=read_rows('pg-wait-correlations.jsonl.gz')
assert len(rows)==meta['total_client_rows']==8260
assert len(set((x['run'],x['trace_id']) for x in rows))==len(rows)
by={(x['run'],x['trace_id']):x for x in rows}
failure=[x for x in rows if not(x['status']==200 and x['exact'] and x['response_complete'])]
assert len(failure)==len(meta['all_failures'])==126
assert {(x['run'],x['trace_id']) for x in failure}=={(x['run'],x['trace_id']) for x in meta['all_failures']}
for x in meta['all_failures']:
    assert all(by[x['run'],x['trace_id']].get(k)==v for k,v in x.items()),x['trace_id']
assert collections.Counter(x['status'] for x in failure)=={429:114,503:12}
coverage=collections.Counter()
for cohort in meta['cohorts']:
    selected=[x for x in rows if x['run']==cohort['run'] and x['variant']==cohort['variant'] and x['concurrency']==cohort['concurrency'] and x['label']==cohort['label'] and x.get('calibration_mode')==cohort.get('calibration_mode')]
    values=sorted(x['latency_ms'] for x in selected);n=len(values)
    assert n==cohort['latency_ms']['n']
    assert math.isclose(sum(values)/n,cohort['latency_ms']['mean'],abs_tol=1e-9)
    assert values[math.ceil(n*.95)-1]==cohort['latency_ms']['p95']
    assert dict(collections.Counter(str(x['status']) for x in selected))==cohort['statuses']
    coverage.update((x['run'],x['trace_id']) for x in selected)
assert set(coverage)==set(by) and set(coverage.values())=={1}
for run in meta['runs']:assert sum(x['run']==run['alias'] for x in rows)==run['rows']
assert len(parts)==3600
for part in parts:
    original=by[part['run'],part['trace_id']]
    assert original['label']=='measured' and original['status']==part['status']
    assert math.isclose(sum(part['partition_ms'].values()),original['latency_ms'],abs_tol=1e-8)
assert len(waits)==395 and len(set(x['trace_id'] for x in waits))==237
for x in waits:
    assert x['span_start_ns']<=x['poll_start_ns']<=x['poll_end_ns']<=x['span_end_ns']
    linked=by[x['run'],x['trace_id']]
    assert x['run']=='P1-pressure' and linked['label']=='measured'
    assert linked['workload']==x['workload'] and linked['concurrency']==x['concurrency']
private_verified=0
if a.private:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    sys.path.insert(0,str(a.source_root));from chakravyuh.evidence import canonical as actual_canonical
    for summary in meta['runs']:
        r=ROOT/summary['raw_directory'];doc=json.loads((r/'manifest.json').read_text());m=doc['value']
        assert digest(r/'manifest.json')==summary['manifest_sha256']
        key=Ed25519PublicKey.from_public_bytes((r/'signing.pub').read_bytes())
        key.verify(bytes.fromhex(doc['signature']),b'CHAKRA-DEEP-LATENCY-RUN-v1\0'+actual_canonical(m))
        plan_doc=json.loads((r/'plan.json').read_text());plan=plan_doc['value'];key.verify(bytes.fromhex(plan_doc['signature']),b'CHAKRA-DEEP-LATENCY-PLAN-v1\0'+actual_canonical(plan))
        # Link the signed plan to this manifest and to the recorded run hash.
        assert digest(r/'plan.json')==summary['plan_sha256']==m['plan_sha256']
        assert plan['revision']==m['source_revision'] and plan['source_inputs']==m['source_inputs']
        for name,h in m['artifact_sha256'].items():assert digest(r/safe(name))==h,(summary['alias'],name)
        for name,h in m['source_inputs'].items():assert digest(a.source_root/safe(name,nested=True))==h,name
        exported=[{k:v for k,v in x.items() if k!='run'} for x in rows if x['run']==summary['alias']]
        assert exported==m['rows']
        assert m['cleanup_verified'] and m['source_unchanged'];private_verified+=1
print(json.dumps({'research_extract_consistency':'PASS','client_rows':len(rows),'retained_failures':len(failure),'partitions':len(parts),'native_wait_links':len(waits),'private_runs_verified':private_verified,'product_acceptance':'INCOMPLETE','limits':'This verifies evidence consistency, not independent custody, full benchmark or native security acceptance.'},indent=2))
