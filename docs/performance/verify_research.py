"""Read-only research consistency checks. Does not run Docker, APIs or workloads.

Every check raises explicitly (never a bare assert): optimized interpreters
strip `assert`, which would silently turn verification into a no-op.
`--self-test` proves the private checks reject tampered inputs.
"""
import argparse,collections,gzip,hashlib,json,math,sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2];HERE=Path(__file__).resolve().parent;E=HERE/'evidence'
DOMAIN_PLAN=b'CHAKRA-DEEP-LATENCY-PLAN-v1\0';DOMAIN_RUN=b'CHAKRA-DEEP-LATENCY-RUN-v1\0'
class VerificationError(Exception):pass
def require(condition,message):
    if not condition:raise VerificationError(message)
def read_rows(name):return [json.loads(line) for line in gzip.decompress((E/name).read_bytes()).splitlines()]
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def safe(name,nested=False):
    require(isinstance(name,str) and name,'unsafe empty path name')
    p=Path(name);require(not p.is_absolute() and '..' not in p.parts,f'unsafe path name: {name}')
    require(nested or len(p.parts)==1,f'unsafe nested path name: {name}')
    return p
def verify_public(meta,rows,parts,waits):
    require(len(rows)==meta['total_client_rows']==8260,'client row total')
    require(len(set((x['run'],x['trace_id']) for x in rows))==len(rows),'duplicate client identity')
    by={(x['run'],x['trace_id']):x for x in rows}
    failure=[x for x in rows if not(x['status']==200 and x['exact'] and x['response_complete'])]
    require(len(failure)==len(meta['all_failures'])==126,'retained failure total')
    require({(x['run'],x['trace_id']) for x in failure}=={(x['run'],x['trace_id']) for x in meta['all_failures']},'failure identity set')
    for x in meta['all_failures']:
        require(all(by[x['run'],x['trace_id']].get(k)==v for k,v in x.items()),'failure row field '+x['trace_id'])
    require(collections.Counter(x['status'] for x in failure)=={429:114,503:12},'failure status distribution')
    coverage=collections.Counter()
    for cohort in meta['cohorts']:
        selected=[x for x in rows if x['run']==cohort['run'] and x['variant']==cohort['variant'] and x['concurrency']==cohort['concurrency'] and x['label']==cohort['label'] and x.get('calibration_mode')==cohort.get('calibration_mode')]
        values=sorted(x['latency_ms'] for x in selected);n=len(values)
        require(n==cohort['latency_ms']['n'],'cohort denominator '+cohort['run'])
        require(math.isclose(sum(values)/n,cohort['latency_ms']['mean'],abs_tol=1e-9),'cohort mean '+cohort['run'])
        require(values[math.ceil(n*.95)-1]==cohort['latency_ms']['p95'],'cohort p95 '+cohort['run'])
        require(dict(collections.Counter(str(x['status']) for x in selected))==cohort['statuses'],'cohort statuses '+cohort['run'])
        coverage.update((x['run'],x['trace_id']) for x in selected)
    require(set(coverage)==set(by) and set(coverage.values())=={1},'cohort coverage/exclusivity')
    for run in meta['runs']:require(sum(x['run']==run['alias'] for x in rows)==run['rows'],'run row count '+run['alias'])
    require(len(parts)==3600,'partition count')
    for part in parts:
        original=by[part['run'],part['trace_id']]
        require(original['label']=='measured' and original['status']==part['status'],'partition row binding')
        require(math.isclose(sum(part['partition_ms'].values()),original['latency_ms'],abs_tol=1e-8),'partition sum')
    require(len(waits)==395 and len(set(x['trace_id'] for x in waits))==237,'wait link totals')
    for x in waits:
        require(x['span_start_ns']<=x['poll_start_ns']<=x['poll_end_ns']<=x['span_end_ns'],'wait link ordering')
        linked=by[x['run'],x['trace_id']]
        require(x['run']=='P1-pressure' and linked['label']=='measured','wait link cohort')
        require(linked['workload']==x['workload'] and linked['concurrency']==x['concurrency'],'wait link binding')
    return by
def verify_private(meta,rows,by,source_root):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    sys.path.insert(0,str(source_root));from chakravyuh.evidence import canonical as actual_canonical
    verified=0
    for summary in meta['runs']:
        alias=summary['alias'];r=ROOT/safe(summary['raw_directory'],nested=True)
        doc=json.loads((r/'manifest.json').read_text());m=doc['value']
        require(digest(r/'manifest.json')==summary['manifest_sha256'],'manifest digest '+alias)
        key=Ed25519PublicKey.from_public_bytes((r/'signing.pub').read_bytes())
        def signed(document,domain):
            try:key.verify(bytes.fromhex(document['signature']),domain+actual_canonical(document['value']))
            except (InvalidSignature,ValueError,KeyError):raise VerificationError('signature '+alias)
        signed(doc,DOMAIN_RUN)
        plan_doc=json.loads((r/'plan.json').read_text());plan=plan_doc['value'];signed(plan_doc,DOMAIN_PLAN)
        # Link the signed plan to this manifest and to the recorded run hash.
        require(digest(r/'plan.json')==summary['plan_sha256']==m['plan_sha256'],'plan hash link '+alias)
        require(plan['revision']==m['source_revision'] and plan['source_inputs']==m['source_inputs'],'plan/source link '+alias)
        for name,h in m['artifact_sha256'].items():require(digest(r/safe(name))==h,'artifact '+alias+' '+name)
        for name,h in m['source_inputs'].items():require(digest(source_root/safe(name,nested=True))==h,'source input '+alias+' '+name)
        exported=[{k:v for k,v in x.items() if k!='run'} for x in rows if x['run']==summary['alias']]
        require(exported==m['rows'],'exported rows '+alias)
        require(m['cleanup_verified'] and m['source_unchanged'],'cleanup/freezing '+alias)
        verified+=1
    return verified
def self_test():
    """Prove the private checks reject tampering, using synthetic temp data."""
    import tempfile
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sys.path.insert(0,str(ROOT));from chakravyuh.evidence import canonical
    key=Ed25519PrivateKey.generate()
    plan={'value':{'revision':'a'*40,'source_inputs':{'x/y.txt':'h'*64}},'signature':key.sign(DOMAIN_PLAN+canonical({'revision':'a'*40,'source_inputs':{'x/y.txt':'h'*64}})).hex()}
    def run_doc(manifest,plan_hash):
        return {'value':manifest,'signature':key.sign(DOMAIN_RUN+canonical(manifest)).hex()}
    good_plan_hash=hashlib.sha256(canonical(plan)).hexdigest()
    manifest={'plan_sha256':good_plan_hash,'source_revision':'a'*40,'source_inputs':{'x/y.txt':'h'*64},
              'artifact_sha256':{},'rows':[],'cleanup_verified':True,'source_unchanged':True}
    with tempfile.TemporaryDirectory(dir=ROOT/'.local') as name:
        raw=Path(name)/'raw';raw.mkdir();(raw/'signing.pub').write_bytes(key.public_key().public_bytes_raw())
        (raw/'plan.json').write_bytes(canonical(plan))
        (raw/'manifest.json').write_bytes(canonical(run_doc(manifest,good_plan_hash)))
        summary={'alias':'SELFTEST','raw_directory':str(raw.relative_to(ROOT)),
                 'manifest_sha256':'0'*64,'plan_sha256':good_plan_hash}
        # Wrong recorded manifest digest must fail before signatures are trusted.
        try:verify_private({'runs':[summary]},[],{},ROOT);raise SystemExit('self-test did not reject a bad manifest digest')
        except VerificationError:pass
        # A validly signed but different plan must fail the hash link.
        (raw/'plan.json').write_bytes(canonical(plan));(raw/'manifest.json').write_bytes(canonical(run_doc(manifest,good_plan_hash)))
        other=canonical({'value':{**plan,'value':{**plan['value'],'revision':'b'*40}},'signature':key.sign(DOMAIN_PLAN+canonical({**plan['value'],'revision':'b'*40})).hex()})
        (raw/'plan.json').write_bytes(other)
        summary2=dict(summary,manifest_sha256=hashlib.sha256((raw/'manifest.json').read_bytes()).hexdigest())
        try:verify_private({'runs':[summary2]},[],{},ROOT);raise SystemExit('self-test did not reject a substitute plan')
        except VerificationError:pass
        # Unsafe source-input names are rejected even with matching hashes.
        (raw/'plan.json').write_bytes(canonical(plan))
        bad=canonical({'value':{**manifest,'source_inputs':{'../escape.txt':'h'*64}},'signature':key.sign(DOMAIN_RUN+canonical({**manifest,'source_inputs':{'../escape.txt':'h'*64}})).hex()})
        (raw/'manifest.json').write_bytes(bad)
        summary3=dict(summary2)
        try:verify_private({'runs':[summary3]},[],{},ROOT);raise SystemExit('self-test did not reject an unsafe name')
        except VerificationError:pass
    return {'self_test':'PASS','scope':'tamper rejection only; no real run data'}
P=argparse.ArgumentParser();P.add_argument('--private',action='store_true',help='also verify owner-side raw signatures/artifacts/source hashes; never display secrets')
P.add_argument('--source-root',type=Path,default=ROOT,help='frozen product checkout matching the historical source_inputs')
P.add_argument('--self-test',action='store_true',help='prove the private checks reject tampered synthetic inputs')
a=P.parse_args()
if a.self_test:print(json.dumps(self_test(),indent=2));raise SystemExit(0)
files=json.loads((E/'file-hashes.json').read_text())
for name,h in files.items():require(digest(HERE/safe(name,nested=True))==h,'inventory hash '+name)
meta=json.loads((E/'measurements.json').read_text());rows=read_rows('request-timings.jsonl.gz');parts=read_rows('critical-path.jsonl.gz');waits=read_rows('pg-wait-correlations.jsonl.gz')
by=verify_public(meta,rows,parts,waits)
private_verified=verify_private(meta,rows,by,a.source_root) if a.private else 0
print(json.dumps({'research_extract_consistency':'PASS','client_rows':len(rows),'retained_failures':126,'partitions':len(parts),'native_wait_links':len(waits),'private_runs_verified':private_verified,'product_acceptance':'INCOMPLETE','limits':'This verifies evidence consistency, not independent custody, full benchmark or native security acceptance.'},indent=2))
