"""Read-only summary of owner latency evidence; excludes payloads/tokens/SQL values."""
import collections,datetime,gzip,hashlib,json,math,statistics,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
sys.path.insert(0,str(Path.cwd()))
from chakravyuh.evidence import canonical

def percentile(values,p):
    if not values:return None
    s=sorted(values);return s[max(0,math.ceil(len(s)*p)-1)]
def stats(v):
    return dict(n=len(v),mean=statistics.mean(v),median=statistics.median(v),p95=percentile(v,.95),p99=percentile(v,.99),min=min(v),max=max(v)) if v else {'n':0}
def union(v):
    total=0;end=None
    for a,b in sorted(v):
        if end is None or a>end:total+=b-a;end=b
        elif b>end:total+=b-end;end=b
    return total
def analyze(r):
    doc=json.loads((r/'manifest.json').read_text());m=doc['value']
    key=Ed25519PublicKey.from_public_bytes((r/'signing.pub').read_bytes())
    key.verify(bytes.fromhex(doc['signature']),b'CHAKRA-DEEP-LATENCY-RUN-v1\0'+canonical(m))
    for name,digest in m['artifact_sha256'].items():assert hashlib.sha256((r/name).read_bytes()).hexdigest()==digest,name
    result=dict(run=r.name,result=m['result'],cleanup=m['cleanup_verified'],source_unchanged=m['source_unchanged'],revision=m['source_revision'])
    rows=m['rows'];groups=collections.defaultdict(list)
    for row in rows:groups[(row['variant'],row['workload'],row['concurrency'],row['label'])].append(row)
    result['cohorts']=[dict(key=k,latency_ms=stats([x['latency_ms'] for x in v]),status=dict(collections.Counter(str(x['status']) for x in v)),exact=sum(x['exact'] for x in v),connect_ms=stats([x['connect_tls_ns']/1e6 for x in v if 'connect_tls_ns' in x])) for k,v in groups.items()]
    byid={x['trace_id']:x for x in rows};traces=[];span_groups=collections.defaultdict(list);costs={};counts=collections.defaultdict(collections.Counter)
    category_groups=collections.defaultdict(list)
    for file in r.glob('spans-*.jsonl'):
        for line in file.read_text().splitlines():
            t=json.loads(line);spans=t['spans'];traceid=t['trace_id']
            children=collections.defaultdict(list)
            for s in spans:
                assert s['end_ns']>=s['start_ns']
                if s['parent'] is not None:
                    p=spans[s['parent']];assert p['start_ns']<=s['start_ns']<=s['end_ns']<=p['end_ns']
                    children[s['parent']].append((s['start_ns'],s['end_ns']))
            for s in spans:s['exclusive_ns']=s['end_ns']-s['start_ns']-union(children[s['id']])
            assert sum(s['exclusive_ns'] for s in spans)==spans[0]['end_ns']-spans[0]['start_ns']
            if traceid not in byid:continue
            row=byid[traceid];t.update(workload=row['workload'],variant=row['variant'],concurrency=row['concurrency'],label=row['label']);traces.append(t)
            if row['label']!='measured':continue
            group=(t['service'],t['stage'],row['workload'],row['concurrency'])
            category=collections.Counter()
            for s in spans:
                label=s['name']
                if label=='http.outbound':label+=':'+s['peer']
                if label=='vault.call':label+=':'+s['path']
                span_groups[group+(label,)].append((s['end_ns']-s['start_ns'])/1e6)
                counts[group][label]+=1
                # Assign every exclusive slice to its nearest significant operation.
                # This partitions one server trace; cross-service child totals are separate.
                cur=s
                while cur['name'] not in ('vault.call','http.outbound','db.execute','db.commit','db.rollback','db.pool_acquire','tls.handshake') and cur['parent'] is not None:cur=spans[cur['parent']]
                c=cur['name']
                if c=='http.outbound':c+=':'+cur['peer']
                if c=='vault.call':c+=':'+cur['path']
                if cur['parent'] is None:c='other_server_work'
                category[c]+=s['exclusive_ns']/1e6
            for c,value in category.items():category_groups[group+(c,)].append(value)
    result['nested_inclusive_ms']=[dict(key=k,**stats(v)) for k,v in span_groups.items()]
    result['exclusive_partition_ms']=[dict(key=k,**stats(v)) for k,v in category_groups.items()]
    result['linked_traces']=len(traces);result['distinct_linked_requests']=len(set(t['trace_id'] for t in traces))
    # Audit timestamps are Vault-native intervals, not an additive client cost.
    audits={}
    def ts(s):return datetime.datetime.fromisoformat(s.replace('Z','+00:00')).timestamp()
    for line in (r/'vault-audit.private.jsonl').read_text().splitlines():
        a=json.loads(line);link=a.get('request',{}).get('headers',{}).get('x-chakra-diag-span',[])
        if link:
            assert len(link)==1;audits.setdefault(link[0],{})[a['type']]=a
    linked=[]
    for t in traces:
        for s in t['spans']:
            if s['name']!='vault.call':continue
            pair=audits.get(s.get('audit_link'),{})
            if 'request' in pair and 'response' in pair:
                assert pair['request']['request']['id']==pair['response']['request']['id']
                linked.append(dict(trace_id=t['trace_id'],label=t['label'],workload=t['workload'],path=s['path'],status=s['status'],client_ms=(s['end_ns']-s['start_ns'])/1e6,native_audit_interval_ms=(ts(pair['response']['time'])-ts(pair['request']['time']))*1000))
    result['vault_audit_links']=linked
    result['validation']='signatures/artifact hashes/parent nesting/exclusive sum verified; not independent custody'
    return result

if __name__=='__main__':
    r=Path(sys.argv[1]);out=analyze(r)
    path=r.parent/(r.name+'-analysis.json');path.write_bytes(canonical(out));path.chmod(0o600)
    print(json.dumps({k:v for k,v in out.items() if k not in ('cohorts','nested_inclusive_ms','exclusive_partition_ms','vault_audit_links')},indent=2))
