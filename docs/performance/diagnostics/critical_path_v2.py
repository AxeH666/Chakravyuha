"""Partition each measured client interval exactly once; retain unmatched residual.
Requires verified shared monotonic clock domain. Never adds inclusive child totals.
"""
import collections,json,sys
from pathlib import Path
from analyze_v1 import stats

def pieces(start,end,children):
    cursor=start
    for a,b in sorted(children):
        if a>cursor:yield cursor,min(a,end)
        cursor=max(cursor,b)
    if cursor<end:yield cursor,end
def category(s,spans,service,stage):
    ancestors=[];cur=s
    while True:
        ancestors.append(cur)
        if cur['parent'] is None:break
        cur=spans[cur['parent']]
    if any(a['name']=='admission.wait' for a in ancestors):return 'admission_wait'
    vault=next((a for a in ancestors if a['name']=='vault.call'),None)
    if vault:return 'Vault.'+('grant' if '/create/' in vault['path'] else 'transit' if vault['path'].startswith('transit/') else 'revocation_verification' if 'accessor' in vault['path'] else 'controller_login')
    outbound=next((a for a in ancestors if a['name']=='http.outbound'),None)
    if outbound:return 'OPA.call' if outbound['peer']=='policy' else 'business_transport' if outbound['peer'].startswith('business-') else 'executor_transport'
    db=next((a for a in ancestors if a['name'] in ('db.execute','db.commit','db.rollback','db.pool_acquire')),None)
    if db:return ('business.' if service.startswith(('business','baseline')) else 'authorizer.')+db['name']
    if any(a['name']=='tls.handshake' for a in ancestors):return 'inbound_TLS'
    return ('business.' if service.startswith(('business','baseline')) else 'authorizer.')+'other'

def analyze(r):
    clock=json.loads((r/'clock-context.json').read_text());assert clock['same_boot']
    m=json.loads((r/'manifest.json').read_text())['value'];rows={x['trace_id']:x for x in m['rows']}
    traces=collections.defaultdict(list)
    for f in r.glob('spans-*.jsonl'):
        for line in f.read_text().splitlines():
            t=json.loads(line)
            if t['trace_id'] in rows:traces[t['trace_id']].append(t)
    output=[];groups=collections.defaultdict(list)
    for tid,row in rows.items():
        if row['label']!='measured' or row.get('body_end_ns') is None:continue
        lo,hi=row['start_ns'],row['body_end_ns'];intervals=[];traceinfo=[]
        # Client connect begins a few Python assignments after start_ns. Its
        # measured duration is placed at the beginning, with microsecond-scale
        # call-boundary uncertainty explicitly retained in report methodology.
        if 'connect_tls_ns' in row:intervals.append((row.get('connect_start_ns',lo),row.get('connect_end_ns',lo+row['connect_tls_ns']),1,'client_TCP_TLS'))
        for t in traces[tid]:
            spans=t['spans'];service=t['service'];stage=t['stage'];children=collections.defaultdict(list)
            for s in spans:
                if s['parent'] is not None:children[s['parent']].append((s['start_ns'],s['end_ns']))
            response=[s['end_ns'] for s in spans if s['name']=='runtime.authorization_server.respond']
            response+= [s['end_ns'] for s in spans if s['name']=='runtime.business_server.handle_call']
            cutoff=min(hi,max(response)) if response else hi
            rank=20 if service.startswith(('business','baseline')) else 10
            if service=='authorizer' and not any(s['name']=='runtime.authorization_server.handle_call' for s in spans):rank=30
            traceinfo.append(dict(service=service,stage=stage,server_start_ns=spans[0]['start_ns'],response_end_ns=cutoff,thread_cpu_ns=spans[0]['cpu_ns']))
            for s in spans:
                for a,b in pieces(s['start_ns'],s['end_ns'],children[s['id']]):
                    a=max(lo,a);b=min(cutoff,b)
                    if b>a:intervals.append((a,b,rank,category(s,spans,service,stage)))
        boundaries=sorted({lo,hi,*[v for a,b,_,_ in intervals for v in (a,b) if lo<=v<=hi]})
        totals=collections.Counter();slices=[]
        for a,b in zip(boundaries,boundaries[1:]):
            active=[i for i in intervals if i[0]<=a and i[1]>=b]
            cat=max(active,key=lambda i:i[2])[3] if active else 'Envoy_client_network_residual'
            totals[cat]+=b-a
            if slices and slices[-1]['category']==cat and slices[-1]['end_ns']==a:slices[-1]['end_ns']=b
            else:slices.append(dict(start_ns=a,end_ns=b,category=cat))
        assert sum(totals.values())==hi-lo
        result={k:row.get(k) for k in ('trace_id','workload','variant','concurrency','status','exact','latency_ms')}
        result.update(partition_ms={k:v/1e6 for k,v in totals.items()},slices=slices,server_intervals=traceinfo)
        output.append(result);groups[(row['variant'],row['concurrency'])].append(result)
    summary=[]
    for group,v in groups.items():
        categories=sorted(set(k for row in v for k in row['partition_ms']))
        summary.append(dict(group=group,n=len(v),latency_ms=stats([x['latency_ms'] for x in v]),partition_ms={k:stats([x['partition_ms'].get(k,0) for x in v]) for k in categories},slowest=sorted(v,key=lambda x:x['latency_ms'],reverse=True)[:3]))
    return dict(run=r.name,method='same boot clock plus correlated nested exclusive spans clipped at response output; deepest downstream trace owns overlapping intervals; residual retained; all partitions exact',requests=output,summary=summary)
if __name__=='__main__':
    r=Path(sys.argv[1]);x=analyze(r);p=r.parent/(r.name+'-critical-path.json');p.write_text(json.dumps(x,separators=(',',':')));p.chmod(0o600)
    for s in x['summary']:print(json.dumps(dict(group=s['group'],n=s['n'],latency=s['latency_ms'],mean_partition={k:round(v['mean'],3) for k,v in s['partition_ms'].items()})))
