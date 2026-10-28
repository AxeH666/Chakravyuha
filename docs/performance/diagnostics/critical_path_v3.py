"""Partition each measured client interval exactly once; retain unmatched residual.
Requires verified shared monotonic clock domain. Never adds inclusive child totals.
"""
import collections,hashlib,json,sys
from pathlib import Path
from analyze_v1 import stats
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'comparison'))
from compare_v2 import verified_capture


def validate_messages(directory, plan, manifest):
    """Reject old connection-scoped or ambiguous evidence before attribution."""
    if plan['arguments']['mode'] != 'traced':
        raise ValueError('per-message attribution requires traced capture')
    if not manifest['cleanup_verified'] or not manifest['source_unchanged']:
        raise ValueError('capture cleanup/source verification failed')
    rows = manifest['rows']
    ids = [row['trace_id'] for row in rows]
    if len(ids) != len(set(ids)):
        raise ValueError('duplicate client trace identity')
    clock = json.loads((directory/'clock-context.json').read_text())
    if not clock.get('same_boot') or clock['host_boot_id'] != clock['authorizer_boot_id']:
        raise ValueError('cross-process clock not established')
    linked, messages, pools = collections.defaultdict(list),set(),{}
    for file in directory.glob('spans-*.jsonl'):
        if file.name not in manifest['artifact_sha256']:
            raise ValueError('unsigned span artifact')
        for line in file.read_text().splitlines():
            record = json.loads(line)
            if record['schema'] != 'chakra-latency-spans-v2' or record['boot_id'] != clock['host_boot_id']:
                raise ValueError('wrong message schema or clock domain')
            key = (record['service'],record['pid'],record['connection_id'],record['message_index'])
            if key in messages: raise ValueError('duplicate server message')
            messages.add(key)
            spans = record['spans']
            if not spans or spans[0]['name'] != 'http.handler':
                raise ValueError('missing per-message root')
            for index, item in enumerate(spans):
                if item['id'] != index or item['end_ns'] < item['start_ns']:
                    raise ValueError('invalid span bounds/identity')
                parent = item['parent']
                if index == 0:
                    if parent is not None: raise ValueError('root has parent')
                else:
                    if not isinstance(parent,int) or not 0 <= parent < index:
                        raise ValueError('invalid parent')
                    outer = spans[parent]
                    if not outer['start_ns'] <= item['start_ns'] <= item['end_ns'] <= outer['end_ns']:
                        raise ValueError('child outside parent')
                if 'pool_id' in item:
                    pools[(record['service'],record['pid'],item['pool_id'])] = item.get('pool_creator')
            if record['trace_id'] in ids:
                linked[record['trace_id']].append(record)
    coverage=[]
    for row in rows:
        traces=linked[row['trace_id']]
        kinds=collections.Counter((t['service'],t['stage']) for t in traces
            if t['service']!='authorizer' or any(s['name']=='runtime.authorization_server.handle_call'
                                               for s in t['spans']))
        # A successful protected response needs distinct edge and execution
        # records plus the actual business handler. Failure gaps remain visible.
        required = ([('authorizer','edge'),('authorizer','execution')]
                    if row['variant']=='protected' else [])
        missing=[list(k) for k in required if kinds[k] != 1]
        prefix='business-' if row['variant']=='protected' else 'baseline-'
        if sum(t['service'].startswith(prefix) for t in traces) != 1:
            missing.append([prefix,'one backend message'])
        coverage.append(dict(trace_id=row['trace_id'],label=row['label'],missing=missing,
                             status=row['status'],linked=len(traces)))
    return dict(messages=len(messages),distinct_linked_requests=len(linked),coverage=coverage,
                complete=all(not r['missing'] for r in coverage),
                pools=[dict(service=k[0],pid=k[1],pool_id=k[2],creator=v) for k,v in pools.items()])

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
    if any(a['name']=='Policy.decide' for a in ancestors):return 'OPA.call'
    vault=next((a for a in ancestors if a['name']=='vault.call'),None)
    if vault:return 'Vault.'+('grant' if '/create/' in vault['path'] else 'transit' if vault['path'].startswith('transit/') else 'revocation_verification' if 'accessor' in vault['path'] else 'controller_login')
    outbound=next((a for a in ancestors if a['name']=='http.outbound'),None)
    if outbound:return 'OPA.call' if outbound['peer']=='policy' else 'business_transport' if outbound['peer'].startswith('business-') else 'executor_transport'
    db=next((a for a in ancestors if a['name'] in ('db.execute','db.commit','db.rollback','db.pool_acquire')),None)
    if db:return ('business.' if service.startswith(('business','baseline')) else 'authorizer.')+db['name']
    if any(a['name']=='tls.handshake' for a in ancestors):return 'inbound_TLS'
    return ('business.' if service.startswith(('business','baseline')) else 'authorizer.')+'other'

def analyze(r):
    plan,manifest=verified_capture(r)
    coverage=validate_messages(r,plan,manifest)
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
    return dict(run=r.name,manifest_sha256=hashlib.sha256((r/'manifest.json').read_bytes()).hexdigest(),
                attribution_complete=coverage['complete'],message_validation=coverage,
                method='verified per-message spans and same boot; exclusive intervals with downstream precedence; idle/queue/unobserved work retained as residual; incomplete coverage is not a cost conclusion',requests=output,summary=summary)
if __name__=='__main__':
    r=Path(sys.argv[1]);x=analyze(r);p=r.parent/(r.name+'-critical-path-v3.json')
    with p.open('x') as f:json.dump(x,f,separators=(',',':'))
    p.chmod(0o600)
    print(json.dumps(dict(attribution_complete=x['attribution_complete'],messages=x['message_validation']['messages'],output=str(p))))
    for s in x['summary']:print(json.dumps(dict(group=s['group'],n=s['n'],latency=s['latency_ms'],mean_partition={k:round(v['mean'],3) for k,v in s['partition_ms'].items()})))
