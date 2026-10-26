"""Summarize already captured native counters and correlation-linked observations."""
import collections,json,re,statistics,sys
from pathlib import Path
from analyze_v1 import stats
def prometheus(path):
    result={}
    for l in path.read_text().splitlines():
        if l.startswith('#') or not l.strip():continue
        parts=l.rsplit(' ',1)
        try:result[parts[0]]=float(parts[1])
        except ValueError:pass
    return result
def cgroups(text):
    result={};name=''
    for l in text.splitlines():
        if l.startswith('/'):name=l;result[name]={};continue
        p=l.split()
        if len(p)==2:
            try:result[name][p[0]]=int(p[1])
            except ValueError:pass
        elif p and p[0] in ('some','full'):
            result[name][p[0]]={k:float(v) for k,v in (x.split('=') for x in p[1:])}
    return result
def analyze(r):
    out={'run':r.name,'periods':[]}
    for phase in ('c1','c2','c4'):
        a=r/('snapshot-'+phase+'-before.json');b=r/('snapshot-'+phase+'-after.json')
        if not a.exists() or not b.exists():continue
        a=json.loads(a.read_text());b=json.loads(b.read_text());period=dict(phase=phase,duration_s=(b['monotonic_ns']-a['monotonic_ns'])/1e9,postgres={},containers={},vault={})
        for name in a['databases']:
            before=a['databases'][name];after=b['databases'][name]
            x=before['pg_stat_wal'][0][0];y=after['pg_stat_wal'][0][0]
            period['postgres'][name]={k:float(y[k])-float(x[k]) for k in ('wal_records','wal_bytes','wal_write','wal_sync','wal_write_time','wal_sync_time')}
            period['postgres'][name]['database_deltas']={}
            for entry in after['pg_stat_database']:
                row=entry[0]
                if row['datname'] not in ('chakra','company'):continue
                prev=next(t[0] for t in before['pg_stat_database'] if t[0]['datid']==row['datid'])
                period['postgres'][name]['database_deltas']={k:float(row[k])-float(prev[k]) for k in ('xact_commit','xact_rollback','blks_read','blks_hit','blk_read_time','blk_write_time','deadlocks','temp_bytes')}
        for name,value in a['containers'].items():
            if not isinstance(value,str) or not isinstance(b['containers'].get(name),str):continue
            x=cgroups(value);y=cgroups(b['containers'][name]);d={}
            for path in ('/sys/fs/cgroup/cpu.stat','/sys/fs/cgroup/memory.events'):
                d[path]={k:v-x[path].get(k,0) for k,v in y[path].items()}
            for path in ('/sys/fs/cgroup/cpu.pressure','/sys/fs/cgroup/io.pressure','/sys/fs/cgroup/memory.pressure'):
                d[path]={k:v['total']-x[path][k]['total'] for k,v in y.get(path,{}).items()}
            period['containers'][name]=d
        p=r/('vault-prometheus-'+phase+'-before.private.txt');q=r/('vault-prometheus-'+phase+'-after.private.txt')
        if p.exists() and q.exists():
            x=prometheus(p);y=prometheus(q)
            for name,v in y.items():
                if name.endswith('_count'):
                    stem=name[:-6];s=stem+'_sum';count=v-x.get(name,0);total=y.get(s,0)-x.get(s,0)
                    if count>0 and s in y:period['vault'][stem]=dict(count=count,total=total,average=total/count)
        out['periods'].append(period)
    # OPA measurements are linked by the response's decision UUID, not ordering.
    decisions={}
    if (r/'policy-log.private.txt').exists():
        for l in (r/'policy-log.private.txt').read_text().splitlines():
            try:x=json.loads(l)
            except ValueError:continue
            if 'decision_id' in x:decisions[x['decision_id']]=x.get('metrics',{})
    rows={x['trace_id']:x for x in json.loads((r/'manifest.json').read_text())['value']['rows']};opa=[];locks=[];reuse=[];query=collections.defaultdict(list)
    for f in r.glob('spans-*.jsonl'):
        for l in f.read_text().splitlines():
            t=json.loads(l);row=rows.get(t.get('trace_id'))
            if not row or row['label']!='measured':continue
            for s in t['spans']:
                base=dict(trace_id=t['trace_id'],service=t['service'],stage=t['stage'],concurrency=row['concurrency'],workload=row['workload'])
                if s.get('opa_decision_id'):
                    met=decisions.get(s['opa_decision_id'])
                    opa.append(dict(base,call_ms=(s['end_ns']-s['start_ns'])/1e6,metrics=met))
                if s['name'] in ('admission.wait','issuer.lock_wait','vault.pool_wait','vault.pool_lock_wait'):
                    locks.append(dict(base,name=s['name'],wall_ms=(s['end_ns']-s['start_ns'])/1e6,cpu_ms=s['cpu_ns']/1e6))
                if s['name']=='vault.transport_lease':reuse.append(dict(base,reused=s.get('reused_socket')))
                if s['name']=='db.execute':query[(s['query_sha256'],s['db'],s['role'],row['concurrency'])].append((s['end_ns']-s['start_ns'])/1e6)
    out.update(opa=opa,locks=locks,vault_transport_reuse=reuse,query_shapes=[dict(key=k,wall_ms=stats(v)) for k,v in query.items()])
    waits={}
    for f in r.glob('pg-waits-*.jsonl'):
        counts=collections.Counter();samples=0
        for l in f.read_text().splitlines():
            x=json.loads(l);samples+=1
            for row in x['rows']:
                if row[2]=='active':counts[str((row[3],row[4]))]+=1
        waits[f.stem]=dict(samples=samples,active_observations=dict(counts))
    out['pg_wait_samples']=waits
    return out
if __name__=='__main__':
    r=Path(sys.argv[1]);x=analyze(r);p=r.parent/(r.name+'-native-summary.json');p.write_text(json.dumps(x,separators=(',',':')));p.chmod(0o600)
    print(json.dumps(dict(run=r.name,periods=len(x['periods']),opa_links=len(x['opa']),opa_missing=sum(a['metrics'] is None for a in x['opa']),lock_spans=len(x['locks']),pg_wait_samples=x['pg_wait_samples']),indent=2))
