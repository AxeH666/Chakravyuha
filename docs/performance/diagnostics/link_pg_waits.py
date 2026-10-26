"""Link saved native activity samples to enclosing request SQL/commit spans."""
import argparse,bisect,collections,gzip,json
from pathlib import Path

def correlate(run,alias):
    rows={x['trace_id']:x for x in json.loads((run/'manifest.json').read_text())['value']['rows']}
    grouped=collections.defaultdict(list)
    for path in run.glob('spans-*.jsonl'):
        for line in path.read_text().splitlines():
            trace=json.loads(line);row=rows.get(trace['trace_id'])
            if not row or row['label']!='measured':continue
            for span in trace['spans']:
                if span['name'] not in ('db.execute','db.commit') or 'backend_pid' not in span:continue
                database='control' if span['db']=='chakra' else 'baseline' if trace['service'].startswith('baseline') else 'protected'
                grouped[database,span['backend_pid']].append(dict(span,trace_id=trace['trace_id'],service=trace['service'],concurrency=row['concurrency'],workload=row['workload']))
    for key in grouped:grouped[key].sort(key=lambda s:s['start_ns'])
    starts={k:[s['start_ns'] for s in values] for k,values in grouped.items()};linked=[]
    for path in run.glob('pg-waits-*.jsonl'):
        database=path.stem.removeprefix('pg-waits-')
        for line in path.read_text().splitlines():
            poll=json.loads(line)
            for row in poll['rows']:
                key=database,row[0]
                if row[2]!='active' or key not in grouped:continue
                i=bisect.bisect_right(starts[key],poll['start_ns'])-1
                if i<0:continue
                span=grouped[key][i]
                if span['end_ns']<poll['end_ns']:continue
                linked.append(dict(run=alias,trace_id=span['trace_id'],service=span['service'],workload=span['workload'],concurrency=span['concurrency'],database=database,backend_pid=row[0],operation=span['name'],query_sha256=span.get('query_sha256'),poll_start_ns=poll['start_ns'],poll_end_ns=poll['end_ns'],span_start_ns=span['start_ns'],span_end_ns=span['end_ns'],wait_type=row[3],wait_event=row[4]))
    return linked

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('run_directory',type=Path);parser.add_argument('--alias',default='P1-pressure');parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    result=correlate(args.run_directory,args.alias)
    raw=b''.join((json.dumps(x,separators=(',',':'))+'\n').encode() for x in result)
    args.output.write_bytes(gzip.compress(raw,mtime=0));args.output.chmod(0o600)
    print(json.dumps({'linked_samples':len(result),'linked_requests':len(set(x['trace_id'] for x in result)),'sampling_is_exhaustive':False}))
