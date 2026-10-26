"""Minimal read-only parser for standard pprof protobuf; no dependency installation."""
import collections,gzip,json,sys
from pathlib import Path
def varint(b,i):
    n=shift=0
    while True:
        c=b[i];i+=1;n|=(c&127)<<shift
        if c<128:return n,i
        shift+=7
        if shift>70:raise ValueError('oversized varint')
def fields(b):
    d=collections.defaultdict(list);i=0
    while i<len(b):
        tag,i=varint(b,i);num,wire=tag>>3,tag&7
        if wire==0:v,i=varint(b,i)
        elif wire==2:n,i=varint(b,i);v=b[i:i+n];i+=n
        elif wire in (1,5):n=8 if wire==1 else 4;v=b[i:i+n];i+=n
        else:raise ValueError('unsupported wire')
        d[num].append(v)
    return d
def packed(v):
    if isinstance(v,int):return [v]
    out=[];i=0
    while i<len(v):n,i=varint(v,i);out.append(n)
    return out
def parse(path):
    b=path.read_bytes();b=gzip.decompress(b) if b[:2]==b'\x1f\x8b' else b;p=fields(b)
    strings=[s.decode() for s in p[6]]
    kinds=[(strings[fields(x)[1][0]],strings[fields(x)[2][0]]) for x in p[1]]
    cpu=next(i for i,k in enumerate(kinds) if k==('cpu','nanoseconds'))
    funcs={fields(x)[1][0]:strings[fields(x)[2][0]] for x in p[5]}
    locs={}
    for x in p[4]:
        d=fields(x);locs[d[1][0]]=[funcs[fields(line)[1][0]] for line in d[4]]
    flat=collections.Counter();inclusive=collections.Counter();total=0;samples=0
    for x in p[2]:
        s=fields(x);ids=[i for v in s[1] for i in packed(v)];values=[i for v in s[2] for i in packed(v)];cost=values[cpu]
        stack=[name for i in ids for name in locs.get(i,[])];total+=cost;samples+=1
        if stack:flat[stack[0]]+=cost
        for name in set(stack):inclusive[name]+=cost
    return dict(sample_types=kinds,samples=samples,total_cpu_ms=total/1e6,duration_ms=p[10][0]/1e6,flat_cpu_ms={k:v/1e6 for k,v in flat.most_common(60)},inclusive_cpu_ms={k:v/1e6 for k,v in inclusive.most_common(80)},caution='inclusive stacks overlap; all Vault activity during profile window, not per-request wall time')
if __name__=='__main__':
    p=Path(sys.argv[1]);out=parse(p);dest=p.parent/'vault-cpu-analysis.json';dest.write_text(json.dumps(out,indent=2));dest.chmod(0o600);print(json.dumps(out,indent=2))
