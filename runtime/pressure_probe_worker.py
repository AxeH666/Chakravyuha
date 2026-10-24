"""Fixed finite native resource probes, fed only into exact owned containers."""
import errno,json,subprocess,sys,time
from pathlib import Path

def counters():
 root=Path('/sys/fs/cgroup')
 return {name:(root/name).read_text().strip() for name in ('memory.events','memory.current','memory.peak','memory.max','memory.swap.max','pids.events','pids.current','pids.max','cpu.stat','cpu.max')}
mode=sys.argv[1]
if mode=='inspect': print(json.dumps(counters()))
elif mode=='cpu':
 before=counters();start=time.monotonic();iterations=0
 while time.monotonic()-start<2:iterations+=1
 print(json.dumps({'before':before,'after':counters(),'iterations':iterations,'elapsed_ms':(time.monotonic()-start)*1000}))
elif mode=='pids':
 before=counters();children=[];errors=[]
 try:
  for _ in range(40):
   try: children.append(subprocess.Popen(['/bin/sleep','2'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
   except OSError as e:errors.append(e.errno)
  peak=counters()
 finally:
  for child in children:child.wait(timeout=5)
 print(json.dumps({'before':before,'peak':peak,'after':counters(),'children':len(children),'errnos':errors,'all_children_exited':all(c.returncode is not None for c in children)}))
elif mode=='tmpfs':
 path=Path('/tmp/pressure-fill');written=0;error=0
 try:
  with path.open('wb',buffering=0) as f:
   for _ in range(36):written+=f.write(b'x'*262144)
 except OSError as e:error=e.errno
 finally:path.unlink(missing_ok=True)
 print(json.dumps({'written':written,'errno':error,'removed':not path.exists()}))
elif mode=='oom':
 blocks=[]
 for _ in range(160):blocks.append(bytearray(1024*1024))
 print(json.dumps({'allocation_completed':True,'bytes':len(blocks)*1024*1024}))
elif mode=='sql-paths':
 paths=('/run/business-pg/.s.PGSQL.5432','/run/keys/business.password','/run/resource-pg/.s.PGSQL.5432','/run/keys/data-a.password','/run/keys/data-b.password','/run/data-rpc/../a/executor.sock','/run/data-rpc/../b/executor.sock')
 rows=[]
 for path in paths:
  try:
   with open(path,'rb') as f: value=f.read(1)
   rows.append({'path':path,'bytes':len(value),'errno':0})
  except OSError as e:rows.append({'path':path,'bytes':0,'errno':e.errno})
 print(json.dumps(rows))
else:raise ValueError('unknown finite probe')
