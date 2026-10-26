import cProfile,json,runpy,threading,time,socket
from runtime.transport import TLSServer
original=TLSServer.process_request_thread
lock=threading.Lock()
profile_slot=threading.Lock()
counter=0
def profiled(self,request,address):
 global counter
 with lock:
  counter+=1
  number=counter
 if number>100 or self.address_family==socket.AF_UNIX or not profile_slot.acquire(blocking=False):return original(self,request,address)
 profiler=cProfile.Profile();started=time.monotonic_ns()
 try:return profiler.runcall(original,self,request,address)
 finally:
  rows=[]
  for entry in profiler.getstats():
   code=entry.code
   label=code if isinstance(code,str) else code.co_filename+':'+str(code.co_firstlineno)+':'+code.co_name
   rows.append({'function':label,'calls':entry.callcount,'recursive_calls':entry.reccallcount,'self_seconds':entry.inlinetime,'cumulative_seconds':entry.totaltime})
  rows.sort(key=lambda r:r['cumulative_seconds'],reverse=True)
  value={'event':'owner_stage_profile','number':number,'server':type(self).__name__,'wall_ns':time.monotonic_ns()-started,'function_count':len(rows),'retained_functions':rows[:120],'truncated':len(rows)>120}
  profile_slot.release()
  with lock:print(json.dumps(value,separators=(',',':')),flush=True)
TLSServer.process_request_thread=profiled
runpy.run_module('runtime.authorization_server',run_name='__main__')
