"""Owner diagnostic wrapper. Spans only; no changed authorization or retries.

No arguments, SQL parameters, credentials or response bodies enter trace output.
Correlation header is diagnostic-only and is not consumed by security policy.
"""
import ast, contextlib, functools, hashlib, json, os, re, socket, ssl, sys, threading, time, uuid
from pathlib import Path

SERVICE = sys.argv[1]
MODULE = sys.argv[2]
os.umask(0o077)
STATE = threading.local()
OUT = Path('/diagnostic-output') / (SERVICE + '.jsonl')
WRITE = threading.Lock()
BOOT_ID=Path('/proc/sys/kernel/random/boot_id').read_text().strip()

def emit(value):
    with WRITE, OUT.open('a') as f:
        f.write(json.dumps(value, separators=(',', ':')) + '\n')

@contextlib.contextmanager
def span(name, **meta):
    trace = getattr(STATE, 'trace', None)
    if trace is None:
        yield None
        return
    item = dict(id=len(trace['spans']), parent=STATE.stack[-1] if STATE.stack else None,
                name=name, start_ns=time.monotonic_ns(), cpu_start_ns=time.thread_time_ns(), **meta)
    trace['spans'].append(item); STATE.stack.append(item['id'])
    try:
        yield item
    except BaseException as e:
        item['error_type'] = type(e).__name__
        raise
    finally:
        item['end_ns'] = time.monotonic_ns(); item['cpu_ns'] = time.thread_time_ns()-item.pop('cpu_start_ns')
        assert STATE.stack.pop() == item['id']

def traced(name):
    def decorate(fn):
        @functools.wraps(fn)
        def call(*args, **kwargs):
            with span(name): return fn(*args, **kwargs)
        return call
    return decorate

def patch(cls, name, label=None):
    setattr(cls, name, traced(label or cls.__name__+'.'+name)(getattr(cls,name)))

def patch_cm(cls, name, label=None):
    old=getattr(cls,name)
    @functools.wraps(old)
    @contextlib.contextmanager
    def call(*args,**kwargs):
        with span(label or cls.__name__+'.'+name):
            with old(*args,**kwargs) as result: yield result
    setattr(cls,name,call)

from runtime.transport import TLSServer
old_thread=TLSServer.process_request_thread
def thread(self,request,address):
    # One HTTP/1.0 request per handler; no changing keep-alive semantics.
    switch=OUT.parent/'trace-enabled'
    if switch.exists() and switch.read_text().strip()=='off':
        return old_thread(self,request,address)
    previous=getattr(STATE,'trace',None)
    STATE.trace=dict(schema='chakra-latency-spans-v1',service=SERVICE,pid=os.getpid(),
        trace_id=None,handler_id=uuid.uuid4().hex,wall_clock_ns=time.time_ns(),boot_id=BOOT_ID,spans=[])
    STATE.stack=[]
    try:
        with span('server.connection'): return old_thread(self,request,address)
    finally:
        value=STATE.trace; STATE.trace=previous; STATE.stack=[]
        emit(value)
TLSServer.process_request_thread=thread

from http.server import BaseHTTPRequestHandler
old_parse=BaseHTTPRequestHandler.parse_request
def parse(self):
    result=old_parse(self)
    trace=getattr(STATE,'trace',None)
    if trace is not None and result:
        candidate=self.headers.get('X-Chakra-Diag-Id','')
        trace['trace_id']=candidate if re.fullmatch('[a-f0-9]{32}',candidate) else None
        trace['method']=self.command
        trace['route']=self.path.split('?')[0]
        trace['stage']='edge' if self.path.startswith('/check/') else 'execution'
    return result
BaseHTTPRequestHandler.parse_request=parse
patch(BaseHTTPRequestHandler,'handle_one_request','http.handler')
patch(ssl.SSLSocket,'do_handshake','tls.handshake')

import psycopg
from psycopg_pool import ConnectionPool
old_execute=psycopg.Connection.execute
def execute(self,query,*args,**kwargs):
    # Source-controlled query templates only, hashed to identify repeat shapes.
    text=query if isinstance(query,str) else type(query).__name__
    with span('db.execute',query_sha256=hashlib.sha256(text.encode()).hexdigest(),
              db=self.info.dbname,role=self.info.user,backend_pid=self.info.backend_pid,
              verb=text.split()[0] if text.split() else 'unknown'):
        return old_execute(self,query,*args,**kwargs)
psycopg.Connection.execute=execute
def patch_db(name):
    old=getattr(psycopg.Connection,name)
    @functools.wraps(old)
    def call(self,*a,**kw):
        with span('db.'+name,db=self.info.dbname,role=self.info.user,backend_pid=self.info.backend_pid):return old(self,*a,**kw)
    setattr(psycopg.Connection,name,call)
for name in ('commit','rollback','wait'):patch_db(name)
patch(ConnectionPool,'getconn','db.pool_acquire')
patch(ConnectionPool,'putconn','db.pool_release')

from chakravyuh import authorization, resource_access, resource_vault, sessions, vault, transport_budget
class ObservedLock:
    def __init__(self,lock,label):self.lock,self.label=lock,label
    def acquire(self,*a,**kw):
        with span(self.label):return self.lock.acquire(*a,**kw)
    def release(self):return self.lock.release()
    def __enter__(self):self.acquire();return self
    def __exit__(self,*a):self.release()
old_issuer_init=resource_vault.Issuer.__init__
def issuer_init(self,*a,**kw):
    old_issuer_init(self,*a,**kw);self.lock=ObservedLock(self.lock,'issuer.lock_wait')
resource_vault.Issuer.__init__=issuer_init
old_pool_init=transport_budget.HTTPSPool.__init__
def pool_init(self,*a,**kw):
    old_pool_init(self,*a,**kw)
    self.slots=ObservedLock(self.slots,'vault.pool_wait')
    self.admission=ObservedLock(self.admission,'vault.pool_admission')
    self.lock=ObservedLock(self.lock,'vault.pool_lock_wait')
transport_budget.HTTPSPool.__init__=pool_init
def admission_acquire(lock,*a,**kw):
    with span('admission.wait'):return lock.acquire(*a,**kw)
old_request=authorization.request
def request(context,host,method,path,**kwargs):
    headers=dict(kwargs.get('headers') or {})
    trace=getattr(STATE,'trace',None)
    if trace and trace['trace_id']: headers['X-Chakra-Diag-Id']=trace['trace_id']
    kwargs['headers']=headers
    with span('http.outbound',peer=host,method=method,path=path) as item:
        result=old_request(context,host,method,path,**kwargs)
        if item is not None:
            item['status']=result[0]
            if host=='policy': item['opa_decision_id']=result[1].get('decision_id')
        return result
authorization.request=request
old_vault=vault.Client.call
def vault_call(self,method,path,body=None,**kwargs):
    with span('vault.call',path=path,method=method,pooled=self.pool is not None) as item:
        if item is not None:
            item['audit_link']=uuid.uuid4().hex
            kwargs['headers']=dict(kwargs.get('headers') or {}, **{'X-Chakra-Diag-Span':item['audit_link']})
        result=old_vault(self,method,path,body,**kwargs)
        if item is not None:
            item['status']=result[0];item['vault_request_id']=result[1].get('request_id')
        return result
vault.Client.call=vault_call
for cls,names in [(resource_access.ResourceAccess,('prepare','journal','fence','close')),
                  (resource_vault.Issuer,('controller','issue','revoke')),
                  (sessions.Registry,('_locked','audit','begin_operation','finish_operation'))]:
    for name in names:
        if name=='audit':
            # Preserve the original staticmethod descriptor.
            setattr(cls,name,staticmethod(traced('Registry.audit')(getattr(cls,name))))
        else: patch(cls,name)
patch_cm(sessions.Registry,'guard')
patch(authorization.Policy,'decide')
patch(transport_budget.HTTPSConnection,'connect','network.connect')
patch(transport_budget.HTTPSConnection,'getresponse','network.response_headers')
transport_budget.addresses=traced('network.dns')(transport_budget.addresses)
old_lease=transport_budget.HTTPSPool.connection
@contextlib.contextmanager
def lease(self,timeout):
    with span('vault.transport_lease') as item:
        with old_lease(self,timeout) as connection:
            if item is not None:item['reused_socket']=connection.sock is not None
            yield connection
transport_budget.HTTPSPool.connection=lease

# Add span decorators to selected functions in an in-memory AST of unchanged
# source. Keep the full original source hash alongside this wrapper's hash.
path=Path('/opt/chakra')/(MODULE.replace('.','/')+'.py')
tree=ast.parse(path.read_text(),filename=str(path))
class Instrument(ast.NodeTransformer):
    def visit_Call(self,node):
        self.generic_visit(node)
        f=node.func
        if isinstance(f,ast.Attribute) and f.attr=='acquire' and isinstance(f.value,ast.Attribute) and f.value.attr=='admission_slots':
            node.func=ast.Name(id='_diag_admission_acquire',ctx=ast.Load());node.args.insert(0,f.value)
        return node
    def visit_FunctionDef(self,node):
        self.generic_visit(node)
        if node.name in {'handle_call','record','respond','encrypted_effect','admit'}:
            node.decorator_list.append(ast.Call(func=ast.Name(id='_diag_traced',ctx=ast.Load()),
                args=[ast.Constant(MODULE+'.'+node.name)],keywords=[]))
        return node
tree=ast.fix_missing_locations(Instrument().visit(tree))
exec(compile(tree,str(path),'exec'),{'__name__':'__main__','__file__':str(path),'_diag_traced':traced,'_diag_admission_acquire':admission_acquire})
