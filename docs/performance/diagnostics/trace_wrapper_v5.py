"""R0 per-message diagnostic wrapper; no changed authorization or retries.

No arguments, SQL parameters, credentials or response bodies enter trace output.
Correlation header is diagnostic-only and is not consumed by security policy.
"""
import ast, contextlib, functools, hashlib, json, os, re, socket, ssl, sys, threading, time, uuid
from pathlib import Path

SERVICE = MODULE = None
STATE = threading.local()
OUT = None
WRITE = threading.Lock()
POOL_LOCK = threading.Lock()
POOL_CONNECTIONS = {}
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

def install_http():
    """One fresh trace per message, including malformed/unlinked requests.

    PersistentHandler's idle peek/admission happens outside handle_one_request.
    Those intervals remain residual, not attributed to the next message. TLS
    setup is also outside the message: the client measures external TLS.
    """
    from http.server import BaseHTTPRequestHandler
    old_handle = BaseHTTPRequestHandler.handle_one_request
    old_parse = BaseHTTPRequestHandler.parse_request
    old_status = BaseHTTPRequestHandler.send_response_only

    def handle(self):
        if not hasattr(self, '_diag_connection'):
            self._diag_connection, self._diag_messages = uuid.uuid4().hex, 0
        self._diag_messages += 1
        previous = getattr(STATE, 'trace', None)
        previous_stack = getattr(STATE, 'stack', [])
        trace = dict(schema='chakra-latency-spans-v2',service=SERVICE,pid=os.getpid(),
            trace_id=None,handler_id=uuid.uuid4().hex,connection_id=self._diag_connection,
            message_index=self._diag_messages,wall_clock_ns=time.time_ns(),boot_id=BOOT_ID,
            thread_id=threading.get_native_id(),stage='unparsed',spans=[])
        STATE.trace, STATE.stack = trace, []
        try:
            with span('http.handler'):
                return old_handle(self)
        finally:
            STATE.trace, STATE.stack = previous, previous_stack
            # EOF/timeout records are retained unlinked; never inherit the last ID.
            emit(trace)

    def parse(self):
        result = old_parse(self)
        trace = getattr(STATE, 'trace', None)
        if trace is not None and result:
            candidates = self.headers.get_all('X-Chakra-Diag-Id', [])
            if len(candidates) == 1 and re.fullmatch('[a-f0-9]{32}', candidates[0]):
                trace['trace_id'] = candidates[0]
            trace['method'] = self.command if self.command in ('GET','POST','PUT','DELETE','HEAD') else 'other'
            trace['stage'] = 'edge' if self.path.startswith('/check/') else 'execution'
            # Never copy an attacker-controlled path/header/body into telemetry.
            trace['route_sha256'] = hashlib.sha256(self.path.encode()).hexdigest()
        return result

    def status(self, code, message=None):
        trace = getattr(STATE, 'trace', None)
        if trace is not None:
            trace['status'] = int(code)
        return old_status(self, code, message)

    BaseHTTPRequestHandler.handle_one_request = handle
    BaseHTTPRequestHandler.parse_request = parse
    BaseHTTPRequestHandler.send_response_only = status


def install():
    install_http()
    patch(ssl.SSLSocket, "do_handshake", "tls.handshake")
    import psycopg
    from psycopg_pool import ConnectionPool
    def pool_meta(pool):
        return dict(pool_id=pool._diag_id,pool_creator=pool._diag_creator,
                    pool_min=pool.min_size,pool_max=pool.max_size,
                    pool_timeout=pool.timeout,pool_max_waiting=pool.max_waiting,
                    pool_stats={k:v for k,v in pool.get_stats().items()
                                if isinstance(v,(int,float))})
    old_pool_construct = ConnectionPool.__init__
    def construct_pool(self,*a,**kw):
        caller = sys._getframe(1)
        self._diag_id = uuid.uuid4().hex
        self._diag_creator = Path(caller.f_code.co_filename).name+':'+str(caller.f_lineno)
        old_pool_construct(self,*a,**kw)
    ConnectionPool.__init__ = construct_pool
    old_getconn, old_putconn = ConnectionPool.getconn, ConnectionPool.putconn
    def getconn(self,*a,**kw):
        meta = pool_meta(self)
        with span('db.pool_acquire',**meta) as item:
            connection = old_getconn(self,*a,**kw)
            acquired = time.monotonic_ns()
            if item is not None:
                item['backend_pid'] = connection.info.backend_pid
                item['pool_stats_after'] = pool_meta(self)['pool_stats']
            with POOL_LOCK:
                POOL_CONNECTIONS[id(connection)] = dict(pool_id=self._diag_id,
                    pool_creator=self._diag_creator,acquired_ns=acquired)
            return connection
    def putconn(self,connection,*a,**kw):
        with POOL_LOCK:
            borrowed = POOL_CONNECTIONS.pop(id(connection),None)
        with span('db.pool_release',**pool_meta(self)) as item:
            if item is not None and borrowed:
                item['hold_ns'] = time.monotonic_ns()-borrowed['acquired_ns']
            return old_putconn(self,connection,*a,**kw)
    ConnectionPool.getconn, ConnectionPool.putconn = getconn, putconn
    def db_meta(connection):
        with POOL_LOCK:
            borrowed = dict(POOL_CONNECTIONS.get(id(connection),{}))
        borrowed.pop('acquired_ns',None)
        return dict(db=connection.info.dbname,role=connection.info.user,
                    backend_pid=connection.info.backend_pid,**borrowed)
    old_execute=psycopg.Connection.execute
    def execute(self,query,*args,**kwargs):
        # Source-controlled query templates only, hashed to identify repeat shapes.
        text=query if isinstance(query,str) else type(query).__name__
        with span('db.execute',query_sha256=hashlib.sha256(text.encode()).hexdigest(),
                  **db_meta(self),
                  verb=text.split()[0] if text.split() else 'unknown'):
            return old_execute(self,query,*args,**kwargs)
    psycopg.Connection.execute=execute
    def patch_db(name):
        old=getattr(psycopg.Connection,name)
        @functools.wraps(old)
        def call(self,*a,**kw):
            with span('db.'+name,**db_meta(self)):return old(self,*a,**kw)
        setattr(psycopg.Connection,name,call)
    for name in ('commit','rollback','wait'):patch_db(name)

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
        self.slots=ObservedLock(self.slots,'transport.pool_wait')
        self.admission=ObservedLock(self.admission,'transport.pool_admission')
        self.lock=ObservedLock(self.lock,'transport.pool_lock_wait')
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
    old_begin = sessions.Registry.begin_operation
    def begin(self,*a,**kw):
        operation = old_begin(self,*a,**kw)
        trace = getattr(STATE,'trace',None)
        if trace is not None and isinstance(operation,str) and re.fullmatch('[a-f0-9]{32}',operation):
            trace['operation'] = operation
        return operation
    sessions.Registry.begin_operation = begin
    # Present only in reusable product revisions. Both protocol modes use the
    # same observer; absence on the pinned one-use source is explicit.
    try:
        from chakravyuh.credential_inventory import CredentialManager, Inventory
    except ModuleNotFoundError as error:
        if error.name != 'chakravyuh.credential_inventory': raise
    else:
        for name in ('acquire','release','transit','recover','_retire_idle'):
            patch(CredentialManager,name)
        patch_cm(CredentialManager,'bounded')
        patch(Inventory,'retire')
    patch_cm(sessions.Registry,'guard')
    patch(authorization.Policy,'decide')
    patch(transport_budget.HTTPSConnection,'connect','network.connect')
    patch(transport_budget.HTTPSConnection,'getresponse','network.response_headers')
    transport_budget.addresses=traced('network.dns')(transport_budget.addresses)
    old_lease=transport_budget.HTTPSPool.connection
    @contextlib.contextmanager
    def lease(self,timeout):
        with span('transport.lease',peer=self.host) as item:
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


if __name__ == "__main__":
    SERVICE, MODULE = sys.argv[1:3]
    os.umask(0o077)
    OUT = Path("/diagnostic-output") / (SERVICE + ".jsonl")
    install()
