"""Loopback TLS operator facade over existing independent controls.

Bearer roles and incident grants are owner configuration. Model output never
enters this authentication or approval path. No policy, target-registration,
filesystem, shell, Vault-decrypt or success-marking endpoint exists.
"""
from dataclasses import dataclass
import hashlib
import hmac
import http.server
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import threading
import time

from chakravyuh import backup_store as files
from chakravyuh.drona import decode
from chakravyuh.evidence import canonical
from chakravyuh.feed_health import FeedHealth
from chakravyuh.incident_report import html_report, digest
from chakravyuh.inventory import Inventory, READ_SECONDS, RelationshipScope, remaining
from chakravyuh.response_broker import Broker, BrokerDenied, identifier
from runtime.transport import TLSServer

AUDIT_DOMAIN = b"CHAKRAVYUH-OPERATOR-AUDIT-v1\0"
CUSTOMER_ROLES = {'requester', 'approver', 'recovery'}
INCIDENT_ROUTE = re.compile(
    r'/api/incidents/([a-f0-9]{32})/(report|report.html|actions|view|request|reconcile|approve|execute|reset|run)')


class APIError(ValueError):
    def __init__(self, status, reason): self.status, self.reason = status, reason


@dataclass(frozen=True)
class Account:
    name: str
    token_sha256: str
    role: str
    incidents: frozenset
    expires_ns: int
    system_grants: frozenset = frozenset()
    relationship_scopes: tuple[RelationshipScope, ...] = ()


@dataclass(frozen=True)
class Incident:
    id: str
    report: object  # trusted owner snapshot/verification callback
    broker: object = None
    requests: frozenset = frozenset()
    reset: object = None  # fixed disposable instance adapter; never client target
    view: object = None  # evidence-backed owner read model; no model side effects
    runner: object = None  # owner-created finite native scenario catalogue
    customer_workflow: str | None = None


def customer_role(incident, operation):
    if operation == 'approve':
        return 'approver'
    if operation in {'request', 'execute', 'reconcile'}:
        return 'recovery' if incident.customer_workflow == 'recovery' else 'requester'
    return None


def customer_broker(incident):
    key = incident.broker.key.public_key().public_bytes_raw().hex()
    return digest(key), digest([incident.customer_workflow, incident.broker.policy_id, key])


def incident_broker_key(incident):
    if incident.broker is None:
        return None
    return digest(incident.broker.key.public_key().public_bytes_raw().hex())


def validate_incidents(incidents):
    registered, scopes = {}, set()
    owners, revisions = {}, {}
    for incident in incidents:
        if (not identifier(incident.id) or incident.id in registered
                or not isinstance(incident.requests, frozenset)
                or any(not identifier(r, 64) for r in incident.requests)):
            raise ValueError("incident registration")
        if incident.customer_workflow is not None:
            from chakravyuh.agent_recovery import RecoveryBroker

            if (incident.customer_workflow not in {'response', 'recovery'}
                    or not isinstance(incident.broker, Broker) or incident.reset is not None or incident.runner is not None
                    or (incident.customer_workflow == 'recovery') != isinstance(incident.broker, RecoveryBroker)):
                raise ValueError("customer workflow registration")
        report = incident.report
        system_id = getattr(report, 'system_id', None)
        if system_id is not None:
            if not identifier(system_id) or owners.setdefault(system_id, report.system_owner) != report.system_owner:
                raise ValueError("conflicting registered system identity")
            for revision, identity in report.registration_revisions.items():
                if revisions.setdefault((system_id, revision), identity) != identity:
                    raise ValueError("conflicting signed registration revision")
        owned = set(getattr(report, 'scope_ids', ()))
        if incident.broker is not None:
            owned.add('broker-key:' + incident.broker.key.public_key().public_bytes_raw().hex())
        if incident.runner is not None:
            owned.add('scenario-runner:'+str(incident.runner.directory))
        if scopes & owned: raise ValueError("incident source streams must not overlap")
        scopes.update(owned); registered[incident.id] = incident
    if len(registered) > 100: raise ValueError("incident registry")
    return registered


def operator_tls(certificate, private_key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(certificate, private_key)
    return context


class OperatorAPI:
    def __init__(self, directory, *, accounts, incidents, audit_key, certificate, private_key, port=0, dashboard=False, inventory=None, feed_health=None):
        self.directory = files.private(Path(directory).absolute(), directory=True)
        self.accounts = tuple(accounts); self.incidents = validate_incidents(incidents)
        self.inventory = Inventory() if inventory is None else inventory
        if not isinstance(self.inventory, Inventory): raise ValueError("inventory source registry")
        if feed_health is not None and not isinstance(feed_health, FeedHealth):
            raise ValueError("invalid feed health journal")
        self.feed_health = feed_health
        self.assets = {}
        if dashboard:
            root = Path(__file__).resolve().parents[1] / 'web'
            for route, name, mime in (('/', 'index.html', 'text/html; charset=utf-8'),
                    ('/app.js', 'app.js', 'text/javascript; charset=utf-8'),
                    ('/app.css', 'app.css', 'text/css; charset=utf-8')):
                raw = (root/name).read_bytes()
                if len(raw) > 262144: raise ValueError("dashboard asset bound")
                if route == '/' and dashboard == 'historical':
                    if raw.count(b'<body>') != 1:
                        raise ValueError('historical dashboard body marker')
                    raw = raw.replace(b'<body>', b'<body data-console-profile="historical">')
                self.assets[route] = (raw,mime)
        seen, names = set(), set()
        customer = any(incident.customer_workflow is not None for incident in self.incidents.values())
        for a in self.accounts:
            if (not re.fullmatch('[a-zA-Z0-9_.-]{1,64}', a.name) or not identifier(a.token_sha256,64)
                    or a.token_sha256 in seen or a.role not in {'viewer','operator'} | CUSTOMER_ROLES
                    or (customer and a.name in names)
                    or not isinstance(a.incidents,frozenset) or not a.incidents <= self.incidents.keys()
                    or not self.inventory.permits(a.system_grants)
                    or not self.inventory.permits_relationship_scopes(a.system_grants, a.relationship_scopes)
                    or (a.relationship_scopes and a.incidents)
                    or type(a.expires_ns) is not int): raise ValueError("account registry")
            seen.add(a.token_sha256)
            names.add(a.name)
        context = operator_tls(certificate, private_key)
        self.key = audit_key; self.lock = threading.RLock(); self.mutation = threading.Lock()
        path = self.directory/'operator.sqlite'
        if path.exists(): files.private(path)
        else: files.write(path,b'')
        self.db = sqlite3.connect(path,timeout=2,isolation_level=None,check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript('''PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS journal(sequence INTEGER NOT NULL,incident TEXT NOT NULL,envelope TEXT NOT NULL, PRIMARY KEY(incident,sequence));
            CREATE TABLE IF NOT EXISTS mutations(id TEXT PRIMARY KEY, incident TEXT NOT NULL, actor TEXT NOT NULL,
                operation TEXT NOT NULL, body_hash TEXT NOT NULL, result TEXT);
            CREATE TABLE IF NOT EXISTS customer_requests(
                incident TEXT NOT NULL, request TEXT NOT NULL, broker TEXT NOT NULL,
                requester TEXT NOT NULL, approver TEXT, PRIMARY KEY(incident,request));
            CREATE TABLE IF NOT EXISTS customer_workflows(
                incident TEXT PRIMARY KEY, broker_key TEXT NOT NULL UNIQUE, binding TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS legacy_inflight(
                operation_id TEXT PRIMARY KEY, incident TEXT NOT NULL, broker_key TEXT);''')
        columns={r[1] for r in self.db.execute('PRAGMA table_info(journal)')}
        if columns!={'sequence','incident','envelope'}: self.db.close();raise ValueError('operator audit schema mismatch')
        try:
            self.pin_customer_workflows()
        except Exception:
            self.db.close()
            raise
        api = self
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*_): pass
            def dispatch(self):
                try:
                    # Duplicate credentials/framing and cross-origin calls fail
                    # before loading any incident or performing a native action.
                    for field in ('Authorization','Content-Length','Content-Type','Origin','Host','X-Chakra-Request'):
                        if len(self.headers.get_all(field,[])) > 1: raise APIError(400,'duplicate header')
                    if self.headers.get('Host') != api.authority: raise APIError(403,'host denied')
                    origin = self.headers.get('Origin')
                    if origin is not None and origin != api.origin: raise APIError(403,'origin denied')
                    if self.headers.get('Transfer-Encoding'): raise APIError(400,'framing denied')
                    if self.command=='GET' and self.path in api.assets:
                        if self.headers.get('Content-Length') not in (None,'0'): raise APIError(400,'unexpected body')
                        raw,mime=api.assets[self.path]; self.reply(200,raw,mime,True); return
                    account = api.authenticate(self.headers.get('Authorization',''))
                    body = None
                    if self.command == 'POST':
                        if self.headers.get('X-Chakra-Request') != '1': raise APIError(403,'request marker required')
                        if self.headers.get('Content-Type') != 'application/json': raise APIError(415,'JSON required')
                        length = self.headers.get('Content-Length','')
                        if not length.isdecimal() or not 0 < int(length) <= 16384: raise APIError(400,'body bound')
                        body = decode(self.rfile.read(int(length)),16384)
                    elif self.headers.get('Content-Length') not in (None,'0'): raise APIError(400,'unexpected body')
                    if not self.path.startswith('/api/inventory') and (
                            self.command=='GET' or account.role=='operator'
                            or (self.command=='POST' and api.customer_post(account, self.path))):
                        self.server.extend_export(self.connection)
                    status, value, content_type = api.dispatch(account,self.command,self.path,body)
                except APIError as error:
                    status,value,content_type=error.status,{'state':'unknown' if error.status==503 else 'denied','reason':error.reason},'application/json'
                except (ValueError,TypeError,KeyError):
                    status,value,content_type=400,{'state':'denied','reason':'invalid request'},'application/json'
                except Exception:
                    status,value,content_type=503,{'state':'unknown','reason':'dependency or evidence unavailable'},'application/json'
                self.reply(status,value,content_type)
            def reply(self,status,value,content_type,asset=False):
                raw = value if isinstance(value,bytes) else canonical(value)
                self.send_response(status); self.send_header('Content-Type',content_type)
                self.send_header('Content-Length',str(len(raw))); self.send_header('Cache-Control','no-store')
                self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Referrer-Policy','no-referrer')
                self.send_header('Content-Security-Policy',("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'" if asset else "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"))
                self.end_headers(); self.wfile.write(raw)
            do_GET=do_POST=do_PUT=do_DELETE=do_OPTIONS=dispatch
        self.server = TLSServer(('127.0.0.1',port),Handler)
        self.server.context = context
        self.port=self.server.server_address[1]; self.authority=f'localhost:{self.port}'; self.origin='https://'+self.authority
        self.thread=None

    def start(self):
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True); self.thread.start()

    def close(self):
        if self.thread: self.server.shutdown(); self.thread.join(timeout=5)
        self.server.server_close()
        with self.lock: self.db.close()

    def journal(self,incident=None):
        with self.lock:
            if incident is None:
                rows=self.db.execute('SELECT envelope FROM journal ORDER BY incident,sequence')
            else:
                rows=self.db.execute('SELECT envelope FROM journal WHERE incident=? ORDER BY sequence',(incident,))
            return [json.loads(r[0]) for r in rows]

    def authenticate(self, header):
        if not re.fullmatch('Bearer [a-f0-9]{64}',header): raise APIError(401,'authentication required')
        hashed=hashlib.sha256(header[7:].encode()).hexdigest(); matched=None
        for account in self.accounts:
            if hmac.compare_digest(hashed,account.token_sha256): matched=account
        if matched is None or matched.expires_ns <= time.time_ns(): raise APIError(401,'authentication required')
        return matched

    def _audit(self,actor,incident,operation,state,reference):
        row=self.db.execute('SELECT sequence,envelope FROM journal WHERE incident=? ORDER BY sequence DESC LIMIT 1',(incident,)).fetchone()
        sequence=row['sequence']+1 if row else 1
        if sequence>8192: raise APIError(503,'operator audit capacity')
        value={'sequence':sequence,'previous':hashlib.sha256(row['envelope'].encode()).hexdigest() if row else '0'*64,
            'recorded_ns':time.time_ns(),'actor':actor,'incident':incident,'operation':operation,'state':state,'reference':reference}
        envelope={'value':value,'signature':self.key.sign(AUDIT_DOMAIN+canonical(value)).hex()}
        self.db.execute('INSERT INTO journal VALUES (?,?,?)',(sequence,incident,canonical(envelope).decode()))

    def archive(self,incident):
        try: report=incident.report() # callback must independently verify pinned sources
        except Exception as error: raise APIError(503,'incident evidence unavailable') from error
        if report['value']['incident_id'] != incident.id: raise APIError(503,'incident evidence mismatch')
        raw=canonical(report)
        if len(raw)>8*1024*1024: raise APIError(503,'report capacity')
        path=self.directory/(hashlib.sha256(raw).hexdigest()+'.json')
        if path.exists():
            if files.private(path).read_bytes()!=raw: raise APIError(503,'archive mismatch')
        else: files.write(path,raw)
        return report

    def relationship_read(self, account, identity, start=None, *, minimize=False):
        if (not any(account is registered for registered in self.accounts) or account.expires_ns <= time.time_ns()
                or not self.inventory.permits_relationship_scopes(account.system_grants, account.relationship_scopes)):
            raise PermissionError('inventory scope denied')
        scope = next((scope.objects for scope in account.relationship_scopes if scope.identity == identity), None)
        return self.inventory.relationship_view(account.system_grants, identity, start, visible=scope, minimize=minimize)

    def pin_customer_workflows(self):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            for incident in self.incidents.values():
                key = incident_broker_key(incident)
                matches = self.db.execute('SELECT incident,broker_key,binding FROM customer_workflows '
                                          'WHERE incident=? OR broker_key=?', (incident.id, key)).fetchall()
                if incident.customer_workflow is None:
                    if matches:
                        raise ValueError('customer workflow cannot be registered as legacy')
                    continue
                record = (incident.id, *customer_broker(incident))
                if self.db.execute('SELECT 1 FROM legacy_inflight WHERE incident=? OR broker_key=?',
                                   (incident.id, key)).fetchone():
                    raise ValueError('legacy mutation requires completion or reconciliation')
                if matches:
                    if [tuple(row) for row in matches] != [record]:
                        raise ValueError('customer workflow binding changed')
                else:
                    if self.db.execute('SELECT 1 FROM mutations WHERE incident=? AND result IS NULL',
                                       (incident.id,)).fetchone():
                        raise ValueError('legacy mutation requires completion or reconciliation')
                    self.db.execute('INSERT INTO customer_workflows VALUES (?,?,?)', record)
            self.db.execute('COMMIT')
        except Exception:
            self.db.execute('ROLLBACK')
            raise

    def customer_post(self, account, route):
        match = INCIDENT_ROUTE.fullmatch(route)
        if match is None or match[1] not in account.incidents:
            return False
        incident = self.incidents[match[1]]
        return incident.customer_workflow is not None and account.role == customer_role(incident, match[2])

    def require_legacy_workflow(self, incident):
        key = incident_broker_key(incident)
        if self.db.execute('SELECT 1 FROM customer_workflows WHERE incident=? OR broker_key=?',
                           (incident.id, key)).fetchone():
            raise APIError(403, 'customer workflow required')
        return key

    def check_customer_request(self, incident, account, operation, request_id):
        _, broker = customer_broker(incident)
        current = self.db.execute('SELECT * FROM customer_requests WHERE incident=? AND request=?',
                                  (incident.id, request_id)).fetchone()
        if operation == 'request':
            if current is not None:
                raise APIError(409, 'customer request already recorded')
            return broker, current
        if current is None or current['broker'] != broker:
            raise APIError(403, 'customer request required')
        if operation == 'approve':
            if current['requester'] == account.name or current['approver'] is not None:
                raise APIError(403, 'independent customer approval required')
        elif (current['requester'] != account.name
                or (operation == 'execute' and current['approver'] in (None, account.name))):
            raise APIError(403, 'customer requester and separate approval required')
        return broker, current

    def dispatch(self,account,method,path,body):
        if method == 'GET' and path == '/api/inventory':
            return 200, self.inventory.describe(account.system_grants,
                                                include_bindings=not account.relationship_scopes), 'application/json'
        relationships = re.fullmatch(
            r'/api/inventory/([a-f0-9]{64})/([a-f0-9]{32})/(relationships|analysis-context)(?:\?start=([a-f0-9]{64}))?',
            path)
        if method == 'GET' and relationships:
            owner, system, view, start = relationships.groups()
            identity = owner, system
            minimized = view == 'analysis-context'
            try:
                result = self.relationship_read(account, identity, start, minimize=minimized)
            except PermissionError as error:
                raise APIError(403, 'inventory system denied') from error
            except LookupError as error:
                raise APIError(404, 'relationship view unavailable') from error
            if minimized:
                from chakravyuh.drona import relationship_context
                result = relationship_context(result)
            return 200, result, 'application/json'
        feed_path = re.fullmatch(r'/api/inventory/([a-f0-9]{64})/([a-f0-9]{32})/feeds', path)
        if method == 'GET' and feed_path:
            identity = feed_path.groups()
            if account.relationship_scopes or identity not in account.system_grants:
                raise APIError(403, 'inventory system denied')
            if self.feed_health is None:
                raise APIError(503, 'feed health unavailable')
            deadline = time.monotonic() + READ_SECONDS
            binding = self.inventory.require_current_registration(identity, deadline)
            result = self.feed_health.describe(identity, binding, timeout=remaining(deadline))
            remaining(deadline)
            return 200, result, 'application/json'
        if method == 'GET' and path == '/api/systems':
            systems = {}
            for incident_id in sorted(account.incidents):
                system_id = getattr(self.incidents[incident_id].report, 'system_id', None)
                if system_id is not None:
                    if not identifier(system_id):
                        raise APIError(503, 'invalid registered system identity')
                    systems.setdefault(system_id, []).append(incident_id)
            result = {'systems': systems}
            labels = {}
            for system_id, grants in systems.items():
                names = {getattr(self.incidents[i].report, 'system_label', None) for i in grants}
                if len(names) == 1 and None not in names:
                    labels[system_id] = names.pop()
            if labels:
                result['labels'] = labels
            return 200, result, 'application/json'
        if method=='GET' and path=='/api/incidents':
            return 200,{'incidents':sorted(account.incidents),'role':account.role,'product_acceptance':'INCOMPLETE'},'application/json'
        exported=re.fullmatch(r'/api/incidents/([a-f0-9]{32})/scenario-reports/([a-f0-9]{32})',path)
        if exported:
            incident_id,run_id=exported.groups()
            if incident_id not in account.incidents:raise APIError(403,'incident access denied')
            runner=self.incidents[incident_id].runner
            if method!='GET' or runner is None:raise APIError(404,'scenario report unavailable')
            return 200,runner.export(run_id),'application/json'
        match=INCIDENT_ROUTE.fullmatch(path)
        if not match: raise APIError(404,'route unavailable')
        incident_id,operation=match.groups()
        if incident_id not in account.incidents: raise APIError(403,'incident access denied')
        incident=self.incidents[incident_id]
        if method=='GET' and operation=='view':
            if incident.view is None: raise APIError(503,'read model unavailable')
            try: value=incident.view()
            except Exception as error: raise APIError(503,'read model evidence unavailable') from error
            if value.get('incident_id')!=incident_id: raise APIError(503,'read model identity mismatch')
            if incident.runner is not None:value=dict(value,scenario_runner=incident.runner.status())
            value=dict(value,controls={'reset_expected_instance':getattr(incident.reset,'descriptor',{}).get('id')})
            return 200,value,'application/json'
        if method=='GET' and operation in {'report','report.html'}:
            with self.lock: report=self.archive(incident)
            return 200,html_report(report) if operation=='report.html' else report,'text/html; charset=utf-8' if operation=='report.html' else 'application/json'
        if method=='GET' and operation=='actions':
            return 200,{'actions':[incident.broker.describe(r) for r in sorted(incident.requests)] if incident.broker else [],
                'observation':'historical; explicit reconciliation required for current outcomes'},'application/json'
        if method!='POST' or operation not in {'request','approve','execute','reconcile','reset','run'}:
            raise APIError(405,'method denied')
        customer = incident.customer_workflow is not None
        if customer:
            if (account.role != customer_role(incident, operation)
                    or not any(account is registered for registered in self.accounts)):
                raise APIError(403, 'customer operation denied')
        elif operation == 'request' or account.role != 'operator':
            raise APIError(403,'operator required')
        expected={'operation_id','expected_instance'} if operation=='reset' else {'operation_id','request_id'}
        if operation=='run':expected={'operation_id','scenario'}
        if operation=='approve': expected.add('approval')
        if not isinstance(body,dict) or set(body)!=expected or not identifier(body['operation_id']): raise APIError(400,'finite operation required')
        if operation not in {'reset','run'} and (incident.broker is None or body['request_id'] not in incident.requests): raise APIError(403,'request outside incident')
        if operation=='run':
            from chakravyuh.scenario_runner import plan
            if incident.runner is None:raise APIError(403,'scenario runner unavailable')
            plan(body['scenario'])
            if not identifier(body['operation_id'],32):raise APIError(400,'scenario operation identity')
        if operation=='reset' and (incident.reset is None or not identifier(body['expected_instance'])): raise APIError(403,'reset unavailable')
        # Preserve signed integer values beyond JavaScript's safe range.
        # Browser submits the original bounded JSON text; Python decodes it.
        if operation=='approve' and isinstance(body['approval'],str):
            body=dict(body,approval=decode(body['approval'],8192))
        if not self.mutation.acquire(blocking=False): raise APIError(409,'operator mutation in progress')
        try:
            with self.lock:
                if account.expires_ns <= time.time_ns(): raise APIError(401,'authentication required')
                if not customer:
                    self.require_legacy_workflow(incident)
                row=self.db.execute('SELECT * FROM mutations WHERE id=?',(body['operation_id'],)).fetchone()
                if row:
                    if (row['incident'],row['actor'],row['operation'],row['body_hash'])!=(incident_id,account.name,operation,digest(body)):
                        raise APIError(409,'operation identity conflict')
                    return 200,json.loads(row['result']) if row['result'] else {'state':'unknown','reason':'prior dispatch requires reconciliation'},'application/json'
                if customer:
                    broker, customer_request = self.check_customer_request(incident, account, operation, body['request_id'])
                # Reserve both the begin and final audit slots before side effects.
                if self.db.execute('SELECT count(*) FROM journal').fetchone()[0]>8190: raise APIError(503,'operator audit capacity')
                if operation=='reset': self.archive(incident) # retain before destructive disposable reset
                self.db.execute('BEGIN IMMEDIATE')
                try:
                    if not customer:
                        legacy_key = self.require_legacy_workflow(incident)
                        self.db.execute('INSERT INTO legacy_inflight VALUES (?,?,?)',
                                        (body['operation_id'], incident_id, legacy_key))
                    self.db.execute('INSERT INTO mutations VALUES (?,?,?,?,?,NULL)',(body['operation_id'],incident_id,account.name,operation,digest(body)))
                    self._audit(account.name,incident_id,operation,'requested',body['operation_id']);self.db.execute('COMMIT')
                except Exception:
                    self.db.execute('ROLLBACK');raise
            # Archiving and durable audit writes can outlast the authenticated account.
            # Keep the claim and journal the denial so a retry cannot dispatch it.
            expired = account.expires_ns <= time.time_ns()
            try:
                if expired: result={'state':'denied','reason':'account expired before dispatch'}
                elif operation=='run':result=incident.runner.start(body['scenario'],body['operation_id'])
                elif operation=='reset': result=incident.reset(body['expected_instance'])
                elif operation=='request':
                    request = incident.broker.describe(body['request_id'])
                    if request['state'] != 'awaiting_approval':
                        raise BrokerDenied('customer registration requires a pending signed approval')
                    result = {'state': 'requested', 'request_id': body['request_id']}
                elif operation=='approve': result=incident.broker.approve(body['request_id'],body['approval'])
                elif operation=='execute': result=incident.broker.execute(body['request_id'])
                else:
                    result=incident.broker.reconcile(body['request_id'])
                    if not customer:
                        result=dict(result,observed_at_ns=time.time_ns(),observation='reconciliation completed; inspect state and proof')
                    elif result['state'] == 'approved' and customer_request['approver'] is None:
                        result={'state':'unknown', 'broker_state':'approved',
                                'reason':'customer approval record incomplete; native recovery and reconciliation required'}
                    else:
                        result=dict(result,observation='broker status; current effect requires native proof')
            except BrokerDenied: result={'state':'denied','reason':'independent broker refused'}
            except Exception: result={'state':'unknown','reason':'native result unavailable; reconcile before retry'}
            with self.lock:
                self.db.execute('BEGIN IMMEDIATE')
                try:
                    if customer and operation == 'request' and result['state'] == 'requested':
                        self.db.execute('INSERT INTO customer_requests VALUES (?,?,?,?,NULL)',
                                        (incident_id, body['request_id'], broker, account.name))
                    if customer and operation == 'approve' and result['state'] == 'approved':
                        updated = self.db.execute('UPDATE customer_requests SET approver=? '
                            'WHERE incident=? AND request=? AND broker=? AND approver IS NULL',
                            (account.name, incident_id, body['request_id'], broker))
                        if updated.rowcount != 1:
                            raise APIError(503, 'approval requires reconciliation')
                    self.db.execute('UPDATE mutations SET result=? WHERE id=?',(canonical(result).decode(),body['operation_id']))
                    if not customer and result.get('state') not in {'unknown', 'started', 'running', 'executing', 'executed'}:
                        self.db.execute('DELETE FROM legacy_inflight WHERE operation_id=?', (body['operation_id'],))
                    self._audit(account.name,incident_id,operation,'returned',digest(result));self.db.execute('COMMIT')
                except Exception:
                    self.db.execute('ROLLBACK');raise
            if expired: raise APIError(401,'authentication required')
            return 200,result,'application/json'
        finally: self.mutation.release()
