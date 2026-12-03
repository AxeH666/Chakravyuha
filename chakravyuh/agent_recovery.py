"""Separately approved replacement authority for the bounded native agent pilot.

The trusted local issuer keeps preallocated test credentials in the existing
private owner-state boundary. Broker evidence and receipts contain only public
bindings/digests. No uncertain issuance is dispatched again. Recovery never
changes a retired family back to active and never restores its delegations.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import secrets
import sqlite3
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import agent_authority as authority
from chakravyuh.agent_authority_runtime import read_private
from chakravyuh.agent_response import AgentBroker, PROOF_DOMAIN as RESTRICTION_PROOF_DOMAIN, PROOF_FIELDS as RESTRICTION_PROOF_FIELDS
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.decision_log import _decode, _private, _sync_directory
from chakravyuh.evidence import authentic, canonical, digest, signed
from chakravyuh.response_broker import Broker, BrokerDenied, identifier
from chakravyuh.sessions import fingerprint

ACTION='recover_agent_task'
POLICY=dict(version='agent-task-recovery-v1',actions=[ACTION],automatic=[],
            max_evidence_age_seconds=120,max_approval_seconds=60,
            scope='registered-native-api-session-family',outcome='AGENT_TASK_AUTHORITY_RECOVERED',
            resource_handle_fencing='NOT CLAIMED')
POLICY_ID=digest(POLICY)
DOMAIN=b'CHAKRAVYUH-AGENT-RECOVERY-BROKER-v1\0'
APPROVAL_DOMAIN=b'CHAKRAVYUH-AGENT-RECOVERY-APPROVAL-v1\0'
CHECKPOINT_DOMAIN=b'CHAKRAVYUH-AGENT-RECOVERY-CHECKPOINT-v1\0'
PREPARATION_DOMAIN=b'CHAKRAVYUH-AGENT-RECOVERY-PREPARATION-v1\0'
OWNER_DOMAIN=b'CHAKRAVYUH-AGENT-RECOVERY-OWNER-v1\0'
TICKET_DOMAIN=b'CHAKRAVYUH-AGENT-RECOVERY-TICKET-v1\0'
RECEIPT_DOMAIN=b'CHAKRAVYUH-AGENT-RECOVERY-RECEIPT-v1\0'
PROOF_DOMAIN=b'CHAKRAVYUH-AGENT-RECOVERY-PROOF-v1\0'
INTENT_FIELDS={'action','restriction_id','preparation_id','grant_id'}
PRE_FIELDS={'schema','candidate_id','restriction_id','scope_id','deployment','expected_roots',
            'root_task','replacement','credential_fingerprint','csrf_fingerprint','credential_expires_ns','issuer_challenge'}
OWNER_FIELDS={'schema','preparation_id','restriction_id','scope_id','expected_roots',
              'broker_challenge','issuer_challenge','starts_ns','expires_ns'}
TICKET_FIELDS={'schema','policy','request_id','intent','preparation','grant','approval','expires_ns'}
RECEIPT_FIELDS={'schema','request_id','candidate_id','preparation_id','scope_id','replacement',
                'new_family','new_session','new_task','credential_fingerprint','observed_ns'}
PROOF_FIELDS={'schema','request_id','policy','scope_id','receipt_id','observed_ns',
              'old_family','old_epoch','old_state','old_active_operations','new_family','new_session','new_task',
              'target_status','target_record_sha256','target_http_sha256','retired_status','retired_protected_bytes',
              'retired_http_sha256','delegate_status','delegate_protected_bytes','delegate_http_sha256',
              'sibling_family','sibling_task','sibling_status','sibling_record_sha256','sibling_http_sha256',
              'registry_sha256','native_registry_sha256'}


def finite(intent):
    return (isinstance(intent,dict) and set(intent)==INTENT_FIELDS and intent['action']==ACTION
            and all(identifier(intent[k],64) for k in INTENT_FIELDS-{'action'}))


def control_binding(*,owner,issuer,broker,operator,verifier,restriction):
    roles=dict(owner={owner.public_bytes_raw().hex()},issuer={issuer.public_bytes_raw().hex()},
        recovery_broker={broker.public_bytes_raw().hex()},restriction_broker={restriction.key.public_key().public_bytes_raw().hex()},
        operator={operator.public_bytes_raw().hex(),restriction.operator_key.public_bytes_raw().hex()},
        verifier={verifier.public_bytes_raw().hex(),restriction.verifier.public_bytes_raw().hex()},
        native_source={restriction.evidence_key.public_bytes_raw().hex()})
    seen=set()
    for keys in roles.values():
        if keys & seen:raise BrokerDenied('different recovery control roles require distinct keys')
        seen.update(keys)
    if seen & restriction.agent_public_keys():
        raise BrokerDenied('a current or archived agent key cannot be a recovery control key')
    return {name:sorted(keys) for name,keys in roles.items()}


def private_write(path,raw):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    _sync_directory(path.parent)


def replacement(preparation,old_scope,owner,deployment):
    """Only replace the retired A root; preserve B byte-for-byte in value."""
    old=authority.roots(old_scope['registry'],owner,deployment)
    new=authority.roots(preparation['replacement'],owner,deployment)
    before=old['roots'][old_scope['root_task']]
    after=new['roots'][preparation['root_task']]
    sibling=old['roots'][old_scope['sibling_task']]
    if (len(new['roots'])!=2 or new['roots'].get(sibling['task'])!=sibling
            or set(new['roots'])!={after['task'],sibling['task']}
            or set(new['agents'])!=set(old['agents'])
            or any(new['agents'][a]!=k for a,k in old['agents'].items() if a!=before['agent'])
            or after['key']==before['key'] or new['agents'][before['agent']]!=after['key']
            or any(after[k]!=before[k] for k in ('agent','principal','initiating_principal','resource','deployment','audience'))
            or any(after[k]==before[k] for k in ('key','execution','session','family','task'))
            or any(after[k]==sibling[k] for k in ('key','execution','session','family','task'))
            or after['epoch']!=1 or after['delegates']!=[]
            or preparation['expected_roots']!=digest(old_scope['registry'])
            or not identifier(preparation['candidate_id'])
            or not identifier(preparation['credential_fingerprint'],64)
            or not identifier(preparation['csrf_fingerprint'],64)
            or type(preparation['credential_expires_ns']) is not int
            or not after['expires_ns']<=preparation['credential_expires_ns']<=after['issued_ns']+300_000_000_000):
        raise BrokerDenied('recovery would revive or widen retired authority')
    return before,after,sibling


def material(intent,preparation,grant,*,owner,issuer,old_scope,deployment,now,
             broker_challenge=None,issuer_challenge=None,historical=False):
    if not finite(intent) or digest(preparation)!=intent['preparation_id'] or digest(grant)!=intent['grant_id']:
        raise BrokerDenied('finite exact recovery intent required')
    pre=authentic(preparation,issuer,domain=PREPARATION_DOMAIN)
    permit=authentic(grant,owner,domain=OWNER_DOMAIN)
    if (set(pre)!=PRE_FIELDS or pre['schema']!='agent-task-recovery-preparation-v1'
            or set(permit)!=OWNER_FIELDS or permit['schema']!='agent-task-recovery-owner-v1'
            or pre['restriction_id']!=intent['restriction_id'] or permit['restriction_id']!=intent['restriction_id']
            or pre['scope_id']!=digest(old_scope) or permit['scope_id']!=digest(old_scope)
            or pre['deployment']!=deployment or permit['preparation_id']!=digest(preparation)
            or permit['expected_roots']!=pre['expected_roots']
            or type(permit['starts_ns']) is not int or type(permit['expires_ns']) is not int
            or not 0<permit['expires_ns']-permit['starts_ns']<=60_000_000_000
            or not identifier(permit['broker_challenge']) or not identifier(permit['issuer_challenge'])
            or permit['issuer_challenge']!=pre['issuer_challenge']):
        raise BrokerDenied('owner recovery scope differs')
    before,after,sibling=replacement(pre,old_scope,owner,deployment)
    if not historical and (not permit['starts_ns']<=now<permit['expires_ns']
            or not after['issued_ns']<=now<after['expires_ns']
            or permit['broker_challenge']!=broker_challenge or permit['issuer_challenge']!=issuer_challenge):
        raise BrokerDenied('fresh broker and issuer owner recovery grant required')
    return pre,permit,before,after,sibling


def sql_stamp(ns):
    # Round down to native microsecond precision, never extend a deadline.
    return datetime(1970,1,1,tzinfo=timezone.utc)+timedelta(microseconds=ns//1000)


def restriction_scope(restriction,restriction_id,now):
    with restriction.lock:
        if not identifier(restriction_id,64):raise BrokerDenied('exact verified restriction required')
        row=restriction.db.execute('SELECT * FROM requests WHERE id=?',(restriction_id,)).fetchone()
        if not row or row['state']!='verified':raise BrokerDenied('verified scoped restriction required')
        intent=restriction._bound_payload(row,restriction_id)
        event,scope,roots=restriction.material(intent['evidence_id'],historical=True)
        result=_decode(row['result'])
        if result.get('outcome')!='AGENT_TASK_AUTHORITY_RESTRICTED':raise BrokerDenied('wrong restriction outcome')
        proof=authentic(result['proof'],restriction.verifier,domain=RESTRICTION_PROOF_DOMAIN)
        old=roots['roots'][scope['root_task']]
        if (set(proof)!=RESTRICTION_PROOF_FIELDS or proof['request_id']!=restriction_id
                or proof['policy']!=restriction.policy_id or proof['scope_id']!=digest(scope)
                or proof['registry_state']!='revoked' or proof['registry_epoch']!=old['epoch']+1
                or proof['target_status']!=403 or proof['target_protected_bytes']!=0
                or type(proof['observed_ns']) is not int
                or not 0<=now-proof['observed_ns']<=120_000_000_000):
            raise BrokerDenied('fresh independently verified restriction required')
        return scope

class RecoveryIssuer:
    """Trusted local controller with a durable fixed-credential dispatch claim.

    Its private credential bundle is owner state, not telemetry or a model
    response. This bounded local profile supplies no remote enrollment service.
    """
    def __init__(self,directory,*,key,broker_key,operator_key,store,registry,restriction):
        self.directory=Path(directory);_private(self.directory,directory=True)
        self.key,self.broker_key,self.operator_key=key,broker_key,operator_key
        self.store,self.registry,self.restriction=store,registry,restriction
        self.control_roles=control_binding(owner=store.owner,issuer=key.public_key(),broker=broker_key,
            operator=operator_key,verifier=restriction.verifier,restriction=restriction)
        path=self.directory/'issuer.sqlite'
        if path.exists() or path.is_symlink():_private(path)
        else:os.close(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600))
        self.clock=DeadlineEpoch();self.challenge=self.clock.challenge()
        self.db=sqlite3.connect(path.absolute().as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=2,check_same_thread=False)
        self.db.row_factory=sqlite3.Row
        self.db.executescript('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; '
            'CREATE TABLE IF NOT EXISTS recovery_candidates ('
            'id TEXT PRIMARY KEY, retired_family TEXT UNIQUE NOT NULL, restriction_id TEXT NOT NULL, '
            'scope TEXT NOT NULL, candidate TEXT NOT NULL, request TEXT UNIQUE, preparation TEXT, '
            'state TEXT NOT NULL); '
            'CREATE TABLE IF NOT EXISTS recovery_issuer_binding (id INTEGER PRIMARY KEY CHECK(id=1),value TEXT NOT NULL)')
        binding=digest(dict(keys=self.control_roles,deployment=store.deployment))
        self.db.execute('INSERT OR IGNORE INTO recovery_issuer_binding VALUES(1,?)',(binding,))
        if self.db.execute('SELECT value FROM recovery_issuer_binding WHERE id=1').fetchone()[0]!=binding:
            self.close();raise BrokerDenied('stored recovery issuer authority differs')

    def now(self):
        now=time.time_ns();self.clock.check(self.challenge,now+30_000_000_000);return now

    def scope(self,restriction_id):
        return restriction_scope(self.restriction,restriction_id,self.now())

    def prepare(self,restriction_id):
        """Preallocate once before owner signing; does not issue native access."""
        with self.store.guard():
            now=self.now();scope=self.scope(restriction_id)
            roots=authority.roots(scope['registry'],self.store.owner,self.store.deployment)
            old=roots['roots'][scope['root_task']]
            if digest(self.store.read())!=digest(scope['registry']):raise BrokerDenied('task registry already changed')
            existing=self.db.execute('SELECT * FROM recovery_candidates WHERE retired_family=?',(old['family'],)).fetchone()
            if existing:return self.preparation(existing['id'])
            if self.db.execute('SELECT count(*) FROM recovery_candidates').fetchone()[0]>=256:
                raise BrokerDenied('recovery candidate capacity reached')
            token,csrf=secrets.token_hex(32),secrets.token_hex(32)
            new_key=Ed25519PrivateKey.generate();candidate_id=secrets.token_hex(16)
            new=dict(old,key=new_key.public_key().public_bytes_raw().hex(),family=secrets.token_hex(16),
                session=secrets.token_hex(16),task=secrets.token_hex(16),execution=secrets.token_hex(16),epoch=1,
                issued_ns=now,expires_ns=now+180_000_000_000,delegates=[])
            secret=dict(schema='private-agent-recovery-credentials-v1',candidate_id=candidate_id,
                token=token,csrf=csrf,dispatch_key=new_key.private_bytes_raw().hex(),binding=new,
                credential_expires_ns=now+240_000_000_000)
            public=dict(candidate_id=candidate_id,root=new,credential_fingerprint=fingerprint(token),
                csrf_fingerprint=fingerprint(csrf),credential_expires_ns=secret['credential_expires_ns'])
            private_write(self.directory/(candidate_id+'.credential'),canonical(secret))
            self.db.execute('INSERT INTO recovery_candidates '
                '(id,retired_family,restriction_id,scope,candidate,state) VALUES (?,?,?,?,?,?)',
                (candidate_id,old['family'],restriction_id,canonical(scope).decode(),canonical(public).decode(),'prepared'))
            return self.preparation(candidate_id)

    def preparation(self,candidate_id):
        if not identifier(candidate_id):raise BrokerDenied('exact recovery candidate required')
        row=self.db.execute('SELECT * FROM recovery_candidates WHERE id=?',(candidate_id,)).fetchone()
        if not row or row['state']!='prepared':raise BrokerDenied('candidate is already claimed or absent')
        candidate=_decode(row['candidate']);scope=_decode(row['scope'])
        roots=authority.roots(scope['registry'],self.store.owner,self.store.deployment)
        old=roots['roots'][scope['root_task']];new=candidate['root']
        # Owner must sign the actual native registry separately. Return an
        # unsigned template, never a fabricated owner grant or native effect.
        values=dict(roots);values['roots']=dict(roots['roots']);values['agents']=dict(roots['agents'])
        del values['roots'][old['task']];values['roots'][new['task']]=new
        values['agents'][old['agent']]=new['key']
        return dict(candidate_id=candidate_id,restriction_id=row['restriction_id'],scope_id=digest(scope),
            deployment=self.store.deployment,expected_roots=digest(scope['registry']),root_task=new['task'],
            replacement_value=values,credential_fingerprint=candidate['credential_fingerprint'],
            csrf_fingerprint=candidate['csrf_fingerprint'],credential_expires_ns=candidate['credential_expires_ns'],
            issuer_challenge=self.challenge)

    def attest(self,candidate_id,replacement_envelope):
        if len(canonical(replacement_envelope))>16384:raise BrokerDenied('bounded owner replacement required')
        template=self.preparation(candidate_id)
        if authentic(replacement_envelope,self.store.owner,domain=authority.ROOT_DOMAIN)!=template.pop('replacement_value'):
            raise BrokerDenied('owner replacement differs from fixed preparation')
        return signed(dict(schema='agent-task-recovery-preparation-v1',**template,replacement=replacement_envelope),
                      self.key,domain=PREPARATION_DOMAIN)

    def dispatch(self,ticket):
        with self.store.guard():
            if len(canonical(ticket))>65536:raise BrokerDenied('bounded recovery ticket required')
            now=self.now();value=authentic(ticket,self.broker_key,domain=TICKET_DOMAIN)
            if (set(value)!=TICKET_FIELDS or value['schema']!='agent-task-recovery-ticket-v1'
                    or value['policy']!=POLICY_ID or not finite(value['intent'])
                    or value['request_id']!=hashlib.sha256(POLICY_ID.encode()+canonical(value['intent'])).hexdigest()
                    or type(value['expires_ns']) is not int or not now<value['expires_ns']<=now+30_000_000_000):
                raise BrokerDenied('finite fresh recovery ticket required')
            intent=value['intent'];scope=self.scope(intent['restriction_id'])
            pre,permit,old,new,sibling=material(intent,value['preparation'],value['grant'],owner=self.store.owner,
                issuer=self.key.public_key(),old_scope=scope,deployment=self.store.deployment,now=now,
                broker_challenge=value['grant']['value']['broker_challenge'],issuer_challenge=self.challenge)
            if new['key'] in {k for values in self.control_roles.values() for k in values}:
                raise BrokerDenied('an agent cannot receive a control-plane signing key')
            approval=authentic(value['approval'],self.operator_key,domain=APPROVAL_DOMAIN)
            if (set(approval)!={'request_id','policy','expires_ns','challenge'}
                    or approval['request_id']!=value['request_id'] or approval['policy']!=POLICY_ID
                    or approval['challenge']!=permit['broker_challenge']
                    or type(approval['expires_ns']) is not int or not now<approval['expires_ns']<=now+60_000_000_000
                    or value['expires_ns']>min(approval['expires_ns'],permit['expires_ns'])):
                raise BrokerDenied('separate exact recovery approval required')
            row=self.db.execute('SELECT * FROM recovery_candidates WHERE id=?',(pre['candidate_id'],)).fetchone()
            if not row or row['state']!='prepared' or row['restriction_id']!=intent['restriction_id']:
                raise BrokerDenied('recovery candidate already claimed or unknown')
            expected=self.attest(pre['candidate_id'],pre['replacement'])
            if expected!=value['preparation'] or digest(self.store.read())!=pre['expected_roots']:
                raise BrokerDenied('recovery preparation or owner revision changed')
            secret=_decode(read_private(self.directory/(pre['candidate_id']+'.credential'),16384))
            if (secret['binding']!=new or fingerprint(secret['token'])!=pre['credential_fingerprint']
                    or fingerprint(secret['csrf'])!=pre['csrf_fingerprint']
                    or Ed25519PrivateKey.from_private_bytes(bytes.fromhex(secret['dispatch_key'])).public_key().public_bytes_raw().hex()!=new['key']):
                raise BrokerDenied('private recovery credentials changed')
            # Commit a unique exact mapping BEFORE native issuance. A claimed
            # request is status-only forever, including after a lost reply.
            self.db.execute('BEGIN IMMEDIATE')
            try:
                changed=self.db.execute("UPDATE recovery_candidates SET state='claimed',request=?,preparation=? "
                    "WHERE id=? AND state='prepared'",(value['request_id'],canonical(value['preparation']).decode(),pre['candidate_id'])).rowcount
                if changed!=1:raise BrokerDenied('recovery claim lost')
                self.db.execute('COMMIT')
            except BaseException:self.db.execute('ROLLBACK');raise
            with self.registry.connect() as connection:
                principal=connection.execute('SELECT id,enabled,epoch FROM sessions.principals WHERE id=%s FOR SHARE',
                                             (old['principal'],)).fetchone()
                retired=connection.execute('SELECT principal,principal_epoch,epoch,state FROM sessions.families '
                    'WHERE id=%s FOR UPDATE',(old['family'],)).fetchone()
                if (not principal or not principal['enabled'] or not retired or retired['state']!='revoked'
                        or retired['epoch']!=old['epoch']+1 or retired['principal']!=old['principal']
                        or principal['epoch']!=retired['principal_epoch']):
                    raise BrokerDenied('retired native identity is not eligible for scoped recovery')
                self.now()
                if time.time_ns()>=min(value['expires_ns'],permit['expires_ns']):raise BrokerDenied('recovery dispatch elapsed')
                connection.execute('INSERT INTO sessions.families '
                    '(id,principal,principal_epoch,epoch,state,expires_at) VALUES (%s,%s,%s,1,\'active\',%s)',
                    (new['family'],old['principal'],principal['epoch'],sql_stamp(pre['credential_expires_ns'])))
                connection.execute('INSERT INTO sessions.credentials '
                    '(digest,csrf_digest,id,family,epoch,expires_at,parent) VALUES (%s,%s,%s,%s,1,%s,NULL)',
                    (pre['credential_fingerprint'],pre['csrf_fingerprint'],new['session'],new['family'],
                     sql_stamp(pre['credential_expires_ns'])))
                self.registry.audit(connection,old['principal'],'allowed',201,'login')
            self.now()
            if time.time_ns()>=min(value['expires_ns'],permit['expires_ns']):raise BrokerDenied('recovery install elapsed')
            self.store.replace(pre['expected_roots'],pre['replacement'])
            return self.status(value['request_id'])

    def status(self,request_id):
        """Read native state only; never dispatch, login or finish an installation."""
        if not identifier(request_id,64):raise BrokerDenied('exact recovery request required')
        with self.store.guard():
            now=self.now();row=self.db.execute('SELECT * FROM recovery_candidates WHERE request=?',(request_id,)).fetchone()
            if not row:return None
            pre=authentic(_decode(row['preparation']),self.key.public_key(),domain=PREPARATION_DOMAIN)
            candidate=_decode(row['candidate']);scope=_decode(row['scope'])
            new=authority.roots(pre['replacement'],self.store.owner,self.store.deployment)['roots'][pre['root_task']]
            if candidate['root']!=new:return None
            old=authority.roots(scope['registry'],self.store.owner,self.store.deployment)['roots'][scope['root_task']]
            with self.registry.connect() as connection:
                connection.execute('SET TRANSACTION READ ONLY')
                retired=connection.execute('SELECT principal,principal_epoch,epoch,state FROM sessions.families WHERE id=%s',(old['family'],)).fetchone()
                family=connection.execute('SELECT principal,principal_epoch,epoch,state,expires_at FROM sessions.families WHERE id=%s',(new['family'],)).fetchone()
                credential=connection.execute('SELECT digest,csrf_digest,id,family,epoch,revoked,expires_at '
                    'FROM sessions.credentials WHERE id=%s',(new['session'],)).fetchone()
                principal=connection.execute('SELECT enabled,epoch FROM sessions.principals WHERE id=%s',
                                             (old['principal'],)).fetchone()
            if (not retired or retired['principal']!=old['principal'] or retired['state']!='revoked'
                    or retired['epoch']!=old['epoch']+1 or not family or family['principal']!=new['principal']
                    or family['state']!='active' or family['epoch']!=1 or not credential or credential['revoked']
                    or not principal or not principal['enabled'] or principal['epoch']!=retired['principal_epoch']
                    or family['principal_epoch']!=principal['epoch']
                    or family['expires_at']!=sql_stamp(pre['credential_expires_ns'])
                    or credential['digest']!=pre['credential_fingerprint'] or credential['csrf_digest']!=pre['csrf_fingerprint']
                    or credential['family']!=new['family'] or credential['epoch']!=1
                    or credential['expires_at']!=sql_stamp(pre['credential_expires_ns'])
                    or not new['issued_ns']<=now<new['expires_ns']
                    or digest(self.store.read())!=digest(pre['replacement'])):
                return None
            return signed(dict(schema='agent-task-recovery-receipt-v1',request_id=request_id,
                candidate_id=pre['candidate_id'],preparation_id=digest(_decode(row['preparation'])),scope_id=digest(scope),
                replacement=digest(pre['replacement']),new_family=new['family'],new_session=new['session'],
                new_task=new['task'],credential_fingerprint=pre['credential_fingerprint'],observed_ns=now),
                self.key,domain=RECEIPT_DOMAIN)

    def close(self):
        self.db.close();self.clock.close()


class RecoveryBroker(Broker):
    """New owner grant plus a separate operator signature; no automatic recovery."""
    policy,policy_id=POLICY,POLICY_ID
    journal_domain,approval_domain=DOMAIN,APPROVAL_DOMAIN
    checkpoint_domain=CHECKPOINT_DOMAIN
    approval=AgentBroker.approval
    approve=AgentBroker.approve
    _verify_stored_approval=AgentBroker._verify_stored_approval

    def __init__(self,path,*,key,issuer_key,operator_key,verifier_key,store,restriction,transport,verify_effect):
        self.store,self.restriction,self.transport=store,restriction,transport
        self.issuer_key,self.verifier,self.verify_effect=issuer_key,verifier_key,verify_effect
        self.control_roles=control_binding(owner=store.owner,issuer=issuer_key,broker=key.public_key(),
            operator=operator_key,verifier=verifier_key,restriction=restriction)
        self.clock=DeadlineEpoch();self.challenge=self.clock.challenge()
        try:
            super().__init__(path,key=key,evidence_key=issuer_key,operator_key=operator_key,
                registry=None,targets={},verify_revocation=None,now_ns=self.now)
            self.db.executescript('CREATE TABLE IF NOT EXISTS recovery_dispatch '
                '(request TEXT PRIMARY KEY,ticket TEXT NOT NULL,scope TEXT NOT NULL); '
                'CREATE TABLE IF NOT EXISTS recovery_reservations '
                '(family TEXT PRIMARY KEY,request TEXT UNIQUE NOT NULL); '
                'CREATE TABLE IF NOT EXISTS recovery_broker_binding '
                '(id INTEGER PRIMARY KEY CHECK(id=1),value TEXT NOT NULL)')
            binding=digest(dict(keys=self.control_roles,deployment=store.deployment))
            self.db.execute('INSERT OR IGNORE INTO recovery_broker_binding VALUES(1,?)',(binding,))
            if self.db.execute('SELECT value FROM recovery_broker_binding WHERE id=1').fetchone()[0]!=binding:
                raise BrokerDenied('stored recovery broker authority differs')
        except BaseException:
            if hasattr(self,'db'):self.db.close()
            self.clock.close();raise

    def now(self):
        now=time.time_ns();self.clock.check(self.challenge,now+30_000_000_000);return now

    def _automatic(self,intent,event):return False
    def _safe_payload(self,intent):return intent if finite(intent) else {}
    def register_target(self,*args,**kwargs):raise BrokerDenied('recovery cannot register generic family actions')
    advance_target=register_target

    def ingest(self,envelope):
        if len(canonical(envelope))>32768:raise BrokerDenied('bounded recovery material required')
        value=envelope.get('value',{})
        if value.get('schema')=='agent-task-recovery-preparation-v1':
            value=authentic(envelope,self.issuer_key,domain=PREPARATION_DOMAIN)
            if set(value)!=PRE_FIELDS:raise BrokerDenied('finite native preparation required')
        elif value.get('schema')=='agent-task-recovery-owner-v1':
            value=authentic(envelope,self.store.owner,domain=OWNER_DOMAIN)
            if set(value)!=OWNER_FIELDS:raise BrokerDenied('finite owner recovery grant required')
        else:raise BrokerDenied('unknown recovery source')
        evidence_id=digest(envelope)
        with self.lock:
            if self.db.execute('SELECT count(*) FROM evidence').fetchone()[0]>=512:
                raise BrokerDenied('recovery evidence capacity reached')
            self.db.execute('INSERT OR IGNORE INTO evidence VALUES(?,?)',(evidence_id,canonical(envelope).decode()))
        return evidence_id

    def envelope(self,evidence_id):
        if not identifier(evidence_id,64):raise BrokerDenied('exact recovery evidence required')
        row=self.db.execute('SELECT value FROM evidence WHERE id=?',(evidence_id,)).fetchone()
        if not row or len(row['value'])>32768:raise BrokerDenied('bounded recovery evidence absent')
        envelope=_decode(row['value'])
        if digest(envelope)!=evidence_id:raise BrokerDenied('stored recovery evidence changed')
        return envelope

    def _context(self,intent):
        if not finite(intent):raise BrokerDenied('finite recovery intent required')
        scope=restriction_scope(self.restriction,intent['restriction_id'],self.now())
        values=material(intent,self.envelope(intent['preparation_id']),self.envelope(intent['grant_id']),
            owner=self.store.owner,issuer=self.issuer_key,old_scope=scope,deployment=self.store.deployment,
            now=self.now(),broker_challenge=self.challenge,issuer_challenge=self.transport.challenge)
        if values[3]['key'] in {k for keys in self.control_roles.values() for k in keys}:
            raise BrokerDenied('an agent cannot receive a control-plane signing key')
        if digest(self.store.read())!=values[0]['expected_roots']:raise BrokerDenied('owner task revision changed')
        return scope,values

    def describe(self,request_id):
        with self.lock:
            row=self.db.execute('SELECT * FROM requests WHERE id=?',(request_id,)).fetchone()
            if not row:raise BrokerDenied('unknown recovery request')
            intent=self._bound_payload(row,request_id)
            if not finite(intent):raise BrokerDenied('historical recovery intent invalid')
            return dict(self.get(request_id),intent=intent)

    def execute(self,request_id):
        with self.store.guard(),self.lock:
            self.now();row=self.db.execute('SELECT * FROM requests WHERE id=?',(request_id,)).fetchone()
            if not row or row['state']!='approved':return self.get(request_id)
            try:
                intent=self._bound_payload(row,request_id);scope,values=self._context(intent)
                if not row['approval']:raise BrokerDenied('separate recovery operator approval required')
                self._verify_stored_approval(request_id,row['approval'])
                preparation,grant=self.envelope(intent['preparation_id']),self.envelope(intent['grant_id'])
                deadline=min(self.now()+15_000_000_000,grant['value']['expires_ns'],
                             _decode(row['approval'])['value']['expires_ns'])
                ticket=signed(dict(schema='agent-task-recovery-ticket-v1',policy=POLICY_ID,
                    request_id=request_id,intent=intent,preparation=preparation,grant=grant,
                    approval=_decode(row['approval']),expires_ns=deadline),self.key,domain=TICKET_DOMAIN)
            except (KeyError,TypeError,ValueError):
                self._transition(request_id,'stale',dict(dispatched=False,reason='recovery_authority_no_longer_valid'))
                return self.get(request_id)
            self.db.execute('BEGIN IMMEDIATE')
            try:
                if self.db.execute('SELECT request FROM recovery_reservations WHERE family=?',
                    (values[2]['family'],)).fetchone():raise BrokerDenied('retired family already reserved')
                self.db.execute('INSERT INTO recovery_reservations VALUES(?,?)',(values[2]['family'],request_id))
                self.db.execute('INSERT INTO recovery_dispatch VALUES(?,?,?)',
                    (request_id,canonical(ticket).decode(),canonical(scope).decode()))
                changed=self.db.execute("UPDATE requests SET state='executing' WHERE id=? AND state='approved'",
                                        (request_id,)).rowcount
                if changed!=1:raise BrokerDenied('recovery dispatch state changed')
                self._event(request_id,'executing',dict(ticket_id=digest(ticket),candidate_id=values[0]['candidate_id']))
                self.db.execute('COMMIT')
            except BaseException:self.db.execute('ROLLBACK');raise
            try:
                self.transport.dispatch(ticket)
            except Exception:
                self._transition(request_id,'executing',dict(dispatched=True,effect='UNKNOWN',
                    reason='recovery_reply_unverified; status-only reconciliation required'))
                return self.get(request_id)
            return self.reconcile(request_id)

    def reconcile(self,request_id):
        with self.store.guard(),self.lock:
            row=self.db.execute('SELECT * FROM requests WHERE id=?',(request_id,)).fetchone()
            if not row or row['state'] not in {'executing','executed','verified'}:return self.get(request_id)
            try:
                archive=self.db.execute('SELECT ticket,scope FROM recovery_dispatch WHERE request=?',(request_id,)).fetchone()
                if not archive or len(archive['ticket'])>65536 or len(archive['scope'])>32768:
                    raise BrokerDenied('bounded recovery dispatch archive absent')
                ticket=authentic(_decode(archive['ticket']),self.key.public_key(),domain=TICKET_DOMAIN)
                intent=self._bound_payload(row,request_id);scope=_decode(archive['scope'])
                if ticket['intent']!=intent or ticket['request_id']!=request_id:raise BrokerDenied('recovery archive changed')
                pre,permit,old,new,sibling=material(intent,ticket['preparation'],ticket['grant'],owner=self.store.owner,
                    issuer=self.issuer_key,old_scope=scope,deployment=self.store.deployment,now=self.now(),historical=True)
                receipt=self.transport.status(request_id)
                if receipt is None:raise BrokerDenied('native recovery delivery remains UNKNOWN')
                native=authentic(receipt,self.issuer_key,domain=RECEIPT_DOMAIN)
                now=self.now()
                if (set(native)!=RECEIPT_FIELDS or native['schema']!='agent-task-recovery-receipt-v1'
                        or native['request_id']!=request_id or native['candidate_id']!=pre['candidate_id']
                        or native['preparation_id']!=intent['preparation_id'] or native['scope_id']!=digest(scope)
                        or native['replacement']!=digest(pre['replacement'])
                        or any(native['new_'+k]!=new[k] for k in ('family','session','task'))
                        or native['credential_fingerprint']!=pre['credential_fingerprint']
                        or type(native['observed_ns']) is not int or not 0<=now-native['observed_ns']<=5_000_000_000):
                    raise BrokerDenied('native recovery receipt differs')
                if row['state']!='verified':
                    self._transition(request_id,'executed',dict(issuer_receipt=receipt,
                        reason='native_issuance_and_policy_observed; independent_effect_pending'))
                envelope=self.verify_effect(request_id,intent,scope,pre,receipt)
                if len(canonical(envelope))>8192:raise BrokerDenied('bounded independent recovery proof required')
                proof=authentic(envelope,self.verifier,domain=PROOF_DOMAIN)
                now=self.now()
                if (set(proof)!=PROOF_FIELDS or proof['schema']!='agent-task-recovery-proof-v1'
                        or proof['request_id']!=request_id or proof['policy']!=POLICY_ID
                        or proof['scope_id']!=digest(scope) or proof['receipt_id']!=digest(receipt)
                        or type(proof['observed_ns']) is not int or not 0<=now-proof['observed_ns']<=5_000_000_000
                        or proof['old_family']!=old['family'] or proof['old_state']!='revoked'
                        or type(proof['old_epoch']) is not int or proof['old_epoch']!=old['epoch']+1
                        or type(proof['old_active_operations']) is not int or proof['old_active_operations']!=0
                        or any(proof['new_'+k]!=new[k] for k in ('family','session','task'))
                        or type(proof['target_status']) is not int or proof['target_status']!=200
                        or proof['target_record_sha256']!=scope['record_digests'][old['resource']]
                        or type(proof['retired_status']) is not int or proof['retired_status']!=403
                        or type(proof['retired_protected_bytes']) is not int or proof['retired_protected_bytes']!=0
                        or proof['sibling_family']!=sibling['family'] or proof['sibling_task']!=sibling['task']
                        or type(proof['sibling_status']) is not int or proof['sibling_status']!=200
                        or proof['sibling_record_sha256']!=scope['record_digests'][sibling['resource']]
                        or proof['registry_sha256']!=digest(pre['replacement'])
                        or not all(identifier(proof[k],64) for k in ('target_http_sha256','retired_http_sha256',
                                                                   'sibling_http_sha256','native_registry_sha256'))):
                    raise BrokerDenied('independent recovery effect incomplete')
                if scope['delegation'] is None:
                    if any(proof[k] is not None for k in ('delegate_status','delegate_protected_bytes','delegate_http_sha256')):
                        raise BrokerDenied('unregistered retired delegation')
                elif (type(proof['delegate_status']) is not int or proof['delegate_status']!=403
                        or type(proof['delegate_protected_bytes']) is not int or proof['delegate_protected_bytes']!=0
                        or not identifier(proof['delegate_http_sha256'],64)):
                    raise BrokerDenied('old delegated authority is not fenced')
                self._transition(request_id,'verified',dict(outcome=POLICY['outcome'],scope=POLICY['scope'],
                    issuer_receipt=receipt,proof=envelope,retired_family=old['family'],new_family=new['family'],
                    resource_handle_fencing='NOT CLAIMED',delegation='old delegations remain retired'))
            except Exception:
                if row['state']=='verified':
                    self._transition(request_id,'executed',dict(reason='fresh_recovery_verification_unavailable'))
            return self.get(request_id)

    def close(self):self.db.close();self.clock.close()
