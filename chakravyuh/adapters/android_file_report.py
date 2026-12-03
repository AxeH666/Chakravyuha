"""Bounded, read-only ChakraView projection of the enrolled Android file.

The owner pins source identities. Report/capture signatures confer no file
permission. Native effects need the original writer, verifier and broker proof.
"""
from contextlib import closing
from copy import deepcopy
from datetime import datetime
from fcntl import LOCK_EX, flock
import os
from pathlib import Path
import re
import sqlite3
import threading
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh.adapters import android_file_policy as policy
from chakravyuh.adapters.android_file_evidence import NATIVE, NATIVE_FIELDS, native_proof
from chakravyuh.adapters.android_file_registration import verify_registration
from chakravyuh.adapters.android_file_cohort import COUNT,manifest_value,seal_value,verify_sealed_bundle
from chakravyuh.adapters.workload import check, distinct_keys
from chakravyuh.dashboard import DashboardView
from chakravyuh.decision_log import DecisionLog, STATE_DOMAIN, _decode, _private
from chakravyuh.evidence import canonical, digest
from chakravyuh.incident_report import Source, ReportDenied, build, verify, verify_stream
from chakravyuh.response_broker import BrokerDenied, identifier

REGISTRATION = b'CHAKRAVYUH-ANDROID-FILE-REPORT-REGISTRATION-v1\0'
CAPTURE = b'CHAKRAVYUH-ANDROID-FILE-REPORT-CAPTURE-v1\0'
REG_FIELDS = {'schema','incident_id','file_registration','scope','bootstrap','mode','keys','capture_public','report_public'}
MODES = {'HISTORICAL_REPLAY','LIVE_DEVICE','OFF_DEVICE_FIXTURE'}
MAX_RECORDS = 512
FRESH_NS = 15_000_000_000
NOTE_STATES = {'clock_continuity_lost','native_qualification_blocked','owner_progression_cpp01','missing_native_receipt','transport_unavailable'}
BROKER_FIELDS = {'sequence','previous','request_id','state','policy','recorded_ns','detail'}
BROKER_STATES = {'requested','denied','awaiting_approval','approved','executing','executed','verified','stale'}


def number(value):
    return type(value) is int and 0 <= value < 2**63


def tail(entries):
    return {'count':len(entries),'head':digest(entries[-1]) if entries else '0'*64}


def state_valid(value, scope):
    return (isinstance(value,dict) and set(value)==policy.STATE_FIELDS
        and value['scope_id']==digest(scope) and number(value['revision'])
        and type(value['allowed']) is bool and value['phase'] in ('ungranted','granted','revoked')
        and (value['last_request'] is None or identifier(value['last_request'],64))
        and (value['issuer_epoch'] is None or identifier(value['issuer_epoch']))
        and number(value['access_until_ns']))


def registration(envelope, owner):
    value = check(envelope, owner, REGISTRATION, REG_FIELDS)
    if (value['schema'] != 'android-file-report-v1' or not identifier(value['incident_id'])
            or value['mode'] not in MODES or not identifier(value['bootstrap'],64)
            or not isinstance(value['keys'],dict) or set(value['keys']) != {'owner','operator','broker','writer','verifier'}
            or any(not identifier(k,64) for k in (*value['keys'].values(),value['capture_public'],value['report_public']))):
        raise ReportDenied('file report registration differs')
    keys = {k:Ed25519PublicKey.from_public_bytes(bytes.fromhex(v)) for k,v in value['keys'].items()}
    if keys['owner'].public_bytes_raw() != owner.public_bytes_raw():
        raise ReportDenied('file report enrollment owner differs')
    distinct_keys([*keys.values(),*(Ed25519PublicKey.from_public_bytes(bytes.fromhex(value[k]))
                                  for k in ('capture_public','report_public'))])
    enrolled = verify_registration(value['file_registration'],owner)
    expected = policy.scope_for(value['file_registration'],owner,value['scope']['client_sha256'])
    if value['scope'] != expected:
        raise ReportDenied('file report capability differs from enrollment')
    binding = {k:v for k,v in enrolled.items() if k != 'invitation_nonce'}
    return value,keys,binding


def read_capture(path, public):
    """Read existing journal/tip with public keys, without a signing constructor."""
    path = _private(Path(path).absolute())
    _private(path.parent,directory=True)
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        raw = db.execute('SELECT envelope FROM tip WHERE id=1').fetchone()
        if raw is None or len(raw[0]) > 8192:raise ReportDenied('file capture tip unavailable')
        tip = check(_decode(raw[0]),public,STATE_DOMAIN,
                    {'schema','domain','public_key','sequence','bytes','tail','legacy_sha256'})
        if (tip['schema'] != 'decision-journal-v1' or tip['domain'] != CAPTURE.hex()
                or tip['public_key'] != public.public_bytes_raw().hex() or tip['legacy_sha256'] is not None
                or type(tip['sequence']) is not int or not 0 <= tip['sequence'] <= MAX_RECORDS):
            raise ReportDenied('file capture checkpoint differs')
        rows = db.execute('SELECT envelope FROM journal ORDER BY sequence LIMIT ?', (MAX_RECORDS+1,)).fetchall()
        if len(rows)>MAX_RECORDS or any(len(row[0])>8192 for row in rows):
            raise ReportDenied('file capture capacity')
        entries = [_decode(row[0]) for row in rows]
        if tip['sequence'] != len(entries) or tip['bytes'] != sum(len(canonical(e)) for e in entries):
            raise ReportDenied('file capture truncated or changed')
        verify_stream(entries,public,CAPTURE,{'count':tip['sequence'],'head':tip['tail']})
        return entries


class FileVerifier:
    """Public keys only; never owns broker, writer, verifier or client credentials."""
    def __init__(self,envelope,owner):
        self.envelope,self.owner = deepcopy(envelope),owner
        self.value,self.keys,self.binding = registration(self.envelope,owner)
        self.scope = self.value['scope']
        self.id,self.system_id = self.value['incident_id'],self.binding['system_id']
        self.system_owner = owner.public_bytes_raw().hex()
        self.registration_revisions = {self.binding['revision']:digest(self.value['file_registration'])}
        self.system_label = 'Enrolled Android file'
        self.capture_public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.value['capture_public']))
        self.report_public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.value['report_public']))
        self.sources = {
            'android_file_capture':Source(self.capture_public,CAPTURE,'runtime',self._captured),
            'android_file_broker':Source(self.keys['broker'],policy.DOMAIN,'runtime',self._broker),
        }
        self.scope_ids = frozenset(s.domain.hex()+':'+s.key.public_bytes_raw().hex() for s in self.sources.values())

    def _native(self,envelope):
        value = check(envelope,self.keys['verifier'],NATIVE,NATIVE_FIELDS)
        phone = value['phone']
        fields = {'session','binding','policy_revision','iphone_denials','last_denied_client','last_denied_path',
                  'reads','denials','anonymous_denials','grant_revision','issuer_epoch','authority_connected',
                  'iphone_reads','laptop_reads','last_iphone_read_path'}
        if (value['scope_id'] != digest(self.scope) or value['binding'] != digest(self.binding)
                or value['policy_revision'] != self.value['bootstrap'] or value['tls_sha256'] != self.binding['tls_sha256']
                or not number(value['recorded_ns']) or not isinstance(phone,dict)
                or set(phone) not in (fields,fields|{'laptop_denials','other_denials'})
                or phone['binding'] != digest(self.binding) or phone['policy_revision'] != self.value['bootstrap']
                or not identifier(phone['session']) or not identifier(phone['issuer_epoch'])
                or type(phone['authority_connected']) is not bool
                or any(not number(phone[k]) for k in ('reads','denials','anonymous_denials','iphone_denials',
                    'iphone_reads','laptop_reads','grant_revision',*({'laptop_denials','other_denials'} & phone.keys())))
                or phone['last_denied_client'] not in ('','iphone','main-laptop','anonymous','policy-authority')
                or any(not (phone[k]=='' or re.fullmatch('/probe/[a-f0-9]{32}',phone[k]))
                       for k in ('last_denied_path','last_iphone_read_path'))
                or value['laptop'] != dict(status=200,response_bytes=4096,sha256=self.scope['file_sha256'])):
            raise ReportDenied('file native observation scope or controls differ')
        stale = value['stale']
        if stale is not None and (not isinstance(stale,dict)
                or set(stale) != {'grant','status','response_bytes','sha256','origin'}
                or not identifier(stale['grant'],64) or type(stale['status']) is not int
                or not 100<=stale['status']<=599 or not number(stale['response_bytes']) or stale['response_bytes']>4096
                or (stale['sha256'] is not None and not identifier(stale['sha256'],64))
                or stale['origin'] != 'trusted-Windows-verifier-using-named-client-certificate'):
            raise ReportDenied('file retired-reference observation differs')
        return value

    def _iphone(self,row):
        base = {'slot','client','path','binding','policy_revision','utc','passed'}
        success = base|{'status','response_bytes','sha256','expected'}
        forms=(success,base|{'error'},success|{'elapsed_ns'},base|{'error','elapsed_ns'})
        if (not isinstance(row,dict) or set(row) not in forms
                or type(row['slot']) is not int or not 1<=row['slot']<=50 or row['client']!='iphone'
                or not isinstance(row['path'],str) or not re.fullmatch('/probe/[a-f0-9]{32}',row['path'])
                or row['binding']!=digest(self.binding) or row['policy_revision']!=self.value['bootstrap']
                or type(row['passed']) is not bool or not isinstance(row['utc'],str) or len(row['utc'])>40):
            raise ReportDenied('bounded file client observation required')
        if 'elapsed_ns' in row and not number(row['elapsed_ns']):raise ReportDenied('client observation duration differs')
        parsed=datetime.fromisoformat(row['utc'])
        if parsed.tzinfo is None or parsed.utcoffset().total_seconds()!=0:
            raise ReportDenied('client observation UTC required')
        if 'error' in row:
            if row['passed'] or row['error'] not in {'TimeoutError','ConnectionRefusedError','ConnectionResetError',
                    'OSError','SSLError','SSLCertVerificationError','ValueError','IncompleteRead'}:
                raise ReportDenied('file client error schema')
        elif (type(row['status']) is not int or not 100<=row['status']<=599
                or not number(row['response_bytes']) or row['response_bytes']>4096
                or row['expected'] not in ('allowed','denied')
                or (row['sha256'] is not None and not identifier(row['sha256'],64))):
            raise ReportDenied('file client byte observation differs')
        return row

    def payload(self,kind,payload):
        if kind=='native':self._native(payload)
        elif kind=='iphone':self._iphone(payload)
        elif kind=='ticket':
            verify_at = payload['value']['grant']['value']['starts_ns']
            policy.verify_ticket(payload,self.keys,self.scope,verify_at)
            pre=payload['value']['preflight']['value']
            if (not state_valid({k:pre[k] for k in policy.STATE_FIELDS},self.scope)
                    or any(not identifier(pre[k]) for k in ('writer_epoch','live_issuer_epoch'))
                    or not number(pre['observed_ns'])
                    or any(not number(payload['value']['grant']['value'][k])
                           for k in ('starts_ns','expires_ns','access_until_ns','expected_revision'))
                    or not number(payload['value']['expires_ns'])
                    or not number(payload['value']['approval']['value']['expires_ns'])):
                raise ReportDenied('file preflight state differs')
        elif kind=='receipt':
            value=check(payload,self.keys['writer'],policy.RECEIPT,policy.RECEIPT_FIELDS)
            if (value['scope_id']!=digest(self.scope) or not number(value['completed_ns'])
                    or not identifier(value['request_id'],64) or not identifier(value['ticket_id'],64)
                    or not number(value['before_revision']) or not state_valid(value['state'],self.scope)):
                raise ReportDenied('file writer scope differs')
        elif kind=='proof':
            value=check(payload,self.keys['verifier'],policy.PROOF,policy.PROOF_FIELDS)
            if (value['scope_id']!=digest(self.scope) or not number(value['observed_ns'])
                    or any(not identifier(value[k],64) for k in ('request_id','receipt_id','native_receipt_sha256'))
                    or not identifier(value['issuer_epoch']) or not number(value['revision'])
                    or type(value['retired_authority_denied']) is not bool
                    or any(type(value[k]) is not int or not 100<=value[k]<=599 for k in ('target_status','sibling_status'))
                    or any(not number(value[k]) or value[k]>4096 for k in ('target_bytes','sibling_bytes'))
                    or any(value[k] is not None and not identifier(value[k],64) for k in ('target_sha256','sibling_sha256'))):
                raise ReportDenied('file proof scope differs')
        elif kind=='broker_checkpoint':
            value=check(payload,self.keys['broker'],policy.CHECKPOINT,{'policy','count','head','recorded_ns'})
            if value['policy']!=policy.POLICY_ID or not number(value['count']) or value['count']>MAX_RECORDS or not identifier(value['head'],64) or not number(value['recorded_ns']):
                raise ReportDenied('file broker checkpoint differs')
        elif kind=='joined_proof':
            if (not isinstance(payload,dict) or set(payload)!={'proof','before','after','iphone_paths'}
                    or any(not identifier(payload[k],64) for k in ('proof','before','after'))
                    or not isinstance(payload['iphone_paths'],list) or len(payload['iphone_paths'])!=3
                    or len(set(payload['iphone_paths']))!=3
                    or any(not isinstance(p,str) or not re.fullmatch('/probe/[a-f0-9]{32}',p) for p in payload['iphone_paths'])):
                raise ReportDenied('file proof join references differ')
        elif kind=='qualification':
            if (not isinstance(payload,dict) or set(payload)!={'state','source_sha256'}
                    or payload['state'] not in NOTE_STATES or not identifier(payload['source_sha256'],64)):
                raise ReportDenied('finite qualification note required')
        elif kind=='cohort_manifest':manifest_value(payload,self)
        elif kind=='cohort_join':
            fields={'manifest','ticket','receipt','baseline','native','iphone_paths','seal'}
            if (not isinstance(payload,dict) or set(payload)!=fields
                    or any(not identifier(payload[k],64) for k in ('manifest','ticket','receipt','baseline'))
                    or not isinstance(payload['native'],list) or len(payload['native'])!=COUNT
                    or any(not identifier(k,64) for k in payload['native']) or len(set(payload['native']))!=COUNT
                    or not isinstance(payload['iphone_paths'],list) or len(payload['iphone_paths'])!=COUNT
                    or any(not isinstance(k,str) or not re.fullmatch('/probe/[a-f0-9]{32}',k) for k in payload['iphone_paths'])
                    or len(set(payload['iphone_paths']))!=COUNT):
                raise ReportDenied('complete bounded cohort references required')
            seal_value(payload['seal'],self)
        else:raise ReportDenied('unknown file evidence kind')
        return True

    def _captured(self,value):
        if (not isinstance(value,dict) or set(value)!={'sequence','previous','decision'}
                or not number(value['sequence']) or not identifier(value['previous'],64)):
            return False
        event=value['decision']
        return (isinstance(event,dict) and set(event)=={'kind','recorded_ns','payload'}
                and number(event['recorded_ns']) and self.payload(event['kind'],event['payload']))

    def _broker(self,value):
        if (not isinstance(value,dict) or set(value)!=BROKER_FIELDS or value['policy']!=policy.POLICY_ID
                or not identifier(value['request_id'],64) or not identifier(value['previous'],64)
                or not number(value['sequence']) or not number(value['recorded_ns'])
                or value['state'] not in BROKER_STATES or not isinstance(value['detail'],dict)):
            return False
        options={'authority':{'deterministic-policy','operator-signature'},'verification':{
            'expected_effect','expired_access_denied','retired_issuer_access_denied','expired_dispatch_absent'},
            'effect':{'not_applied'},'action':set(policy.POLICY['actions'])}
        hashes={'proposal_sha256','ticket_sha256','receipt_sha256','proof_sha256','absence_sha256'}
        for key,item in value['detail'].items():
            if key in hashes:
                if not identifier(item,64):return False
            elif key=='dispatched':
                if type(item) is not bool:return False
            elif key not in options or item not in options[key]:return False
        return True

    def history(self,artifacts):
        captured=artifacts['android_file_capture']['entries'];journal=artifacts['android_file_broker']['entries']
        groups={}
        for envelope in captured:
            event=envelope['value']['decision'];groups.setdefault(event['kind'],{})[digest(event['payload'])]=event['payload']
        checkpoints=list(groups.get('broker_checkpoint',{}).values())
        broker_pinned=bool(checkpoints)
        if checkpoints:
            latest=checkpoints[-1]['value']
            if tail(journal)!={k:latest[k] for k in ('count','head')}:
                raise ReportDenied('file broker journal and signed checkpoint differ')
        elif journal:
            raise ReportDenied('file broker checkpoint missing')
        native=groups.get('native',{});iphone={p['path']:p for p in groups.get('iphone',{}).values()}
        if len(iphone)!=len(groups.get('iphone',{})):
            raise ReportDenied('conflicting file client request evidence')
        tickets={p['value']['request_id']:p for p in groups.get('ticket',{}).values()}
        joins={p['proof']:p for p in groups.get('joined_proof',{}).values()}
        verified={};outcomes=[]
        for envelope in journal:
            row=envelope['value'];rid=row['request_id']
            if row['state']!='verified':continue
            try:
                detail=row['detail'];ticket=tickets[rid];grant=ticket['value']['grant']['value']
                receipt=groups['receipt'][detail['receipt_sha256']];proof=groups['proof'][detail['proof_sha256']]
                join=joins[digest(proof)]
                prior=tickets.get(grant['recovery_of']) if grant['action']==policy.RECOVER else None
                if grant['action']==policy.RECOVER and (grant['recovery_of'] not in verified
                        or verified[grant['recovery_of']]!=policy.REVOKE):
                    raise ReportDenied('file recovery lacks verified revocation')
                result=native_proof(ticket_envelope=ticket,writer_receipt=receipt,
                    before=native[join['before']],after=native[join['after']],
                    iphone=[iphone[p] for p in join['iphone_paths']],keys=self.keys,scope=self.scope,
                    binding_id=digest(self.binding),policy_revision=self.value['bootstrap'],
                    tls_sha256=self.binding['tls_sha256'],revocation=prior,observed_ns=proof['value']['observed_ns'])
                expected='retired_issuer_access_denied' if (grant['action']!=policy.REVOKE and result['issuer_epoch']!=grant['issuer_epoch']) else 'expired_access_denied' if (grant['action']!=policy.REVOKE and result['observed_ns']>=grant['access_until_ns']) else 'expected_effect'
                if (proof['value']!=result or detail!={'action':grant['action'],'receipt_sha256':digest(receipt),
                        'proof_sha256':digest(proof),'verification':expected}
                        or not 0<=row['recorded_ns']-result['observed_ns']<=30_000_000_000):
                    raise ReportDenied('file broker result and joined effect differ')
                approved=[e['value'] for e in journal if e['value']['request_id']==rid and e['value']['state']=='approved']
                dispatched=[e['value'] for e in journal if e['value']['request_id']==rid and e['value']['state']=='executing']
                if (len(approved)!=1 or approved[0]['detail']!={'authority':'operator-signature'}
                        or len(dispatched)!=1 or dispatched[0]['detail']!={'ticket_sha256':digest(ticket)}
                        or not approved[0]['recorded_ns']<=dispatched[0]['recorded_ns']<=receipt['value']['completed_ns']<=result['observed_ns']):
                    raise ReportDenied('file approval and dispatch chronology differs')
                verified[rid]=grant['action']
                label={policy.GRANT:'FILE_GRANT_EFFECT_VERIFIED',policy.REVOKE:'FILE_REVOCATION_VERIFIED',policy.RECOVER:'FILE_RECOVERY_VERIFIED'}[grant['action']]
                if expected!='expected_effect':label=expected.upper()
                outcomes.append(dict(request_id=rid,recorded_ns=row['recorded_ns'],outcome=label,evidence_id=digest(envelope)))
            except (KeyError,TypeError,ValueError) as error:
                raise ReportDenied('file effect lacks complete independently signed evidence') from error
        self.cohorts(groups)
        return groups,outcomes,broker_pinned

    def cohorts(self,groups):
        results=[]
        iphones={row['path']:row for row in groups.get('iphone',{}).values()}
        for join in groups.get('cohort_join',{}).values():
            try:
                bundle=dict(manifest=groups['cohort_manifest'][join['manifest']],ticket=groups['ticket'][join['ticket']],
                    receipt=groups['receipt'][join['receipt']],baseline=groups['native'][join['baseline']],
                    snapshots=[groups['native'][key] for key in join['native']],
                    client_rows=[iphones[path] for path in join['iphone_paths']],seal=join['seal'])
                results.append(verify_sealed_bundle(bundle,self))
            except (KeyError,TypeError,ValueError) as error:
                raise ReportDenied('cohort lacks complete original matched sources') from error
        if len({r['cohort_id'] for r in results})!=len(results):
            raise ReportDenied('conflicting cohort source joins')
        return results

    def verify_download(self,document,pinned_tails):
        if set(pinned_tails)!=set(self.sources):raise ReportDenied('file report source pins missing')
        result=verify(document,self.report_public,self.sources,pinned_tails)
        if document['value']['incident_id']!=self.id:raise ReportDenied('file incident differs')
        self.history(document['value']['artifacts'])
        return dict(result,mode=self.value['mode'])


class FileCapture(DecisionLog):
    domain=CAPTURE

    def __init__(self,path,key,verifier):
        if key.public_key().public_bytes_raw()!=verifier.capture_public.public_bytes_raw():
            raise ReportDenied('file capture identity differs')
        self.verifier=verifier
        super().__init__(path,key)

    def record(self,kind,payload):
        self.verifier.payload(kind,payload)
        lock_path=self.path.with_suffix('.append.lock')
        descriptor=os.open(lock_path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            _private(lock_path)
            flock(descriptor,LOCK_EX)
            if len(self.entries())>=MAX_RECORDS:raise ReportDenied('file capture capacity')
            return self.append(dict(kind=kind,recorded_ns=time.time_ns(),payload=deepcopy(payload)))
        finally:os.close(descriptor)


class FileReport(FileVerifier):
    def __init__(self,envelope,owner,*,report_key,capture_loader,broker_loader,now_ns=time.time_ns):
        super().__init__(envelope,owner)
        if report_key.public_key().public_bytes_raw()!=self.report_public.public_bytes_raw():
            raise ReportDenied('file report signer differs')
        self.report_key,self.capture_loader,self.broker_loader=report_key,capture_loader,broker_loader
        self.lock,self.last_tails=threading.RLock(),{}
        self.now_ns=now_ns

    def __call__(self):
        with self.lock:
            entries={'android_file_capture':self.capture_loader(),'android_file_broker':self.broker_loader()}
            if any(not isinstance(rows,list) or len(rows)>MAX_RECORDS for rows in entries.values()):
                raise ReportDenied('file evidence capacity')
            for name,rows in entries.items():
                source=self.sources[name];current=tail(rows)
                verify_stream(rows,source.key,source.domain,current)
                if any(source.validate(e['value']) is not True for e in rows):raise ReportDenied('file evidence redaction gate')
                old=self.last_tails.get(name)
                if old and (len(rows)<old['count'] or (old['count'] and digest(rows[old['count']-1])!=old['head'])):
                    raise ReportDenied('file evidence rolled back')
            snapshots={name:{'entries':rows,'tail':tail(rows)} for name,rows in entries.items()}
            self.history(snapshots)
            document=build(self.id,snapshots,self.sources,self.report_key)
            pins={name:item['tail'] for name,item in snapshots.items()}
            self.verify_download(document,pins)
            self.last_tails=pins
            return document

    def view(self):
        document=self()
        fixed=lambda:document
        fixed.id,fixed.sources=self.id,self.sources
        view=DashboardView(fixed)()
        captured={digest(e):e['value']['decision'] for e in document['value']['artifacts']['android_file_capture']['entries']}
        for row in view['timeline']:
            if row['source']!='android_file_capture':continue
            event=captured[row['evidence_id']];kind=event['kind'];payload=event['payload']
            row['captured_ns']=event['recorded_ns']
            if kind=='native':
                row.update(kind='file control observation',recorded_ns=payload['value']['recorded_ns'],status=payload['value']['laptop']['status'])
            elif kind=='iphone':
                row.update(kind='external client observation',recorded_ns=int(datetime.fromisoformat(payload['utc']).timestamp()*10**9),
                    status=payload.get('status'),outcome=payload.get('error','recorded'))
            elif kind=='qualification':row.update(kind='qualification annotation',outcome='configured · '+payload['state'])
            elif kind in ('receipt','proof','broker_checkpoint'):
                value=payload['value'];row.update(recorded_ns=value.get('completed_ns',value.get('observed_ns',value.get('recorded_ns'))),outcome='signed evidence')
            else:row['outcome']='captured evidence'
        groups,outcomes,pinned=self.history(document['value']['artifacts'])
        native=list(groups.get('native',{}).values())
        latest_envelope=max(native,key=lambda p:p['value']['recorded_ns']) if native else None
        latest=latest_envelope['value'] if latest_envelope else None
        observed=latest['recorded_ns'] if latest else None
        mode=self.value['mode'];age=self.now_ns()-observed if observed is not None else None
        fresh=(mode=='LIVE_DEVICE' and age is not None and 0<=age<=FRESH_NS)
        notes=list(groups.get('qualification',{}).values())
        blocked=any(n['state'] in {'clock_continuity_lost','native_qualification_blocked'} for n in notes)
        if blocked:fresh=False
        status='replay' if mode=='HISTORICAL_REPLAY' else 'unknown' if mode=='OFF_DEVICE_FIXTURE' or observed is None or blocked else 'fresh' if fresh else 'stale'
        view.update(mode=mode,observed_at_ns=observed,freshness=dict(status=status,event_ns=observed,stale_after_ns=FRESH_NS))
        phone=deepcopy(latest['phone']) if latest else None
        view['adapter']={'technology':'android','capability':'private_file_read','registration':{
            'system_id':self.system_id,'revision':self.binding['revision'],
            'registration_sha256':digest(self.value['file_registration']),'project':self.system_label,'relationships':[]},
            'components':[],'verified_outcomes':outcomes if mode!='OFF_DEVICE_FIXTURE' else [],
            'scope':'One enrolled personal-profile installation and one synthetic private file.',
            'observation':'Historical byte/control observations confer no current access. Source timestamps and import times differ; no cross-device order or latency is inferred. Native management and full Stage 1 remain unqualified.',
            'current_state':'unknown','stale_after_seconds':15,
            'file':{'resource_id':self.binding['resource_id'],'installation_key_sha256':self.binding['installation_key_sha256'],
                'client_sha256':self.scope['client_sha256'],'operation':'read','file_bytes':4096,
                'file_sha256':self.scope['file_sha256'],'bootstrap':self.value['bootstrap'],
                'last_phone':phone,'last_control':deepcopy(latest['laptop']) if latest else None,
                'native_observations':len(native),'broker_source':'pinned' if pinned else 'missing checkpoint',
                'matched_cohorts':self.cohorts(groups),
                'qualification':'BLOCKED' if blocked else 'NOT TESTED','notes':notes,
                'counter_integrity':'legacy attribution ambiguous' if phone and phone['last_denied_client']=='main-laptop' and 'laptop_denials' not in phone else 'not independently qualified',
                'actions':[{'request_id':e['value']['request_id'],'state':e['value']['state'],
                    'recorded_ns':e['value']['recorded_ns'],'evidence_id':digest(e)} for e in document['value']['artifacts']['android_file_broker']['entries']]}}
        view['analysis']={'status':'unavailable','narrative':'No DRONA provider is attached to this bounded file report.',
            'uncertainty':'No model recommendation accepted.','recommendations':[],'provider_response_received':False}
        return view
