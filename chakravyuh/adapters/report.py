"""Incident-owned adapter evidence using the existing journal/export contracts.

Keys, source loaders, registrations and verifier are owner configuration. No
HTTP evidence uploads or client-selected paths, targets or success assertions.
Large proofs are stored as three bounded sample records plus their original
signed seal. Reconstruction preserves the original verifier signature.
"""

import copy
import json
import threading
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh.adapters import docker, registry, workload as w
from chakravyuh.dashboard import DashboardView
from chakravyuh.decision_log import DecisionLog
from chakravyuh.evidence import canonical, digest
from chakravyuh.incident_report import Source, build, verify, verify_stream, ReportDenied
from chakravyuh.response_broker import BrokerDenied

DOMAIN = b'CHAKRAVYUH-ADAPTER-INCIDENT-CAPTURE-v1\0'
PROOF_FIELDS = {'schema','request_id','registration_sha256','preflight_id','receipt_sha256',
                'probe_config_sha256','samples','recorded_ns'}
SAMPLE_FIELDS = {'recorded_ns','target','control','native','siblings'}
BROKER_FIELDS = {'sequence','previous','request_id','state','policy','recorded_ns','detail'}
DETAIL_FIELDS = {'proposal_sha256','authority','reason','dispatched','effect','action','native_id',
                 'window_id','window_sha256','receipt_sha256','outcome','scope',
                 'verification_sha256','intrusion_detection','credential_revocation'}
DETAIL_VALUES = {
    'authority':{'deterministic-policy','operator-signature'},
    'reason':{'context_or_approval_invalid','target_or_window_already_reserved',
              'dispatch_result_unverified','fresh_independent_verification_unavailable'},
    'effect':{'unknown','awaiting_independent_verification'},
    'action':{'stop_registered_workload'},'outcome':{'WORKLOAD_INSTANCE_STOPPED'},
    'scope':{'authorized_lab_suspension'},'intrusion_detection':{'not_established'},
    'credential_revocation':{'not_asserted'},
}


def tail(entries):
    return {'count':len(entries),'head':digest(entries[-1]) if entries else '0'*64}


class Capture(DecisionLog):
    domain = DOMAIN

    def record(self, kind, envelope):
        if kind not in {'registration','window','approval','preflight','receipt','intent'}:
            raise ReportDenied('capture kind')
        return self.append({'kind':kind,'recorded_ns':time.time_ns(),'envelope':envelope})

    def proof(self, proof):
        """Each native sample fits the established 8KiB entry limit in the MVP.

        A partial append remains partial evidence; it cannot become a seal.
        """
        identity = digest(proof)
        value = copy.deepcopy(proof['value'])
        samples = value.pop('samples')
        if len(samples) != 3:
            raise ReportDenied('three proof samples required')
        records = []
        for index,sample in enumerate(samples):
            records.append(self.append({'kind':'verification_sample','recorded_ns':sample['recorded_ns'],
                'proof_sha256':identity,'index':index,'sample':sample}))
        return self.append({'kind':'verification_seal','recorded_ns':value['recorded_ns'],
            'proof_sha256':identity,'metadata':value,'signature':proof['signature'],
            'samples':[digest(record['value']['decision']['sample']) for record in records]})


class AdapterVerifier:
    """Offline reader configured with public keys and registrations only."""
    def __init__(self, *, incident_id, keys, registrations, capture_public, report_public):
        if not registry.identifier(incident_id):
            raise ReportDenied('incident identity')
        self.id,self.keys,self.report_public = incident_id,dict(keys),report_public
        if set(keys) != {'owner','observation','operator','broker','verifier','receipt'}:
            raise ReportDenied('pinned source key set')
        w.distinct_keys(list(keys.values()))
        self.registrations = {}
        for envelope in registrations:
            registry.verified(envelope,keys['owner'])
            self.registrations[digest(envelope)] = copy.deepcopy(envelope)
        system_ids = {r['value']['system_id'] for r in self.registrations.values()}
        if len(system_ids) != 1:
            raise ReportDenied('one owner system per incident')
        self.system_id = system_ids.pop()
        self.system_owner = keys['owner'].public_bytes_raw()
        self.registration_revisions = {}
        for identity, envelope in self.registrations.items():
            revision = envelope['value']['revision']
            if self.registration_revisions.setdefault(revision, identity) != identity:
                raise ReportDenied('conflicting signed registration revision')
        self.sources = {
            'adapter_native':Source(keys['observation'],docker.OBSERVATION_DOMAIN,'runtime',self._native),
            'adapter_broker':Source(keys['broker'],w.DOMAIN,'runtime',self._broker),
            'adapter_capture':Source(capture_public,DOMAIN,'runtime',self._captured),
        }
        self.scope_ids = frozenset(s.domain.hex()+':'+s.key.public_bytes_raw().hex() for s in self.sources.values())

    def verify_download(self, report, pinned_tails):
        result=verify(report,self.report_public,self.sources,pinned_tails)
        artifacts=report['value']['artifacts']
        if report['value']['incident_id']!=self.id:
            raise ReportDenied('download belongs to another incident')
        proofs=self.reconstructed(artifacts['adapter_capture']['entries'])
        self._verify_outcomes(artifacts['adapter_broker']['entries'],artifacts['adapter_capture']['entries'],
                              proofs,artifacts['adapter_native']['entries'])
        return result

    def _registration(self, identity):
        try:return self.registrations[identity]
        except KeyError as error:raise ReportDenied('unregistered historical binding') from error

    def observation(self, envelope):
        value = envelope['value']['decision']
        return docker.verify_observation(envelope,self.keys['observation'],
            self._registration(value['registration_sha256']),now_ns=value['received_ns'])

    def _native(self, value):
        if set(value) != {'sequence','previous','decision'}:
            return False
        record = value['decision']
        docker.observation_value(value,self._registration(record['registration_sha256']),now_ns=record['received_ns'])
        return True

    def _broker(self, value):
        if (set(value) != BROKER_FIELDS or value['policy'] != w.POLICY_ID
                or type(value['sequence']) is not int or not registry.identifier(value['previous'],64)
                or not registry.identifier(value['request_id'],64) or type(value['recorded_ns']) is not int
                or value['state'] not in {'requested','denied','awaiting_approval','approved','executing','executed','verified','stale'}
                or not isinstance(value['detail'],dict) or set(value['detail'])-DETAIL_FIELDS):
            return False
        detail = value['detail']
        if 'outcome' in detail and (value['state']!='verified' or detail['outcome']!='WORKLOAD_INSTANCE_STOPPED'
                or detail.get('scope')!='authorized_lab_suspension'
                or detail.get('intrusion_detection')!='not_established'
                or detail.get('credential_revocation')!='not_asserted'):
            return False
        # Strings are finite producer values/digests. No arbitrary model text.
        for key,item in detail.items():
            if key.endswith('sha256') or key=='native_id':
                if not registry.identifier(item,64):return False
            elif key=='window_id':
                if not registry.identifier(item):return False
            elif key=='dispatched':
                if type(item) is not bool:return False
            elif not isinstance(item,str) or item not in DETAIL_VALUES.get(key,set()):
                return False
        return True

    def _proof_shape(self, proof):
        value = w.check(proof,self.keys['verifier'],w.PROBE_DOMAIN,PROOF_FIELDS,65536)
        config = self._registration(value['registration_sha256'])
        if (value['schema']!='workload-verification-v1' or not registry.identifier(value['request_id'],64)
                or any(not registry.identifier(value[k],64) for k in
                       ('preflight_id','receipt_sha256','probe_config_sha256'))
                or type(value['recorded_ns']) is not int or len(value['samples'])!=3):
            raise ReportDenied('proof metadata')
        for sample in value['samples']:
            if (set(sample)!=SAMPLE_FIELDS or type(sample['recorded_ns']) is not int
                    or sample['target'] not in {'correct','wrong_content','http_error','unreachable'}
                    or sample['control'] not in {'correct','wrong_content','http_error','unreachable'}
                    or not isinstance(sample['siblings'],list) or len(sample['siblings'])>63):
                raise ReportDenied('proof sample schema')
            for envelope in [sample['native'],*sample['siblings']]:
                record = self.observation(envelope)
                if record['registration_sha256']!=digest(config):
                    raise ReportDenied('proof sample binding differs')
        return value

    def _captured(self, value):
        if (set(value) != {'sequence','previous','decision'} or type(value['sequence']) is not int
                or not registry.identifier(value['previous'],64)):
            return False
        event = value['decision']
        if not isinstance(event,dict) or type(event.get('recorded_ns')) is not int:
            return False
        kind = event.get('kind')
        if kind == 'verification_sample':
            if (set(event)!={'kind','recorded_ns','proof_sha256','index','sample'}
                    or not registry.identifier(event['proof_sha256'],64)
                    or type(event['index']) is not int or event['index'] not in (0,1,2)
                    or set(event['sample'])!=SAMPLE_FIELDS):
                return False
            sample = event['sample']
            if (event['recorded_ns'] != sample['recorded_ns']
                    or sample['target'] not in {'correct','wrong_content','http_error','unreachable'}
                    or sample['control'] not in {'correct','wrong_content','http_error','unreachable'}
                    or not isinstance(sample['siblings'],list) or len(sample['siblings'])>63):
                return False
            for envelope in [sample['native'],*sample['siblings']]:self.observation(envelope)
            return True
        if kind == 'verification_seal':
            return (set(event)=={'kind','recorded_ns','proof_sha256','metadata','signature','samples'}
                    and registry.identifier(event['proof_sha256'],64)
                    and isinstance(event['metadata'],dict) and set(event['metadata'])==PROOF_FIELDS-{'samples'}
                    and len(event['samples'])==3 and all(registry.identifier(s,64) for s in event['samples'])
                    and isinstance(event['signature'],str) and len(event['signature'])==128)
        if set(event) != {'kind','recorded_ns','envelope'}:
            return False
        envelope = event['envelope']
        if kind=='registration':
            registry.verified(envelope,self.keys['owner'])
            self._registration(digest(envelope))
        elif kind=='window':
            window=w.valid_window(envelope,self.keys['owner'])
            self._registration(window['registration_sha256'])
        elif kind=='approval':
            approval=w.check(envelope,self.keys['operator'],w.APPROVAL_DOMAIN,{'request_id','policy','expires_ns'})
            if approval['policy']!=w.POLICY_ID or not registry.identifier(approval['request_id'],64) or type(approval['expires_ns']) is not int:return False
        elif kind=='preflight':
            pre=w.check(envelope,self.keys['verifier'],w.PROBE_DOMAIN,w.PRE_FIELDS)
            if (pre['schema']!='workload-preflight-v1' or type(pre['recorded_ns']) is not int
                    or type(pre['target_ok']) is not bool or type(pre['control_ok']) is not bool
                    or not registry.identifier(pre['window_id'])
                    or any(not registry.identifier(pre[k],64) for k in
                           ('registration_sha256','native_id','evidence_id','probe_config_sha256'))):return False
            self._registration(pre['registration_sha256'])
        elif kind=='receipt':
            receipt=w.check(envelope,self.keys['receipt'],w.RECEIPT_DOMAIN,w.RECEIPT_FIELDS)
            if (receipt['schema']!='workload-receipt-v1' or receipt['policy']!=w.POLICY_ID
                    or receipt['effect']!='stop_api_completed' or len(receipt['before_started_at'])>64
                    or any(not registry.identifier(receipt[k],64) for k in
                           ('request_id','payload_sha256','window_sha256','native_id'))
                    or any(type(receipt[k]) is not int for k in ('claimed_ns','dispatch_ns','completed_ns'))):return False
        elif kind=='intent':
            if not w.finite_payload(envelope):return False
            self._registration(envelope['registration_sha256'])
        else:return False
        return True

    def reconstructed(self, entries):
        groups,proofs = {},{}
        for entry in entries:
            event = entry['value']['decision']
            if event['kind']=='verification_sample':
                group=groups.setdefault(event['proof_sha256'],{})
                if event['index'] in group:raise ReportDenied('duplicate proof sample')
                group[event['index']]=event['sample']
            elif event['kind']=='verification_seal':
                samples=groups.pop(event['proof_sha256'],{})
                if set(samples)!={0,1,2} or [digest(samples[i]) for i in range(3)]!=event['samples']:
                    raise ReportDenied('missing, reordered or contradictory proof samples')
                proof={'value':dict(event['metadata'],samples=[samples[i] for i in range(3)]),'signature':event['signature']}
                if digest(proof)!=event['proof_sha256']:raise ReportDenied('proof reconstruction mismatch')
                self._proof_shape(proof)
                proofs[event['proof_sha256']]=proof
        # An unfinished capture is retained as partial. No seal implies no proof.
        return proofs

    def _verify_outcomes(self, journal, capture, proofs, observations):
        captured=[e['value']['decision'] for e in capture]
        intents={w.digest_bytes(w.POLICY_ID.encode()+canonical(e['envelope'])):e['envelope'] for e in captured if e['kind']=='intent'}
        receipts={digest(e['envelope']):e['envelope'] for e in captured if e['kind']=='receipt'}
        windows={digest(e['envelope']):e['envelope'] for e in captured if e['kind']=='window'}
        approvals={e['envelope']['value']['request_id']:e['envelope'] for e in captured if e['kind']=='approval'}
        preflights={digest(e['envelope']):e['envelope'] for e in captured if e['kind']=='preflight'}
        observed = {digest(e):e for e in observations}
        approved = {e['value']['request_id']:e['value']['recorded_ns'] for e in journal
                    if e['value']['state']=='approved' and e['value']['detail'].get('authority')=='operator-signature'}
        claims = {e['value']['request_id']:e['value'] for e in reversed(journal)
                  if e['value']['state']=='executing' and e['value']['detail'].get('action')=='stop_registered_workload'}
        for entry in journal:
            event=entry['value'];detail=event['detail']
            if event['state']!='verified':continue
            try:
                payload=intents[event['request_id']]
                receipt=receipts[detail['receipt_sha256']];native=receipt['value']
                window=windows[native['window_sha256']]['value']
                approval=approvals[event['request_id']]['value']
                pre=preflights[payload['preflight_id']]['value']
                proof=proofs[detail['verification_sha256']]
                config=self._registration(payload['registration_sha256'])
                w.component_for(config['value'],payload)
                running=docker.verify_observation(observed[payload['evidence_id']],self.keys['observation'],config,now_ns=native['dispatch_ns'])
                claim=claims[event['request_id']]
                if (native['request_id']!=event['request_id'] or native['payload_sha256']!=digest(payload)
                        or native['native_id']!=payload['native_id'] or detail['native_id']!=payload['native_id']
                        or any(window[k]!=payload[k] for k in ('system_id','revision','registration_sha256','component_id','native_id','binding_sha256','window_id'))
                        or any(pre[k]!=payload[k] for k in ('window_id','registration_sha256','native_id','evidence_id'))
                        or running['identity']!='matched' or running['state']!='running'
                        or running['component_id']!=payload['component_id']
                        or not window['starts_ns']<=running['recorded_ns']<=running['received_ns']<=pre['recorded_ns']
                        or not approved[event['request_id']]<=native['dispatch_ns']<approval['expires_ns']
                        or not 0<approval['expires_ns']-approved[event['request_id']]<=60_000_000_000
                        or claim['recorded_ns']>native['claimed_ns'] or claim['detail']['native_id']!=payload['native_id']
                        or claim['detail']['window_sha256']!=native['window_sha256']
                        or not pre['target_ok'] or not pre['control_ok']
                        or pre['probe_config_sha256']!=window['probe_config_sha256']
                        or proof['value']['probe_config_sha256']!=window['probe_config_sha256']
                        or not window['starts_ns']<=pre['recorded_ns']<=native['claimed_ns']<=native['dispatch_ns']<min(window['expires_ns'],approval['expires_ns'])
                        or not native['dispatch_ns']<=native['completed_ns']<=proof['value']['recorded_ns']<=event['recorded_ns']):
                    raise ReportDenied('historical authorization chronology')
                w.verify_effect(proof,self.keys['verifier'],self.keys['observation'],config,payload,
                    event['request_id'],receipt,native,event['recorded_ns'])
            except (KeyError,TypeError,ValueError) as error:
                raise ReportDenied('workload outcome lacks complete signed evidence') from error


class AdapterReport(AdapterVerifier):
    """Owner loaders capture actual streams without unrelated core fixtures."""
    def __init__(self, *, incident_id, keys, registrations, observation_loader, broker_loader,
                 broker_checkpoint, capture, report_key):
        super().__init__(incident_id=incident_id,keys=keys,registrations=registrations,
                         capture_public=capture.key.public_key(),report_public=report_key.public_key())
        self.capture,self.report_key = capture,report_key
        self.observation_loader,self.broker_loader,self.broker_checkpoint = observation_loader,broker_loader,broker_checkpoint
        self.lock,self.last_tails,self.audit = threading.RLock(),None,None

    def bind_audit(self, api):
        from chakravyuh.operator_api import AUDIT_DOMAIN
        self.audit=lambda:api.journal(self.id)
        fields={'sequence','previous','recorded_ns','actor','incident','operation','state','reference'}
        self.sources['operator']=Source(api.key.public_key(),AUDIT_DOMAIN,'runtime',lambda v:set(v)==fields and v['incident']==self.id)

    def __call__(self):
        with self.lock:
            native=self.observation_loader()
            broker=self.broker_loader()
            checkpoint=self.broker_checkpoint()
            self.keys['broker'].verify(bytes.fromhex(checkpoint['signature']),w.CHECKPOINT_DOMAIN+canonical(checkpoint['value']))
            if checkpoint['value']['policy']!=w.POLICY_ID or tail(broker)!={k:checkpoint['value'][k] for k in ('count','head')}:
                raise ReportDenied('broker checkpoint mismatch')
            capture=self.capture.entries()
            entries={'adapter_native':native,'adapter_broker':broker,'adapter_capture':capture}
            if self.audit:entries['operator']=self.audit()
            snapshots={name:{'entries':rows,'tail':tail(rows)} for name,rows in entries.items()}
            # Validate before derived presentation and retain full original seals.
            for name,snapshot in snapshots.items():
                source=self.sources[name]
                verify_stream(snapshot['entries'],source.key,source.domain,snapshot['tail'])
                if any(source.validate(e['value']) is not True for e in snapshot['entries']):raise ReportDenied('adapter redaction gate')
            proofs=self.reconstructed(capture)
            self._verify_outcomes(broker,capture,proofs,native)
            self.last_tails={name:snapshot['tail'] for name,snapshot in snapshots.items()}
            report=build(self.id,snapshots,self.sources,self.report_key)
            self.verify_download(report,self.last_tails)
            return report



class WorkloadActions:
    """Owner-bound facade: HTTP reconciliation cannot upload a proof."""
    def __init__(self, broker, verifier, capture):
        self.broker,self.verifier,self.capture,self.key = broker,verifier,capture,broker.key

    def describe(self, request_id):return self.broker.describe(request_id)

    def approve(self, request_id, approval):
        result=self.broker.approve(request_id,approval)
        self.capture.record('approval',approval)
        return result

    def execute(self, request_id):
        result=self.broker.get(request_id)
        if result['state']!='approved':return result
        intent=self.broker.describe(request_id)['intent']
        # A prior approval capture may have failed after valid approval. Bind
        # every prerequisite durably before any dispatch can begin.
        registration=self.broker.registry.current(intent['system_id'])
        window=w.read_window(self.broker.registry.path,self.broker.registry.owner_public,intent['window_id'])
        row=self.broker.db.execute('SELECT approval FROM requests WHERE id=?',(request_id,)).fetchone()
        approval=json.loads(row[0])
        self.capture.record('registration',registration)
        self.capture.record('window',window)
        self.capture.record('preflight',self.broker._envelope(intent['preflight_id']))
        self.capture.record('approval',approval)
        self.capture.record('intent',intent)
        return self.broker.execute(request_id)

    def reconcile(self, request_id):
        try:
            intent=self.broker.describe(request_id)['intent']
            receipt=self.broker.transport.status(request_id)
            self.broker._receipt(receipt,intent,request_id)
            proof=self.verifier.verify(intent,request_id,receipt)
            self.capture.record('receipt',receipt)
            self.capture.proof(proof)
        except Exception:
            proof=None
        return self.broker.reconcile(request_id,proof)


class AdapterView:
    def __init__(self, report, *, stale_seconds=5, now_ns=time.time_ns):
        if type(stale_seconds) is not int or not 1<=stale_seconds<=120:raise ValueError('display staleness interval')
        self.report,self.stale_seconds,self.now_ns = report,stale_seconds,now_ns

    def __call__(self):
        snapshot=self.report()
        fixed=lambda:snapshot
        fixed.id,fixed.sources=self.report.id,self.report.sources
        view=DashboardView(fixed)()
        rows=snapshot['value']['artifacts']['adapter_native']['entries']
        current=max(self.report.registrations.values(),key=lambda envelope:envelope['value']['revision'])
        config=current['value']
        grouped={}
        for envelope in rows:
            event=envelope['value']['decision']
            if event['revision']==config['revision'] and event['registration_sha256']==digest(current):
                grouped.setdefault(event['component_id'],[]).append((event,envelope))
        now=self.now_ns();components=[]
        for component in sorted(config['components'],key=lambda row:row['id']):
            alias=component['id']
            candidates=grouped.get(alias,[])
            if not candidates:
                components.append({'component_id':alias,'native_id':component['native_id'],'revision':config['revision'],
                    'kind':component['kind'],'identity':'unknown','state':'unknown','historical_state':'unknown',
                    'freshness':'unknown','recorded_ns':None,'source':'adapter_native','evidence_id':None,
                    'uncertainty':'no observation of the latest owner-pinned binding'})
                continue
            event,envelope=max(candidates,key=lambda row:(row[0]['recorded_ns'],row[0]['received_ns']))
            # Source requests can overlap. A later append is not necessarily a
            # later observation. Contradictory overlapping read intervals have
            # no provable ordering, so they cannot provide current state.
            facts=lambda record:(record['identity'],record['state'],record['facts'])
            conflict=any(other['recorded_ns']<=event['received_ns'] and other['received_ns']>=event['recorded_ns']
                         and facts(other)!=facts(event) for other,_ in candidates)
            age=now-event['recorded_ns']
            fresh=0<=age<=self.stale_seconds*1_000_000_000 and not conflict
            components.append({'component_id':alias,'native_id':event['native_id'],'revision':event['revision'],
                'kind':event['kind'],'identity':event['identity'] if fresh else 'unknown',
                'state':event['state'] if fresh else 'unknown','historical_state':event['state'],
                'freshness':'unknown' if conflict else 'fresh' if fresh else 'stale','recorded_ns':event['recorded_ns'],
                'source':'adapter_native','evidence_id':digest(envelope),
                'uncertainty':'contradictory overlapping observations' if conflict else 'native snapshot; intervening activity unknown'})
        view['adapter']={'technology':'docker','policy':w.POLICY_ID,'components':components,
            'scope':'owned lab authorized workload suspension; intrusion detection not established',
            'current_state':'unknown' if not components or any(c['freshness']!='fresh' for c in components) else 'sampled',
            'stale_after_seconds':self.stale_seconds,'observation':'signed native snapshots; refresh does not sample the daemon'}
        view['adapter']['registration'] = {
            'system_id': config['system_id'],
            'revision': config['revision'],
            'registration_sha256': digest(current),
            'project': config['scope']['project'],
            'relationships': copy.deepcopy(config['relationships']),
        }
        # This snapshot passed the export verifier, including its independent effect proofs.
        journal = snapshot['value']['artifacts']['adapter_broker']['entries']
        view['adapter']['verified_outcomes'] = [
            {'request_id': entry['value']['request_id'], 'recorded_ns': entry['value']['recorded_ns'],
             'outcome': entry['value']['detail']['outcome'], 'evidence_id': digest(entry)}
            for entry in journal if entry['value']['state'] == 'verified'
        ]
        if rows:
            layer=next(layer for layer in view['layers'] if layer['number']==7)
            layer.update(state='observed',records=len(rows),sources=['adapter_native'],
                evidence_ids=[digest(e) for e in rows[-8:]],scope='Historical native runtime snapshots only; no intrusion-detection claim')
        view['analysis']={'status':'unavailable','narrative':'Adapter evidence is available; no DRONA provider is attached.',
            'uncertainty':'No model recommendation accepted.','recommendations':[],'provider_response_received':False}
        return view


def public_key(encoded):
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(encoded))


class AdapterArchive(AdapterVerifier):
    def __init__(self, label, export, trust_digest, tails_digest):
        trust, tails = export['public_trust'], export['pinned_tails']
        if digest(trust) != trust_digest or digest(tails) != tails_digest:
            raise ValueError('Capture trust or stream tail differs from the owner pin')
        super().__init__(
            incident_id=trust['incident_id'],
            keys={role: public_key(key) for role, key in trust['keys'].items()},
            registrations=trust['registrations'], capture_public=public_key(trust['capture_public']),
            report_public=public_key(trust['report_public']),
        )
        self._encoded_report = canonical(export['report'])
        snapshot = self()
        self.verify_download(snapshot, tails)
        self.last_evidence_ns = max((event['recorded_ns'] for event in snapshot['value']['timeline']
                                     if event['recorded_ns'] is not None), default=None)
        self.system_label = label

    def __call__(self):
        return json.loads(self._encoded_report)

    def view(self):
        result = AdapterView(self)()
        result['observed_at_ns'] = self.last_evidence_ns
        result['mode'] = 'HISTORICAL_REPLAY'
        result['freshness'] = {'status': 'replay'}
        result['adapter']['current_state'] = 'unknown'
        for row in result['adapter']['components']:
            row.update(state='unknown', identity='unknown', freshness='historical')
        return result
