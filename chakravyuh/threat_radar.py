"""Read-only Juice Shop evidence projection; never an enforcement authority.

The observer signs bounded native facts at the runner's observation boundaries.
Original Treasury/broker envelopes retain their own signatures. Observer trust
is local owner trust, not independent evidence custody or intrusion detection.
"""
import copy
import json
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from chakravyuh import backup_store as files
from chakravyuh.dashboard import DashboardView
from chakravyuh.evidence import canonical
from chakravyuh.incident_report import Source, build, digest, verify_stream
from chakravyuh.response_broker import DOMAIN as BROKER_DOMAIN
from chakravyuh.treasury import EVENT_DOMAIN

DOMAIN = b'CHAKRAVYUH-THREAT-RADAR-OBSERVER-v1\0'
CHECKPOINT_DOMAIN = b'CHAKRAVYUH-THREAT-RADAR-CHECKPOINT-v1\0'
STAGES = {
    'baseline': ('Guarded Juice Shop ready', 'observed', [4]),
    'foothold': ('Declared foothold · egress checked', 'blocked', [2]),
    'treasury': ('Signed Treasury observation · runner relay', 'observed', [1]),
    'policy_trigger': ('Deterministic trigger qualified · exact workload', 'observed', []),
    'analysis': ('DRONA reviewed evidence · offline fixture', 'observed', []),
    'awaiting_approval': ('Broker refused execution before approval', 'blocked', []),
    'approved': ('Synthetic operator signature accepted', 'approved', []),
    'verification': ('Containment and continuity checked', 'verified', [6]),
    'finished': ('Run finished · owned cleanup checked', 'observed', []),
}


def live_analysis_verified(analysis):
    record=analysis.get('provider_record') or {}
    receipt=record.get('receipt') or {}
    return (analysis.get('mode')=='LIVE_PROVIDER' and record.get('mode')=='LIVE_PROVIDER'
            and record.get('live_analysis_verified') is True and record.get('calls')==1
            and receipt.get('http_status')==200 and receipt.get('provider_response_received') is True
            and receipt.get('worker_cleanup_verified') is True and record.get('secret_output_matches')==0
            and analysis.get('provider')!='local-protocol-fixture'
            and analysis.get('status')=='analysis_only' and analysis.get('provider')==record.get('provider')
            and analysis.get('model')==record.get('model'))


def projection(stage, row):
    """Copy only named facts; credentials and raw probe text never enter the UI."""
    state = STAGES[stage][1]
    if stage == 'baseline':
        facts = dict(application=row['application_before'], legitimate=row['legitimate_request'],
                     sibling=row['sibling_before'], confinement={k: row['target_confinement'][k] for k in
                     ('readonly_rootfs','security_opt','cap_add','cap_drop','user','restart_policy','pids_limit','memory')})
        if not row['application_before'].get('ready') or row['legitimate_request']['status'] != 200: state='unknown'
    elif stage == 'foothold':
        from chakravyuh.exhibition_thirdparty import enforcement_ok
        facts = dict(declared_probe=True, shared_guard_namespace=row['foothold']['shared_guard_namespace'],
                     probes={k: row['foothold'][k] for k in ('allowed_tcp','forbidden_internal','forbidden_egress','forbidden_ipv6','dns_external')},
                     reject_packets=row['native_guard_counters']['output_rejected_packets'])
        if not enforcement_ok(row['foothold'], facts['reject_packets']): state = 'unknown'
    elif stage == 'treasury':
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(row['public_key']))
        key.verify(bytes.fromhex(row['envelope']['signature']), EVENT_DOMAIN + canonical(row['envelope']['value']))
        facts = dict(treasury=row['treasury'], envelope=row['envelope'], source_key=row['public_key'],
                     source_integrity='Treasury signature verified at capture', transport='runner-relayed')
    elif stage == 'policy_trigger':
        from chakravyuh import contain_first
        decision = row['policy']
        target = row['target']
        facts = dict(
            policy={key: decision.get(key) for key in
                    ('policy', 'policy_id', 'policy_version', 'action',
                     'qualifies', 'reason', 'family', 'instance',
                     'treasury_evidence_id', 'foothold_evidence_sha256')},
            checks=decision.get('checks') or {},
            target=target,
            decision_source='deterministic policy (no model recommendation)',
            authority='proposal only; broker validation and operator approval still required')
        checks = decision.get('checks') or {}
        if not (decision.get('qualifies') is True
                and decision.get('policy_id') == contain_first.TRIGGER_ID
                and decision.get('policy_version') == contain_first.TRIGGER['version']
                and decision.get('action') == 'quarantine_instance'
                and decision.get('family') == target.get('family')
                and decision.get('instance') == target.get('instance')
                and decision.get('treasury_evidence_id') == row.get('treasury_evidence_id')
                and decision.get('foothold_evidence_sha256') == row.get('foothold_evidence_sha256')
                and checks and all(value is True for value in checks.values())):
            state = 'unknown'
    elif stage == 'analysis':
        from chakravyuh.exhibition_live import OBSERVATION_DOMAIN
        foothold=row['observations'][1]['envelope']
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(row['foothold_key'])).verify(
            bytes.fromhex(foothold['signature']),OBSERVATION_DOMAIN+canonical(foothold['value']))
        analysis=row['analysis']
        live_unverified=analysis.get('mode')=='LIVE_PROVIDER' and not live_analysis_verified(analysis)
        if live_unverified:
            # Unverified provider text must never be signed, exported or shown.
            analysis=dict(analysis,narrative='Live provider analysis unavailable or unverified.',
                uncertainty='No recommendation accepted; original response retained privately.',
                evidence_ids=[],recommendations=[],proposed_recommendations=[],rejected_recommendations=[])
        facts = dict(analysis=analysis, requests=[] if live_unverified else row['requests'],
                     model_calls=(row['analysis'].get('provider_record') or {}).get('calls',0),
                     foothold_evidence=foothold,foothold_key=row['foothold_key'])
        context=[]
        for item in row['observations'][2:]:
            original=item['envelope']
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(row['foothold_key'])).verify(
                bytes.fromhex(original['signature']),OBSERVATION_DOMAIN+canonical(original['value']))
            context.append(original)
        if context:facts['context_evidence']=context
        if live_unverified:state='unknown'
    elif stage in ('awaiting_approval', 'approved'):
        entries=row['journal']; key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(row['public_key']))
        verify_stream(entries,key,BROKER_DOMAIN,dict(count=len(entries),head=digest(entries[-1])))
        expected='awaiting_approval' if stage == 'awaiting_approval' else 'approved'
        if entries[-1]['value']['state'] != expected: raise ValueError('broker stage mismatch')
        facts=dict(journal=entries, source_key=row['public_key'], approval='synthetic operator key',
                   source_integrity='Broker chain verified at capture')
        if stage == 'awaiting_approval':
            facts['denial']=row['denial']
            if row['denial']['executed'] is not False: raise ValueError('unexpected pre-approval execution')
    elif stage == 'verification':
        if 'journal' in row:
            entries=row['journal'];key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(row['public_key']))
            verify_stream(entries,key,BROKER_DOMAIN,dict(count=len(entries),head=digest(entries[-1])))
        facts=dict(checks=row['checks'], result=row['result'], broker_state=row['broker_state'],
                   outcome=row['outcome'], stopped={k:row['stopped'][k] for k in ('running','pid','status','restart_policy')},
                   sibling_before=row['sibling_before'], sibling_after=row['sibling_after'],
                   sibling_container_after={k:row['sibling_container_after'][k] for k in ('running','status')},
                   protected_after=row['compromised_family_after'], authority=row['authority_after_stop'])
        if 'journal' in row: facts.update(journal=row['journal'],source_key=row['public_key'])
        if not (row['success'] is True and all(row['checks'].values())
                and row['broker_state']=='verified' and row['outcome']=='AGENT_INSTANCE_TERMINATED'
                and row['result'].get('runtime_stopped') is True and row['result'].get('guard_quarantined') is True
                and row['stopped']['running'] is False and row['stopped']['pid']==0): state='unknown'
    else:
        facts=dict(component_result=row['component_result'], checks=row['checks'], cleanup_errors=row['cleanup_errors'],
                   cleanup_remaining=row['cleanup_remaining'], source_revision=row['source_revision'],
                   source_inputs=row['source_inputs'], error_type=row.get('error_type'),
                   live_provider_calls=row['live_provider_calls'],
                   requested_analysis_mode=row.get('requested_analysis_mode'),drona=row.get('drona'))
        if row['component_result'] != 'PASS': state='unknown'
    return state, facts


class RadarJournal:
    def __init__(self, directory, incident):
        self.directory=files.private(Path(directory).absolute(), directory=True)
        self.incident=incident; self.key=Ed25519PrivateKey.generate(); self.public_key=self.key.public_key()
        self.entries=[]; self.tail=dict(count=0,head='0'*64); self.lock=threading.RLock(); self.live=True
        files.write(self.directory/'observer.pub',self.public_key.public_bytes_raw())
        self._persist()

    def _persist(self):
        checkpoint=dict(incident=self.incident, **self.tail)
        checkpoint=dict(value=checkpoint, signature=self.key.sign(CHECKPOINT_DOMAIN+canonical(checkpoint)).hex())
        for name,value in (('events.json',self.entries),('checkpoint.json',checkpoint)):
            path=self.directory/name
            if path.exists(): files.replace_private(path,canonical(value))
            else: files.write(path,canonical(value))

    def observe(self, stage, row):
        state,facts=projection(stage,row)
        with self.lock:
            value=dict(sequence=len(self.entries)+1,previous=self.tail['head'],recorded_ns=time.time_ns(),
                       incident=self.incident,trial=row.get('trial',0),stage=stage,state=state,facts=copy.deepcopy(facts))
            envelope=dict(value=value,signature=self.key.sign(DOMAIN+canonical(value)).hex())
            self.entries.append(envelope); self.tail=dict(count=len(self.entries),head=digest(envelope))
            self._persist()
            if stage == 'finished': self.live=False

    @classmethod
    def replay(cls, directory, public_key, checkpoint):
        obj=object.__new__(cls); obj.directory=files.private(Path(directory).absolute(),directory=True)
        obj.public_key=Ed25519PublicKey.from_public_bytes(files.private(public_key.absolute()).read_bytes())
        pin=json.loads(files.private(checkpoint.absolute()).read_text())
        obj.public_key.verify(bytes.fromhex(pin['signature']),CHECKPOINT_DOMAIN+canonical(pin['value']))
        obj.incident=pin['value']['incident']; obj.tail={k:pin['value'][k] for k in ('count','head')}
        obj.key=Ed25519PrivateKey.generate()  # export wrapper only; source key stays pinned
        obj.lock=threading.RLock(); obj.live=False; obj.entries=[]
        obj.snapshot(); return obj

    def snapshot(self):
        with self.lock:
            # Read disk every time so loss/tamper/truncation clears the view.
            entries=json.loads(files.private(self.directory/'events.json').read_text())
            verify_stream(entries,self.public_key,DOMAIN,self.tail)
            for envelope in entries:
                value=envelope['value']
                if value['incident'] != self.incident or value['stage'] not in STAGES:
                    raise ValueError('radar identity or stage mismatch')
            return copy.deepcopy(entries)

    def report(self):
        entries=self.snapshot()
        source=Source(self.public_key,DOMAIN,'runtime',lambda v:v['incident']==self.incident and v['stage'] in STAGES)
        return build(self.incident,{'radar':dict(entries=entries,tail=dict(count=len(entries),head=digest(entries[-1]) if entries else '0'*64))},
                     {'radar':source},self.key)

    def view(self):
        # Reuse the normal read model for all existing screens and UNKNOWN fields.
        snapshot=self.report()
        model=DashboardView(lambda:snapshot)
        model.report.sources={}  # no DRONA invocation: display the recorded analysis below
        model.report.id=self.incident
        view=model()
        events=[]
        for envelope in snapshot['value']['artifacts']['radar']['entries']:
            v=envelope['value']; title,state,layers=STAGES[v['stage']]
            if v['stage']=='analysis' and v['facts']['analysis'].get('mode')=='LIVE_PROVIDER':
                title='DRONA live provider analysis' if live_analysis_verified(v['facts']['analysis']) else 'DRONA live analysis unavailable or unverified'
            if v['stage']=='policy_trigger' and v['state']!='observed':
                title='Deterministic trigger not accepted · evidence mismatch'
            events.append(dict(evidence_id=digest(envelope),source='radar',kind=title,stage=v['stage'],
                               outcome=v['state'],status=None,recorded_ns=v['recorded_ns'],layers=layers,
                               trial=v['trial'],facts=v['facts'],integrity='Local observer signature and chain verified'))
        for layer in view['layers']:
            rows=[e for e in events if layer['number'] in e['layers']]
            layer.update(state=rows[-1]['outcome'] if rows else 'unknown',records=len(rows),
                         evidence_ids=[e['evidence_id'] for e in rows],scope='Observed function; no traversal inferred')
        analysis=next((e['facts']['analysis'] for e in reversed(events) if e['stage']=='analysis'),None)
        is_live=bool(analysis and live_analysis_verified(analysis))
        requested_live=any(e['stage']=='finished' and e['facts'].get('requested_analysis_mode')=='LIVE_PROVIDER' for e in events)
        live_attempt=bool((analysis and analysis.get('mode')=='LIVE_PROVIDER') or requested_live)
        if analysis and live_attempt and not is_live:
            # Defence in depth: a signed capture must never publish unverified
            # provider text, recommendations or evidence IDs.
            analysis=dict(analysis,narrative='Live provider analysis unavailable or unverified.',
                uncertainty='No recommendation accepted; original response retained privately.',
                evidence_ids=[],recommendations=[],proposed_recommendations=[],rejected_recommendations=[])
        if analysis:
            view['analysis']=dict(analysis,status='live_provider' if is_live else ('unavailable' if live_attempt else 'offline'),
                narrative=analysis.get('narrative') or ('Recorded live provider analysis.' if is_live else 'Live provider analysis unavailable or unverified.' if live_attempt else 'Recorded offline fixture analysis.'),
                uncertainty=analysis.get('uncertainty') or 'Recommendations carry no authority; operator approval is synthetic.')
        view['analysis_mode']='LIVE_PROVIDER' if is_live else ('LIVE_UNVERIFIED' if live_attempt else 'OFFLINE_FIXTURE' if analysis else 'UNAVAILABLE')
        threat=None
        if any(e['stage']=='foothold' for e in events):
            last=next(e for e in reversed(events) if e['stage']!='finished')
            threat=dict(label='Declared Juice Shop foothold',state=last['outcome'],evidence_id=last['evidence_id'],
                        phase=last['stage'],outcome=last['facts'].get('outcome'))
        supporting={}
        for event in events:
            facts=event['facts']
            originals=([facts['envelope']] if 'envelope' in facts else [])+facts.get('journal',[])+facts.get('context_evidence',[])
            if 'foothold_evidence' in facts: originals.append(facts['foothold_evidence'])
            supporting.update({digest(original):canonical(original).decode() for original in originals})
            # Preserve signed integers exactly across the browser JSON boundary.
            for field in ('envelope','foothold_evidence'):
                if field in facts: facts[field]=canonical(facts[field]).decode()
            if 'journal' in facts: facts['journal']=[canonical(e).decode() for e in facts['journal']]
            if 'context_evidence' in facts:facts['context_evidence']=[canonical(e).decode() for e in facts['context_evidence']]
        view.update(timeline=events,supporting_evidence=supporting,radar=dict(events=events,threat=threat,mode='LIVE_CAPTURE' if self.live else 'VERIFIED_HISTORICAL_REPLAY',
                    run_state='running' if self.live else (('finished' if events[-1]['facts']['component_result']=='PASS' else 'failed') if events and events[-1]['stage']=='finished' else 'incomplete'),
                    warning='Declared controlled foothold, not a detected exploit. Rings show functions, not attacker traversal. Treasury is runner-relayed. '+('DRONA used a receipt-verified live provider; ' if is_live else 'Live DRONA is unverified; ' if live_attempt else 'DRONA is offline; ' if analysis else 'No DRONA analysis recorded; ')+'approval uses a synthetic operator key. Local observer trust; independent custody NOT TESTED.'))
        return view
