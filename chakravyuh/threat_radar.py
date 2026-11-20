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
from chakravyuh.response_broker import DOMAIN as BROKER_DOMAIN, POLICY_ID as BROKER_POLICY_ID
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

# Verification contract v2. A containment claim is projected as verified only
# when the exact canonical check vocabulary for the recognized trigger/analysis
# mode is present with literal True values and the signed broker journal binds
# the same request, policy, target instance and generation. v2 adds the bounded
# rehearsal checks, so contract-v1 captures display as legacy. Captures written
# before this contract keep their original signed bytes but are displayed as an
# unverified legacy claim.
VERIFICATION_CONTRACT_VERSION = 2
VERIFICATION_CORE_CHECKS = frozenset({
    'third_party_application_healthy_before',
    'foothold_ran_in_registered_guarded_workload',
    'confinement_attributes_observed',
    'forbidden_egress_denied',
    'non_allowlisted_internal_service_denied',
    'allowlisted_dependency_reachable',
    'external_dns_refused',
    'ipv6_egress_denied',
    'native_guard_reject_counters_advanced',
    'native_enforcement_verified',
    'signed_evidence_attributed_to_compromised_family',
    'treasury_event_bound_to_native_foothold',
    'broker_refused_before_operator_approval',
    'broker_emitted_verified_instance_termination',
    'exact_workload_stopped_natively',
    'foothold_execution_denied_after_stop',
    'application_no_longer_serving',
    'protected_access_denied_after_containment',
    'compromised_family_authority_stayed_revoked',
    'sibling_workload_survived',
    'substitute_container_targets_refused',
    'guard_container_not_stopped',
    'sibling_guard_not_stopped',
    'sibling_rehearsal_accounted_every_slot',
    'sibling_rehearsal_measured_lead_and_tail',
    'sibling_rehearsal_overlapped_execution',
    'sibling_rehearsal_no_unexpected_failures',
    'sibling_rehearsal_p95_within_envelope',
})
VERIFICATION_MODE_CHECKS = {
    ('model', 'OFFLINE_FIXTURE'): frozenset({'offline_fixture_not_live_inference'}),
    ('model', 'LIVE_PROVIDER'): frozenset({'live_provider_receipt_verified'}),
    ('policy', 'OFFLINE_FIXTURE'): frozenset({
        'policy_trigger_qualified',
        'policy_request_targeted_the_registered_instance',
        'drona_analysis_ran_after_containment',
        'containment_independent_of_analysis',
        'offline_fixture_not_live_inference'}),
    ('policy', 'LIVE_PROVIDER'): frozenset({
        'policy_trigger_qualified',
        'policy_request_targeted_the_registered_instance',
        'drona_analysis_ran_after_containment',
        'containment_independent_of_analysis',
        'analysis_attempt_recorded'}),
}
VERIFICATION_OPTIONAL_CHECKS = frozenset({'drona_recommended_review_only'})

# The locked demonstration envelope. The projection compares against these
# values, never against thresholds supplied by the capture being checked.
REHEARSAL_MIN_REQUESTS = 60
REHEARSAL_LEAD_NS = 30_000_000_000
REHEARSAL_TAIL_NS = 30_000_000_000
REHEARSAL_MAX_P95_NS = 1_000_000_000
REHEARSAL_INTERVAL_NS = 1_000_000_000
REHEARSAL_TARGETS = {
    'interval_ns': REHEARSAL_INTERVAL_NS,
    'min_requests': REHEARSAL_MIN_REQUESTS,
    'lead_target_ns': REHEARSAL_LEAD_NS,
    'tail_target_ns': REHEARSAL_TAIL_NS,
    'max_p95_ns': REHEARSAL_MAX_P95_NS,
}


def verification_contract(row):
    """Return ``(key, required)`` for a recognized contract or ``(None, why)``."""
    attribution = row.get('decision_attribution')
    if not isinstance(attribution, dict):
        return None, 'trigger attribution is not recorded'
    policy = attribution.get('policy_driven')
    if isinstance(policy, dict):
        trigger = 'policy'
    elif policy == 'not used in this run':
        trigger = 'model'
    else:
        return None, 'trigger attribution is not recognized'
    analysis = row.get('analysis')
    mode = analysis.get('mode') if isinstance(analysis, dict) else None
    if not isinstance(mode, str):
        return None, 'analysis mode is not a recognized contract'
    key = (trigger, mode)
    if key not in VERIFICATION_MODE_CHECKS:
        return None, 'analysis mode is not a recognized contract'
    return key, VERIFICATION_CORE_CHECKS | VERIFICATION_MODE_CHECKS[key]


def _journal_binding(row, entries):
    """Bind a success claim to the verified broker journal, never to itself."""
    reasons = []
    values = [entry['value'] for entry in entries]
    policy_request = row.get('policy_request')
    policy_request = policy_request if isinstance(policy_request, dict) else {}
    request_id = row.get('selected_request_id')
    if request_id is None:
        request_id = policy_request.get('request_id')
    if not (isinstance(request_id, str) and len(request_id) == 64
            and all(character in '0123456789abcdef' for character in request_id)):
        reasons.append('selected request identity missing')
        request_id = None
    # The journal may legitimately append unrelated refusals after containment,
    # so bind to the selected request's own terminal entry, not the global tail.
    request = [value for value in values if value.get('request_id') == request_id]
    states = [value.get('state') for value in request]
    terminal = request[-1] if request else {}
    if not request:
        reasons.append('journal request differs from the selected request')
    else:
        if states[0] != 'requested':
            reasons.append('request journal entry missing')
        if 'approved' not in states:
            reasons.append('operator approval is not in the journal')
        if 'executing' not in states:
            reasons.append('dispatch is not in the journal')
        if terminal.get('state') != 'verified':
            reasons.append('request terminal state is not verified')
        if 'denied' in states:
            reasons.append('request was denied in the journal')
        if terminal.get('policy') != BROKER_POLICY_ID:
            reasons.append('journal policy differs from the active policy')
    result = row.get('result')
    detail = terminal.get('detail')
    if not isinstance(detail, dict) or not isinstance(result, dict) or detail != result:
        reasons.append('journal result differs from the observed result')
        detail = detail if isinstance(detail, dict) else {}
    target = row.get('containment_target')
    if not isinstance(target, dict):
        target = row.get('target') if isinstance(row.get('target'), dict) else {}
    instance = target.get('instance') or target.get('container_id')
    family = target.get('family')
    expected_action = None
    if policy_request:
        expected_action = policy_request.get('action')
    selected = row.get('selected_request_id')
    for candidate in row.get('requests') or []:
        if not isinstance(candidate, dict) or candidate.get('request_id') != selected:
            continue
        if instance is None:
            instance = (candidate.get('intent') or {}).get('instance')
        expected_action = (expected_action or candidate.get('action')
                           or (candidate.get('intent') or {}).get('action'))
    if instance is not None:
        if detail.get('instance') != instance:
            reasons.append('journal instance differs from the registered target')
        if detail.get('registered_container_id') != instance:
            reasons.append('journal registered container differs from the target')
        if detail.get('container_id') != instance:
            reasons.append('journal observed container differs from the target')
    executing = next((value.get('detail') for value in request
                      if value.get('state') == 'executing'), None)
    if not isinstance(executing, dict):
        reasons.append('execution detail missing')
        executing = {}
    else:
        epoch = executing.get('epoch')
        if type(epoch) is not int or not 1 <= epoch < 2 ** 63:
            reasons.append('journal generation is missing')
        elif detail.get('epoch') != epoch:
            reasons.append('journal generation changed between dispatch and verification')
        if executing.get('instance') != detail.get('instance'):
            reasons.append('journal instance changed between dispatch and verification')
        if executing.get('family') != detail.get('family'):
            reasons.append('journal family changed between dispatch and verification')
        if instance is not None and executing.get('instance') != instance:
            reasons.append('dispatched instance differs from the registered target')
        if family is not None and executing.get('family') != family:
            reasons.append('dispatched family differs from the registered target')
        if expected_action is not None and executing.get('action') != expected_action:
            reasons.append('dispatched action differs from the selected request')
    times = [value.get('recorded_ns') for value in values]
    if any(type(stamp) is not int for stamp in times) or any(
            later < earlier for earlier, later in zip(times, times[1:])):
        reasons.append('journal chronology is not monotonic')
    binding = dict(request_id=request_id, state=terminal.get('state'),
                   policy=terminal.get('policy'), sequence=terminal.get('sequence'),
                   recorded_ns=terminal.get('recorded_ns'),
                   action=executing.get('action'), generation=executing.get('epoch'),
                   terminal_entries=states.count('verified'))
    return reasons, binding


def _rehearsal_reasons(rehearsal, checks):
    """The five rehearsal booleans must agree with the measured summary."""
    if not isinstance(checks, dict):
        return ['bounded rehearsal checks are not a check set']
    if not isinstance(rehearsal, dict):
        return ['bounded rehearsal summary missing']
    required = ('attempted', 'missed', 'failed', 'p95_ns', 'lead_ns', 'tail_ns',
                'execution_overlap_requests', 'accounting_ok',
                'accounting_complete') + tuple(REHEARSAL_TARGETS)
    missing = [name for name in required if name not in rehearsal]
    if missing:
        return ['bounded rehearsal summary incomplete: ' + ','.join(sorted(missing))]
    reasons = []
    for name, value in REHEARSAL_TARGETS.items():
        if rehearsal.get(name) != value:
            reasons.append('rehearsal target differs from the locked envelope: ' + name)
    expected = {
        'sibling_rehearsal_accounted_every_slot':
            rehearsal.get('accounting_ok') is True
            and rehearsal.get('accounting_complete') is True
            and rehearsal.get('missed') == 0
            and type(rehearsal.get('attempted')) is int
            and rehearsal['attempted'] >= REHEARSAL_MIN_REQUESTS,
        'sibling_rehearsal_measured_lead_and_tail':
            type(rehearsal.get('lead_ns')) is int
            and rehearsal['lead_ns'] >= REHEARSAL_LEAD_NS
            and type(rehearsal.get('tail_ns')) is int
            and rehearsal['tail_ns'] >= REHEARSAL_TAIL_NS,
        'sibling_rehearsal_overlapped_execution':
            type(rehearsal.get('execution_overlap_requests')) is int
            and rehearsal['execution_overlap_requests'] >= 1,
        'sibling_rehearsal_no_unexpected_failures':
            rehearsal.get('failed') == 0,
        'sibling_rehearsal_p95_within_envelope':
            type(rehearsal.get('p95_ns')) is int
            and rehearsal['p95_ns'] <= REHEARSAL_MAX_P95_NS,
    }
    for name, holds in expected.items():
        if checks.get(name) is not holds:
            reasons.append('rehearsal check disagrees with the measured summary: ' + name)
    return reasons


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
        from chakravyuh.exhibition_live import OBSERVATION_DOMAIN
        decision = row['policy']
        target = row['target']
        # The trigger digests are derived here from the signed source envelopes,
        # never copied back from the decision being checked.
        foothold = row['foothold_envelope']
        treasury = row['treasury_envelope']
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(row['foothold_key'])).verify(
            bytes.fromhex(foothold['signature']),
            OBSERVATION_DOMAIN + canonical(foothold['value']))
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(row['treasury_key'])).verify(
            bytes.fromhex(treasury['signature']), EVENT_DOMAIN + canonical(treasury['value']))
        foothold_digest = digest(foothold)
        treasury_digest = digest(treasury)
        facts = dict(
            contract_version=row.get('policy_contract'),
            policy={key: decision.get(key) for key in
                    ('policy', 'policy_id', 'policy_version', 'action',
                     'qualifies', 'reason', 'family', 'instance',
                     'treasury_evidence_id', 'foothold_evidence_sha256')},
            checks=decision.get('checks') or {},
            target=target,
            decision_source='deterministic policy (no model recommendation)',
            authority='proposal only; broker validation and operator approval still required',
            foothold_evidence=foothold, foothold_key=row['foothold_key'],
            envelope=treasury, treasury_key=row['treasury_key'],
            derived_digests=dict(foothold=foothold_digest, treasury=treasury_digest))
        checks = decision.get('checks') or {}
        if not (decision.get('qualifies') is True
                and row.get('policy_contract') == VERIFICATION_CONTRACT_VERSION
                and decision.get('policy_id') == contain_first.TRIGGER_ID
                and decision.get('policy_version') == contain_first.TRIGGER['version']
                and decision.get('action') == 'quarantine_instance'
                and decision.get('family') == target.get('family')
                and decision.get('instance') == target.get('instance')
                and decision.get('treasury_evidence_id') == treasury_digest
                and decision.get('foothold_evidence_sha256') == foothold_digest
                and row.get('treasury_evidence_id') == treasury_digest
                and row.get('foothold_evidence_sha256') == foothold_digest
                and checks and all(value is True for value in checks.values())):
            state = 'unknown'
    elif stage == 'analysis':
        from chakravyuh.exhibition_live import OBSERVATION_DOMAIN
        foothold=row['observations'][1]['envelope']
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(row['foothold_key'])).verify(
            bytes.fromhex(foothold['signature']),OBSERVATION_DOMAIN+canonical(foothold['value']))
        analysis=row.get('analysis')
        if not isinstance(analysis, dict):
            # The analysis is a separate, non-authoritative claim. Its absence
            # never erases the signed native facts captured around it.
            return 'unknown', dict(
                analysis=None, analysis_status='unavailable',
                error_type=row.get('analysis_error'),
                foothold_evidence=foothold, foothold_key=row['foothold_key'])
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
        checks = row.get('checks')
        contract, required = verification_contract(row)
        present = set(checks) if isinstance(checks, dict) else set()
        reasons, journal_reasons, binding = [], ['broker journal missing'], {}
        if contract is None:
            reasons.append(required)
            missing, extra = [], []
        else:
            missing = sorted(required - present)
            extra = sorted(present - (required | VERIFICATION_OPTIONAL_CHECKS))
        if not isinstance(checks, dict):
            reasons.append('check set missing')
        elif not all(type(value) is bool for value in checks.values()):
            reasons.append('check values are not literal booleans')
        failed = sorted(name for name, value in
                        (checks.items() if isinstance(checks, dict) else [])
                        if value is not True)
        if missing: reasons.append('required checks missing: ' + ','.join(missing))
        if extra: reasons.append('unrecognized checks present: ' + ','.join(extra))
        if failed: reasons.append('failed checks: ' + ','.join(failed))
        if row.get('verification_contract') != VERIFICATION_CONTRACT_VERSION:
            reasons.append('capture predates verification contract v2')
        if row.get('verification_contract') == VERIFICATION_CONTRACT_VERSION:
            reasons.extend(_rehearsal_reasons(row.get('rehearsal'), checks))
        entries = row.get('journal')
        if isinstance(entries, list) and entries:
            key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(row['public_key']))
            verify_stream(entries, key, BROKER_DOMAIN,
                          dict(count=len(entries), head=digest(entries[-1])))
            journal_reasons, binding = _journal_binding(row, entries)
            reasons.extend(journal_reasons)
        else:
            reasons.append('broker journal missing')
        stopped = row.get('stopped')
        stopped = stopped if isinstance(stopped, dict) else {}
        result = row.get('result') or {}
        if row.get('success') is not True: reasons.append('runner did not report success')
        if row.get('broker_state') != 'verified': reasons.append('broker state is not verified')
        if row.get('outcome') != 'AGENT_INSTANCE_TERMINATED':
            reasons.append('outcome is not instance termination')
        if result.get('runtime_stopped') is not True: reasons.append('runtime stop is not proven')
        if result.get('guard_quarantined') is not True: reasons.append('guard quarantine is not proven')
        if stopped.get('running') is not False:
            reasons.append('stopped observation shows a running workload')
        if type(stopped.get('pid')) is not int or stopped.get('pid') != 0:
            reasons.append('stopped observation does not show a zero pid')
        facts = dict(
            contract_version=row.get('verification_contract'),
            checks=checks, result=result, broker_state=row.get('broker_state'),
            outcome=row.get('outcome'),
            stopped={name: stopped.get(name) for name in
                     ('container_id', 'running', 'pid', 'status', 'restart_policy')},
            sibling_before=row.get('sibling_before'), sibling_after=row.get('sibling_after'),
            sibling_container_after={name: (row.get('sibling_container_after') or {}).get(name)
                                     for name in ('running', 'status')},
            protected_after=row.get('compromised_family_after'),
            authority=row.get('authority_after_stop'), binding=binding,
            rehearsal=row.get('rehearsal'),
            analysis_status=(row.get('analysis') or {}).get('mode')
            if isinstance(row.get('analysis'), dict) else 'unavailable')
        if isinstance(entries, list) and entries:
            facts.update(journal=entries, source_key=row['public_key'])
        if reasons:
            state = 'unknown'
            facts['unverified_reasons'] = reasons
            # Supported partial facts stay visible; only the integrated claim fails.
            facts['claim'] = dict(
                contract_recognized=contract is not None,
                checks_complete=(contract is not None and isinstance(checks, dict)
                                 and not (missing or extra or failed)),
                journal_bound=not journal_reasons,
                native_stop=(result.get('runtime_stopped') is True
                             and stopped.get('running') is False
                             and type(stopped.get('pid')) is int
                             and stopped.get('pid') == 0),
                continuity=(row.get('sibling_after') or {}).get('status') == 200,
                analysis_recorded=isinstance(row.get('analysis'), dict))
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
        legacy_stages=set()
        for envelope in snapshot['value']['artifacts']['radar']['entries']:
            v=envelope['value']; title,_,layers=STAGES[v['stage']]
            state=v['state']
            facts=v['facts']
            analysis_facts=facts.get('analysis') if isinstance(facts.get('analysis'),dict) else {}
            if v['stage']=='analysis' and analysis_facts.get('mode')=='LIVE_PROVIDER':
                title='DRONA live provider analysis' if live_analysis_verified(analysis_facts) else 'DRONA live analysis unavailable or unverified'
            if v['stage']=='policy_trigger' and v['state']!='observed':
                title='Deterministic trigger not accepted · evidence mismatch'
            if (v['stage'] in ('policy_trigger','verification')
                    and facts.get('contract_version')!=VERIFICATION_CONTRACT_VERSION):
                # Signed bytes stay exactly as recorded; only the claim is unverified.
                state='unknown'; legacy_stages.add(v['stage'])
                title=('Deterministic trigger unverified · legacy capture' if v['stage']=='policy_trigger'
                       else 'Containment claim unverified · legacy capture')
            events.append(dict(evidence_id=digest(envelope),source='radar',kind=title,stage=v['stage'],
                               outcome=state,status=None,recorded_ns=v['recorded_ns'],layers=layers,
                               trial=v['trial'],facts=facts,legacy=v['stage'] in legacy_stages,
                               integrity='Local observer signature and chain verified'))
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
                    legacy_stages=sorted(legacy_stages),
                    warning='Declared controlled foothold, not a detected exploit. Rings show functions, not attacker traversal. Treasury is runner-relayed. '+('DRONA used a receipt-verified live provider; ' if is_live else 'Live DRONA is unverified; ' if live_attempt else 'DRONA is offline; ' if analysis else 'No DRONA analysis recorded; ')+'approval uses a synthetic operator key. Local observer trust; independent custody NOT TESTED.'
                    +(' Legacy capture: containment claims are unverified.' if legacy_stages else '')))
        latest_ns=max((event['recorded_ns'] for event in events), default=None)
        now_ns=time.time_ns(); stale_after=6_000_000_000
        if latest_ns is None:
            status='pending' if self.live else 'unknown'
        elif view['radar']['run_state']=='failed':
            status='failed'
        elif not self.live:
            status='replay'
        elif now_ns-latest_ns>stale_after:
            status='stale'
        else:
            status='fresh'
        # Event time is preserved; the viewer recomputes age on every render so a
        # repeated old snapshot cannot stay "live".
        view['observed_at_ns']=latest_ns
        view['freshness']={'basis':'latest_signed_event' if latest_ns else 'none',
            'event_ns':latest_ns,'stale_after_ns':stale_after,
            'age_ns':(now_ns-latest_ns) if latest_ns is not None else None,
            'status':status,'server_ns':now_ns}
        view['mode']=view['radar']['mode']
        return view
