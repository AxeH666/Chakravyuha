"""Read-only agent reports over separately pinned native sources, never authority.

Owner code supplies public registrations, record commitments and source tails.
HTTP clients cannot upload captures, choose paths, supply trust or mark effects.
Tool notes, model messages, bearer secrets and raw records are not exported.
"""
import copy
import hashlib
import re
import time

from chakravyuh import agent_authority as tasks, agent_response as restriction, agent_recovery as recovery
from chakravyuh.agent_authority_runtime import DOMAIN as NATIVE_DOMAIN
from chakravyuh.decision_log import DecisionLog, _decode
from chakravyuh.demo_proof import public
from chakravyuh.evidence import authentic, canonical, digest, signed
from chakravyuh.incident_report import Source, ReportDenied, build, verify
from chakravyuh.response_broker import identifier

DOMAIN=b'CHAKRAVYUH-AGENT-REPORT-v1\0'
CAPTURE_DOMAIN=b'CHAKRAVYUH-AGENT-REPORT-CAPTURE-v1\0'
WIRE_FIELDS={'case','correlation','credential_fingerprint','end_ns','http_sha256','native_principal',
             'proof_sha256','protected_bytes','record','resource','start_ns','status','workload'}
COMPLETION_FIELDS={'schema','framework','version','binding','execution','task','nonce','state','model_calls',
                   'framework_run_id','tool_dispatches','pipe_records','output_sha256'}
BROKER_FIELDS={'sequence','previous','recorded_ns','request_id','policy','state','detail'}
STATES={'requested','denied','awaiting_approval','approved','executing','executed','verified','stale'}
REASONS={'dispatch_result_unverified','fresh_scoped_verification_unavailable',
 'recovery_authority_no_longer_valid','recovery_reply_unverified; status-only reconciliation required',
 'native_issuance_and_policy_observed; independent_effect_pending','fresh_recovery_verification_unavailable',
 'authority_no_longer_valid','target_or_window_already_reserved','fresh_independent_verification_unavailable'}


def require(value,reason):
    if not value:raise ReportDenied(reason)


def identifiers(value,fields,size):
    require(all(identifier(value[name],size) for name in fields),'finite public identifier/digest required')


def integers(value,fields,minimum=0):
    require(all(type(value[name]) is int and minimum<=value[name]<2**63 for name in fields),
            'bounded public integer required')


class Capture(DecisionLog):
    domain=CAPTURE_DOMAIN
    def record(self,kind,envelope,*,binding=None):
        require(kind in {'wire','completion','approval','owner-grant','preparation'},'finite agent capture kind')
        return self.append(dict(kind=kind,envelope=envelope,binding=binding,recorded_ns=time.time_ns()))


class AgentVerifier:
    """Public verification only. No broker, issuer or live Registry is instantiated."""
    def __init__(self,*,incident_id,deployment,keys,registrations,delegations=(),scopes=(),record_digests,expected_cases,policy_revision):
        require(identifier(incident_id) and identifier(deployment),'agent report scope')
        base_keys={'owner','native','observer','capture','report'}
        response_keys={'restriction','recovery','verifier','issuer','operator'}
        require(set(keys) in (base_keys,base_keys|response_keys),
                'separately pinned agent sources required')
        self.responses=response_keys<=set(keys)
        raw=[k.public_bytes_raw() for k in keys.values()]
        require(len(set(raw))==len(raw),'separate agent report control keys required')
        require(set(record_digests)==tasks.RESOURCES and all(identifier(x,64) for x in record_digests.values()),
                'exact resource commitments required')
        require(isinstance(expected_cases,frozenset) and len(expected_cases)<=1024 and all(
            isinstance(x,str) and re.fullmatch('[A-Za-z0-9-]{1,96}',x) for x in expected_cases),'bounded request catalogue')
        self.id,self.system_id,self.keys=incident_id,deployment,dict(keys)
        require(identifier(policy_revision,64),'owner-selected policy revision required')
        self.policy_revision=policy_revision
        self.system_owner=keys['owner'].public_bytes_raw();self.system_label='Multi-agent protected API'
        self.expected_cases=expected_cases;self.record_digests=dict(record_digests)
        self.registrations={};self.grants={};self.registration_revisions={};self.delegations={};enrolled=set()
        require(1<=len(registrations)<=16,'bounded owner registrations')
        for envelope in registrations:
            value=tasks.roots(envelope,keys['owner'],deployment);rev=digest(value)
            enrolled.update(value['agents'].values())
            self.registrations[rev]=copy.deepcopy(envelope);self.registration_revisions[rev]=digest(envelope)
            for root in value['roots'].values():self.grants[digest(root)]=copy.deepcopy(root)
        require(len(delegations)<=32,'bounded delegations')
        for envelope in delegations:
            matched=False
            for root in list(self.grants.values()):
                if 'parent' in root:continue
                try:value=authentic(envelope,public(root['key']),domain=tasks.DELEGATION_DOMAIN)
                except ValueError:continue
                require(set(value)=={'schema','root','child'} and value['schema']=='agent-task-delegation-v1'
                        and value['root']==digest(root),'delegation source differs')
                tasks.validate_child(root,value['child'])
                require(any(r['value']['agents'].get(value['child']['agent'])==value['child']['key']
                            for r in self.registrations.values()),'unregistered delegate')
                self.grants[digest(value['child'])]=copy.deepcopy(value['child'])
                self.delegations[digest(envelope)]=copy.deepcopy(envelope);matched=True;break
            require(matched,'delegation signer unregistered')
        self.enrolled_agent_keys=frozenset(enrolled)
        require(not (enrolled|{g['key'] for g in self.grants.values()}) & {k.hex() for k in raw},'agent/report control alias')
        require(len(scopes)<=32,'bounded incident scopes')
        require(not scopes or self.responses,'response scopes require registered control sources')
        self.scopes={}
        for envelope in scopes:
            scope=authentic(envelope,keys['restriction'],domain=restriction.SCOPE_DOMAIN)
            require(set(scope)=={'registry','root_task','sibling_task','delegation','record_digests'}
                and scope['record_digests']==self.record_digests,'scope commitments differ')
            registry=tasks.roots(scope['registry'],keys['owner'],deployment)
            require(digest(registry) in self.registrations and scope['root_task']!=scope['sibling_task']
                and {scope['root_task'],scope['sibling_task']}<=set(registry['roots']),'scope owner roots differ')
            if scope['delegation'] is not None:
                root=registry['roots'][scope['root_task']]
                child=authentic(scope['delegation'],public(root['key']),domain=tasks.DELEGATION_DOMAIN)['child']
                tasks.validate_child(root,child);require(digest(child) in self.grants,'scope child unregistered')
            self.scopes[digest(scope)]=copy.deepcopy(envelope)
        self.sources={
            'agent_native':Source(keys['native'],NATIVE_DOMAIN,'request',self._native),
            'agent_capture':Source(keys['capture'],CAPTURE_DOMAIN,'request',self._capture)}
        if self.responses:self.sources.update(
            agent_restriction=Source(keys['restriction'],restriction.DOMAIN,'session',lambda v:self._broker(v,False)),
            agent_recovery=Source(keys['recovery'],recovery.DOMAIN,'session',lambda v:self._broker(v,True)))
        self.scope_ids=frozenset(s.domain.hex()+':'+s.key.public_bytes_raw().hex() for s in self.sources.values())

    def _native(self,value):
        require(set(value)=={'sequence','previous','decision'} and type(value['sequence']) is int,
                'native task envelope fields')
        event=value['decision'];require(restriction.native_event(event),'native task schema')
        require(event['deployment']==self.system_id and event['task_revision'] in self.registrations
            and identifier(event['event_id']) and identifier(event['correlation'])
            and event['policy_revision']==self.policy_revision and type(event['recorded_ns']) is int
            and 0<event['recorded_ns']<2**63 and type(event['epoch']) is int and 1<=event['epoch']<2**63
            and all(identifier(event[x]) for x in ('family','session'))
            and event['principal'] in {'service-a','service-b'} and event['workload'] in {'service-a','service-b'}
            and event['stage'] in {'edge','execution','output'} and event['resource'] in tasks.RESOURCES
            and event['action'] in {'read','update','unsupported'}
            and type(event['role_allowed']) is bool and type(event['task_allowed']) is bool
            and event['verdict']==('allowed' if event['role_allowed'] and event['task_allowed'] else 'denied')
            and event['reason'] in {'authorized','expired_task','context_mismatch','outside_task','invalid_task_proof','role_denied'},
            'native task decision fields')
        context=event['context']
        require(context is not None or event['task_allowed'] is False,'allowed task lacks native attribution')
        if context is not None:
            require(set(context)==restriction.CONTEXT_FIELDS and context['binding'] in self.grants
                and identifier(context['request'],64) and type(context['delegated']) is bool,'native attribution fields')
            grant=self.grants[context['binding']]
            require(all(context[k]==grant[k] for k in ('agent','task','execution'))
                and context['root_task']==grant.get('parent',grant['task'])
                and context['delegated']==('parent' in grant),'native attribution binding')
            roots=self.registrations[event['task_revision']]['value']['roots']
            require(context['root_task'] in roots,'native root revision differs')
            root=roots[context['root_task']]
            if context['delegated']:tasks.validate_child(root,grant)
            else:require(grant==root,'native binding differs from recorded owner revision')
            if event['verdict']=='allowed':
                require(all(event[name]==root[field] for name,field in [('principal','principal'),
                    ('workload','principal'),('family','family'),('session','session'),('epoch','epoch')])
                    and event['resource']==grant['resource'] and event['action']=='read',
                    'allowed native event exceeds owner task authority')
                require(root['issued_ns']<=event['recorded_ns']<root['expires_ns']
                    and grant['issued_ns']<=event['recorded_ns']<grant['expires_ns'],
                    'allowed native event lies outside signed task lifetime')
                require(event['reason']=='authorized','allowed native reason differs')
        if event['role_allowed'] is False:require(event['reason']=='role_denied','native role refusal reason differs')
        elif event['task_allowed'] is False:
            require(event['reason'] in {'expired_task','context_mismatch','outside_task','invalid_task_proof'},
                    'native task refusal reason differs')
            require((context is None)==(event['reason']=='invalid_task_proof'),'native refusal attribution differs')
        return True

    def _capture(self,value):
        require(set(value)=={'sequence','previous','decision'} and type(value['sequence']) is int,'capture envelope fields')
        item=value['decision'];require(set(item)=={'kind','envelope','binding','recorded_ns'}
            and type(item['recorded_ns']) is int and 0<item['recorded_ns']<2**63,'capture schema')
        require(item['kind'] in {'wire','completion'} or self.responses,'unsupported response source capability')
        if item['kind']=='wire':
            require(item['binding'] is None,'wire source cannot assign agent authority')
            wire=authentic(item['envelope'],self.keys['observer'])
            require(set(wire)==WIRE_FIELDS and wire['case'] in self.expected_cases
                and wire['resource'] in tasks.RESOURCES and wire['native_principal'] in {'service-a','service-b'}
                and wire['workload'] in {'service-a','service-b'}
                and all(identifier(wire[k],64) for k in ('credential_fingerprint','proof_sha256','http_sha256'))
                and (identifier(wire['correlation']) or (wire['status']==503 and wire['correlation'] is None))
                and type(wire['start_ns']) is int
                and type(wire['end_ns']) is int and 0<wire['start_ns']<=wire['end_ns']<2**63
                and type(wire['status']) is int and wire['status'] in {200,403,503},'bounded wire receipt')
            require((wire['status']==200 and wire['record']==self.record_digests[wire['resource']]
                     and wire['protected_bytes'] is None) or
                    (wire['status'] in {403,503} and wire['record'] is None and type(wire['protected_bytes']) is int
                     and wire['protected_bytes']==0),'wire effect differs from commitments')
        elif item['kind']=='completion':
            require(item['binding'] in self.grants,'completion binding unregistered')
            grant=self.grants[item['binding']];value=authentic(item['envelope'],public(grant['key']))
            require(set(value)==COMPLETION_FIELDS and value['schema']=='agent-framework-run-v1'
                and value['framework']=='pydantic-ai-slim' and value['version']=='2.75.0'
                and value['state']=='completed' and value['binding']==item['binding']
                and all(value[k]==grant[k] for k in ('execution','task')) and identifier(value['nonce'])
                and type(value['model_calls']) is int and 1<=value['model_calls']<=16
                and isinstance(value['framework_run_id'],str) and re.fullmatch('[a-f0-9-]{36}',value['framework_run_id'])
                and isinstance(value['pipe_records'],list) and 1<=len(value['pipe_records'])<=8
                and all(identifier(x,64) for x in value['pipe_records'])
                and isinstance(value['tool_dispatches'],list) and len(value['tool_dispatches'])==1
                and all(identifier(x,64) for x in value['tool_dispatches'])
                and identifier(value['output_sha256'],64),'bounded completion receipt')
        elif item['kind']=='approval':
            require(item['binding'] in {'restriction','recovery'},'approval policy selector')
            module=recovery if item['binding']=='recovery' else restriction
            claim=authentic(item['envelope'],self.keys['operator'],domain=module.APPROVAL_DOMAIN)
            require(set(claim)=={'request_id','policy','challenge','expires_ns'} and claim['policy']==module.POLICY_ID
                and identifier(claim['request_id'],64) and identifier(claim['challenge'])
                and type(claim['expires_ns']) is int and 0<claim['expires_ns']<2**63,'approval schema')
        elif item['kind']=='owner-grant':
            require(item['binding'] is None,'owner grant context')
            self._owner_grant(item['envelope'])
        elif item['kind']=='preparation':
            require(item['binding'] is None,'preparation context')
            self._preparation(item['envelope'])
        else:raise ReportDenied('unsupported capture kind')
        return True

    def _proof(self,envelope,is_recovery):
        module=recovery if is_recovery else restriction
        proof=authentic(envelope,self.keys['verifier'],domain=module.PROOF_DOMAIN)
        require(set(proof)==module.PROOF_FIELDS and proof['policy']==module.POLICY_ID
                and identifier(proof['request_id'],64) and identifier(proof['scope_id'],64)
                and type(proof['observed_ns']) is int and 0<proof['observed_ns']<2**63,'finite independent effect proof')
        require(proof['schema']==('agent-task-recovery-proof-v1' if is_recovery else 'agent-family-restriction-proof-v1')
            and proof['scope_id'] in self.scopes,'unregistered effect scope')
        identifiers(proof,['native_registry_sha256','target_http_sha256','sibling_http_sha256','sibling_record_sha256'],64)
        identifiers(proof,['sibling_family','sibling_task'],32)
        if is_recovery:
            identifiers(proof,['old_family','new_family','new_session','new_task'],32)
            identifiers(proof,['receipt_id','registry_sha256','retired_http_sha256','target_record_sha256'],64)
            integers(proof,['old_epoch'],1);integers(proof,['old_active_operations'])
            require(proof['old_state']=='revoked','finite retired state required')
        else:
            integers(proof,['registry_epoch'],1);integers(proof,['active_operations'])
            require(proof['registry_state']=='revoked','finite registry state required')
        scope=self.scopes[proof['scope_id']]['value'];roots=scope['registry']['value']['roots']
        old,sibling=roots[scope['root_task']],roots[scope['sibling_task']]
        require(proof['sibling_family']==sibling['family'] and proof['sibling_task']==sibling['task']
            and proof['sibling_record_sha256']==self.record_digests[sibling['resource']]
            and type(proof['sibling_status']) is int and proof['sibling_status']==200
            and identifier(proof['native_registry_sha256'],64),'sibling native effect differs')
        if is_recovery:
            require(proof['old_family']==old['family'] and proof['old_state']=='revoked'
                and type(proof['old_epoch']) is int and proof['old_epoch']==old['epoch']+1
                and type(proof['old_active_operations']) is int and proof['old_active_operations']==0
                and proof['target_record_sha256']==self.record_digests[old['resource']]
                and any('parent' not in g and all(g[k]==proof['new_'+k] for k in ('family','session','task'))
                    and g['agent']==old['agent'] and g['resource']==old['resource'] and g['family']!=old['family']
                    for g in self.grants.values()),'recovered execution differs')
        else:
            require(proof['registry_state']=='revoked' and type(proof['registry_epoch']) is int
                and proof['registry_epoch']==old['epoch']+1 and type(proof['active_operations']) is int
                and proof['active_operations']==0,'restriction native effect differs')
        for prefix,status in [('target',200 if is_recovery else 403),('sibling',200)]+([('retired',403)] if is_recovery else []):
            require(type(proof[prefix+'_status']) is int and proof[prefix+'_status']==status
                and identifier(proof[prefix+'_http_sha256'],64),'effect wire reference differs')
            if status==403:require(type(proof[prefix+'_protected_bytes']) is int
                and proof[prefix+'_protected_bytes']==0,'effect exposes protected bytes')
        if scope['delegation'] is None:
            require(all(proof[k] is None for k in ('delegate_status','delegate_protected_bytes','delegate_http_sha256')),
                    'unregistered delegate effect')
        else:
            require(type(proof['delegate_status']) is int and proof['delegate_status']==403
                and type(proof['delegate_protected_bytes']) is int and proof['delegate_protected_bytes']==0
                and identifier(proof['delegate_http_sha256'],64),'delegate denial incomplete')
        return proof

    def _receipt(self,envelope):
        value=authentic(envelope,self.keys['issuer'],domain=recovery.RECEIPT_DOMAIN)
        require(set(value)==recovery.RECEIPT_FIELDS and value['schema']=='agent-task-recovery-receipt-v1',
                'finite issuer receipt')
        identifiers(value,['request_id','preparation_id','scope_id','replacement','credential_fingerprint'],64)
        identifiers(value,['candidate_id','new_family','new_session','new_task'],32)
        integers(value,['observed_ns'],1)
        require(value['scope_id'] in self.scopes,'issuer receipt scope unregistered')
        matches=[envelope['value'] for envelope in self.registrations.values()
                 if digest(envelope)==value['replacement']]
        require(len(matches)==1,'unregistered replacement revision')
        registry=matches[0]
        require(any(all(g[k]==value[v] for k,v in [('family','new_family'),('session','new_session'),('task','new_task')])
                    for g in registry['roots'].values()),'issuer replacement mapping differs')
        return value

    def _owner_grant(self,envelope):
        value=authentic(envelope,self.keys['owner'],domain=recovery.OWNER_DOMAIN)
        require(set(value)==recovery.OWNER_FIELDS and value['schema']=='agent-task-recovery-owner-v1','owner recovery grant schema')
        identifiers(value,['preparation_id','restriction_id','scope_id','expected_roots'],64)
        identifiers(value,['broker_challenge','issuer_challenge'],32)
        integers(value,['starts_ns','expires_ns'],1)
        require(value['scope_id'] in self.scopes and 0<value['expires_ns']-value['starts_ns']<=60_000_000_000,
                'owner recovery grant scope or lifetime differs')
        return value

    def _preparation(self,envelope):
        value=authentic(envelope,self.keys['issuer'],domain=recovery.PREPARATION_DOMAIN)
        require(set(value)==recovery.PRE_FIELDS and value['schema']=='agent-task-recovery-preparation-v1','preparation schema')
        identifiers(value,['candidate_id','deployment','root_task','issuer_challenge'],32)
        identifiers(value,['restriction_id','scope_id','expected_roots','credential_fingerprint','csrf_fingerprint'],64)
        integers(value,['credential_expires_ns'],1)
        require(value['deployment']==self.system_id and value['scope_id'] in self.scopes,'preparation scope differs')
        registry=tasks.roots(value['replacement'],self.keys['owner'],self.system_id)
        require(digest(registry) in self.registrations,'prepared replacement unregistered')
        recovery.replacement(value,self.scopes[value['scope_id']]['value'],self.keys['owner'],self.system_id)
        return value

    def _broker(self,value,is_recovery):
        module=recovery if is_recovery else restriction
        require(set(value)==BROKER_FIELDS and type(value['sequence']) is int and value['policy']==module.POLICY_ID
            and identifier(value['request_id'],64) and value['state'] in STATES
            and type(value['recorded_ns']) is int and 0<value['recorded_ns']<2**63
            and isinstance(value['detail'],dict),'broker schema')
        detail=value['detail']
        allowed={'proposal_sha256','authority','challenge','action','epoch','family','instance','dispatched','effect','reason',
            'outcome','proof','remote_process','resource_handle_fencing','scope','candidate_id','ticket_id',
            'issuer_receipt','delegation','new_family','retired_family','active_operations','evidence_correlation_id','registry_state'}
        require(not set(detail)-allowed,'unbounded broker detail')
        for key,item in detail.items():
            if key=='proof':self._proof(item,is_recovery)
            elif key=='issuer_receipt':self._receipt(item)
            elif key in {'proposal_sha256','ticket_id'}:require(identifier(item,64),'broker digest')
            elif key in {'family','new_family','retired_family','candidate_id','challenge'}:require(identifier(item),'broker identifier')
            elif key=='epoch':require(type(item) is int and 1<=item<2**63,'broker epoch')
            elif key=='active_operations':require(type(item) is int and 0<=item<2**63,'operation count')
            elif key=='evidence_correlation_id':require(identifier(item),'native correlation')
            elif key=='instance':require(item is None,'runtime stop unsupported')
            elif key=='dispatched':require(type(item) is bool,'dispatch field')
            else:
                finite={'authority':{'deterministic-policy','operator-signature'},'action':{'revoke_family'},
                    'effect':{'UNKNOWN','unknown','awaiting_independent_verification'},'reason':REASONS,
                    'outcome':{module.POLICY['outcome']},'scope':{'registered-native-api-session-family'},
                    'remote_process':{'potentially running; no termination claim'},
                    'resource_handle_fencing':{'NOT CLAIMED'},'delegation':{'old delegations remain retired'}}
                finite['registry_state']={'revoked'}
                require(key in finite and item in finite[key],'unsupported broker value')
        if value['state']=='verified':
            require('proof' in detail and detail.get('outcome')==module.POLICY['outcome']
                and detail.get('resource_handle_fencing')=='NOT CLAIMED','verified effect proof missing')
            proof=self._proof(detail['proof'],is_recovery);scope=self.scopes[proof['scope_id']]['value']
            root=scope['registry']['value']['roots'][scope['root_task']]
            require(detail.get('scope')==module.POLICY['scope'],'broker scope label contradicts proof')
            if is_recovery:
                require(set(detail)=={'delegation','issuer_receipt','new_family','outcome','proof','resource_handle_fencing','retired_family','scope'}
                    and detail['retired_family']==proof['old_family'] and detail['new_family']==proof['new_family']
                    and digest(detail['issuer_receipt'])==proof['receipt_id'],'broker recovery target contradicts proof')
            else:
                require(set(detail)=={'epoch','family','outcome','proof','remote_process','resource_handle_fencing','scope'}
                    and detail['family']==root['family'] and detail['epoch']==proof['registry_epoch'],
                    'broker restriction target contradicts proof')
        return True

    def project(self,report):
        artifacts=report['value']['artifacts']
        native=[e['value']['decision'] for e in artifacts['agent_native']['entries']]
        captures=[e['value']['decision'] for e in artifacts['agent_capture']['entries']]
        wires=[authentic(e['envelope'],self.keys['observer']) for e in captures if e['kind']=='wire']
        known_correlations=[w['correlation'] for w in wires if w['correlation'] is not None]
        require(len({w['case'] for w in wires})==len(wires)
            and len(set(known_correlations))==len(known_correlations),'duplicate observed request')
        wire_refs={item['envelope']['value']['case']:digest(item['envelope']) for item in captures if item['kind']=='wire'}
        native_refs={entry['value']['decision']['correlation']:digest(entry) for entry in artifacts['agent_native']['entries']}
        by_correlation={}
        for event in native:
            require(event['correlation'] not in by_correlation,'duplicate native correlation')
            by_correlation[event['correlation']]=event
        rows=[]
        for wire in wires:
            event=by_correlation.get(wire['correlation']);context=event['context'] if event else None
            if event:
                require(event['resource']==wire['resource'] and event['principal']==wire['native_principal']
                    and event['workload']==wire['workload'] and wire['start_ns']<=event['recorded_ns']<=wire['end_ns']
                    and ((wire['status']==403 and event['verdict']=='denied') or
                         (wire['status']==200 and event['stage']=='output' and event['verdict']=='allowed')),
                    'wire/native effect contradiction')
            rows.append(dict(correlation=wire['correlation'],case=wire['case'],agent=context['agent'] if context else None,
                task=context['task'] if context else None,execution=context['execution'] if context else None,
                root_task=context['root_task'] if context else None,delegated=context['delegated'] if context else None,
                native_family=event['family'] if event else None,native_session=event['session'] if event else None,
                native_principal=event['principal'] if event else None,observed_client_principal=wire['native_principal'],
                tool=tasks.AUDIENCE,resource=wire['resource'],status=wire['status'],
                native_attribution='VERIFIED_NATIVE' if context else 'UNKNOWN',
                policy_decision=event['verdict'] if event else 'UNKNOWN',reason=event['reason'] if event else 'native task receipt absent',
                policy_revision=event['policy_revision'] if event else None,task_revision=event['task_revision'] if event else None,
                protected_bytes=wire['protected_bytes'],record_sha256=wire['record'],http_sha256=wire['http_sha256'],
                wire_receipt_sha256=wire_refs[wire['case']],native_receipt_sha256=native_refs.get(wire['correlation']),
                observed_ns=wire['end_ns'],request_duration_ns=wire['end_ns']-wire['start_ns']))
        wire_by_hash={w['http_sha256']:w for w in wires}
        approvals={};preparations={};permits={}
        for item in captures:
            if item['kind']=='approval':
                approval=item['envelope']['value'];identity=(item['binding'],approval['request_id'])
                require(identity not in approvals,'duplicate operator approval receipt')
                approvals[identity]=approval
            elif item['kind']=='preparation':preparations[digest(item['envelope'])]=item['envelope']
            elif item['kind']=='owner-grant':permits[digest(item['envelope'])]=item['envelope']
        effects=[]
        for name,is_recovery in [('agent_restriction',False),('agent_recovery',True)]:
            if name not in artifacts:continue
            last={}
            for entry in artifacts[name]['entries']:last[entry['value']['request_id']]=entry['value']
            for request_id,value in last.items():
                status='UNKNOWN';reason='no independently verified effect';target={}
                if value['state']=='verified':
                    proof=self._proof(value['detail']['proof'],is_recovery)
                    require(proof['request_id']==request_id,'effect belongs to another request')
                    scope=self.scopes[proof['scope_id']]['value'];roots=scope['registry']['value']['roots']
                    old,sibling=roots[scope['root_task']],roots[scope['sibling_task']]
                    target=dict(target_agent=old['agent'],retired_family=old['family'],resource=old['resource'],
                        unaffected_agent=sibling['agent'],sibling_family=sibling['family'],scope_id=proof['scope_id'],
                        new_family=proof['new_family'] if is_recovery else None)
                    require(0<=value['recorded_ns']-proof['observed_ns']<=5_000_000_000,
                            'broker verified stale effect proof')
                    checks=[('target',200 if is_recovery else 403),('sibling',200)]
                    if scope['delegation'] is not None:checks.append(('delegate',403))
                    if is_recovery:checks.append(('retired',403))
                    approval=approvals.get(('recovery' if is_recovery else 'restriction',request_id))
                    approved=[e['value'] for e in artifacts[name]['entries']
                              if e['value']['request_id']==request_id and e['value']['state']=='approved']
                    present=approval is not None and len(approved)==1
                    if approval is not None and approved:
                        require(approved[0]['detail'].get('challenge')==approval['challenge']
                            and 0<approval['expires_ns']-approved[0]['recorded_ns']<=60_000_000_000,
                            'operator approval challenge or validity differs')
                    for prefix,http_status in checks:
                        wire=wire_by_hash.get(proof[prefix+'_http_sha256'])
                        if wire is None:present=False;continue
                        require(wire['status']==proof[prefix+'_status']==http_status,'effect receipt status differs')
                        grant=sibling if prefix=='sibling' else old
                        require(wire['native_principal']==grant['principal'] and wire['resource']==grant['resource'],
                                'effect wire belongs to another target')
                        if http_status==403:require(wire['protected_bytes']==proof[prefix+'_protected_bytes']==0,'denial bytes differ')
                        elif prefix+'_record_sha256' in proof:
                            require(wire['record']==proof[prefix+'_record_sha256'],'effect record differs')
                    if is_recovery:
                        receipt=self._receipt(value['detail']['issuer_receipt'])
                        require(proof['receipt_id']==digest(value['detail']['issuer_receipt'])
                            and receipt['request_id']==request_id and receipt['scope_id']==proof['scope_id']
                            and all(receipt['new_'+k]==proof['new_'+k] for k in ('family','session','task'))
                            and proof['registry_sha256']==receipt['replacement'],
                            'recovery proof and issuer receipt differ')
                        preparation=preparations.get(receipt['preparation_id'])
                        owner_grants=[g for g in permits.values() if g['value']['preparation_id']==receipt['preparation_id']]
                        if preparation is None or len(owner_grants)!=1 or approval is None or not approved:present=False
                        else:
                            grant=owner_grants[0];pre=preparation['value']
                            intent=dict(action=recovery.ACTION,restriction_id=pre['restriction_id'],
                                preparation_id=digest(preparation),grant_id=digest(grant))
                            require(hashlib.sha256(recovery.POLICY_ID.encode()+canonical(intent)).hexdigest()==request_id,
                                    'recovery request intent differs')
                            recovery.material(intent,preparation,grant,owner=self.keys['owner'],issuer=self.keys['issuer'],
                                old_scope=scope,deployment=self.system_id,now=approved[0]['recorded_ns'],
                                broker_challenge=approval['challenge'],issuer_challenge=pre['issuer_challenge'])
                            require(receipt['replacement']==digest(pre['replacement'])
                                and receipt['candidate_id']==pre['candidate_id']
                                and receipt['credential_fingerprint']==pre['credential_fingerprint'],
                                'issuer fixed candidate differs')
                    else:
                        trigger=False
                        for entry in artifacts['agent_native']['entries']:
                            event=entry['value']['decision']
                            if event['context'] is None or event['context']['root_task']!=old['task']:continue
                            intent=dict(action='revoke_family',family=old['family'],instance=None,evidence_id=digest(entry))
                            if hashlib.sha256(restriction.POLICY_ID.encode()+canonical(intent)).hexdigest()!=request_id:continue
                            restriction.native_denial(entry,self.keys['native'],scope['registry']['value'],
                                event['policy_revision'],event['recorded_ns']);trigger=True
                        if not trigger:present=False
                    if present:status='VERIFIED_HISTORICAL';reason=value['detail']['outcome']
                    else:reason='independent effect, source or approval receipt missing'
                effects.append(dict(request_id=request_id,kind='recovery' if is_recovery else 'restriction',
                    broker_state=value['state'],verification=status,outcome=reason,recorded_ns=value['recorded_ns'],**target))
        lifecycle=[]
        for entry in captures:
            if entry['kind']!='completion':continue
            completion=entry['envelope']['value'];binding=entry['binding'];grant=self.grants[binding]
            events=[e for e in native if e['context'] and e['context']['binding']==binding
                    and e['context']['request'] in completion['pipe_records']]
            correlations={e['correlation'] for e in events}
            linked=[r for r in rows if r['correlation'] in correlations]
            lifecycle.append(dict(agent=grant['agent'],task=grant['task'],execution=grant['execution'],
                run_id=completion['framework_run_id'],state='SIGNED_COMPLETION_WITH_NATIVE_EFFECT' if linked else 'UNKNOWN',
                framework=completion['framework'],version=completion['version'],correlations=sorted(r['correlation'] for r in linked)))
        require(len({r['run_id'] for r in lifecycle})==len(lifecycle),'duplicate framework run')
        timings=[e['decision_ns'] for e in native if 'decision_ns' in e]
        def percentile(fraction):return sorted(timings)[max(0,__import__('math').ceil(len(timings)*fraction)-1)] if timings else None
        missing=sorted(self.expected_cases-{w['case'] for w in wires})
        stamp=max([w['end_ns'] for w in wires]+[0])
        return dict(schema='agent-investigation-v1',deployment=self.system_id,observation='signed historical snapshot; no current authority',
            agents=sorted({g['agent'] for g in self.grants.values()}),
            grants=sorted([dict(agent=g['agent'],task=g['task'],execution=g['execution'],principal=g['principal'],
                initiating_principal=g['initiating_principal'],session=g['session'],family=g['family'],audience=g['audience'],
                resource=g['resource'],delegated='parent' in g,issued_ns=g['issued_ns'],expires_ns=g['expires_ns'])
                for g in self.grants.values()],key=canonical),requests=rows,lifecycle=lifecycle,effects=effects,missing_requests=missing,
            counts=dict(expected=len(self.expected_cases),attempted_with_wire_receipts=len(rows),completed_responses=len(rows),
                permitted=sum(r['status']==200 for r in rows),refused=sum(r['status']==403 for r in rows),
                unavailable=sum(r['status']==503 for r in rows),
                unattributed=sum(r['native_attribution']=='UNKNOWN' for r in rows),misattributed=0,
                unverified=len(missing)+sum(r['native_attribution']=='UNKNOWN' for r in rows)),
            decision_timing=dict(scope='native workload/task policy evaluation; excludes TLS, session admission, journal, model and backend',
                samples=len(timings),unknown_samples=len(native)-len(timings),p50_ns=percentile(.5),p95_ns=percentile(.95),
                max_ns=max(timings) if timings else None,benchmark='not the locked matched performance cohort'),
            last_observed_ns=stamp,response_sources='REGISTERED' if self.responses else 'UNSUPPORTED',
            resource_handle_fencing='NOT CLAIMED',stage_3='INCOMPLETE')

    def build(self,snapshots,key):
        require(key.public_key().public_bytes_raw()==self.keys['report'].public_bytes_raw(),'report signer differs')
        require(set(snapshots)==set(self.sources),'agent source snapshot missing')
        common=build(self.id,snapshots,self.sources,key)
        return signed(dict(schema='agent-incident-report-v1',incident_id=self.id,common=common,policy_revision=self.policy_revision,
            agent=self.project(common),registrations=list(self.registrations.values()),scopes=list(self.scopes.values())),key,domain=DOMAIN)

    def verify_download(self,report,pinned_tails):
        value=authentic(report,self.keys['report'],domain=DOMAIN)
        require(set(value)=={'schema','incident_id','common','agent','registrations','scopes','policy_revision'}
            and value['schema']=='agent-incident-report-v1' and value['incident_id']==self.id
            and value['policy_revision']==self.policy_revision
            and value['registrations']==list(self.registrations.values())
            and value['scopes']==list(self.scopes.values()),'agent report belongs to another scope')
        verify(value['common'],self.keys['report'],self.sources,pinned_tails)
        require(value['common']['value']['incident_id']==self.id,'agent projection differs from verified sources')
        projection=self.project(value['common'])
        agent=value['agent']
        require(isinstance(agent,dict) and isinstance(agent.get('grants'),list)
                and len(agent['grants'])==len(projection['grants']),'agent projection differs from verified sources')
        # Historical writers preserved registry insertion order. The signed
        # rows still have to match exactly, including duplicate multiplicity.
        require(dict(agent,grants=sorted(agent['grants'],key=canonical))==projection,
                'agent projection differs from verified sources')
        return dict(integrity='VERIFIED',observation='historical',agent=value['agent'])


def verifier_from_config(config):
    """Read the public trust inputs used by native and archived agent reports."""
    return AgentVerifier(incident_id=config['incident_id'],deployment=config['deployment'],
        keys={name:public(encoded) for name,encoded in config['keys'].items()},
        registrations=config['registrations'],delegations=config['delegations'],scopes=config['scopes'],
        record_digests=config['record_digests'],expected_cases=frozenset(config['expected_cases']),
        policy_revision=config['policy_revision'])


class AgentReportView:
    def __init__(self,verifier):
        self.verifier=verifier
        self.system_id=verifier.system_id;self.system_label=verifier.system_label
        self.system_owner=verifier.system_owner;self.registration_revisions=verifier.registration_revisions
        self.scope_ids=verifier.scope_ids

    def view(self):
        report=self();value=report['value']['agent'];now=time.time_ns();last=value['last_observed_ns']
        from chakravyuh.demo_relations import Relationships
        graph=Relationships(self.system_owner.hex(),self.system_label,self.verifier.id,digest(report),'Signed historical agent capture')
        for revision,envelope in self.verifier.registrations.items():
            graph.receipts[revision]=dict(kind='owner-signed task configuration',envelope=envelope,
                current_authority='UNKNOWN; registry membership confers no permission')
            for grant in envelope['value']['roots'].values():
                valid='Recorded signed scope only; installation and current access require native verification'
                graph.add(grant['agent'],'assigned task',grant['task'],'configured',revision,valid)
                graph.add(grant['task'],'may read',grant['resource'],'configured',revision,valid)
                graph.add(grant['task'],'uses tool',tasks.AUDIENCE,'configured',revision,valid)
                graph.add(grant['agent'],'configured native principal',grant['principal'],'configured',revision,valid)
        for row in value['requests']:
            reference=row['correlation'] or digest(row);graph.receipts[reference]=row;graph._requests[reference]=reference
            if row['native_attribution']=='VERIFIED_NATIVE':
                graph.add(row['agent'],'requested',row['resource'],'observed',reference,'Verified recorded native operation; not current access')
                if row['delegated']:graph.add(row['agent'],'used delegated task',row['task'],'observed',reference,'Verified recorded delegated invocation')
            graph.add(tasks.AUDIENCE,'returned HTTP '+str(row['status']),row['resource'],'observed',reference,'Signed whole-wire observation')
            graph.timeline.append(row)
        for reference,envelope in self.verifier.delegations.items():
            child=envelope['value']['child'];graph.receipts[reference]=dict(kind='signed delegated scope; issuance may be scripted',envelope=envelope)
            graph.add(child['agent'],'assigned delegated task',child['task'],'configured',reference,'Recorded signed delegation; current access UNKNOWN')
            graph.add(child['task'],'may read',child['resource'],'configured',reference,'Intersection with parent scope at recorded revision')
            graph.add(child['task'],'depends on parent task',child['parent'],'configured',reference,'Inherited native family; not independent root authority')
            graph.add(child['task'],'inherits native family',child['family'],'configured',reference,'Parent restriction also fences this delegation')
        for effect in value['effects']:
            reference=effect['request_id'];graph.receipts[reference]=effect
            if effect['verification']=='VERIFIED_HISTORICAL':
                graph.add(tasks.AUDIENCE,'verified '+effect['kind'],reference,'observed',reference,'Scoped historical proof only')
        return dict(kind='agent-investigation-v1',mode='HISTORICAL_REPLAY',incident_id=self.verifier.id,
            system_id=self.system_id,observed_at_ns=last,worlds=[],layers=[],timeline=[],
            analysis=dict(status='unavailable'),vault=dict(status='UNKNOWN'),relationships=graph.snapshot(),
            agent=value,report_digest=digest(report),analysis_mode='UNAVAILABLE',
            freshness=dict(status='historical',observed_ns=last,age_ns=max(0,now-last) if last else None,
                stale=not last or now-last>60_000_000_000,current_authority='UNKNOWN'),
            recommendations=['Review the verified denied tool request and scoped native response evidence.']
                if any(r['status']==403 and r['native_attribution']=='VERIFIED_NATIVE'
                       and r['policy_decision']=='denied' and r['protected_bytes']==0
                       for r in value['requests']) else [],
            product_acceptance='INCOMPLETE')


class Reporter(AgentReportView):
    """Owner-created callback over native sources."""
    def __init__(self,verifier,loader,signer):
        super().__init__(verifier)
        self.loader,self.signer=loader,signer

    def __call__(self):
        return self.verifier.build(self.loader(),self.signer)


class AgentArchive(AgentReportView):
    """Serve a verified archive using public verification material only."""
    def __init__(self,verifier,report,tails):
        super().__init__(verifier)
        self._report=canonical(report)
        verifier.verify_download(_decode(self._report),tails)

    def __call__(self):
        return _decode(self._report)
