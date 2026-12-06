"""Off-device signed-fixture report/authentication faults; no native security claim."""
import copy
import hashlib
import http.client
import json
import secrets
import ssl
import tempfile
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import agent_authority as tasks, agent_report as reports, agent_response
from chakravyuh.agent_authority_runtime import DOMAIN as NATIVE_DOMAIN
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.evidence import canonical,digest,signed
from chakravyuh.incident_report import ReportDenied
from chakravyuh.operator_api import Account,Incident,OperatorAPI
from chakravyuh.runtime import ROOT


def stream(values,key,domain,*,decisions=False):
    entries=[]
    for sequence,value in enumerate(values,1):
        previous=digest(entries[-1]) if entries else '0'*64
        body=dict(sequence=sequence,previous=previous,decision=value) if decisions else dict(value,sequence=sequence,previous=previous)
        entries.append(signed(body,key,domain=domain))
    return dict(entries=entries,tail=dict(count=len(entries),head=digest(entries[-1]) if entries else '0'*64))


class Fixture:
    def setUp(self):
        self.temp=self.enterContext(tempfile.TemporaryDirectory(dir=ROOT/'.local'));self.directory=Path(self.temp)
        self.keys={name:Ed25519PrivateKey.generate() for name in
            ['owner','native','observer','capture','report','restriction','recovery','verifier','issuer','operator','a','b']}
        self.now=time.time_ns()-1_000_000_000
        def grant(name,principal,task,resource):
            return dict(agent='agent-'+name,key=self.keys[name].public_key().public_bytes_raw().hex(),principal=principal,
                initiating_principal=self.keys['owner'].public_key().public_bytes_raw().hex(),execution=secrets.token_hex(16),
                session=secrets.token_hex(16),family=secrets.token_hex(16),epoch=1,task=task,resource=resource,
                deployment='d'*32,audience=tasks.AUDIENCE,issued_ns=self.now-1_000_000_000,
                expires_ns=self.now+180_000_000_000,delegates=[])
        self.a=grant('a','service-a','a'*32,'customer_a');self.b=grant('b','service-b','b'*32,'billing_b')
        roots=dict(schema='agent-task-roots-v1',deployment='d'*32,audience=tasks.AUDIENCE,
            agents={g['agent']:g['key'] for g in [self.a,self.b]},roots={g['task']:g for g in [self.a,self.b]})
        self.registration=signed(roots,self.keys['owner'],domain=tasks.ROOT_DOMAIN)
        self.records={name:digest(dict(synthetic=name)) for name in tasks.RESOURCES}
        self.args=dict(incident_id='c'*32,deployment='d'*32,
            keys={k:v.public_key() for k,v in self.keys.items() if k not in {'a','b'}},
            registrations=[self.registration],record_digests=self.records,expected_cases=frozenset({'good','bad'}),policy_revision='e'*64)
        self.events=[];self.captures=[]
        for i,(case,resource,status) in enumerate([('good','customer_a',200),('bad','customer_b',403)],1):
            context=dict(agent=self.a['agent'],task=self.a['task'],execution=self.a['execution'],root_task=self.a['task'],
                binding=digest(self.a),request=str(i)*64,delegated=False)
            event=dict(schema='agent-task-decision-v1',event_id=str(i)*32,recorded_ns=self.now+i,
                deployment='d'*32,correlation=str(i+2)*32,principal='service-a',family=self.a['family'],epoch=1,
                session=self.a['session'],stage='output' if status==200 else 'edge',workload='service-a',resource=resource,
                action='read',policy_revision='e'*64,task_revision=digest(roots),role_allowed=True,
                task_allowed=status==200,verdict='allowed' if status==200 else 'denied',
                reason='authorized' if status==200 else 'outside_task',context=context)
            self.events.append(event)
            wire=dict(case=case,correlation=event['correlation'],credential_fingerprint='f'*64,end_ns=self.now+100,
                http_sha256=str(i+4)*64,native_principal='service-a',proof_sha256='1'*64,
                protected_bytes=None if status==200 else 0,record=self.records[resource] if status==200 else None,
                resource=resource,start_ns=self.now, status=status,workload='service-a')
            self.captures.append(dict(kind='wire',envelope=signed(wire,self.keys['observer']),binding=None,recorded_ns=self.now+101))

    def snapshots(self):
        return dict(agent_native=stream(self.events,self.keys['native'],NATIVE_DOMAIN,decisions=True),
            agent_capture=stream(self.captures,self.keys['capture'],reports.CAPTURE_DOMAIN,decisions=True),
            agent_restriction=stream([],self.keys['restriction'],agent_response.DOMAIN),
            agent_recovery=stream([],self.keys['recovery'],__import__('chakravyuh.agent_recovery',fromlist=['DOMAIN']).DOMAIN))

    def build(self):
        verifier=reports.AgentVerifier(**self.args);snapshots=self.snapshots()
        return verifier,verifier.build(snapshots,self.keys['report']),{k:v['tail'] for k,v in snapshots.items()}


class AgentReportTests(Fixture,unittest.TestCase):
    def test_ontology_binds_observed_delegation_to_exact_parent_revision(self):
        from chakravyuh.ontology import agent_snapshot

        root = dict(self.a, delegates=[self.b['agent']])
        roots = copy.deepcopy(self.registration['value'])
        roots['roots'][root['task']] = root
        revision = digest(roots)
        child = dict(root, agent=self.b['agent'], key=self.b['key'], task=self.b['task'],
                     execution=self.b['execution'], parent=root['task'], delegates=[],
                     expires_ns=root['expires_ns']-10_000_000_000)
        delegation = tasks.delegate(root, child, self.keys['a'])
        self.args.update(registrations=[signed(roots,self.keys['owner'],domain=tasks.ROOT_DOMAIN)],
                         delegations=[delegation])
        event = self.events[0]
        event['task_revision'] = revision
        event['context'].update(agent=child['agent'],task=child['task'],execution=child['execution'],
                               binding=digest(child),delegated=True)
        self.events = [event]
        self.captures = self.captures[:1]

        verifier, report, tails = self.build()
        verifier.verify_download(report, tails)
        reporter = reports.Reporter(verifier, self.snapshots, self.keys['report'])
        graph = agent_snapshot(('a'*64,verifier.system_id), reporter, report)
        inherited, = [fact for fact in graph.facts if fact.predicate=='delegated_to']
        parent = graph.node('task',(revision,root['agent'],root['task'],root['execution']))
        unrelated = graph.node('task',(revision,self.b['agent'],self.b['task'],self.b['execution']))
        invoked, = [fact for fact in graph.facts if fact.predicate=='invokes_tool']
        self.assertEqual(inherited.subject,parent)
        self.assertEqual(inherited.object,invoked.subject)
        self.assertNotEqual(inherited.object,unrelated)
        self.assertEqual((inherited.evidence,inherited.valid_until_ns),(digest(delegation),child['expires_ns']))
        self.assertEqual(invoked.evidence,report['value']['agent']['requests'][0]['native_receipt_sha256'])

        original, = self.args['registrations']
        for changed in ('parent-grant', 'delegate-key'):
            with self.subTest(changed=changed):
                replacement = copy.deepcopy(roots)
                if changed == 'parent-grant':
                    replacement['roots'][root['task']]['expires_ns'] += 1
                else:
                    key = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
                    replacement['agents'][child['agent']] = key
                    replacement['roots'][self.b['task']]['key'] = key
                self.args['registrations'] = [original, signed(replacement, self.keys['owner'], domain=tasks.ROOT_DOMAIN)]
                event['task_revision'] = digest(replacement)
                verifier, report, _ = self.build()
                reporter = reports.Reporter(verifier, self.snapshots, self.keys['report'])
                graph = agent_snapshot(('a'*64,verifier.system_id), reporter, report)
                self.assertEqual(graph.unsupported,1)
                self.assertTrue({'delegated_to','invokes_tool','observed_using'}.isdisjoint(
                    fact.predicate for fact in graph.facts))

    def test_ontology_exposes_only_natively_attributed_read_denial(self):
        from chakravyuh.ontology import agent_snapshot

        def facts():
            verifier, report, _ = self.build()
            reporter = reports.Reporter(verifier, self.snapshots, self.keys['report'])
            graph = agent_snapshot(('a'*64,verifier.system_id), reporter, report)
            return graph.facts, report

        observed, report = facts()
        denial, = [fact for fact in observed if fact.predicate=='denied_read']
        denied, = [row for row in report['value']['agent']['requests'] if row['status']==403]
        self.assertEqual(denial.evidence,denied['wire_receipt_sha256'])
        self.assertNotIn(denial.object,{fact.object for fact in observed if fact.predicate=='observed_using'})
        self.events.pop()
        uncertain, _ = facts()
        self.assertFalse(any(fact.predicate=='denied_read' for fact in uncertain))

    def test_projection_keeps_distinct_runs_when_signed_task_id_is_reused(self):
        from chakravyuh.ontology import agent_snapshot

        roots = copy.deepcopy(self.registration['value'])
        reassigned = dict(self.b, task=self.a['task'], execution=self.a['execution'])
        roots['roots'][self.a['task']] = reassigned
        self.args['registrations'].append(signed(roots,self.keys['owner'],domain=tasks.ROOT_DOMAIN))
        verifier,report,_=self.build()
        reporter=reports.Reporter(verifier,self.snapshots,self.keys['report'])
        snapshot=agent_snapshot(('a'*64,verifier.system_id),reporter,report)
        observed=next(fact.subject for fact in snapshot.facts if fact.predicate=='invokes_tool')
        by_task={fact.subject:fact.object for fact in snapshot.facts
                 if fact.predicate=='part_of' and snapshot.nodes[fact.subject]['kind']=='task'}
        original=snapshot.node('task',(digest(self.registration['value']),self.a['agent'],
                                       self.a['task'],self.a['execution']))
        replacement=snapshot.node('task',(digest(roots),reassigned['agent'],
                                          reassigned['task'],reassigned['execution']))
        self.assertEqual(observed,original)
        self.assertNotEqual(by_task[original],by_task[replacement])

    def test_original_signatures_and_effect_joins_roundtrip_without_native_call(self):
        verifier,report,tails=self.build();result=verifier.verify_download(report,tails)
        self.assertEqual(result['integrity'],'VERIFIED');counts=result['agent']['counts']
        self.assertEqual((2,1,1,0),(counts['completed_responses'],counts['permitted'],counts['refused'],counts['unattributed']))
        self.assertEqual(result['agent']['decision_timing']['samples'],0)

    def test_signed_report_grant_order_survives_registry_reload(self):
        verifier, original, tails = self.build()
        roots = copy.deepcopy(self.registration)
        roots['value']['roots'] = dict(reversed(list(roots['value']['roots'].items())))
        self.args['registrations'] = [roots]
        reopened, report, _ = self.build()
        self.assertEqual(original, report)
        reopened.verify_download(original, tails)

        legacy_value = copy.deepcopy(original['value'])
        legacy_value['agent']['grants'].reverse()
        legacy_report = signed(legacy_value, self.keys['report'], domain=reports.DOMAIN)
        self.assertEqual(verifier.verify_download(legacy_report,tails)['integrity'],'VERIFIED')
        legacy_value['agent']['grants'][0] = legacy_value['agent']['grants'][1]
        changed = signed(legacy_value, self.keys['report'], domain=reports.DOMAIN)
        with self.assertRaises(ReportDenied):
            verifier.verify_download(changed,tails)

    def test_new_signed_timing_is_measured_separately_from_old_unknown(self):
        self.events[0].update(schema='agent-task-decision-v2',decision_ns=17000)
        _,report,_=self.build();timing=report['value']['agent']['decision_timing']
        self.assertEqual((1,1,17000),(timing['samples'],timing['unknown_samples'],timing['p95_ns']))
        for invalid in [-1,True,60_000_000_001]:
            self.events[0]['decision_ns']=invalid
            with self.subTest(invalid=invalid),self.assertRaises(ReportDenied):self.build()

    def test_missing_wire_is_unknown_without_discarding_other_native_records(self):
        self.captures.pop();_,report,_=self.build();agent=report['value']['agent']
        self.assertEqual(agent['missing_requests'],['bad']);self.assertEqual(agent['counts']['unverified'],1)
        self.assertEqual(len(report['value']['common']['value']['artifacts']['agent_native']['entries']),2)

    def test_no_native_receipt_does_not_infer_agent_from_matching_principal(self):
        self.events.pop();verifier,report,_=self.build();row=report['value']['agent']['requests'][1]
        self.assertIsNone(row['agent']);self.assertEqual(row['native_attribution'],'UNKNOWN')
        self.assertEqual(row['status'],403);self.assertEqual(row['protected_bytes'],0)
        reporter=reports.Reporter(verifier,self.snapshots,self.keys['report'])
        self.assertEqual(reporter.view()['recommendations'],[])

    def test_validly_resigned_projection_cannot_change_counts_or_attribution(self):
        verifier,report,tails=self.build();report['value']['agent']['counts']['refused']=0
        wrong=signed(report['value'],self.keys['report'],domain=reports.DOMAIN)
        with self.assertRaises(ReportDenied):verifier.verify_download(wrong,tails)

    def test_observer_native_resource_contradiction_is_not_accepted(self):
        self.captures[1]['envelope']['value']['resource']='billing_b'
        self.captures[1]['envelope']=signed(self.captures[1]['envelope']['value'],self.keys['observer'])
        with self.assertRaises(ReportDenied):self.build()

    def test_nonzero_denial_bytes_and_uncommitted_records_are_rejected(self):
        for field,value in [('protected_bytes',1),('record','2'*64)]:
            original=copy.deepcopy(self.captures)
            self.captures[1]['envelope']['value'][field]=value
            self.captures[1]['envelope']=signed(self.captures[1]['envelope']['value'],self.keys['observer'])
            with self.subTest(field=field),self.assertRaises(ReportDenied):self.build()
            self.captures=original

    def test_raw_note_and_unknown_capture_kinds_are_rejected(self):
        self.captures[0]['note']='PRIVATE_CONVERSATION_CANARY'
        with self.assertRaises(ReportDenied):self.build()
        del self.captures[0]['note'];self.captures[0]['kind']='conversation'
        with self.assertRaises(ReportDenied):self.build()

    def test_chain_tail_rollback_and_foreign_native_signer_are_rejected(self):
        verifier=reports.AgentVerifier(**self.args);snapshots=self.snapshots()
        snapshots['agent_native']['entries'].pop()
        with self.assertRaises(ReportDenied):verifier.build(snapshots,self.keys['report'])
        snapshots=self.snapshots();snapshots['agent_native']=stream(self.events,self.keys['a'],NATIVE_DOMAIN,decisions=True)
        with self.assertRaises(Exception):verifier.build(snapshots,self.keys['report'])

    def test_cross_scope_and_agent_control_key_alias_are_rejected(self):
        wrong=dict(self.args,deployment='9'*32)
        with self.assertRaises(Exception):reports.AgentVerifier(**wrong)
        wrong=dict(self.args,keys=dict(self.args['keys'],report=self.keys['a'].public_key()))
        with self.assertRaises(ReportDenied):reports.AgentVerifier(**wrong)

    def test_other_policy_revision_and_allowed_unattributed_source_are_rejected(self):
        self.events[0]['policy_revision']='9'*64
        with self.assertRaises(ReportDenied):self.build()
        self.events[0]['policy_revision']='e'*64;self.events[0]['context']=None
        with self.assertRaises(ReportDenied):self.build()

    def test_native_only_outage_source_has_no_invented_response_controller(self):
        args=dict(self.args,keys={k:v for k,v in self.args['keys'].items()
            if k in {'owner','native','observer','capture','report'}})
        verifier=reports.AgentVerifier(**args);self.events=[]
        for item in self.captures:
            value=item['envelope']['value'];value.update(status=503,correlation=None,record=None,protected_bytes=0)
            item['envelope']=signed(value,self.keys['observer'])
        snapshots={k:v for k,v in self.snapshots().items() if k in verifier.sources}
        report=verifier.build(snapshots,self.keys['report'])
        self.assertEqual(report['value']['agent']['counts']['unavailable'],2)
        self.assertEqual(report['value']['agent']['response_sources'],'UNSUPPORTED')
        self.assertEqual(report['value']['agent']['effects'],[])

    def test_all_enrolled_dormant_keys_are_separate_from_control_roles(self):
        for names in [set(self.args['keys']),{'owner','native','observer','capture','report'}]:
            for role in names-{'owner'}:
                registry=copy.deepcopy(self.registration['value'])
                registry['agents']['unassigned-agent']=self.args['keys'][role].public_bytes_raw().hex()
                args=dict(self.args,keys={k:v for k,v in self.args['keys'].items() if k in names},
                    registrations=[signed(registry,self.keys['owner'],domain=tasks.ROOT_DOMAIN)])
                with self.subTest(roles=len(names),role=role),self.assertRaisesRegex(ReportDenied,'control alias'):
                    reports.AgentVerifier(**args)

    def test_historical_enrollment_keys_remain_excluded_after_current_removal(self):
        for names in [set(self.args['keys']),{'owner','native','observer','capture','report'}]:
            old=copy.deepcopy(self.registration['value'])
            old['agents']['retired-unassigned']=self.keys['capture'].public_key().public_bytes_raw().hex()
            args=dict(self.args,keys={k:v for k,v in self.args['keys'].items() if k in names},registrations=[
                signed(old,self.keys['owner'],domain=tasks.ROOT_DOMAIN),self.registration])
            with self.subTest(roles=len(names)),self.assertRaisesRegex(ReportDenied,'control alias'):
                reports.AgentVerifier(**args)

    def test_allowed_events_before_issue_and_at_or_after_expiry_are_not_verified(self):
        original=copy.deepcopy(self.events);captures=copy.deepcopy(self.captures)
        for stamp in [self.a['issued_ns']-1,self.a['expires_ns'],self.a['expires_ns']+1]:
            self.events=copy.deepcopy(original);self.captures=copy.deepcopy(captures)
            self.events[0]['recorded_ns']=stamp
            wire=self.captures[0]['envelope']['value'];wire.update(start_ns=stamp-1,end_ns=stamp+1)
            self.captures[0]['envelope']=signed(wire,self.keys['observer'])
            with self.subTest(stamp=stamp),self.assertRaisesRegex(ReportDenied,'lifetime'):self.build()

    def test_delegated_event_obeys_its_shorter_lifetime(self):
        root=copy.deepcopy(self.a);root['delegates']=[self.b['agent']]
        registry=copy.deepcopy(self.registration['value']);registry['roots'][root['task']]=root
        registration=signed(registry,self.keys['owner'],domain=tasks.ROOT_DOMAIN)
        child=dict(root,agent=self.b['agent'],key=self.b['key'],task='7'*32,execution='8'*32,parent=root['task'],
                   expires_ns=root['expires_ns']-30_000_000_000,delegates=[])
        delegation=tasks.delegate(root,child,self.keys['a'])
        self.args.update(registrations=[registration],delegations=[delegation])
        event=self.events[0];event['task_revision']=digest(registry)
        event['context'].update(agent=child['agent'],task=child['task'],execution=child['execution'],
            binding=digest(child),delegated=True)
        event['recorded_ns']=child['expires_ns']
        self.events=self.events[:1];self.captures=self.captures[:1]
        value=self.captures[0]['envelope']['value'];value.update(start_ns=event['recorded_ns']-1,end_ns=event['recorded_ns']+1)
        self.captures[0]['envelope']=signed(value,self.keys['observer'])
        with self.assertRaisesRegex(ReportDenied,'lifetime'):self.build()

    def test_nested_public_contracts_are_finite_even_for_unknown_outcomes(self):
        from chakravyuh import agent_recovery as recovery
        registry=copy.deepcopy(self.registration['value'])
        key=Ed25519PrivateKey.generate()
        replacement=dict(self.a,key=key.public_key().public_bytes_raw().hex(),task='1'*32,
            execution='2'*32,family='3'*32,session='4'*32,delegates=[])
        registry['agents'][self.a['agent']]=replacement['key']
        registry['roots']={replacement['task']:replacement,self.b['task']:self.b}
        replaced=signed(registry,self.keys['owner'],domain=tasks.ROOT_DOMAIN)
        scope=dict(registry=self.registration,root_task=self.a['task'],sibling_task=self.b['task'],
            delegation=None,record_digests=self.records)
        envelope=signed(scope,self.keys['restriction'],domain=agent_response.SCOPE_DOMAIN)
        args=dict(self.args,registrations=[self.registration,replaced],scopes=[envelope])
        reader=reports.AgentVerifier(**args)
        pre=dict(schema='agent-task-recovery-preparation-v1',candidate_id='c'*32,restriction_id='1'*64,
            scope_id=digest(scope),deployment='d'*32,expected_roots=digest(self.registration),root_task=replacement['task'],
            replacement=replaced,credential_fingerprint='6'*64,csrf_fingerprint='7'*64,
            credential_expires_ns=replacement['expires_ns']+1_000_000_000,issuer_challenge='5'*32)
        preparation=signed(pre,self.keys['issuer'],domain=recovery.PREPARATION_DOMAIN)
        permit=dict(schema='agent-task-recovery-owner-v1',preparation_id=digest(preparation),restriction_id='1'*64,
            scope_id=digest(scope),expected_roots=digest(self.registration),broker_challenge='8'*32,issuer_challenge='5'*32,
            starts_ns=self.now,expires_ns=self.now+45_000_000_000)
        receipt=dict(schema='agent-task-recovery-receipt-v1',request_id='9'*64,candidate_id='c'*32,
            preparation_id=digest(preparation),scope_id=digest(scope),replacement=digest(replaced),
            new_family=replacement['family'],new_session=replacement['session'],new_task=replacement['task'],
            credential_fingerprint='6'*64,observed_ns=self.now)
        proof=dict(schema='agent-family-restriction-proof-v1',request_id='a'*64,policy=agent_response.POLICY_ID,
            scope_id=digest(scope),observed_ns=self.now,registry_state='revoked',registry_epoch=2,active_operations=0,
            native_registry_sha256='b'*64,target_status=403,target_protected_bytes=0,target_http_sha256='c'*64,
            delegate_status=None,delegate_protected_bytes=None,delegate_http_sha256=None,
            sibling_task=self.b['task'],sibling_family=self.b['family'],sibling_status=200,
            sibling_record_sha256=self.records[self.b['resource']],sibling_http_sha256='d'*64)
        recovery_proof=dict(schema='agent-task-recovery-proof-v1',request_id=receipt['request_id'],policy=recovery.POLICY_ID,
            scope_id=digest(scope),receipt_id=digest(signed(receipt,self.keys['issuer'],domain=recovery.RECEIPT_DOMAIN)),
            observed_ns=self.now,old_family=self.a['family'],old_epoch=2,old_state='revoked',old_active_operations=0,
            new_family=replacement['family'],new_session=replacement['session'],new_task=replacement['task'],
            target_status=200,target_record_sha256=self.records[self.a['resource']],target_http_sha256='c'*64,
            retired_status=403,retired_protected_bytes=0,retired_http_sha256='f'*64,
            delegate_status=None,delegate_protected_bytes=None,delegate_http_sha256=None,
            sibling_family=self.b['family'],sibling_task=self.b['task'],sibling_status=200,
            sibling_record_sha256=self.records[self.b['resource']],sibling_http_sha256='d'*64,
            registry_sha256=digest(replaced),native_registry_sha256='b'*64)
        contracts=[('recovery-proof',recovery_proof,self.keys['verifier'],recovery.PROOF_DOMAIN,lambda e:reader._proof(e,True)),
            ('receipt',receipt,self.keys['issuer'],recovery.RECEIPT_DOMAIN,reader._receipt),
            ('preparation',pre,self.keys['issuer'],recovery.PREPARATION_DOMAIN,reader._preparation),
            ('owner-grant',permit,self.keys['owner'],recovery.OWNER_DOMAIN,reader._owner_grant),
            ('proof',proof,self.keys['verifier'],agent_response.PROOF_DOMAIN,lambda e:reader._proof(e,False))]
        for kind,value,signer,domain,validate in contracts:
            validate(signed(value,signer,domain=domain))
            for field in value:
                changed=dict(value,**{field:['PRIVATE_REPORT_LEAK_CANARY']})
                with self.subTest(kind=kind,field=field),self.assertRaises(ValueError):
                    validate(signed(changed,signer,domain=domain))
        # The public export gate must reject this before a successful-effect
        # join, including the signed executed-but-unverified path.
        self.args=args;snapshots=self.snapshots()
        for bad in ['PRIVATE_REPORT_LEAK_CANARY',True,None,-1,3.5]:
            item=signed(dict(receipt,credential_fingerprint=bad),self.keys['issuer'],domain=recovery.RECEIPT_DOMAIN)
            entry=dict(recorded_ns=self.now,request_id=receipt['request_id'],policy=recovery.POLICY_ID,state='executed',
                detail=dict(issuer_receipt=item,reason='native_issuance_and_policy_observed; independent_effect_pending'))
            snapshots['agent_recovery']=stream([entry],self.keys['recovery'],recovery.DOMAIN)
            with self.subTest(unknown_receipt=type(bad).__name__),self.assertRaises(ValueError):
                reader.build(snapshots,self.keys['report'])

    def test_signed_completion_needs_actual_native_request_join(self):
        payload=dict(schema='agent-framework-run-v1',framework='pydantic-ai-slim',version='2.75.0',binding=digest(self.a),
            execution=self.a['execution'],task=self.a['task'],nonce='1'*32,state='completed',model_calls=2,
            framework_run_id='12345678-1234-1234-1234-123456789abc',tool_dispatches=['3'*64],pipe_records=['9'*64],output_sha256='a'*64)
        self.captures.append(dict(kind='completion',envelope=signed(payload,self.keys['a']),binding=digest(self.a),recorded_ns=self.now+102))
        _,report,_=self.build();self.assertEqual(report['value']['agent']['lifecycle'][0]['state'],'UNKNOWN')
        payload['pipe_records']=['1'*64];self.captures[-1]['envelope']=signed(payload,self.keys['a'])
        _,report,_=self.build();self.assertEqual(report['value']['agent']['lifecycle'][0]['state'],'SIGNED_COMPLETION_WITH_NATIVE_EFFECT')

    def test_stale_snapshot_exposes_historical_age_and_no_current_authority(self):
        verifier,_,_=self.build();reporter=reports.Reporter(verifier,self.snapshots,self.keys['report'])
        from unittest.mock import patch
        with patch('chakravyuh.agent_report.time.time_ns',return_value=self.now+120_000_000_000):view=reporter.view()
        self.assertTrue(view['freshness']['stale']);self.assertEqual(view['freshness']['current_authority'],'UNKNOWN')
        self.assertEqual(view['analysis_mode'],'UNAVAILABLE');self.assertEqual(view['mode'],'HISTORICAL_REPLAY')
        self.assertTrue(view['relationships']['facts'])


class AgentOperatorTests(Fixture,unittest.TestCase):
    def api(self):
        verifier,_,_=self.build();reporter=reports.Reporter(verifier,self.snapshots,self.keys['report'])
        pki=browser_pki(self.directory)
        self.tokens=dict(viewer=secrets.token_hex(32),foreign=secrets.token_hex(32),expired=secrets.token_hex(32))
        expires=time.time_ns()+60_000_000_000
        accounts=[Account(name,hashlib.sha256(token.encode()).hexdigest(),'viewer',
            frozenset() if name=='foreign' else frozenset({verifier.id}),
            time.time_ns()-1 if name=='expired' else expires) for name,token in self.tokens.items()]
        (self.directory/'operator').mkdir(mode=0o700)
        api=OperatorAPI(self.directory/'operator',accounts=accounts,incidents=[Incident(verifier.id,reporter,view=reporter.view)],
            audit_key=Ed25519PrivateKey.generate(),certificate=pki/'server.crt',private_key=pki/'server.key',dashboard=True)
        api.start();self.addCleanup(api.close)
        self.context=ssl.create_default_context(cafile=str(pki/'ca.crt'))
        return api,verifier

    def request(self,api,path,token=None,method='GET',body=None):
        connection=http.client.HTTPSConnection('localhost',api.port,context=self.context,timeout=5)
        headers={'X-Chakra-Request':'1'}
        if token:headers['Authorization']='Bearer '+token
        if body is not None:headers['Content-Type']='application/json'
        connection.request(method,path,body=None if body is None else json.dumps(body),headers=headers)
        response=connection.getresponse();raw=response.read();status=response.status;connection.close();return status,raw

    def test_real_tls_authentication_account_scope_and_viewer_mutation_denial(self):
        api,verifier=self.api();path='/api/incidents/'+verifier.id+'/view'
        for name,status in [(None,401),('expired',401),('foreign',403),('viewer',200)]:
            with self.subTest(name=name):self.assertEqual(self.request(api,path,self.tokens.get(name))[0],status)
        status,raw=self.request(api,'/api/systems',self.tokens['viewer']);self.assertEqual(status,200)
        self.assertIn(verifier.system_id,json_decode(raw)['systems'])
        body=dict(operation_id='1'*32,request_id='2'*64)
        self.assertEqual(self.request(api,'/api/incidents/'+verifier.id+'/execute',self.tokens['viewer'],'POST',body)[0],403)
        report_path='/api/incidents/'+verifier.id+'/report'
        status,raw=self.request(api,report_path,self.tokens['viewer']);self.assertEqual(status,200)
        verifier.verify_download(json_decode(raw),{k:v['tail'] for k,v in self.snapshots().items()})

    def test_missing_source_returns_unavailable_not_a_cached_success(self):
        api,verifier=self.api();api.incidents[verifier.id].report.loader=lambda:(_ for _ in ()).throw(FileNotFoundError())
        path='/api/incidents/'+verifier.id+'/view'
        self.assertEqual(self.request(api,path,self.tokens['viewer'])[0],503)
        self.assertEqual(self.request(api,'/api/incidents/'+verifier.id+'/report',self.tokens['viewer'])[0],503)


def json_decode(raw):
    import json
    return json.loads(raw)


if __name__=='__main__':unittest.main()
