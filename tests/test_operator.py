import copy
from dataclasses import replace
from pathlib import Path
import tempfile
import json
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import incident_report as reports
from chakravyuh.incident_report import ReportDenied
from chakravyuh.response_broker import BrokerDenied
from chakravyuh.supervisor import SupervisorUnavailable
from tests import test_response_broker as fixtures


class BrokerFacadeTests(unittest.TestCase):
    setUp=fixtures.BrokerPolicyTests.setUp
    event=fixtures.BrokerPolicyTests.event
    proposal=fixtures.BrokerPolicyTests.proposal
    approve=fixtures.BrokerPolicyTests.approve

    def test_registration_cannot_be_mutated_or_rebound(self):
        with self.assertRaises(TypeError): self.broker.targets[self.family]['instance']=None
        with self.assertRaises(BrokerDenied): self.broker.register_target(self.family,{'principal':'user-b','epoch':1,'instance':None})
        with self.assertRaises(BrokerDenied): self.broker.register_target('b'*32,{'principal':'unknown','epoch':1,'instance':None})
        self.assertEqual(self.broker.targets[self.family]['principal'],'user-a')

    def test_polling_rechecks_native_proof_without_journal_growth(self):
        request=self.broker.propose(self.proposal()); self.approve(request); self.broker.execute(request['request_id'])
        count=len(self.broker.journal())
        with patch.object(self.broker,'verify_revocation',wraps=self.broker.verify_revocation) as check:
            for _ in range(100): self.assertEqual(self.broker.reconcile(request['request_id'])['state'],'verified')
            self.assertEqual(check.call_count,100)
        self.assertEqual(len(self.broker.journal()),count)
        self.broker.verify_revocation=lambda _: (_ for _ in ()).throw(OSError())
        self.assertEqual(self.broker.reconcile(request['request_id'])['state'],'executed')
        self.assertEqual(len(self.broker.journal()),count+1)

    def test_dependency_retry_does_not_bypass_context_or_approval(self):
        request=self.broker.propose(self.proposal())
        self.approve(request)
        with patch.object(self.broker,'_context',side_effect=SupervisorUnavailable()):
            result=self.broker.execute(request['request_id'])
        self.assertEqual(result['state'],'approved');self.assertFalse(result['result']['dispatched'])
        self.registry.value['epoch']=2
        self.assertEqual(self.broker.execute(request['request_id'])['state'],'stale')
        self.assertEqual(self.registry.calls,0)

    def test_known_retired_instance_is_stale_before_runtime_lookup(self):
        import contextlib
        from chakravyuh.supervisor import Supervisor
        supervisor=Supervisor({}); descriptor={'id':'d'*32,'slot':'controlled-agent'}
        with patch.object(supervisor,'_target',return_value=({},descriptor)), \
             patch('chakravyuh.trap_registry.locked',return_value=contextlib.nullcontext()), \
             patch('chakravyuh.trap_lab.current',return_value={'descriptor':descriptor,'action':'removed'}), \
             patch('chakravyuh.trap_lab.observe') as observe:
            with self.assertRaises(ValueError): supervisor.validate({'action':'stop_instance'})
            observe.assert_not_called()

    def test_native_rejection_and_lost_result_are_distinct(self):
        from chakravyuh.sessions import Denied
        request=self.broker.propose(self.proposal())
        self.approve(request)
        with patch.object(self.registry,'revoke',side_effect=Denied()): result=self.broker.execute(request['request_id'])
        self.assertEqual(result['result']['effect'],'rejected_before_revocation')
        request=self.broker.propose(self.proposal(evidence_id=self.broker.ingest(self.event(recorded_ns=self.now-1))))
        self.approve(request)
        with patch.object(self.registry,'revoke',side_effect=OSError()): result=self.broker.execute(request['request_id'])
        self.assertEqual(result['result']['effect'],'unknown');self.assertEqual(result['state'],'executing')
        self.assertEqual(result['approval_authority'],'operator_signature')


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.source,self.key=(Ed25519PrivateKey.generate() for _ in range(2))
        v={'sequence':1,'previous':'0'*64,'recorded_ns':100,'correlation':'c'*32,'status':200,
            'in_scope_bytes':33,'out_of_scope_bytes':0,'classification':'real_test'}
        self.entry=reports.observation(v,self.source)
        self.sources={'observer':reports.Source(self.source.public_key(),reports.OBSERVATION_DOMAIN,'request',reports.validate_observation)}
        self.tail={'count':1,'head':reports.digest(self.entry)}
        self.report=reports.build('a'*32,{'observer':{'entries':[self.entry],'tail':self.tail}},self.sources,self.key)

    def test_signed_report_recomputes_counts_and_keeps_missing_evidence_unknown(self):
        result=reports.verify(self.report,self.key.public_key(),self.sources,{'observer':self.tail})
        self.assertEqual(result['exposure']['in_scope_bytes'],33)
        self.assertEqual(result['coverage']['network'],'UNKNOWN')
        self.assertEqual(result['observation'],'historical')
        self.assertEqual(reports.build('a'*32,{},self.sources,self.key)['value']['exposure']['status'],'UNKNOWN')

    def test_wrong_key_tamper_missing_tail_and_signed_contradiction_refused(self):
        variants=[]
        v=copy.deepcopy(self.report);v['value']['exposure']['out_of_scope_bytes']=0x123;variants.append(v)
        # Even a report signer cannot override fields derived from producer proof.
        v=copy.deepcopy(v);v['signature']=self.key.sign(reports.DOMAIN+reports.canonical(v['value'])).hex();variants.append(v)
        v=copy.deepcopy(self.report);v['value']['artifacts']['observer']['entries']=[];variants.append(v)
        for v in variants:
            with self.assertRaises(ReportDenied): reports.verify(v,self.key.public_key(),self.sources,{'observer':self.tail})
        with self.assertRaises(ReportDenied): reports.verify(self.report,self.source.public_key(),self.sources,{'observer':self.tail})
        with self.assertRaises(ReportDenied): reports.verify(self.report,self.key.public_key(),self.sources,{})

    def test_unknown_observer_cannot_be_hidden_by_a_second_observer(self):
        first=copy.deepcopy(self.entry['value']);first['classification']='unknown'
        entry=reports.observation(first,self.source)
        snapshots={'a_unknown':{'entries':[entry],'tail':{'count':1,'head':reports.digest(entry)}},
            'z_known':{'entries':[self.entry],'tail':self.tail}}
        source=self.sources['observer']
        with self.assertRaises(ReportDenied): reports.build('a'*32,snapshots,{'a_unknown':source,'z_known':source},self.key)

    def test_export_html_cannot_execute_hostile_text(self):
        raw=reports.html_report({'value':'</pre><script>alert(1)</script><img src=x onerror=alert(1)>'})
        self.assertNotIn(b'<script>',raw);self.assertNotIn(b'<img',raw);self.assertIn(b'&lt;script&gt;',raw)

    def test_native_export_vault_scope_field_has_closed_values(self):
        from chakravyuh.operator_native import broker_schema
        value=dict(sequence=1,previous='0'*64,request_id='a'*64,state='verified',policy='b'*64,recorded_ns=1,
                   detail={'vault_scopes_checked':['a','b']})
        self.assertTrue(broker_schema(value))
        for scopes in (['unexpected-private-text'],{'a':'unexpected'},['a','a'],['b','a'],'a'):
            value['detail']['vault_scopes_checked']=scopes
            self.assertFalse(broker_schema(value))

    def test_native_export_accepts_only_typed_admission_refusals(self):
        from chakravyuh.evidence import EvidenceFailure
        from chakravyuh.operator_native import collector_schema

        event = dict(kind='authorization', outcome='denied', resource='customer_a',
                     subject='user-a', sequence=1, status=429, latency_us=0,
                     correlation_id='a'*32, stage='edge', admission_limit='principal_concurrency')
        self.assertTrue(collector_schema(event))
        self.assertFalse(collector_schema(dict(event, unexpected='private text')))
        for changed in ({'admission_limit': 'private text'}, {'status': 200}, {'stage': 'other'}):
            with self.assertRaises(EvidenceFailure):
                collector_schema(event | changed)

    def test_native_report_uses_one_exposure_snapshot(self):
        from contextlib import nullcontext
        from chakravyuh import evidence, operator_native

        collector = Ed25519PrivateKey.generate()
        event = dict(kind='authorization', outcome='allowed', resource='customer_a',
                     subject='user-a', sequence=1, status=200, latency_us=1,
                     correlation_id=self.entry['value']['correlation'], producer='sessions',
                     stream='b'*32, ordinal=1, previous='0'*64)
        record = evidence.signed(event, collector)
        checkpoint = evidence.signed(dict(type='checkpoint', stream=event['stream'], count=1,
                                          head=evidence.digest(record)), collector)
        bundle = dict(schema_version=1, entries=[record], checkpoint=checkpoint)
        native = operator_native.NativeReport.__new__(operator_native.NativeReport)
        native.id, native.auth, native.managed = 'a'*32, {}, {}
        native.collector_key, native.report_key = collector.public_key(), self.key
        native.sources = dict(collector=reports.Source(collector.public_key(), evidence.DOMAIN,
                                                       'request', operator_native.collector_schema),
                              exposure=self.sources['observer'],
                              broker=reports.Source(collector.public_key(), evidence.DOMAIN, 'session', Mock(return_value=True)),
                              runtime=reports.Source(collector.public_key(), evidence.DOMAIN, 'runtime', Mock(return_value=True)))
        native.observations, native.additional_streams, native.audit = [self.entry], {}, None
        native.broker = Mock(journal=Mock(return_value=[]))
        late = reports.observation(dict(self.entry['value'], sequence=2,
                                        previous=reports.digest(self.entry), correlation='d'*32), self.source)

        def fetch_bundle(*args, **kwargs):
            native.observations.append(late)
            return 200, bundle

        def build_during_another_export(*args):
            native.last_tails = {'different request': {'count': 0, 'head': '0'*64}}
            return reports.build(*args)

        with patch.object(operator_native.evidence_lab, 'request', side_effect=fetch_bundle), \
             patch.object(operator_native.trap_registry, 'locked', return_value=nullcontext()), \
             patch.object(operator_native.trap_registry, 'read', return_value=[]), \
             patch.object(operator_native, 'build', side_effect=build_during_another_export):
            report = native()
            self.assertEqual(report['value']['artifacts']['exposure']['entries'], [self.entry])
            self.assertEqual(native.last_tails['exposure'], self.tail)
            with self.assertRaisesRegex(ValueError, 'observation disagrees with collector'):
                native()

    def test_native_export_accepts_v12_family_transit_result_fields(self):
        from chakravyuh.operator_native import broker_schema
        value=dict(sequence=1,previous='0'*64,request_id='a'*64,state='verified',policy='b'*64,recorded_ns=1,
                   detail={'credential_protocol':'family-transit-v1','inventory_rows_checked':4,
                           'vault_accessors_checked':4,'vault_scopes_checked':['a','b']})
        self.assertTrue(broker_schema(value))
        value['detail']['unexpected_private_text']='must not be exported'
        self.assertFalse(broker_schema(value))

    def test_native_export_accepts_only_bounded_broker_target_identities(self):
        from chakravyuh.operator_native import broker_schema
        event = dict(sequence=1, previous='0'*64, request_id='a'*64,
                     policy='b'*64, recorded_ns=1)
        target = dict(family='c'*32, epoch=1, instance='d'*64)
        for state, field, discriminator, instance in (
            ('executing', 'action', 'stop_instance', 'd'*64),
            ('verified', 'outcome', 'AGENT_INSTANCE_TERMINATED', 'd'*64),
            ('executing', 'action', 'revoke_family', None),
            ('verified', 'outcome', 'INTRUSION_NEUTRALIZED', None),
        ):
            detail = dict(target, instance=instance, **{field: discriminator})
            self.assertTrue(broker_schema(dict(event, state=state, detail=detail)))
            for changed in ({'family': 'private text'}, {'instance': 'bad'},
                            {'epoch': True}, {field: 'unknown'}):
                self.assertFalse(broker_schema(dict(event, state=state, detail=detail | changed)))
            self.assertFalse(broker_schema(dict(event, state='requested', detail=detail)))
        self.assertFalse(broker_schema(dict(event, state='executing',
            detail=dict(target, action='stop_instance', instance=None))))


class SystemInventoryTests(unittest.TestCase):
    def test_inventory_groups_only_granted_incidents_including_shared_system(self):
        from types import SimpleNamespace
        from chakravyuh.operator_api import Account, Incident, OperatorAPI

        api = OperatorAPI.__new__(OperatorAPI)
        system_id = 'e' * 32
        ids = [str(i) * 32 for i in range(5)]
        api.incidents = {i: Incident(i, SimpleNamespace(system_id=system_id)) for i in ids[:3]}
        api.incidents[ids[3]] = Incident(ids[3], SimpleNamespace(system_id='f' * 32))
        api.incidents[ids[4]] = Incident(ids[4], object())
        account = Account('viewer', '0' * 64, 'viewer', frozenset((ids[1], ids[0], ids[4])), 0)
        status, value, _ = api.dispatch(account, 'GET', '/api/systems', None)
        self.assertEqual(status, 200)
        self.assertEqual(value, {'systems': {system_id: ids[:2]}})
        _, legacy, _ = api.dispatch(account, 'GET', '/api/incidents', None)
        self.assertIn(ids[4], legacy['incidents'])


class OperatorDispatchTests(unittest.TestCase):
    def setUp(self):
        from chakravyuh import runtime
        from chakravyuh.dashboard_lab import browser_pki
        from chakravyuh.operator_api import Account, Incident
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory(dir=runtime.ROOT / '.local')))
        self.pki = browser_pki(self.directory)
        self.incident_id = 'a' * 32
        self.account = Account('owner', '0' * 64, 'operator', frozenset({self.incident_id}), 20)
        self.reset = Mock(return_value={'state': 'complete'})
        self.incident = Incident(self.incident_id, lambda: {'value': {'incident_id': self.incident_id}}, reset=self.reset)

    def api(self, accounts):
        from chakravyuh.operator_api import OperatorAPI
        api = OperatorAPI(self.directory, accounts=accounts, incidents=[self.incident],
                          audit_key=Ed25519PrivateKey.generate(), certificate=self.pki / 'server.crt',
                          private_key=self.pki / 'server.key')
        self.addCleanup(api.close)
        return api

    def test_single_pass_account_configuration_is_validated(self):
        with self.assertRaisesRegex(ValueError, 'account registry'):
            self.api(iter([self.account, self.account]))

    def test_expiry_while_recording_claim_denies_callback_and_persists_on_retry(self):
        from chakravyuh.operator_api import APIError
        api = self.api(iter([self.account]))
        path = f'/api/incidents/{self.incident_id}/reset'
        body = {'operation_id': 'b' * 32, 'expected_instance': 'c' * 32}
        audit = api._audit
        with patch('chakravyuh.operator_api.time.time_ns', return_value=10) as clock:
            def record(*args):
                audit(*args)
                clock.return_value = self.account.expires_ns
            with patch.object(api, '_audit', side_effect=record):
                with self.assertRaises(APIError) as refused:
                    api.dispatch(self.account, 'POST', path, body)
            self.assertEqual(refused.exception.status, 401)
            self.reset.assert_not_called()
            self.assertEqual([r['value']['state'] for r in api.journal()], ['requested', 'returned'])
            renewed = replace(self.account, expires_ns=30)
            self.assertEqual(api.dispatch(renewed, 'POST', path, body)[1]['state'], 'denied')
            self.reset.assert_not_called()
            status, result, _ = api.dispatch(renewed, 'POST', path, dict(body, operation_id='d' * 32))
            self.assertEqual((status, result), (200, {'state': 'complete'}))
            self.assertEqual(self.reset.call_count, 1)


class AuditIsolationTests(unittest.TestCase):
    def test_independent_incident_audit_chains_do_not_leak_other_actor(self):
        import sqlite3
        import threading
        from chakravyuh.operator_api import OperatorAPI, AUDIT_DOMAIN
        api=OperatorAPI.__new__(OperatorAPI)
        api.db=sqlite3.connect(':memory:');api.db.row_factory=sqlite3.Row
        self.addCleanup(api.db.close);api.lock=threading.RLock();api.key=Ed25519PrivateKey.generate()
        api.db.execute('CREATE TABLE journal(sequence INTEGER,incident TEXT,envelope TEXT,PRIMARY KEY(incident,sequence))')
        api._audit('first','a'*32,'execute','requested','1'*32)
        api._audit('private_other','b'*32,'reset','requested','2'*32)
        api._audit('first','a'*32,'execute','returned','3'*64)
        rows=api.journal('a'*32)
        self.assertEqual(len(rows),2);self.assertNotIn('private_other',json.dumps(rows))
        reports.verify_stream(rows,api.key.public_key(),AUDIT_DOMAIN,{'count':2,'head':reports.digest(rows[-1])})


if __name__=='__main__': unittest.main()
