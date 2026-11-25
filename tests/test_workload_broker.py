"""Finite policy/authority/fault tests. Native effects are qualified separately."""

import copy
from concurrent.futures import ThreadPoolExecutor
import datetime
import json
from pathlib import Path
import tempfile
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import docker, registry, workload as w
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import Broker, BrokerDenied, POLICY_ID as LEGACY_POLICY, APPROVAL_DOMAIN as LEGACY_APPROVAL
from runtime.docker_adapter_host import Host
from tests import test_docker_adapter as fixtures
from chakravyuh import runtime


class LocalTransport:
    def __init__(self, controller):
        self.controller, self.calls, self.drop = controller, 0, False

    def dispatch(self, ticket):
        self.calls += 1
        self.ticket = ticket
        result = self.controller.dispatch('adapter-broker', {'operation':'stop','ticket':ticket})
        if self.drop:
            raise OSError('unit lost reply after durable receipt')
        return result

    def status(self, request_id):
        return self.controller.dispatch('adapter-broker', {'operation':'status','request_id':request_id})


class ScriptProbe:
    identity = '9'*64

    def __init__(self, engine):
        self.engine = engine

    def read(self, which):
        return 'correct' if which == 'control' or self.engine.info['State']['Running'] else 'unreachable'


class WorkloadTests(unittest.TestCase):
    enroll = fixtures.AdapterTests.enroll
    observer = fixtures.AdapterTests.observer

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(dir=runtime.ROOT/'.local')
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.owner, self.producer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.registry = registry.Registry(self.root/'registry.sqlite', self.owner.public_key())
        self.log = docker.ObservationLog(self.root/'events.sqlite', self.producer)
        self.engine = fixtures.FakeEngine()
        self.envelope = self.enroll()
        self.broker_key, self.operator, self.verifier_key, self.receipt_key = [Ed25519PrivateKey.generate() for _ in range(4)]
        self.engine.stops = []
        def stop(native, grace):
            self.engine.stops.append((native,grace))
            self.engine.info['State'].update(Status='exited',Running=False,Pid=0,
                FinishedAt=datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00','Z'))
        self.engine.stop = stop
        self.windows = w.Windows(self.registry)
        component = self.envelope['value']['components'][0]
        self.rule = {'schema':'workload-window-v1','window_id':'3'*32,'system_id':'1'*32,'revision':1,
            'registration_sha256':digest(self.envelope),'component_id':'server','native_id':'a'*64,
            'binding_sha256':component['binding_sha256'],'starts_ns':time.time_ns()-1_000_000_000,
            'expires_ns':time.time_ns()+90_000_000_000,'grace_seconds':1,'probe_config_sha256':'9'*64,
            'exclusive_lifecycle':True,'policy':w.POLICY_ID}
        self.window = w.sign(self.rule,self.owner,w.WINDOW_DOMAIN)
        self.windows.enroll(self.window)
        self.controller = self.open_controller()
        self.transport = LocalTransport(self.controller)
        self.broker = self.open_broker()
        self.addCleanup(self.broker.db.close)
        self.verifier = w.WorkloadVerifier(key=self.verifier_key, observation_public=self.producer.public_key(),
            registration=self.envelope, observer=lambda c:self.observer().observe(c), probe=ScriptProbe(self.engine))
        observation = self.observer().observe('server')
        preflight = self.verifier.preflight(self.window,observation)
        self.payload = {k:self.rule[k] for k in ('system_id','revision','registration_sha256','component_id',
                                                'native_id','binding_sha256','window_id')}
        self.payload.update(action='stop_registered_workload',evidence_id=self.broker.ingest(observation),
                            preflight_id=self.broker.ingest(preflight))

    def open_controller(self, **overrides):
        args = dict(registry_path=self.registry.path,owner_public=self.owner.public_key(),system='1'*32,
            engine=self.engine,path=self.root/'claims.sqlite',broker_public=self.broker_key.public_key(),
            operator_public=self.operator.public_key(),observation_public=self.producer.public_key(),
            verifier_public=self.verifier_key.public_key(),receipt_key=self.receipt_key)
        args.update(overrides)
        return w.StopController(**args)

    def open_broker(self, path=None):
        return w.WorkloadBroker(path or self.root/'broker.sqlite',key=self.broker_key,evidence_key=self.producer.public_key(),
            operator_key=self.operator.public_key(),registry=self.registry,verifier_key=self.verifier_key.public_key(),
            transport=self.transport,receipt_key=self.receipt_key.public_key())

    def approve(self, request=None, key=None, domain=None):
        request = request or self.broker.propose(self.payload)
        approval = w.sign({'request_id':request['request_id'],'policy':w.POLICY_ID,
            'expires_ns':time.time_ns()+55_000_000_000},key or self.operator,domain or w.APPROVAL_DOMAIN)
        return self.broker.approve(request['request_id'],approval)

    def test_default_host_read_only_and_roles_finite(self):
        host = Host(self.registry.path,self.owner.public_key(),'1'*32,self.log,self.engine)
        with self.assertRaises(BrokerDenied):host.mutate('adapter-broker',{'operation':'stop'})
        for role in ('adapter-observer','adapter-verifier','outsider'):
            with self.assertRaises(BrokerDenied):self.controller.dispatch(role,{'operation':'status','request_id':'a'*64})
        self.assertFalse(self.engine.stops)

    def test_no_automatic_approval_or_legacy_outcome(self):
        request = self.broker.propose(self.payload)
        self.assertEqual(request['state'],'awaiting_approval')
        self.assertEqual(self.broker.execute(request['request_id'])['state'],'awaiting_approval')
        self.assertFalse(self.engine.stops)
        self.assertNotEqual(LEGACY_POLICY,w.POLICY_ID)

    def test_wrong_profile_key_domain_and_changed_intent(self):
        request = self.broker.propose(self.payload)
        for key,domain in ((self.owner,w.APPROVAL_DOMAIN),(self.operator,LEGACY_APPROVAL)):
            with self.assertRaises(BrokerDenied):self.approve(request,key,domain)
        self.approve(request)
        changed = dict(self.payload,native_id='f'*64)
        self.broker.db.execute('UPDATE requests SET payload=? WHERE id=?',(canonical(changed).decode(),request['request_id']))
        self.assertEqual(self.broker.execute(request['request_id'])['state'],'stale')
        self.assertEqual(self.transport.calls,0)

    def test_unknown_target_sibling_storage_and_unsupported_action_denied(self):
        for change in ({'component_id':'sibling'},{'system_id':'f'*32},{'native_id':'f'*64},
                       {'action':'revoke_family'},{'revision':2},{'registration_sha256':'f'*64},
                       {'binding_sha256':'f'*64},{'window_id':'f'*32},{'arbitrary':'private-marker'}):
            request=self.broker.propose(dict(self.payload,**change))
            self.assertEqual(request['state'],'denied',change)
        self.assertNotIn('private-marker',json.dumps(self.broker.journal()))
        self.assertFalse(self.engine.stops)

    def test_window_retire_or_registration_move_closes_authority(self):
        request = self.approve()
        self.windows.retire('3'*32)
        self.assertEqual(self.broker.execute(request['request_id'])['state'],'stale')
        self.assertFalse(self.engine.stops)

    def test_expired_approval_never_dispatches(self):
        request=self.approve()
        self.broker.now_ns=lambda:time.time_ns()+60_000_000_000
        self.assertEqual(self.broker.execute(request['request_id'])['state'],'stale')
        self.assertFalse(self.engine.stops)

    def test_window_requires_owner_signature_and_exclusive_writer(self):
        for key,change in ((self.operator,{}),(self.owner,{'exclusive_lifecycle':False}),
                           (self.owner,{'grace_seconds':121}),(self.owner,{'native_id':'b'*64})):
            value=dict(self.rule,window_id='4'*32,**change)
            with self.assertRaises((BrokerDenied,registry.RegistrationDenied)):
                self.windows.enroll(w.sign(value,key,w.WINDOW_DOMAIN))

    def test_merged_authorities_and_reopened_helper_key_change_refused(self):
        with self.assertRaises(BrokerDenied):self.open_controller(operator_public=self.broker_key.public_key())
        with self.assertRaisesRegex(BrokerDenied,'stored authority'):
            self.open_controller(operator_public=Ed25519PrivateKey.generate().public_key())

    def test_live_drift_refused_by_helper_without_effect(self):
        request=self.approve()
        self.engine.info['State']['StartedAt']='2026-11-25T01:00:00Z'
        self.assertEqual(self.broker.execute(request['request_id'])['state'],'executing')
        self.assertFalse(self.engine.stops)
        self.assertEqual(self.transport.calls,1)
        self.broker.execute(request['request_id'])
        self.assertEqual(self.transport.calls,1)

    def test_new_replica_or_restart_policy_refused_natively(self):
        request=self.approve()
        self.engine.ids.append('f'*64)
        self.broker.execute(request['request_id'])
        self.assertFalse(self.engine.stops)

    def test_lifecycle_lock_refuses_conflicting_owner_or_helper(self):
        request=self.approve()
        with registry.lifecycle(self.registry.path):
            with self.assertRaises(registry.RegistrationDenied):self.registry.retire('1'*32,1)
            result=self.broker.execute(request['request_id'])
        self.assertEqual(result['state'],'executing')
        self.assertFalse(self.engine.stops)

    def test_durable_claim_survives_unknown_stop_and_reopen(self):
        def fail(*args):raise OSError('unit uncertain native reply')
        self.engine.stop=fail
        request=self.approve()
        self.broker.execute(request['request_id'])
        reopened=self.open_controller()
        with self.assertRaisesRegex(BrokerDenied,'consumed'):
            reopened.dispatch('adapter-broker',{'operation':'stop','ticket':self.transport.ticket})
        self.assertEqual(self.broker.reconcile(request['request_id'])['state'],'executing')
        self.assertFalse(self.engine.stops)

    def test_two_requests_one_window_target_have_one_dispatch(self):
        first=self.approve()
        second_payload=dict(self.payload)
        second_payload['evidence_id']=self.broker.ingest(self.observer().observe('server'))
        observation=self.broker._envelope(second_payload['evidence_id'])
        second_payload['preflight_id']=self.broker.ingest(self.verifier.preflight(self.window,observation))
        second=self.approve(self.broker.propose(second_payload))
        self.broker.execute(first['request_id'])
        self.assertEqual(self.broker.execute(second['request_id'])['state'],'stale')
        self.assertEqual(len(self.engine.stops),1)
        self.assertEqual(self.transport.calls,1)

    def test_cross_profile_databases_cannot_relabel_history(self):
        self.approve()
        with self.assertRaisesRegex(BrokerDenied,'stored broker policy differs'):
            Broker(self.root/'broker.sqlite',key=self.broker_key,evidence_key=self.producer.public_key(),
                operator_key=self.operator.public_key(),registry=self.registry,targets={},verify_revocation=None)

    def test_journal_exhaustion_preserves_zero_effect(self):
        request=self.approve()
        self.broker.db.execute('UPDATE journal SET sequence=16384 WHERE sequence=(SELECT MAX(sequence) FROM journal)')
        with self.assertRaises(BrokerDenied):self.broker.execute(request['request_id'])
        self.assertFalse(self.engine.stops)
        self.assertEqual(self.transport.calls,0)

    def test_exact_stop_needs_independent_fresh_proof_then_downgrades(self):
        request=self.approve()
        result=self.broker.execute(request['request_id'])
        self.assertEqual(result['state'],'executed')
        self.assertIsNone(result['result'].get('outcome'))
        receipt=self.transport.status(request['request_id'])
        proof=self.verifier.verify(self.payload,request['request_id'],receipt)
        result=self.broker.reconcile(request['request_id'],proof)
        self.assertEqual(result['state'],'verified')
        self.assertEqual(result['result']['outcome'],'WORKLOAD_INSTANCE_STOPPED')
        self.assertNotIn('AGENT_INSTANCE_TERMINATED',json.dumps(self.broker.journal()))
        self.engine.info['State'].update(Status='running',Running=True,Pid=456,StartedAt='2026-11-25T02:00:00Z')
        changed=self.verifier.verify(self.payload,request['request_id'],receipt)
        result=self.broker.reconcile(request['request_id'],changed)
        self.assertEqual(result['state'],'executed')
        self.assertIsNone(result['result'].get('outcome'))

    def test_lost_reply_reconciles_after_window_retirement_without_redispatch(self):
        request=self.approve()
        self.transport.drop=True
        self.assertEqual(self.broker.execute(request['request_id'])['state'],'executing')
        self.windows.retire('3'*32)
        receipt=self.transport.status(request['request_id'])
        proof=self.verifier.verify(self.payload,request['request_id'],receipt)
        self.assertEqual(self.broker.reconcile(request['request_id'],proof)['state'],'verified')
        self.broker.execute(request['request_id'])
        self.assertEqual(len(self.engine.stops),1)
        self.assertEqual(self.transport.calls,1)

    def test_probe_rejects_unbound_or_identical_endpoints(self):
        row={'url':'http://owned/health','headers':{},'expected_sha256':'a'*64}
        with self.assertRaises(BrokerDenied):w.Probe({'target':row,'control':row})
        with self.assertRaises(BrokerDenied):w.Probe({'target':dict(row,url='file:///etc/passwd'),'control':row})

    def capture_ticket(self):
        request=self.approve()
        def capture(ticket):
            self.ticket=ticket
            raise OSError('unit pre-send interruption')
        self.transport.dispatch=capture
        self.broker.execute(request['request_id'])
        return copy.deepcopy(self.ticket)

    def test_compromised_broker_signer_cannot_replace_operator_or_evidence(self):
        ticket=self.capture_ticket()
        for mutation in ('operator','source','audience','expiry'):
            value=copy.deepcopy(ticket['value'])
            if mutation=='operator':
                value['approval']=w.sign(value['approval']['value'],self.broker_key,w.APPROVAL_DOMAIN)
            if mutation=='source':
                value['evidence']['signature']='0'*128
            if mutation=='audience':value['audience']='f'*32
            if mutation=='expiry':value['expires_ns']=time.time_ns()-1
            with self.assertRaises((BrokerDenied,registry.RegistrationDenied)):
                self.controller.dispatch('adapter-broker',{'operation':'stop','ticket':w.sign(value,self.broker_key,w.TICKET_DOMAIN)})
        self.assertFalse(self.engine.stops)

    def test_expiry_during_native_inspection_is_rechecked(self):
        ticket=self.capture_ticket()
        current=[time.time_ns()]
        self.controller.now_ns=lambda:current[0]
        inspect=self.engine.inspect
        def inspect_and_expire(*args):
            result=inspect(*args)
            current[0]+=61_000_000_000
            return result
        self.engine.inspect=inspect_and_expire
        with self.assertRaises(BrokerDenied):
            self.controller.dispatch('adapter-broker',{'operation':'stop','ticket':ticket})
        self.assertFalse(self.engine.stops)

    def test_future_stale_forged_and_other_system_observations_rejected(self):
        original=self.observer().observe('server')
        for change in ({'recorded_ns':time.time_ns()+1_000_000_000},
                       {'recorded_ns':time.time_ns()-121_000_000_000},{'system_id':'f'*32}):
            value=copy.deepcopy(original['value'])
            value['decision'].update(change)
            with self.assertRaises(BrokerDenied):
                self.broker.ingest(w.sign(value,self.producer,docker.OBSERVATION_DOMAIN))
        with self.assertRaises(BrokerDenied):
            self.broker.ingest(w.sign(original['value'],self.owner,docker.OBSERVATION_DOMAIN))
        self.assertFalse(self.engine.stops)

    def test_two_broker_connections_race_one_target_and_window(self):
        first=self.approve()
        event=self.observer().observe('server')
        payload=dict(self.payload,evidence_id=self.broker.ingest(event),
                     preflight_id=self.broker.ingest(self.verifier.preflight(self.window,event)))
        second=self.approve(self.broker.propose(payload))
        reopened=self.open_broker();self.addCleanup(reopened.db.close)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(lambda pair:pair[0].execute(pair[1]),
                                  ((self.broker,first['request_id']),(reopened,second['request_id']))))
        self.assertEqual(len(self.engine.stops),1)
        self.assertEqual({r['state'] for r in results},{'executed','stale'})

    def test_broker_key_change_cannot_reopen_journal(self):
        self.approve()
        self.operator=Ed25519PrivateKey.generate()
        with self.assertRaisesRegex(BrokerDenied,'broker stored authority differs'):
            self.open_broker()


if __name__ == '__main__':
    unittest.main()
