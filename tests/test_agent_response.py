"""Off-device authority/state-machine faults; never native effect acceptance."""
from contextlib import contextmanager
import copy
import json
from pathlib import Path
import tempfile
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import agent_authority as authority, agent_response as response
from chakravyuh.agent_authority_runtime import DOMAIN as NATIVE_DOMAIN
from chakravyuh.evidence import digest, signed
from chakravyuh.response_broker import BrokerDenied
from chakravyuh.runtime import ROOT


class Rows:
    def __init__(self, row): self.row = row
    def fetchone(self): return self.row


class RegistryDouble:
    def __init__(self, roots):
        self.families = {r['family']:dict(principal=r['principal'],epoch=r['epoch'],state='active')
                         for r in roots.values()}
        self.dispatches = 0
        self.drop_reply = False
    @contextmanager
    def connect(self): yield self
    def execute(self, query, parameters): return Rows(self.families.get(parameters[0]))
    def revoke(self, *, family, expected_epoch):
        row = self.families[family]
        if row['state'] != 'active' or row['epoch'] != expected_epoch: raise BrokerDenied('wrong epoch')
        self.dispatches += 1;row.update(state='revoked',epoch=expected_epoch+1)
        if self.drop_reply: raise OSError('SCRIPTED_POST_COMMIT_REPLY_LOSS')
        return dict(registry_state='revoked',active_operations=0,evidence_correlation_id='a'*32)


class AgentResponseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=ROOT/'.local');self.directory = Path(self.temp.name)
        self.owner,self.a,self.b,self.witness,self.operator,self.verifier,self.broker_key = [Ed25519PrivateKey.generate() for _ in range(7)]
        self.now = time.time_ns();self.deployment='d'*32;self.revision='e'*64
        root = dict(agent='agent-a',key=self.a.public_key().public_bytes_raw().hex(),principal='service-a',
            initiating_principal=self.owner.public_key().public_bytes_raw().hex(),execution='1'*32,session='2'*32,
            family='3'*32,epoch=1,task='4'*32,resource='customer_a',deployment=self.deployment,
            audience=authority.AUDIENCE,issued_ns=self.now-1_000_000_000,expires_ns=self.now+180_000_000_000,
            delegates=['agent-b'])
        other = dict(root,agent='agent-b',key=self.b.public_key().public_bytes_raw().hex(),principal='service-b',
            execution='5'*32,session='6'*32,family='7'*32,task='8'*32,resource='billing_b',delegates=[])
        self.roots = {root['task']:root,other['task']:other};self.root,self.other=root,other
        value = dict(schema='agent-task-roots-v1',deployment=self.deployment,audience=authority.AUDIENCE,
            agents={r['agent']:r['key'] for r in self.roots.values()},roots=self.roots)
        self.envelope = signed(value,self.owner,domain=authority.ROOT_DOMAIN)
        self.policy=self.directory/'policy';self.policy.mkdir(mode=0o700)
        self.private('agent-owner.pub',self.owner.public_key().public_bytes_raw())
        self.private('agent-grants.json',json.dumps(self.envelope).encode())
        self.store=response.TaskStore(self.policy,self.owner.public_key(),self.deployment)
        child=dict(root,agent='agent-b',key=other['key'],execution='9'*32,task='a'*32,parent=root['task'],
                   expires_ns=self.now+120_000_000_000,delegates=[])
        self.delegation=authority.delegate(root,child,self.a)
        self.record_digests={r:digest(dict(synthetic=r)) for r in authority.RESOURCES}
        self.registry=RegistryDouble(self.roots)
        self.proof_change={}
        self.broker=self.make_broker()
        context=dict(agent=root['agent'],task=root['task'],execution=root['execution'],root_task=root['task'],
                     binding=digest(root),request='b'*64,delegated=False)
        self.event=dict(schema='agent-task-decision-v1',event_id='c'*32,recorded_ns=self.now,
            deployment=self.deployment,correlation='f'*32,principal=root['principal'],family=root['family'],
            epoch=1,session=root['session'],stage='edge',workload=root['principal'],resource='customer_b',
            action='read',policy_revision=self.revision,task_revision=digest(value),role_allowed=True,
            task_allowed=False,verdict='denied',reason='outside_task',context=context)
        self.packet=self.native(self.event)
    def private(self,name,raw):
        p=self.policy/name;p.write_bytes(raw);p.chmod(0o600)
    def make_broker(self):
        return response.AgentBroker(self.directory/'broker.sqlite',key=self.broker_key,
            witness=self.witness.public_key(),operator=self.operator.public_key(),verifier=self.verifier.public_key(),
            store=self.store,registry=self.registry,policy_revision=self.revision,record_digests=self.record_digests,
            delegations={self.root['task']:self.delegation},verify_effect=self.proof)
    def tearDown(self):
        if self.broker is not None:self.broker.close()
        self.temp.cleanup()
    def native(self,event,key=None,domain=NATIVE_DOMAIN):
        return signed(dict(sequence=1,previous='0'*64,decision=event),key or self.witness,domain=domain)
    def propose(self):
        evidence=self.broker.ingest(self.packet)
        return self.broker.propose(dict(action='revoke_family',family=self.root['family'],instance=None,evidence_id=evidence))
    def approval(self,request,**changes):
        value=dict(request_id=request['request_id'],policy=response.POLICY_ID,
            expires_ns=time.time_ns()+30_000_000_000,challenge=self.broker.challenge)
        value.update(changes);return signed(value,self.operator,domain=response.APPROVAL_DOMAIN)
    def proof(self,request_id,intent,scope):
        value=dict(schema='agent-family-restriction-proof-v1',request_id=request_id,policy=response.POLICY_ID,
            scope_id=digest(scope),observed_ns=time.time_ns(),registry_state='revoked',registry_epoch=2,
            active_operations=0,native_registry_sha256='1'*64,target_status=403,target_protected_bytes=0,
            target_http_sha256='2'*64,delegate_status=403,delegate_protected_bytes=0,delegate_http_sha256='3'*64,
            sibling_task=self.other['task'],sibling_family=self.other['family'],sibling_status=200,
            sibling_record_sha256=self.record_digests['billing_b'],sibling_http_sha256='4'*64)
        value.update(self.proof_change);return signed(value,self.verifier,domain=response.PROOF_DOMAIN)
    def test_native_incident_requires_separate_approval_and_has_scoped_outcome(self):
        request=self.propose();self.assertEqual('awaiting_approval',request['state'])
        self.assertEqual('awaiting_approval',self.broker.execute(request['request_id'])['state'])
        self.assertEqual(0,self.registry.dispatches)
        self.broker.approve(request['request_id'],self.approval(request))
        outcome=self.broker.execute(request['request_id'])
        self.assertEqual('verified',outcome['state'])
        self.assertEqual('AGENT_TASK_AUTHORITY_RESTRICTED',outcome['result']['outcome'])
        self.assertEqual('NOT CLAIMED',outcome['result']['resource_handle_fencing'])
        self.assertEqual('active',self.registry.families[self.other['family']]['state'])
    def test_unattributed_or_mismatched_native_facts_cannot_trigger_response(self):
        for change in (dict(context=None),dict(reason='invalid_task_proof'),dict(role_allowed=False),
                       dict(task_allowed=True),dict(resource='customer_a'),dict(family=self.other['family']),
                       dict(epoch=2),dict(recorded_ns=self.now+10_000_000_000),dict(task_revision='a'*64)):
            with self.subTest(change=change),self.assertRaises(BrokerDenied):
                self.broker.ingest(self.native(dict(self.event,**change)))
        for packet in (self.native(self.event,key=self.a),self.native(self.event,domain=b'wrong\0')):
            with self.assertRaises(BrokerDenied):self.broker.ingest(packet)
    def test_runtime_or_family_substitution_never_dispatches(self):
        evidence=self.broker.ingest(self.packet)
        for change in (dict(action='stop_instance',instance='a'*64),dict(family=self.other['family']),dict(shell='x')):
            intent=dict(action='revoke_family',family=self.root['family'],instance=None,evidence_id=evidence)
            intent.update(change);request=self.broker.propose(intent)
            self.assertEqual('denied',request['state'])
        self.assertEqual(0,self.registry.dispatches)
    def test_operator_approval_is_exact_and_process_bound(self):
        request=self.propose()
        for changes in (dict(request_id='a'*64),dict(challenge='a'*32),dict(policy='a'*64),
                        dict(expires_ns=time.time_ns()-1)):
            with self.subTest(changes=changes),self.assertRaises(BrokerDenied):
                self.broker.approve(request['request_id'],self.approval(request,**changes))
        self.assertEqual(0,self.registry.dispatches)
    def test_post_commit_reply_loss_reconciles_without_repeating_dispatch(self):
        request=self.propose();self.broker.approve(request['request_id'],self.approval(request))
        self.registry.drop_reply=True
        result=self.broker.execute(request['request_id']);self.assertEqual('executing',result['state'])
        self.assertEqual('verified',self.broker.reconcile(request['request_id'])['state'])
        self.broker.execute(request['request_id']);self.assertEqual(1,self.registry.dispatches)
    def test_missing_delegated_effect_never_becomes_verified(self):
        request=self.propose();self.broker.approve(request['request_id'],self.approval(request))
        self.proof_change=dict(delegate_status=None,delegate_protected_bytes=None,delegate_http_sha256=None)
        self.assertEqual('executed',self.broker.execute(request['request_id'])['state'])
        self.proof_change={};self.assertEqual('verified',self.broker.reconcile(request['request_id'])['state'])
        self.proof_change=dict(target_protected_bytes=1)
        self.assertEqual('executed',self.broker.reconcile(request['request_id'])['state'])
    def test_reopened_broker_does_not_execute_previous_process_approval(self):
        request=self.propose();self.broker.approve(request['request_id'],self.approval(request))
        self.broker.close();self.broker=self.make_broker()
        self.assertEqual('stale',self.broker.execute(request['request_id'])['state'])
        self.assertEqual(0,self.registry.dispatches)
    def test_owner_registry_change_invalidates_pending_response_and_preserves_sibling(self):
        request=self.propose();self.broker.approve(request['request_id'],self.approval(request))
        changed=copy.deepcopy(self.envelope['value']);changed['roots'][self.root['task']]['expires_ns']+=1
        envelope=signed(changed,self.owner,domain=authority.ROOT_DOMAIN)
        with self.store.guard():self.store.replace(digest(self.envelope),envelope)
        self.assertEqual(self.other,authority.roots(self.store.read(),self.owner.public_key(),self.deployment)['roots'][self.other['task']])
        self.assertEqual('stale',self.broker.execute(request['request_id'])['state']);self.assertEqual(0,self.registry.dispatches)
    def test_task_replacement_requires_actual_guard_and_exact_revision(self):
        with self.assertRaises(BrokerDenied):self.store.replace(digest(self.envelope),self.envelope)
        with self.store.guard(),self.assertRaises(BrokerDenied):self.store.replace('f'*64,self.envelope)
        self.assertEqual(self.envelope,self.store.read())
    def test_tampered_archived_scope_is_not_native_verification(self):
        request=self.propose();self.broker.approve(request['request_id'],self.approval(request))
        self.registry.drop_reply=True;self.broker.execute(request['request_id'])
        row=self.broker.db.execute('SELECT evidence,scope FROM agent_incident_scopes').fetchone()
        scope=json.loads(row['scope']);scope['value']['delegation']=None
        self.broker.db.execute('UPDATE agent_incident_scopes SET scope=? WHERE evidence=?',(json.dumps(scope),row['evidence']))
        self.assertEqual('executing',self.broker.reconcile(request['request_id'])['state'])


if __name__=='__main__':unittest.main()
