"""Off-device recovery-contract faults. Transport doubles prove no native effect."""
import copy
import json
from pathlib import Path
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import agent_authority as authority, agent_recovery as recovery
from chakravyuh.evidence import canonical, digest, signed
from chakravyuh.response_broker import BrokerDenied
from tests import test_agent_response as support


class TransportDouble:
    def __init__(self,issuer):
        self.issuer=issuer;self.calls=0;self.delivered=None;self.drop_reply=False
    @property
    def challenge(self):return self.issuer.challenge
    def dispatch(self,ticket):
        self.calls+=1;self.delivered=ticket
        value=ticket['value'];pre=value['preparation']['value']
        self.issuer.store.replace(pre['expected_roots'],pre['replacement'])
        if self.drop_reply:raise OSError('SCRIPTED_POST_COMMIT_REPLY_LOSS')
        return self.status(value['request_id'])
    def status(self,request_id):
        if self.delivered is None:return None
        value=self.delivered['value'];pre=value['preparation']['value']
        new=pre['replacement']['value']['roots'][pre['root_task']]
        return signed(dict(schema='agent-task-recovery-receipt-v1',request_id=request_id,
            candidate_id=pre['candidate_id'],preparation_id=digest(value['preparation']),scope_id=pre['scope_id'],
            replacement=digest(pre['replacement']),new_family=new['family'],new_session=new['session'],
            new_task=new['task'],credential_fingerprint=pre['credential_fingerprint'],observed_ns=time.time_ns()),
            self.issuer.key,domain=recovery.RECEIPT_DOMAIN)


class AgentRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.fixture=support.AgentResponseTests('test_native_incident_requires_separate_approval_and_has_scoped_outcome')
        self.fixture.setUp();f=self.fixture
        request=f.propose();f.broker.approve(request['request_id'],f.approval(request));f.broker.execute(request['request_id'])
        self.restriction=request['request_id'];self.issuer_key,self.key=[Ed25519PrivateKey.generate() for _ in range(2)]
        directory=f.directory/'issuer';directory.mkdir(mode=0o700)
        self.issuer=recovery.RecoveryIssuer(directory,key=self.issuer_key,broker_key=self.key.public_key(),
            operator_key=f.operator.public_key(),store=f.store,registry=f.registry,restriction=f.broker)
        self.transport=TransportDouble(self.issuer);self.proof_change={}
        self.broker=recovery.RecoveryBroker(f.directory/'recovery.sqlite',key=self.key,issuer_key=self.issuer_key.public_key(),
            operator_key=f.operator.public_key(),verifier_key=f.verifier.public_key(),store=f.store,
            restriction=f.broker,transport=self.transport,verify_effect=self.proof)
    def tearDown(self):
        self.broker.close();self.issuer.close();self.fixture.tearDown()
    def materials(self):
        f=self.fixture;template=self.issuer.prepare(self.restriction)
        replacement=signed(template['replacement_value'],f.owner,domain=authority.ROOT_DOMAIN)
        preparation=self.issuer.attest(template['candidate_id'],replacement)
        grant=signed(dict(schema='agent-task-recovery-owner-v1',preparation_id=digest(preparation),
            restriction_id=self.restriction,scope_id=template['scope_id'],expected_roots=template['expected_roots'],
            broker_challenge=self.broker.challenge,issuer_challenge=self.issuer.challenge,
            starts_ns=time.time_ns()-1_000_000,expires_ns=time.time_ns()+30_000_000_000),f.owner,domain=recovery.OWNER_DOMAIN)
        return preparation,grant
    def propose(self,preparation=None,grant=None):
        if preparation is None:preparation,grant=self.materials()
        self.broker.ingest(preparation);self.broker.ingest(grant)
        return self.broker.propose(dict(action=recovery.ACTION,restriction_id=self.restriction,
            preparation_id=digest(preparation),grant_id=digest(grant)))
    def approval(self,request,**changes):
        value=dict(request_id=request['request_id'],policy=recovery.POLICY_ID,
            challenge=self.broker.challenge,expires_ns=time.time_ns()+30_000_000_000)
        value.update(changes);return signed(value,self.fixture.operator,domain=recovery.APPROVAL_DOMAIN)
    def proof(self,request_id,intent,scope,pre,receipt):
        roots=scope['registry']['value'];old=roots['roots'][scope['root_task']];sibling=roots['roots'][scope['sibling_task']]
        new=pre['replacement']['value']['roots'][pre['root_task']]
        value=dict(schema='agent-task-recovery-proof-v1',request_id=request_id,policy=recovery.POLICY_ID,
            scope_id=digest(scope),receipt_id=digest(receipt),observed_ns=time.time_ns(),old_family=old['family'],
            old_epoch=old['epoch']+1,old_state='revoked',old_active_operations=0,new_family=new['family'],
            new_session=new['session'],new_task=new['task'],target_status=200,
            target_record_sha256=scope['record_digests'][old['resource']],target_http_sha256='1'*64,
            retired_status=403,retired_protected_bytes=0,retired_http_sha256='2'*64,
            delegate_status=403,delegate_protected_bytes=0,delegate_http_sha256='3'*64,
            sibling_family=sibling['family'],sibling_task=sibling['task'],sibling_status=200,
            sibling_record_sha256=scope['record_digests'][sibling['resource']],sibling_http_sha256='4'*64,
            registry_sha256=digest(pre['replacement']),native_registry_sha256='5'*64)
        value.update(self.proof_change);return signed(value,self.fixture.verifier,domain=recovery.PROOF_DOMAIN)
    def test_prepare_is_fixed_and_issues_no_native_access(self):
        first=self.issuer.prepare(self.restriction);second=self.issuer.prepare(self.restriction)
        self.assertEqual(first,second);self.assertEqual(1,self.fixture.registry.dispatches)
        new=first['replacement_value']['roots'][first['root_task']]
        self.assertNotEqual(new['key'],self.fixture.root['key'])
        self.assertNotEqual(new['family'],self.fixture.root['family'])
        self.assertEqual([],new['delegates'])
        self.assertEqual(self.fixture.other,first['replacement_value']['roots'][self.fixture.other['task']])
        self.assertEqual(self.fixture.envelope,self.fixture.store.read())
    def test_recovery_needs_owner_grant_and_a_separate_action_approval(self):
        request=self.propose();self.assertEqual('awaiting_approval',request['state'])
        self.assertEqual('awaiting_approval',self.broker.execute(request['request_id'])['state'])
        self.assertEqual(0,self.transport.calls)
        wrong=self.fixture.approval(request)
        with self.assertRaises(BrokerDenied):self.broker.approve(request['request_id'],wrong)
        self.broker.approve(request['request_id'],self.approval(request))
        result=self.broker.execute(request['request_id']);self.assertEqual('verified',result['state'])
        self.assertEqual('AGENT_TASK_AUTHORITY_RECOVERED',result['result']['outcome'])
        self.assertEqual('revoked',self.fixture.registry.families[self.fixture.root['family']]['state'])
    def test_claimed_unknown_delivery_is_status_only_and_never_issues_again(self):
        request=self.propose();self.broker.approve(request['request_id'],self.approval(request))
        self.transport.drop_reply=True
        self.assertEqual('executing',self.broker.execute(request['request_id'])['state'])
        self.assertEqual('verified',self.broker.reconcile(request['request_id'])['state'])
        self.broker.execute(request['request_id']);self.assertEqual(1,self.transport.calls)
    def test_broader_scope_or_old_authority_cannot_be_a_replacement(self):
        pre,grant=self.materials();f=self.fixture
        for change in (dict(resource='customer_b'),dict(family=f.root['family']),dict(key=f.root['key']),
                       dict(session=f.root['session']),dict(delegates=['agent-b'])):
            with self.subTest(change=change):
                wrong=copy.deepcopy(pre);value=wrong['value']['replacement']['value'];root=value['roots'][wrong['value']['root_task']]
                root.update(change)
                if 'key' in change:value['agents'][root['agent']]=root['key']
                wrong['value']['replacement']=signed(value,f.owner,domain=authority.ROOT_DOMAIN)
                wrong=signed(wrong['value'],self.issuer_key,domain=recovery.PREPARATION_DOMAIN)
                permit=dict(grant['value'],preparation_id=digest(wrong));permit=signed(permit,f.owner,domain=recovery.OWNER_DOMAIN)
                request=self.propose(wrong,permit);self.assertEqual('denied',request['state'])
        self.assertEqual(0,self.transport.calls)
    def test_stale_process_or_owner_revision_does_not_dispatch(self):
        pre,grant=self.materials()
        for changes in (dict(broker_challenge='a'*32),dict(issuer_challenge='a'*32),dict(expires_ns=time.time_ns()-1)):
            with self.subTest(changes=changes):
                value=dict(grant['value'],**changes)
                request=self.propose(pre,signed(value,self.fixture.owner,domain=recovery.OWNER_DOMAIN))
                self.assertEqual('denied',request['state'])
        self.assertEqual(0,self.transport.calls)
    def test_unverified_retired_or_delegated_denial_is_not_recovery(self):
        request=self.propose();self.broker.approve(request['request_id'],self.approval(request))
        self.proof_change=dict(delegate_status=200,delegate_protected_bytes=1)
        self.assertEqual('executed',self.broker.execute(request['request_id'])['state'])
        self.proof_change={};self.assertEqual('verified',self.broker.reconcile(request['request_id'])['state'])
        self.proof_change=dict(retired_status=200)
        self.assertEqual('executed',self.broker.reconcile(request['request_id'])['state'])
    def test_pending_recovery_cannot_use_a_previous_broker_process_grant(self):
        request=self.propose();self.broker.approve(request['request_id'],self.approval(request))
        self.broker.close();f=self.fixture
        self.broker=recovery.RecoveryBroker(f.directory/'recovery.sqlite',key=self.key,
            issuer_key=self.issuer_key.public_key(),operator_key=f.operator.public_key(),
            verifier_key=f.verifier.public_key(),store=f.store,restriction=f.broker,
            transport=self.transport,verify_effect=self.proof)
        self.assertEqual('stale',self.broker.execute(request['request_id'])['state'])
        self.assertEqual(0,self.transport.calls)
    def test_native_issuer_rejects_agent_signed_dispatch_before_native_issuance(self):
        pre,grant=self.materials();request=self.propose(pre,grant)
        intent=dict(action=recovery.ACTION,restriction_id=self.restriction,
                    preparation_id=digest(pre),grant_id=digest(grant))
        ticket=signed(dict(schema='agent-task-recovery-ticket-v1',policy=recovery.POLICY_ID,
            request_id=request['request_id'],intent=intent,preparation=pre,grant=grant,
            approval=self.approval(request),expires_ns=time.time_ns()+10_000_000_000),
            self.fixture.a,domain=recovery.TICKET_DOMAIN)
        with self.assertRaises(ValueError):self.issuer.dispatch(ticket)
        self.assertEqual('prepared',self.issuer.db.execute('SELECT state FROM recovery_candidates').fetchone()[0])
        self.assertEqual(0,self.transport.calls)
    def test_unclaimed_status_and_public_preparation_never_release_private_credentials(self):
        pre,grant=self.materials()
        self.assertIsNone(self.issuer.status('a'*64))
        path=self.issuer.directory/(pre['value']['candidate_id']+'.credential')
        secret=json.loads(path.read_bytes());public_material=canonical([pre,grant])
        for name in ('token','csrf','dispatch_key'):
            self.assertNotIn(secret[name].encode(),public_material)

    def assert_agent_control_aliases_refused(self,agent_key,label):
        f=self.fixture
        for role in ('issuer','broker','operator'):
            directory=f.directory/(label+'-receiver-'+role);directory.mkdir(mode=0o700)
            arguments=dict(key=self.issuer_key,broker_key=self.key.public_key(),operator_key=f.operator.public_key(),
                store=f.store,registry=f.registry,restriction=f.broker)
            arguments[{'issuer':'key','broker':'broker_key','operator':'operator_key'}[role]]=(
                agent_key if role=='issuer' else agent_key.public_key())
            with self.subTest(label=label,receiver_role=role),self.assertRaisesRegex(BrokerDenied,'agent key.*control key'):
                recovery.RecoveryIssuer(directory,**arguments)
            self.assertEqual([],list(directory.iterdir()))
        for role in ('issuer','broker','verifier','operator'):
            path=f.directory/(label+'-broker-'+role+'.sqlite')
            arguments=dict(key=self.key,issuer_key=self.issuer_key.public_key(),operator_key=f.operator.public_key(),
                verifier_key=f.verifier.public_key(),store=f.store,restriction=f.broker,transport=self.transport,verify_effect=self.proof)
            arguments[{'issuer':'issuer_key','broker':'key','verifier':'verifier_key','operator':'operator_key'}[role]]=(
                agent_key if role=='broker' else agent_key.public_key())
            with self.subTest(label=label,broker_role=role),self.assertRaisesRegex(BrokerDenied,'agent key.*control key'):
                recovery.RecoveryBroker(path,**arguments)
            self.assertFalse(path.exists())

    def test_current_a_and_b_cannot_sign_for_any_recovery_control_role(self):
        self.assert_agent_control_aliases_refused(self.fixture.a,'current-a')
        self.assert_agent_control_aliases_refused(self.fixture.b,'current-b')

    def test_retired_incident_agent_key_remains_excluded_after_owner_rotation(self):
        f=self.fixture;value=copy.deepcopy(f.envelope['value'])
        key=Ed25519PrivateKey.generate()
        root=dict(f.root,key=key.public_key().public_bytes_raw().hex(),family='a'*32,session='b'*32,
                  task='c'*32,execution='e'*32,delegates=[])
        del value['roots'][f.root['task']];value['roots'][root['task']]=root
        value['agents'][root['agent']]=root['key']
        with f.store.guard():f.store.replace(digest(f.envelope),signed(value,f.owner,domain=authority.ROOT_DOMAIN))
        self.assertNotIn(f.root['key'],f.store.read()['value']['agents'].values())
        self.assertIn(f.root['key'],f.broker.agent_public_keys())
        self.assert_agent_control_aliases_refused(f.a,'archived-a')

    def test_unverified_archived_agent_history_cannot_be_skipped_at_enrollment(self):
        f=self.fixture;row=f.broker.db.execute('SELECT evidence,scope FROM agent_incident_scopes').fetchone()
        envelope=json.loads(row['scope']);envelope['value']['registry']['value']['agents']['agent-a']='f'*64
        f.broker.db.execute('UPDATE agent_incident_scopes SET scope=? WHERE evidence=?',(json.dumps(envelope),row['evidence']))
        path=f.directory/'unverified-history.sqlite'
        with self.assertRaises(ValueError):
            recovery.RecoveryBroker(path,key=self.key,issuer_key=self.issuer_key.public_key(),
                operator_key=f.operator.public_key(),verifier_key=f.verifier.public_key(),store=f.store,
                restriction=f.broker,transport=self.transport,verify_effect=self.proof)
        self.assertFalse(path.exists())


if __name__=='__main__':unittest.main()
