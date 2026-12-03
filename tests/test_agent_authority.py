"""Authority contract checks; native qualification is recorded separately."""
import base64
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import agent_authority as authority
from chakravyuh.evidence import digest, signed
from chakravyuh.sessions import Denied


class AgentAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.owner, self.a, self.b = (Ed25519PrivateKey.generate() for _ in range(3))
        self.now = 100_000_000_000
        self.root = dict(agent='customer-agent', key=self.a.public_key().public_bytes_raw().hex(),
            principal='service-a', initiating_principal=self.owner.public_key().public_bytes_raw().hex(),
            execution='1'*32, session='2'*32, family='3'*32, epoch=1, task='4'*32,
            resource='customer_a', deployment='5'*32, audience=authority.AUDIENCE,
            issued_ns=self.now-1_000_000_000, expires_ns=self.now+300_000_000_000,
            delegates=['billing-agent'])
        second=dict(self.root, agent='billing-agent', key=self.b.public_key().public_bytes_raw().hex(),
            principal='service-b', execution='6'*32, session='7'*32, family='8'*32, task='9'*32,
            resource='billing_b', delegates=[])
        value=dict(schema='agent-task-roots-v1', deployment='5'*32, audience=authority.AUDIENCE,
            agents={g['agent']:g['key'] for g in (self.root,second)},
            roots={g['task']:g for g in (self.root,second)})
        self.envelope=signed(value,self.owner,domain=authority.ROOT_DOMAIN)
        self.registry=authority.roots(self.envelope,self.owner.public_key(),'5'*32)
        self.identity=dict(principal='service-a', session_id='2'*32, family='3'*32, epoch=1)
        self.child=dict(self.root, agent='billing-agent', key=second['key'], execution='a'*32,
            task='b'*32, parent=self.root['task'], expires_ns=self.now+60_000_000_000, delegates=[])

    def packet(self,binding,key,**changes):
        call=dict(execution=binding['execution'],task=binding['task'],nonce='c'*32,
                  note='Assigned lookup',resource=binding['resource'],action='read')
        call.update(changes)
        return signed(dict(schema='agent-pipe-v1',binding=digest(binding),
            execution=binding['execution'],task=binding['task'],nonce='c'*32,
            sequence=3,kind='tool',payload=signed(call,key)),key)

    def invoke(self,*,binding=None,key=None,delegation=None,**changes):
        binding=self.root if binding is None else binding;key=self.a if key is None else key
        args=dict(headers=[authority.header(self.root['task'],self.packet(binding,key),delegation)],
                  registry=self.registry,identity=self.identity,workload='service-a',
                  resource='customer_a',action='read',now=self.now)
        args.update(changes);return authority.verify(**args)

    def test_root_and_narrowed_delegate_bind_actual_actor_and_parent_session(self):
        self.assertEqual('customer-agent',self.invoke()['agent'])
        grant=authority.delegate(self.root,self.child,self.a)
        result=self.invoke(binding=self.child,key=self.b,delegation=grant)
        self.assertEqual(('billing-agent',True,self.root['task']),
                         (result['agent'],result['delegated'],result['root_task']))

    def test_current_session_family_epoch_and_native_workload_are_not_claimable(self):
        for identity in (dict(self.identity,principal='service-b'),dict(self.identity,family='d'*32),
                         dict(self.identity,session_id='d'*32),dict(self.identity,epoch=2)):
            with self.subTest(identity=identity),self.assertRaises(Denied):self.invoke(identity=identity)
        for change in (dict(workload='service-b'),dict(resource='customer_b'),dict(action='update'),
                       dict(now=self.root['expires_ns']),dict(now=self.root['issued_ns']-1)):
            with self.subTest(change=change),self.assertRaises(Denied):self.invoke(**change)

    def test_valid_parent_signature_cannot_broaden_or_redirect_delegation(self):
        for change in (dict(resource='billing_b'),dict(family='d'*32),dict(epoch=2),
                       dict(session='d'*32),dict(principal='service-b'),dict(audience='another-api'),
                       dict(deployment='d'*32),dict(expires_ns=self.root['expires_ns']),
                       dict(delegates=['customer-agent']),dict(initiating_principal='d'*64),
                       dict(agent='unregistered-agent'),dict(key=self.a.public_key().public_bytes_raw().hex())):
            child=dict(self.child,**change)
            grant=signed(dict(schema='agent-task-delegation-v1',root=digest(self.root),child=child),
                         self.a,domain=authority.DELEGATION_DOMAIN)
            with self.subTest(change=change),self.assertRaises(Denied):
                self.invoke(binding=child,key=self.b,delegation=grant)

    def test_agent_cannot_self_issue_root_delegate_or_relabel_existing_context(self):
        with self.assertRaises(ValueError):authority.roots(
            signed(self.envelope['value'],self.a,domain=authority.ROOT_DOMAIN),self.owner.public_key(),'5'*32)
        good=authority.delegate(self.root,self.child,self.a)
        other=signed(good['value'],self.b,domain=authority.DELEGATION_DOMAIN)
        with self.assertRaises(Denied):self.invoke(binding=self.child,key=self.b,delegation=other)
        with self.assertRaises(Denied):self.invoke(binding=dict(self.root,task='d'*32))
        with self.assertRaises(Denied):self.invoke(key=self.b)
        with self.assertRaises(ValueError):authority.roots(
            signed(self.envelope['value'],self.owner),self.owner.public_key(),'5'*32)

    def test_duplicate_missing_oversized_and_mutated_proofs_are_refused(self):
        proof=authority.header(self.root['task'],self.packet(self.root,self.a))
        for headers in ([],[proof,proof],['x'*5465],['not base64'],
                        [base64.b64encode(b'{"schema":1,"schema":2}').decode()]):
            with self.subTest(headers_count=len(headers)),self.assertRaises(Denied):self.invoke(headers=headers)
        packet=self.packet(self.root,self.a);packet['value']['nonce']='e'*32
        with self.assertRaises(Denied):self.invoke(headers=[authority.header(self.root['task'],packet)])

    def test_effective_read_can_repeat_only_while_same_scope_and_session_remain_current(self):
        # An active read grant is not a single-use response approval. Both API
        # checks still validate current identity; no authorization cache exists.
        proof=authority.header(self.root['task'],self.packet(self.root,self.a))
        self.invoke(headers=[proof]);self.invoke(headers=[proof])
        with self.assertRaises(Denied):self.invoke(headers=[proof],identity=dict(self.identity,epoch=2))


if __name__=='__main__':unittest.main()
