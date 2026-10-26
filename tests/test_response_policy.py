"""Versioned automatic policy; these signed doubles are not native acceptance."""
import unittest
import uuid
from tests import test_response_broker as fixtures


class AutomaticResponseTests(unittest.TestCase):
    setUp=fixtures.BrokerPolicyTests.setUp
    event=fixtures.BrokerPolicyTests.event
    proposal=fixtures.BrokerPolicyTests.proposal
    approve=fixtures.BrokerPolicyTests.approve

    def request(self,event):
        return self.broker.propose({'action':'revoke_family','family':self.family,'instance':'d'*64,
            'evidence_id':self.broker.ingest(event)})

    def test_authorized_view_delivery_never_automatically_revokes(self):
        self.proposal() # Even a prior denial cohort cannot change this trigger.
        request=self.request(self.event(kind='honeytoken_access'))
        self.assertEqual(request['state'],'awaiting_approval')
        self.assertEqual(self.broker.execute(request['request_id'])['state'],'awaiting_approval')
        self.assertEqual(self.registry.calls,0)

    def test_distinct_denials_still_require_signature_and_revoke_is_access_only(self):
        for _ in range(3):
            request=self.request(self.event(authorization_correlation='c'*32,correlation=uuid.uuid4().hex))
            self.assertEqual(request['state'],'awaiting_approval')
        request=self.request(self.event(authorization_correlation='d'*32))
        self.assertEqual(request['state'],'awaiting_approval')
        request=self.request(self.event(authorization_correlation='e'*32))
        self.assertEqual(request['state'],'awaiting_approval')
        self.assertEqual(self.broker.execute(request['request_id'])['state'],'awaiting_approval')
        self.assertEqual(self.registry.calls,0)
        self.approve(request)
        result=self.broker.execute(request['request_id'])
        self.assertEqual(result['state'],'verified')
        self.assertEqual(result['approval_authority'],'operator_signature')
        self.assertEqual(result['result']['outcome'],'INTRUSION_NEUTRALIZED')
        self.assertNotIn('runtime_stopped',result['result'])
        self.assertEqual(self.registry.calls,1)

    def test_signed_approval_does_not_override_stale_cited_evidence(self):
        for _ in range(2):self.broker.ingest(self.event(recorded_ns=self.now-119_000_000_000))
        request=self.request(self.event(recorded_ns=self.now-119_000_000_000))
        self.assertEqual(request['state'],'awaiting_approval');self.approve(request)
        self.now+=2_000_000_000
        result=self.broker.execute(request['request_id'])
        self.assertEqual(result['state'],'stale');self.assertFalse(result['result']['dispatched'])
        self.assertEqual(self.registry.calls,0)

    def test_model_selected_real_denials_cannot_supply_approval(self):
        from chakravyuh.drona import request_actions
        for _ in range(3):evidence_id=self.broker.ingest(self.event())
        analysis={'status':'analysis_only','recommendations':[{'action':'revoke_family','evidence_id':evidence_id}]}
        requests=request_actions(analysis,self.broker)
        self.assertEqual(len(requests),1)
        result=self.broker.execute(requests[0]['request_id'])
        self.assertEqual(result['state'],'awaiting_approval')
        self.assertEqual(result['approval_authority'],'none')
        self.assertEqual(self.registry.calls,0)

    def test_every_supported_disruptive_action_requires_operator_signature(self):
        from chakravyuh.response_broker import POLICY
        self.assertEqual(POLICY['automatic'],[])
        for action in POLICY['actions']:
            request=self.broker.propose(self.proposal(action=action))
            self.assertEqual(self.broker.execute(request['request_id'])['state'],'awaiting_approval')
        self.assertEqual(self.registry.calls,0)

    def test_signed_non_object_decision_has_explicit_denial(self):
        from chakravyuh.response_broker import BrokerDenied
        from chakravyuh.treasury import EVENT_DOMAIN
        from chakravyuh.evidence import canonical
        envelope=self.event();envelope['value']['decision']=[]
        envelope['signature']=self.source.sign(EVENT_DOMAIN+canonical(envelope['value'])).hex()
        with self.assertRaises(BrokerDenied):self.broker.ingest(envelope)

    def test_other_families_epochs_and_allowed_resources_cannot_pad_counter(self):
        for changes in ({'family':'f'*32},{'epoch':2},{'resource':'customer_a'},{'status':200}):
            self.broker.ingest(self.event(**changes))
        self.assertEqual(self.request(self.event())['state'],'awaiting_approval')
        self.assertEqual(self.registry.calls,0)

    def test_model_cannot_call_owner_epoch_advance(self):
        request=self.broker.propose(self.proposal(action='advance_target'))
        self.assertEqual(request['state'],'denied')
        self.assertEqual(self.broker.targets[self.family]['epoch'],1)
