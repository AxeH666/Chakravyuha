"""Versioned automatic policy; these signed doubles are not native acceptance."""
import unittest
import uuid
from tests import test_response_broker as fixtures


class AutomaticResponseTests(unittest.TestCase):
    setUp=fixtures.BrokerPolicyTests.setUp
    event=fixtures.BrokerPolicyTests.event
    proposal=fixtures.BrokerPolicyTests.proposal

    def request(self,event):
        return self.broker.propose({'action':'revoke_family','family':self.family,'instance':'d'*64,
            'evidence_id':self.broker.ingest(event)})

    def test_authorized_view_delivery_never_automatically_revokes(self):
        self.proposal() # Even a prior denial cohort cannot change this trigger.
        request=self.request(self.event(kind='honeytoken_access'))
        self.assertEqual(request['state'],'awaiting_approval')
        self.assertEqual(self.broker.execute(request['request_id'])['state'],'awaiting_approval')
        self.assertEqual(self.registry.calls,0)

    def test_distinct_authorization_receipts_are_required(self):
        for _ in range(3):
            request=self.request(self.event(authorization_correlation='c'*32,correlation=uuid.uuid4().hex))
            self.assertEqual(request['state'],'awaiting_approval')
        request=self.request(self.event(authorization_correlation='d'*32))
        self.assertEqual(request['state'],'awaiting_approval')
        request=self.request(self.event(authorization_correlation='e'*32))
        self.assertEqual(request['state'],'approved')
        self.assertEqual(self.broker.execute(request['request_id'])['state'],'verified')
        self.assertEqual(self.registry.calls,1)

    def test_supporting_receipts_are_reverified_at_execution(self):
        for _ in range(2):self.broker.ingest(self.event(recorded_ns=self.now-119_000_000_000))
        request=self.request(self.event());self.assertEqual(request['state'],'approved')
        self.now+=2_000_000_000
        result=self.broker.execute(request['request_id'])
        self.assertEqual(result['state'],'stale');self.assertFalse(result['result']['dispatched'])
        self.assertEqual(self.registry.calls,0)

    def test_other_families_epochs_and_allowed_resources_cannot_pad_counter(self):
        for changes in ({'family':'f'*32},{'epoch':2},{'resource':'customer_a'},{'status':200}):
            self.broker.ingest(self.event(**changes))
        self.assertEqual(self.request(self.event())['state'],'awaiting_approval')
        self.assertEqual(self.registry.calls,0)

    def test_model_cannot_call_owner_epoch_advance(self):
        request=self.broker.propose(self.proposal(action='advance_target'))
        self.assertEqual(request['state'],'denied')
        self.assertEqual(self.broker.targets[self.family]['epoch'],1)
