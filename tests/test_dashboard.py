import json
from types import SimpleNamespace
import unittest
from chakravyuh.operator_api import Incident, validate_incidents
from chakravyuh.response_broker import BrokerDenied
from tests import test_response_broker as fixtures


class DashboardBoundaryTests(unittest.TestCase):
    def test_source_stream_cannot_be_assigned_to_two_incidents(self):
        report=SimpleNamespace(scope_ids=frozenset({'collector:trusted-key'}))
        with self.assertRaisesRegex(ValueError,'overlap'):
            validate_incidents([Incident('a'*32,report),Incident('b'*32,report)])
        distinct=SimpleNamespace(scope_ids=frozenset({'collector:other-key'}))
        self.assertEqual(len(validate_incidents([Incident('a'*32,report),Incident('b'*32,distinct)])),2)


class DashboardIntentTests(unittest.TestCase):
    setUp=fixtures.BrokerPolicyTests.setUp
    event=fixtures.BrokerPolicyTests.event
    proposal=fixtures.BrokerPolicyTests.proposal

    def test_intent_is_bound_to_request_and_never_dispatches(self):
        request=self.broker.propose(self.proposal())
        described=self.broker.describe(request['request_id'])
        self.assertEqual(described['intent']['action'],'revoke_family')
        self.assertEqual(described['intent']['instance'],'d'*64)
        self.assertEqual(self.registry.calls,0)
        changed=self.proposal();changed['instance']='e'*64
        self.broker.db.execute('UPDATE requests SET payload=? WHERE id=?',(json.dumps(changed),request['request_id']))
        with self.assertRaises(BrokerDenied):self.broker.describe(request['request_id'])

    def test_shared_broker_cannot_cross_incident_grants(self):
        with self.assertRaisesRegex(ValueError,'overlap'):
            validate_incidents([Incident('a'*32,lambda:None,self.broker),Incident('b'*32,lambda:None,self.broker)])
