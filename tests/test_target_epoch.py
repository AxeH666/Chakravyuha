"""Owner epoch advancement; fault isolation only, native proof is separate."""
import json
import unittest
from unittest.mock import patch
from chakravyuh.response_broker import Broker, BrokerDenied
from tests import test_response_broker as fixtures


class TargetEpochTests(unittest.TestCase):
    setUp=fixtures.BrokerPolicyTests.setUp
    event=fixtures.BrokerPolicyTests.event
    proposal=fixtures.BrokerPolicyTests.proposal
    approve=fixtures.BrokerPolicyTests.approve

    def test_fresh_owner_advance_invalidates_old_request_and_survives_reopen(self):
        old=self.broker.propose(self.proposal())
        self.approve(old)
        self.registry.value['epoch']=2
        evidence=self.broker.ingest(self.event(epoch=2))
        advanced=self.broker.advance_target(self.family,expected_epoch=1,evidence_id=evidence)
        self.assertEqual(advanced,{'principal':'user-a','epoch':2,'instance':'d'*64})
        self.assertEqual(self.broker.execute(old['request_id'])['state'],'stale')
        self.assertEqual(self.registry.calls,0)
        reopened=Broker(self.broker.db.execute('PRAGMA database_list').fetchone()[2],key=self.key,
            evidence_key=self.source.public_key(),operator_key=self.operator.public_key(),registry=self.registry,
            targets={self.family:advanced},verify_revocation=lambda _: {},now_ns=lambda:self.now)
        self.addCleanup(reopened.db.close)
        self.assertEqual(reopened.targets[self.family]['epoch'],2)
        fresh=reopened.propose(dict(action='revoke_family',family=self.family,instance='d'*64,evidence_id=evidence))
        self.assertEqual(fresh['state'],'awaiting_approval')

    def test_mismatched_scope_epoch_and_stale_evidence_are_refused(self):
        for changes in ({'epoch':2,'family':'b'*32},{'epoch':2,'principal':'user-b'},{'epoch':1},{'epoch':3}):
            evidence=self.broker.ingest(self.event(**changes))
            with self.assertRaises(BrokerDenied):self.broker.advance_target(self.family,expected_epoch=1,evidence_id=evidence)
        self.registry.value['epoch']=2
        evidence=self.broker.ingest(self.event(epoch=2));self.now+=121_000_000_000
        with self.assertRaises(BrokerDenied):self.broker.advance_target(self.family,expected_epoch=1,evidence_id=evidence)
        self.assertEqual(self.broker.targets[self.family]['epoch'],1)

    def test_failed_audit_does_not_advance_durable_or_memory_target(self):
        self.registry.value['epoch']=2;evidence=self.broker.ingest(self.event(epoch=2))
        with patch.object(self.broker,'_event',side_effect=BrokerDenied('capacity')):
            with self.assertRaises(BrokerDenied):self.broker.advance_target(self.family,expected_epoch=1,evidence_id=evidence)
        self.assertEqual(self.broker.targets[self.family]['epoch'],1)
        row=self.broker.db.execute('SELECT value FROM targets WHERE family=?',(self.family,)).fetchone()
        self.assertEqual(json.loads(row[0])['epoch'],1)
        self.assertEqual(self.registry.calls,0)
