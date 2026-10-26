from pathlib import Path
from unittest.mock import patch
import unittest
from chakravyuh import response_broker as module
from tests import test_response_broker as fixtures


class PolicyBindingTests(unittest.TestCase):
    setUp=fixtures.BrokerPolicyTests.setUp
    event=fixtures.BrokerPolicyTests.event
    proposal=fixtures.BrokerPolicyTests.proposal
    approve=fixtures.BrokerPolicyTests.approve

    def open(self,path):
        return module.Broker(path,key=self.key,evidence_key=self.source.public_key(),operator_key=self.operator.public_key(),
            registry=self.registry,targets={f:dict(t) for f,t in self.broker.targets.items()},verify_revocation=self.broker.verify_revocation,now_ns=lambda:self.now)

    def test_changed_policy_cannot_relabel_or_reuse_prior_signed_requests(self):
        path=Path(self.tmp.name)/'legacy.sqlite'
        old_policy = dict(module.POLICY, version=2, automatic=['treasury_denial'])
        from chakravyuh.evidence import canonical
        import hashlib
        with patch.object(module,'POLICY',old_policy), patch.object(module,'POLICY_ID',hashlib.sha256(canonical(old_policy)).hexdigest()):
            old=self.open(path)
            for _ in range(3):evidence=old.ingest(self.event())
            request=old.propose({'action':'revoke_family','family':self.family,'instance':'d'*64,'evidence_id':evidence})
            self.assertEqual(request['state'],'approved')
            old._transition(request['request_id'],'executing',{'reason':'unit_crash_fixture_effect_unknown'})
            self.assertEqual(old.get(request['request_id'])['state'],'executing')
            old.db.close()
        retained=path.read_bytes()
        with self.assertRaisesRegex(module.BrokerDenied,'stored broker policy differs'):
            reopened=self.open(path);self.addCleanup(reopened.db.close)
        self.assertEqual(path.read_bytes(),retained)
        self.assertEqual(self.registry.calls,0)

    def test_matching_policy_reopens_without_rewriting_history(self):
        request=self.broker.propose(self.proposal());history=self.broker.journal()
        reopened=self.open(Path(self.tmp.name)/'broker.sqlite');self.addCleanup(reopened.db.close)
        self.assertEqual(reopened.journal(),history)
        self.assertEqual(reopened.get(request['request_id'])['policy'],module.POLICY_ID)

    def test_stored_payload_substitution_cannot_reuse_request_identity(self):
        from chakravyuh.evidence import canonical
        request=self.broker.propose(self.proposal())
        self.approve(request)
        replacement=self.proposal()
        self.broker.db.execute('UPDATE requests SET payload=? WHERE id=?',(canonical(replacement).decode(),request['request_id']))
        result=self.broker.execute(request['request_id'])
        self.assertEqual(result['state'],'stale')
        self.assertFalse(result['result']['dispatched'])
        self.assertEqual(self.registry.calls,0)
