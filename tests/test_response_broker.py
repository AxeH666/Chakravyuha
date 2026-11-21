import contextlib
from concurrent.futures import ThreadPoolExecutor
import copy
import json
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import runtime
from chakravyuh.evidence import canonical
from chakravyuh.incident_report import digest
from chakravyuh.response_broker import (Broker, BrokerDenied, APPROVAL_DOMAIN,
                                        CHECKPOINT_DOMAIN, POLICY_ID)
from chakravyuh.treasury import EVENT_DOMAIN as DOMAIN


class RegistryDouble:
    """Fault-isolation double only; native acceptance uses real PostgreSQL."""
    def __init__(self):
        self.value = {"principal": "user-a", "epoch": 1, "state": "active"}
        self.calls = 0

    @contextlib.contextmanager
    def connect(self):
        yield self

    def execute(self, *_):
        return self

    def fetchone(self):
        return self.value.copy()

    def revoke(self, **kwargs):
        self.calls += 1
        self.value.update(state="revoked", epoch=2)
        return {"registry_state": "revoked", "active_operations": 0, "evidence_correlation_id": "b" * 32}


class BrokerPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=runtime.ROOT / ".local")
        self.addCleanup(self.tmp.cleanup)
        self.source, self.operator, self.key = (Ed25519PrivateKey.generate() for _ in range(3))
        self.registry = RegistryDouble()
        self.now = time.time_ns()
        self.family = "a" * 32
        self.broker = Broker(Path(self.tmp.name) / "broker.sqlite", key=self.key,
            evidence_key=self.source.public_key(), operator_key=self.operator.public_key(),
            registry=self.registry, targets={self.family: {"principal": "user-a", "epoch": 1, "instance": "d" * 64}},
            verify_revocation=lambda family: {"registry_revoked": True, "protected_denied": True, "resource_handles_fenced": True},
            now_ns=lambda: self.now)
        self.addCleanup(self.broker.db.close)

    def event(self, **changes):
        event = {"kind": "treasury_denial", "family": self.family, "principal": "user-a",
                 "epoch": 1, "recorded_ns": self.now,"status":403,"resource":"customer_b",
                 "authorization_correlation":uuid.uuid4().hex,"out_of_scope_bytes":0}
        event.update(changes)
        value = {"sequence": 1, "previous": "0" * 64, "decision": event}
        return {"value": value, "signature": self.source.sign(DOMAIN + canonical(value)).hex()}

    def proposal(self, **changes):
        # Preserve the formerly automatic three-denial shape as a regression.
        for _ in range(2):self.broker.ingest(self.event())
        value = {"action": "revoke_family", "family": self.family, "instance": "d" * 64,
                 "evidence_id": self.broker.ingest(self.event())}
        value.update(changes)
        return value

    def approve(self, request):
        value = {"request_id": request["request_id"], "policy": POLICY_ID,
                 "expires_ns": self.now + 10_000_000_000}
        self.broker.approve(request['request_id'], {"value": value,
            "signature": self.operator.sign(APPROVAL_DOMAIN + canonical(value)).hex()})

    def test_forged_stale_and_future_evidence_rejected(self):
        forged = self.event(); forged["value"]["decision"]["family"] = "f" * 32
        for envelope in (forged, self.event(recorded_ns=self.now - 121_000_000_000), self.event(recorded_ns=self.now + 1)):
            with self.assertRaises(BrokerDenied): self.broker.ingest(envelope)

    def test_target_substitution_and_arbitrary_tools_have_no_effect(self):
        for changes in ({"family": "b" * 32}, {"instance": "e" * 64}, {"action": "export_keys"},
                        {"evidence_id": "0" * 64}, {"shell": "forbidden"}):
            result = self.broker.propose(self.proposal(**changes))
            self.assertEqual(result["state"], "denied")
            self.assertEqual(self.broker.execute(result["request_id"])["state"], "denied")
        self.assertEqual(self.registry.calls, 0)

    def test_idempotence_and_pending_verification(self):
        payload = self.proposal()
        request = self.broker.propose(payload)
        self.approve(request)
        self.broker.verify_revocation = lambda family: {"registry_revoked": True, "protected_denied": True, "resource_handles_fenced": False}
        self.assertEqual(self.broker.execute(request["request_id"])["state"], "executed")
        self.assertEqual(self.broker.propose(payload)["request_id"], request["request_id"])
        self.broker.execute(request["request_id"])
        self.assertEqual(self.registry.calls, 1)
        self.assertNotIn("AGENT_INSTANCE_TERMINATED", json.dumps(self.broker.journal()))

    def test_runtime_actions_require_bound_operator_approval_and_stay_pending(self):
        request = self.broker.propose(self.proposal(action="stop_instance"))
        self.assertEqual(request["state"], "awaiting_approval")
        value = {"request_id": request["request_id"], "policy": POLICY_ID, "expires_ns": self.now + 10_000_000_000}
        approval = {"value": value, "signature": self.operator.sign(APPROVAL_DOMAIN + canonical(value)).hex()}
        forged = copy.deepcopy(approval); forged["value"]["request_id"] = "f" * 64
        with self.assertRaises(BrokerDenied): self.broker.approve(request["request_id"], forged)
        self.broker.approve(request["request_id"], approval)
        result = self.broker.execute(request["request_id"])
        self.assertEqual(result["runtime"], "pending_adapter")
        self.assertEqual(self.registry.calls, 0)
        self.now += 11_000_000_000
        self.assertEqual(self.broker.execute(request["request_id"])["state"], "stale")

    def test_old_epoch_and_unattributed_reuse_cannot_revoke(self):
        for evidence in (self.event(epoch=2), self.event(kind="honeytoken_reuse", principal="unknown")):
            result = self.broker.propose(self.proposal(evidence_id=self.broker.ingest(evidence)))
            self.assertEqual(result["state"], "denied")
        self.assertEqual(self.registry.calls, 0)

    def test_model_cannot_turn_registration_or_unattributed_reuse_into_authority(self):
        from chakravyuh.drona import request_actions
        from chakravyuh.exhibition_live import OBSERVATION_DOMAIN, sign
        observation = sign({'kind': 'registered', 'family': self.family,
                            'instance': 'd' * 64, 'recorded_ns': self.now},
                           self.source, OBSERVATION_DOMAIN)
        with self.assertRaises(BrokerDenied): self.broker.ingest(observation)
        reuse = self.event(kind='honeytoken_reuse', principal='unknown', outcome='denied')
        del reuse['value']['decision']['family']
        reuse['signature'] = self.source.sign(DOMAIN + canonical(reuse['value'])).hex()
        reuse_id = self.broker.ingest(reuse)
        for evidence_id in (reuse_id, __import__('hashlib').sha256(canonical(observation)).hexdigest()):
            result = request_actions({'status': 'analysis_only', 'recommendations': [
                {'action': 'quarantine_instance', 'evidence_id': evidence_id}]}, self.broker)
            self.assertEqual(result, [{'state': 'denied', 'reason': 'independent_broker_rejected'}])
        request = request_actions({'status': 'analysis_only', 'recommendations': [
            {'action': 'quarantine_instance', 'evidence_id': self.broker.ingest(self.event())}]}, self.broker)[0]
        self.assertEqual(request['state'], 'awaiting_approval')
        self.assertEqual(self.broker.execute(request['request_id'])['state'], 'awaiting_approval')
        self.assertEqual(self.registry.calls, 0)

    def test_stored_evidence_tamper_is_rejected_at_use(self):
        payload = self.proposal()
        row = self.broker.db.execute("SELECT value FROM evidence WHERE id=?", (payload["evidence_id"],)).fetchone()
        value = json.loads(row[0]); value["value"]["decision"]["epoch"] = 2
        self.broker.db.execute("UPDATE evidence SET value=? WHERE id=?", (json.dumps(value), payload["evidence_id"]))
        self.assertEqual(self.broker.propose(payload)["state"], "denied")
        self.assertEqual(self.registry.calls, 0)

    def test_concurrent_duplicate_proposals_do_not_multiply_effects(self):
        payload = self.proposal()
        self.approve(self.broker.propose(payload))
        with ThreadPoolExecutor(max_workers=8) as pool:
            requests = list(pool.map(self.broker.propose, [payload] * 16))
            list(pool.map(lambda r: self.broker.execute(r["request_id"]), requests))
        self.assertEqual(len({r["request_id"] for r in requests}), 1)
        self.assertEqual(self.registry.calls, 1)


    def test_verifier_scope_cannot_replace_the_broker_scope(self):
        self.broker.verify_revocation = lambda family: {
            "registry_revoked": True, "protected_denied": True,
            "resource_handles_fenced": True, "scope": "unbounded"}
        request = self.broker.propose(self.proposal())
        self.approve(request)
        self.assertEqual(self.broker.execute(request["request_id"])["state"], "verified")
        detail = self.broker.journal()[-1]["value"]["detail"]
        self.assertEqual(detail["scope"], "registered-family-access")

    def test_journal_checkpoint_binds_the_signed_tail(self):
        request = self.broker.propose(self.proposal())
        self.approve(request)
        self.broker.execute(request["request_id"])
        entries = self.broker.journal()
        checkpoint = self.broker.journal_checkpoint()
        self.assertEqual(set(checkpoint), {"value", "signature"})
        self.assertEqual(checkpoint["value"]["count"], len(entries))
        self.assertEqual(checkpoint["value"]["head"], digest(entries[-1]))
        self.assertEqual(checkpoint["value"]["policy"], POLICY_ID)
        self.key.public_key().verify(
            bytes.fromhex(checkpoint["signature"]),
            CHECKPOINT_DOMAIN + canonical(checkpoint["value"]))
        self.broker.propose(self.proposal(action="stop_instance",
                                          evidence_id=self.broker.ingest(self.event())))
        fresh = self.broker.journal_checkpoint()
        self.assertGreater(fresh["value"]["count"], checkpoint["value"]["count"])
        self.assertNotEqual(fresh["value"]["head"], checkpoint["value"]["head"])


if __name__ == "__main__":
    unittest.main()
