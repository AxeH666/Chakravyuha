"""Hermetic fault isolation only; native outcome acceptance uses supervisor_probe."""
import json
import unittest
from unittest.mock import patch

from chakravyuh.evidence import canonical
from chakravyuh.response_broker import APPROVAL_DOMAIN, BrokerDenied, POLICY_ID
from chakravyuh.supervisor import Supervisor
from tests import test_response_broker as fixtures


class RuntimeBrokerTests(unittest.TestCase):
    setUp = fixtures.BrokerPolicyTests.setUp
    event = fixtures.BrokerPolicyTests.event
    proposal = fixtures.BrokerPolicyTests.proposal
    def approve(self, request):
        value = {"request_id": request["request_id"], "policy": POLICY_ID, "expires_ns": self.now + 10_000_000_000}
        self.broker.approve(request["request_id"], {"value": value,
            "signature": self.operator.sign(APPROVAL_DOMAIN + canonical(value)).hex()})

    def test_stale_second_signal_has_terminal_record_without_second_effect(self):
        first = self.broker.propose(self.proposal())
        second = self.broker.propose(self.proposal(evidence_id=self.broker.ingest(self.event(recorded_ns=self.now - 1))))
        self.approve(first); self.approve(second)
        self.broker.execute(first["request_id"])
        self.assertEqual(self.broker.execute(second["request_id"])["state"], "stale")
        self.assertFalse(self.broker.get(second["request_id"])["result"]["dispatched"])
        self.assertEqual(self.registry.calls, 1)

    def test_stored_approval_tamper_cannot_extend_authority(self):
        request = self.broker.propose(self.proposal(action="stop_instance")); self.approve(request)
        row = self.broker.db.execute("SELECT approval FROM requests WHERE id=?", (request["request_id"],)).fetchone()
        value = json.loads(row[0]); value["value"]["expires_ns"] += 1
        self.broker.db.execute("UPDATE requests SET approval=? WHERE id=?", (json.dumps(value), request["request_id"]))
        self.assertEqual(self.broker.execute(request["request_id"])["state"], "stale")
        self.assertEqual(self.registry.calls, 0)

    def test_wrong_evidence_domain_and_non_json_input_rejected(self):
        from chakravyuh.router_lab import DOMAIN
        value = self.event(); value["signature"] = self.source.sign(DOMAIN + canonical(value["value"])).hex()
        with self.assertRaises(BrokerDenied): self.broker.ingest(value)
        for payload in ({"action": b"not-json"}, {"action": {1, 2}}, None):
            with self.assertRaises(BrokerDenied): self.broker.propose(payload)

    def test_runtime_requires_both_native_runtime_and_access_proof(self):
        class Adapter:
            stopped = False
            calls = 0
            def validate(self, payload): pass
            def execute(self, payload): self.calls += 1
            def verify(self, payload): return {"runtime_stopped": self.stopped}
        adapter = Adapter(); self.broker.runtime_supervisor = adapter
        request = self.broker.propose(self.proposal(action="stop_instance")); self.approve(request)
        self.assertEqual(self.broker.execute(request["request_id"])["state"], "executed")
        adapter.stopped = True
        result = self.broker.reconcile(request["request_id"])
        self.assertEqual(result["result"]["outcome"], "AGENT_INSTANCE_TERMINATED")
        adapter.stopped = False
        result = self.broker.reconcile(request["request_id"])
        self.assertEqual(result["state"], "executed")
        self.assertNotIn("outcome", result["result"])
        self.assertEqual(adapter.calls, 1)

    def test_remote_outcome_has_no_process_termination_claim(self):
        from pathlib import Path
        from chakravyuh.response_broker import Broker
        self.broker = Broker(Path(self.tmp.name) / "remote.sqlite", key=self.key,
            evidence_key=self.source.public_key(), operator_key=self.operator.public_key(),
            registry=self.registry, targets={self.family: {"principal": "user-a", "epoch": 1, "instance": None}},
            verify_revocation=lambda family: {"registry_revoked": True, "protected_denied": True, "resource_handles_fenced": True},
            now_ns=lambda: self.now)
        self.addCleanup(self.broker.db.close)
        request = self.broker.propose(self.proposal(instance=None))
        self.approve(request)
        result = self.broker.execute(request["request_id"])
        self.assertEqual(result["result"]["outcome"], "INTRUSION_NEUTRALIZED")
        self.assertNotIn("runtime_stopped", result["result"])

    def test_unknown_runtime_registration_prevents_dispatch(self):
        self.broker.runtime_supervisor = Supervisor({})
        request = self.broker.propose(self.proposal(action="stop_instance")); self.approve(request)
        self.assertEqual(self.broker.execute(request["request_id"])["state"], "stale")
        self.assertEqual(self.registry.calls, 0)


class TargetTests(unittest.TestCase):
    def test_decoy_and_unregistered_targets_cannot_enter_runtime_stop(self):
        for descriptor in ({"container_id": "a" * 64, "slot": "decoy"}, {}):
            supervisor = Supervisor({"b" * 32: ({}, descriptor)})
            with patch("chakravyuh.trap_lab.stop") as stop:
                with self.assertRaises(ValueError):
                    supervisor.execute({"family": "b" * 32, "instance": "a" * 64, "action": "stop_instance"})
                stop.assert_not_called()


if __name__ == "__main__":
    unittest.main()
