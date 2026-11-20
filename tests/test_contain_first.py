"""Hermetic checks for the deterministic contain-first trigger.

The trigger is an experiment-only evaluator. These tests pin its fail-closed
predicate and prove that it only proposes: the independent broker still refuses
execution before a separate operator signature, and the exact registered
instance is the only containment target.

Native acceptance is established by ``chakravyuh.exhibition_thirdparty``; these
tests use signed envelopes and fault-isolation doubles only.
"""

import contextlib
import tempfile
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import contain_first, exhibition_live, runtime
from chakravyuh.drona import Drona, Source
from chakravyuh.evidence import canonical
from chakravyuh.exhibition_live import OBSERVATION_DOMAIN
from chakravyuh.response_broker import APPROVAL_DOMAIN, POLICY_ID, Broker
from chakravyuh.treasury import EVENT_DOMAIN

FAMILY = "a" * 32
INSTANCE = "c" * 64
OTHER_INSTANCE = "d" * 64
NONCE = "e" * 32
NOW = 1_700_000_000_000_000_000
_MISSING = object()


def signed(value, key, domain):
    return {"value": value, "signature": key.sign(domain + canonical(value)).hex()}


def treasury_event(**changes):
    event = {"kind": "honeytoken_access", "correlation": NONCE,
             "family": FAMILY, "principal": "user-b", "epoch": 1,
             "outcome": "allowed", "status": 200, "out_of_scope_bytes": 0,
             "recorded_ns": NOW - 1_000_000_000}
    event.update(changes)
    return {"sequence": 1, "previous": "0" * 64, "decision": event}


def foothold_value(**changes):
    value = {"kind": "audit_record", "outcome": "verified",
             "activity": "controlled_foothold", "instance": INSTANCE,
             "correlation": NONCE, "native_code_executed": True,
             "treasury_request_runner_relayed": True,
             "forbidden_egress_denied": True, "in_scope_allowed": True,
             "out_of_scope_denied": True, "resource": "foothold-business-b",
             "recorded_ns": NOW - 1_000_000_000}
    value.update(changes)
    return value


class ContainFirstTests(unittest.TestCase):
    def setUp(self):
        self.treasury_key = Ed25519PrivateKey.generate()
        self.observer_key = Ed25519PrivateKey.generate()
        self.target = {"family": FAMILY, "principal": "user-b", "epoch": 1,
                       "instance": INSTANCE}

    def envelopes(self, treasury=None, foothold=None):
        return (signed(treasury if treasury is not None else treasury_event(),
                       self.treasury_key, EVENT_DOMAIN),
                signed(foothold if foothold is not None else foothold_value(),
                       self.observer_key, OBSERVATION_DOMAIN))

    def evaluate(self, treasury=None, foothold=None, target=_MISSING):
        treasury_envelope, foothold_envelope = self.envelopes(treasury, foothold)
        return contain_first.evaluate(
            target=self.target if target is _MISSING else target,
            treasury_envelope=treasury_envelope,
            foothold_envelope=foothold_envelope,
            treasury_key=self.treasury_key.public_key(),
            observer_key=self.observer_key.public_key(),
            now_ns=lambda: NOW)

    def test_qualifying_evidence_proposes_exact_instance_quarantine(self):
        decision = self.evaluate()
        self.assertTrue(decision["qualifies"])
        self.assertEqual(decision["action"], "quarantine_instance")
        self.assertEqual(decision["policy_id"], contain_first.TRIGGER_ID)
        self.assertEqual(decision["family"], FAMILY)
        self.assertEqual(decision["instance"], INSTANCE)
        self.assertEqual(decision["treasury_evidence_id"],
                         contain_first.digest(self.envelopes()[0]))
        self.assertNotIn("revoke_family", canonical(decision).decode())

    def test_missing_or_tampered_envelopes_are_refused(self):
        treasury, foothold = self.envelopes()
        for candidate_treasury, candidate_foothold in (
                (None, foothold), (treasury, None), ({}, foothold),
                (treasury, {}), ({"value": {}, "signature": "00"}, foothold),
                (treasury, {"value": {}, "signature": "00"})):
            with self.subTest(treasury=candidate_treasury,
                              foothold=candidate_foothold):
                decision = contain_first.evaluate(
                    target=self.target,
                    treasury_envelope=candidate_treasury,
                    foothold_envelope=candidate_foothold,
                    treasury_key=self.treasury_key.public_key(),
                    observer_key=self.observer_key.public_key(),
                    now_ns=lambda: NOW)
                self.assertFalse(decision["qualifies"])

    def test_wrong_instance_family_principal_or_epoch_is_refused(self):
        for case in ({"foothold": foothold_value(instance=OTHER_INSTANCE)},
                     {"treasury": treasury_event(family="b" * 32)},
                     {"treasury": treasury_event(principal="user-a")},
                     {"treasury": treasury_event(epoch=2)}):
            with self.subTest(case=case):
                self.assertFalse(self.evaluate(**case)["qualifies"])

    def test_correlation_mismatch_is_refused(self):
        self.assertFalse(self.evaluate(
            treasury=treasury_event(correlation="f" * 32))["qualifies"])
        self.assertFalse(self.evaluate(
            foothold=foothold_value(correlation="f" * 32))["qualifies"])

    def test_contradictory_foothold_facts_are_refused(self):
        for changes in ({"in_scope_allowed": False},
                        {"treasury_request_runner_relayed": False},
                        {"forbidden_egress_denied": False},
                        {"out_of_scope_denied": False},
                        {"native_code_executed": False},
                        {"outcome": "unknown"},
                        {"activity": "layer_check"},
                        {"kind": "honeytoken_access"}):
            with self.subTest(changes=changes):
                self.assertFalse(self.evaluate(
                    foothold=foothold_value(**changes))["qualifies"])

    def test_stale_or_future_evidence_is_refused(self):
        for recorded in (NOW - 121_000_000_000, NOW + 1):
            with self.subTest(recorded=recorded):
                self.assertFalse(self.evaluate(
                    treasury=treasury_event(recorded_ns=recorded))["qualifies"])
                self.assertFalse(self.evaluate(
                    foothold=foothold_value(recorded_ns=recorded))["qualifies"])

    def test_wrong_treasury_kind_outcome_or_scope_is_refused(self):
        for changes in ({"kind": "honeytoken_reuse"},
                        {"kind": "treasury_denial"},
                        {"outcome": "denied"},
                        {"status": 403},
                        {"out_of_scope_bytes": 1}):
            with self.subTest(changes=changes):
                self.assertFalse(self.evaluate(
                    treasury=treasury_event(**changes))["qualifies"])

    def test_foothold_schema_must_be_exact(self):
        extra = foothold_value()
        extra["unexpected"] = True
        missing = foothold_value()
        del missing["resource"]
        for value in (extra, missing):
            with self.subTest(value=value):
                self.assertFalse(self.evaluate(foothold=value)["qualifies"])

    def test_malformed_target_is_refused(self):
        for target in (None, {},
                       {"family": FAMILY, "principal": "user-b", "epoch": 1},
                       {"family": FAMILY, "principal": "user-b", "epoch": 0,
                        "instance": INSTANCE},
                       {"family": "z" * 32, "principal": "user-b", "epoch": 1,
                        "instance": INSTANCE},
                       {"family": FAMILY, "principal": "", "epoch": 1,
                        "instance": INSTANCE}):
            with self.subTest(target=target):
                self.assertFalse(self.evaluate(target=target)["qualifies"])


class _Registry:
    """Fault-isolation double only; native acceptance uses real PostgreSQL."""

    def __init__(self):
        self.value = {"principal": "user-b", "epoch": 1, "state": "active"}
        self.calls = 0

    @contextlib.contextmanager
    def connect(self):
        yield self

    def execute(self, *_):
        return self

    def fetchone(self):
        return self.value.copy()

    def revoke(self, **_):
        self.calls += 1
        self.value.update(state="revoked", epoch=2)
        return {"registry_state": "revoked", "active_operations": 0,
                "evidence_correlation_id": "b" * 32}


class _Supervisor:
    """Fault-isolation double only; native acceptance uses real containers."""

    def __init__(self):
        self.executed = []

    def validate(self, payload):
        return None

    def execute(self, payload):
        self.executed.append(payload["instance"])
        return {"stopped_container": payload["instance"]}

    def verify(self, payload):
        return {"runtime_stopped": True, "same_workload": True,
                "guard_quarantined": True, "quarantine_sequence": 1,
                "container_id": payload["instance"],
                "registered_container_id": payload["instance"]}


class ContainFirstBrokerTests(unittest.TestCase):
    def setUp(self):
        parent = runtime.ROOT / ".local"
        parent.mkdir(mode=0o700, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(dir=parent)
        self.addCleanup(self.tmp.cleanup)
        self.treasury_key = Ed25519PrivateKey.generate()
        self.broker_key = Ed25519PrivateKey.generate()
        self.operator = Ed25519PrivateKey.generate()
        self.now = time.time_ns()
        self.registry = _Registry()
        self.supervisor = _Supervisor()
        self.broker = Broker(
            Path(self.tmp.name) / "broker.sqlite", key=self.broker_key,
            evidence_key=self.treasury_key.public_key(),
            operator_key=self.operator.public_key(), registry=self.registry,
            targets={FAMILY: {"principal": "user-b", "epoch": 1,
                              "instance": INSTANCE}},
            verify_revocation=lambda family: {"registry_revoked": True,
                                              "protected_denied": True,
                                              "resource_handles_fenced": True},
            runtime_supervisor=self.supervisor, now_ns=lambda: self.now)
        self.addCleanup(self.broker.db.close)

    def evidence(self):
        event = {"kind": "honeytoken_access", "correlation": NONCE,
                 "family": FAMILY, "principal": "user-b", "epoch": 1,
                 "outcome": "allowed", "status": 200, "out_of_scope_bytes": 0,
                 "recorded_ns": self.now}
        value = {"sequence": 1, "previous": "0" * 64, "decision": event}
        return self.broker.ingest({
            "value": value,
            "signature": self.treasury_key.sign(
                EVENT_DOMAIN + canonical(value)).hex()})

    def approve(self, request):
        value = {"request_id": request["request_id"], "policy": POLICY_ID,
                 "expires_ns": self.now + 10_000_000_000}
        self.broker.approve(request["request_id"], {
            "value": value,
            "signature": self.operator.sign(
                APPROVAL_DOMAIN + canonical(value)).hex()})

    def test_policy_proposal_requires_operator_approval_and_verifies(self):
        proposal = {"action": "quarantine_instance", "family": FAMILY,
                    "instance": INSTANCE, "evidence_id": self.evidence()}
        request = self.broker.propose(proposal)
        self.assertEqual(request["state"], "awaiting_approval")
        self.assertEqual(self.broker.execute(request["request_id"])["state"],
                         "awaiting_approval")
        self.assertEqual(self.registry.calls, 0)
        self.assertEqual(self.supervisor.executed, [])
        self.approve(request)
        result = self.broker.execute(request["request_id"])
        self.assertEqual(result["state"], "verified")
        self.assertEqual(result["result"]["outcome"], "AGENT_INSTANCE_TERMINATED")
        self.assertEqual(self.supervisor.executed, [INSTANCE])

    def test_verified_detail_keeps_the_dispatch_epoch(self):
        request = self.broker.propose({"action": "quarantine_instance",
                                       "family": FAMILY, "instance": INSTANCE,
                                       "evidence_id": self.evidence()})
        self.approve(request)
        verify = self.broker.verify_revocation

        def advance(family):
            result = verify(family)
            self.broker._targets[FAMILY]["epoch"] = 2
            return result

        self.broker.verify_revocation = advance
        result = self.broker.execute(request["request_id"])
        self.assertEqual(result["state"], "verified")
        self.assertEqual(result["result"]["epoch"], 1)
        self.assertEqual(self.broker._targets[FAMILY]["epoch"], 2)

    def test_policy_proposal_cannot_name_another_instance(self):
        proposal = {"action": "quarantine_instance", "family": FAMILY,
                    "instance": OTHER_INSTANCE, "evidence_id": self.evidence()}
        request = self.broker.propose(proposal)
        self.assertEqual(request["state"], "denied")
        self.assertEqual(self.broker.execute(request["request_id"])["state"],
                         "denied")
        self.assertEqual(self.registry.calls, 0)
        self.assertEqual(self.supervisor.executed, [])


class ReviewOnlyFixtureTests(unittest.TestCase):
    def test_review_only_fixture_yields_no_containment_recommendation(self):
        treasury_key = Ed25519PrivateKey.generate()
        observer_key = Ed25519PrivateKey.generate()
        sources = {"treasury": Source(treasury_key.public_key(), EVENT_DOMAIN, 1),
                   "foothold": Source(observer_key.public_key(),
                                      OBSERVATION_DOMAIN, 2)}
        observations = [
            {"source": "treasury",
             "envelope": signed(treasury_event(), treasury_key, EVENT_DOMAIN)},
            {"source": "foothold",
             "envelope": signed(foothold_value(), observer_key,
                                OBSERVATION_DOMAIN)}]
        analysis = Drona(sources, transport=exhibition_live.review_only_fixture,
                         provider="offline-thirdparty-fixture",
                         model="no-model-call").analyze(observations)
        self.assertEqual(analysis["status"], "analysis_only")
        self.assertEqual([r["action"] for r in analysis["recommendations"]],
                         ["request_routing_review"])
        self.assertIs(analysis["recommendations_are_authority"], False)


if __name__ == "__main__":
    unittest.main()
