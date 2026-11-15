"""Hermetic checks for the third-party containment integration.

Native acceptance is established by ``chakravyuh.exhibition_thirdparty``; these
tests only pin the refusal, enforcement and continuity predicates so a caller
cannot substitute another container, skip operator approval, or claim
containment from a return code or a configured value.
"""

import contextlib
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import business_lab, runtime, thirdparty_lab
from chakravyuh.evidence import canonical
from chakravyuh.exhibition_thirdparty import (confinement_ok, containment_ok,
                                              continuity_ok, enforcement_ok,
                                              treasury_bound)
from chakravyuh.response_broker import (APPROVAL_DOMAIN, POLICY_ID, Broker,
                                        BrokerDenied)
from chakravyuh.treasury import EVENT_DOMAIN

MANIFEST = {"project": "chakravyuh-tp-test", "instance": "a" * 32,
            "state_dir": "/tmp/chakravyuh-tp-test", "uid": 1000, "gid": 1000,
            "port": 18443, "session_port": 18444,
            "ports": {"business-a": 18445, "business-b": 18446},
            "escape_enabled": True, "thirdparty": True}
CONTAINER = "c" * 64
SIBLING = "d" * 64
GUARD = "b" * 64
NAMESPACE = "net:[4026532000]"
HOSTNAME = "abc123abc123"


def foothold(**changes):
    value = {"nonce": "e" * 32, "uid": 1000, "gid": 1000,
             "hostname": HOSTNAME, "netns": NAMESPACE,
             "pid1_netns": NAMESPACE,
             "pid1_cmdline": "/sbin/docker-init -- /nodejs/bin/node /juice-shop/build/app.js",
             "app_entrypoint": True, "guard_script": False,
             "dns_policy": {"outcome": "resolved", "address": "172.20.0.5"},
             "dns_external": {"outcome": "denied", "code": "EAI_AGAIN"},
             "allowed_tcp": {"outcome": "connected", "code": None},
             "forbidden_internal": {"outcome": "timeout", "code": "ETIMEDOUT"},
             "forbidden_egress": {"outcome": "timeout", "code": "ETIMEDOUT"},
             "forbidden_ipv6": {"outcome": "denied", "code": "ECONNREFUSED"}}
    value.update(changes)
    return value


class ThirdPartyLabTests(unittest.TestCase):
    def test_foothold_accepts_the_exact_guarded_identity(self):
        thirdparty_lab.validate_foothold(MANIFEST, foothold(),
                                         NAMESPACE, HOSTNAME)

    def test_foothold_identity_refusals(self):
        for changes in ({"uid": 0}, {"gid": 65532}, {"hostname": "0" * 12},
                        {"netns": "net:[1]"}, {"pid1_netns": "net:[1]"},
                        {"pid1_cmdline": "/nodejs/bin/node /other.js"},
                        {"app_entrypoint": False}, {"guard_script": True},
                        {"nonce": "short"}, {"error": "Error"}):
            with self.subTest(changes=changes):
                with self.assertRaises(runtime.RuntimeFailure):
                    thirdparty_lab.validate_foothold(
                        MANIFEST, foothold(**changes), NAMESPACE, HOSTNAME)

    def test_foothold_refuses_a_different_containers_hostname(self):
        # The runner supplies the hostname Docker recorded for the registered
        # container; a probe observed under any other hostname is refused.
        with self.assertRaises(runtime.RuntimeFailure):
            thirdparty_lab.validate_foothold(
                MANIFEST, foothold(), NAMESPACE, CONTAINER[:12])

    def test_denied_covers_reset_and_timeout_but_not_connect(self):
        for probe in ({"outcome": "denied", "code": "ECONNREFUSED"},
                      {"outcome": "timeout", "code": "ETIMEDOUT"}):
            self.assertTrue(thirdparty_lab.denied(probe))
        for probe in ({"outcome": "connected", "code": None}, {}, None):
            self.assertFalse(thirdparty_lab.denied(probe))

    def test_counter_delta_reports_packets_and_refuses_reordering(self):
        before = [{"chain": "output", "verdict": "accept", "packets": 1, "bytes": 10},
                  {"chain": "output", "verdict": "reject", "packets": 2, "bytes": 20}]
        after = [{"chain": "output", "verdict": "accept", "packets": 4, "bytes": 40},
                 {"chain": "output", "verdict": "reject", "packets": 9, "bytes": 90}]
        deltas = thirdparty_lab.counter_delta(before, after)
        self.assertEqual(thirdparty_lab.rejected_packets(deltas, "output"), 7)
        with self.assertRaises(runtime.RuntimeFailure):
            thirdparty_lab.counter_delta(before, list(reversed(after)))
        with self.assertRaises(runtime.RuntimeFailure):
            thirdparty_lab.counter_delta(before, after[:1])

    def test_request_rejects_unbounded_paths(self):
        for path in ("", "products", "/" + "a" * 300):
            with self.subTest(path=path):
                with self.assertRaises(runtime.RuntimeFailure):
                    thirdparty_lab.request(MANIFEST, "GET", path)

    def test_treasury_view_and_event_domains_are_distinct(self):
        from cryptography.exceptions import InvalidSignature
        from chakravyuh.treasury import DOMAIN as VIEW_DOMAIN, EVENT_DOMAIN
        key = Ed25519PrivateKey.generate()
        value = {"schema": "treasury-view-v1", "family": "a" * 32}
        signature = key.sign(VIEW_DOMAIN + canonical(value))
        key.public_key().verify(signature, VIEW_DOMAIN + canonical(value))
        with self.assertRaises(InvalidSignature):
            key.public_key().verify(signature, EVENT_DOMAIN + canonical(value))

    def test_overlay_targets_the_declared_third_party_slot(self):
        overlay = (runtime.ROOT / "runtime/thirdparty-compose.yaml").read_text()
        self.assertEqual(thirdparty_lab.SERVICE, "business-b")
        self.assertEqual(thirdparty_lab.SIBLING, "business-a")
        self.assertIn("\n  " + thirdparty_lab.SERVICE + ":\n", overlay)
        self.assertNotIn("\n  " + thirdparty_lab.SIBLING + ":\n", overlay)
        # The synthetic sibling must keep serving the protected records the
        # Treasury branch and the revocation verifier read.
        from chakravyuh.business import SCOPES
        self.assertIn("customer_b", SCOPES[thirdparty_lab.SIBLING[-1]])

    def test_compose_overlay_precedes_the_escape_barrier(self):
        recorded = []

        def capture(*args, **kwargs):
            recorded.append(list(args))
            return ""

        with patch.object(business_lab.runtime, "run", side_effect=capture):
            business_lab.compose(MANIFEST, "config")
            business_lab.compose(dict(MANIFEST, thirdparty=False), "config")
        enabled, disabled = recorded
        self.assertIn(str(runtime.ROOT / "runtime/thirdparty-compose.yaml"), enabled)
        self.assertLess(enabled.index(str(runtime.ROOT / "runtime/thirdparty-compose.yaml")),
                        enabled.index(str(runtime.ROOT / "runtime/escape-compose.yaml")))
        self.assertNotIn(str(runtime.ROOT / "runtime/thirdparty-compose.yaml"), disabled)


class ContainmentPredicateTests(unittest.TestCase):
    def test_containment_requires_the_exact_stopped_container(self):
        stopped = {"container_id": CONTAINER, "running": False, "pid": 0,
                   "status": "exited"}
        self.assertTrue(containment_ok(stopped, CONTAINER))
        for changes in ({"container_id": SIBLING}, {"running": True},
                        {"pid": 42}, {"status": "running"}):
            with self.subTest(changes=changes):
                self.assertFalse(containment_ok(dict(stopped, **changes), CONTAINER))

    def test_continuity_requires_the_sibling_workflow_and_container(self):
        before = {"status": 200, "record": True}
        after = {"status": 200, "record": True}
        container = {"container_id": SIBLING, "running": True}
        self.assertTrue(continuity_ok(before, after, container, SIBLING))
        for args in ((before, {"status": 403, "record": False}, container, SIBLING),
                     (before, after, {"container_id": SIBLING, "running": False}, SIBLING),
                     (before, after, {"container_id": CONTAINER, "running": True}, SIBLING),
                     ({"status": 403, "record": False}, after, container, SIBLING)):
            with self.subTest(args=args):
                self.assertFalse(continuity_ok(*args))

    def test_enforcement_requires_denials_and_native_counters(self):
        self.assertTrue(enforcement_ok(foothold(), 3))
        self.assertFalse(enforcement_ok(foothold(), 0))
        for changes in ({"forbidden_egress": {"outcome": "connected"}},
                        {"forbidden_internal": {"outcome": "connected"}},
                        {"allowed_tcp": {"outcome": "denied"}},
                        {"dns_external": {"outcome": "resolved"}},
                        {"forbidden_ipv6": {"outcome": "connected"}}):
            with self.subTest(changes=changes):
                self.assertFalse(enforcement_ok(foothold(**changes), 3))

    def test_confinement_requires_the_live_attributes(self):
        observed = {"readonly_rootfs": True,
                    "security_opt": ["no-new-privileges:true"],
                    "cap_add": [], "cap_drop": ["ALL"],
                    "user": "1000:1000", "restart_policy": "no",
                    "pids_limit": 128, "memory": 256 * 1024 * 1024,
                    "log_config": {"Type": "json-file", "Config": {}}}
        self.assertTrue(confinement_ok(observed, MANIFEST))
        for changes in ({"readonly_rootfs": False},
                        {"security_opt": []},
                        {"cap_add": ["SYS_ADMIN"]},
                        {"cap_drop": []},
                        {"user": "0:0"},
                        {"restart_policy": "always"},
                        {"pids_limit": 0},
                        {"memory": 0},
                        {"log_config": {"Type": "none"}}):
            with self.subTest(changes=changes):
                self.assertFalse(confinement_ok(dict(observed, **changes), MANIFEST))


class TreasuryBindingTests(unittest.TestCase):
    NONCE = "e" * 32
    FAMILY = "a" * 32

    def decision(self, **changes):
        value = {"kind": "honeytoken_access", "correlation": self.NONCE,
                 "family": self.FAMILY, "principal": "user-b", "epoch": 1,
                 "outcome": "allowed", "status": 200, "out_of_scope_bytes": 0}
        value.update(changes)
        return value

    def reply(self, **changes):
        value = {"correlation": self.NONCE}
        value.update(changes)
        return {"value": value, "signature": "00"}

    def test_binding_requires_both_the_view_and_the_event(self):
        self.assertTrue(treasury_bound(self.decision(), self.reply(), self.NONCE,
                                       self.FAMILY, "user-b", 1))

    def test_binding_refuses_a_reply_only_or_event_only_correlation(self):
        # The retained defect read only the reply's correlation.
        self.assertFalse(treasury_bound(self.decision(correlation="f" * 32),
                                        self.reply(), self.NONCE, self.FAMILY,
                                        "user-b", 1))
        self.assertFalse(treasury_bound(self.decision(), self.reply(correlation="f" * 32),
                                        self.NONCE, self.FAMILY, "user-b", 1))

    def test_binding_refuses_wrong_family_principal_epoch_or_scope(self):
        for changes in ({"family": "b" * 32}, {"principal": "user-a"},
                        {"epoch": 2}, {"out_of_scope_bytes": 1},
                        {"kind": "honeytoken_reuse"}, {"outcome": "denied"},
                        {"status": 403}):
            with self.subTest(changes=changes):
                self.assertFalse(treasury_bound(self.decision(**changes),
                                                self.reply(), self.NONCE,
                                                self.FAMILY, "user-b", 1))


class RegistryDouble:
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

    def revoke(self, **kwargs):
        self.calls += 1
        self.value.update(state="revoked", epoch=2)
        return {"registry_state": "revoked", "active_operations": 0,
                "evidence_correlation_id": "b" * 32}


class SupervisorDouble:
    """Fault-isolation double only; native acceptance uses real containers."""

    def __init__(self, stopped=True):
        self.stopped, self.executed = stopped, []

    def validate(self, payload):
        return None

    def execute(self, payload):
        self.executed.append(payload["instance"])
        return {"stopped_container": payload["instance"]}

    def verify(self, payload):
        return {"runtime_stopped": self.stopped, "same_workload": True,
                "guard_quarantined": True, "quarantine_sequence": 1,
                "container_id": payload["instance"]}


class BrokerRefusalTests(unittest.TestCase):
    def setUp(self):
        parent = runtime.ROOT / ".local"
        parent.mkdir(mode=0o700, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(dir=parent)
        self.addCleanup(self.tmp.cleanup)
        self.source, self.operator, self.key = (Ed25519PrivateKey.generate()
                                                for _ in range(3))
        self.registry = RegistryDouble()
        self.supervisor = SupervisorDouble()
        self.now = time.time_ns()
        self.family = "a" * 32
        self.broker = Broker(
            Path(self.tmp.name) / "broker.sqlite", key=self.key,
            evidence_key=self.source.public_key(),
            operator_key=self.operator.public_key(), registry=self.registry,
            targets={self.family: {"principal": "user-b", "epoch": 1,
                                   "instance": CONTAINER}},
            verify_revocation=lambda family: {"registry_revoked": True,
                                              "protected_denied": True,
                                              "resource_handles_fenced": True},
            runtime_supervisor=self.supervisor, now_ns=lambda: self.now)
        self.addCleanup(self.broker.db.close)

    def event(self, **changes):
        event = {"kind": "honeytoken_access", "family": self.family,
                 "principal": "user-b", "epoch": 1, "recorded_ns": self.now,
                 "status": 200, "resource": "customer_b", "outcome": "allowed"}
        event.update(changes)
        value = {"sequence": 1, "previous": "0" * 64, "decision": event}
        return {"value": value,
                "signature": self.source.sign(EVENT_DOMAIN + canonical(value)).hex()}

    def proposal(self, **changes):
        value = {"action": "stop_instance", "family": self.family,
                 "instance": CONTAINER,
                 "evidence_id": self.broker.ingest(self.event())}
        value.update(changes)
        return value

    def approve(self, request):
        value = {"request_id": request["request_id"], "policy": POLICY_ID,
                 "expires_ns": self.now + 10_000_000_000}
        self.broker.approve(request["request_id"], {
            "value": value,
            "signature": self.operator.sign(APPROVAL_DOMAIN + canonical(value)).hex()})

    def test_tampered_or_missing_evidence_is_refused(self):
        forged = self.event()
        forged["value"]["decision"]["family"] = "f" * 32
        for envelope in (forged, self.event(recorded_ns=self.now - 121_000_000_000)):
            with self.assertRaises(BrokerDenied):
                self.broker.ingest(envelope)
        result = self.broker.propose(self.proposal(evidence_id="0" * 64))
        self.assertEqual(result["state"], "denied")
        self.assertEqual(self.registry.calls, 0)

    def test_wrong_target_selection_is_denied(self):
        for changes in ({"instance": SIBLING}, {"instance": GUARD},
                        {"family": "b" * 32}, {"action": "export_keys"}):
            with self.subTest(changes=changes):
                result = self.broker.propose(self.proposal(**changes))
                self.assertEqual(result["state"], "denied")
                self.assertEqual(self.broker.execute(result["request_id"])["state"],
                                 "denied")
        self.assertEqual(self.registry.calls, 0)
        self.assertEqual(self.supervisor.executed, [])

    def test_containment_is_refused_before_operator_approval(self):
        request = self.broker.propose(self.proposal())
        self.assertEqual(request["state"], "awaiting_approval")
        self.assertEqual(self.broker.execute(request["request_id"])["state"],
                         "awaiting_approval")
        self.assertEqual(self.registry.calls, 0)
        self.assertEqual(self.supervisor.executed, [])

    def test_approved_stop_without_native_verification_is_not_verified(self):
        self.supervisor.stopped = False
        request = self.broker.propose(self.proposal())
        self.approve(request)
        result = self.broker.execute(request["request_id"])
        self.assertEqual(result["state"], "executed")
        self.assertEqual(self.supervisor.executed, [CONTAINER])
        self.assertNotIn("AGENT_INSTANCE_TERMINATED", canonical(result).decode())

    def test_approved_stop_with_native_verification_is_verified(self):
        request = self.broker.propose(self.proposal())
        self.approve(request)
        result = self.broker.execute(request["request_id"])
        self.assertEqual(result["state"], "verified")
        self.assertEqual(result["result"]["outcome"], "AGENT_INSTANCE_TERMINATED")
        self.assertEqual(self.supervisor.executed, [CONTAINER])


if __name__ == "__main__":
    unittest.main()
