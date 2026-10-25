"""Router state, transition and decision unit tests (hermetic, no containers)."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.router import (DENY, DECOY, REAL, Router, RouterFailure, Eligibility, canonical)
from chakravyuh.router_lab import DecisionLog

WORLD = {"world_version": "w-20261025a", "credential_version": "c-14", "decoy_seed": "seed-77",
         "route_version": None, "sandbox_instance_id": "chakravyuh-world-test0001",
         "extra": "ignored"}


def draft(family, principal="user-a", *, ttl=None, **overrides):
    value = {**WORLD, **overrides}
    kwargs = {"operator_approved": True}
    if ttl is not None:
        kwargs["ttl"] = ttl
    return Router.plan(family, principal, value, **kwargs)


class RouterStateTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.dir = tempfile.TemporaryDirectory()
        self.path = Path(self.dir.name) / "routes.sqlite3"
        self.router = Router(self.path, self.key,
                             checkpoint_path=self.path.with_suffix(".ckpt"))
        self.family = hashlib.sha256(b"family-a").hexdigest()[:32]

    def tearDown(self):
        self.router.close()
        self.dir.cleanup()

    def test_pointer_moves_only_by_cas(self):
        first = self.router.commit_transition(draft(self.family), healthy=True)
        with self.assertRaises(RouterFailure):
            self.router.commit_transition(draft(self.family), healthy=True, expect_version="wrong")
        second = self.router.commit_transition(draft(self.family), healthy=True,
                                               expect_version=first["route_version"])
        self.assertNotEqual(first["route_version"], second["route_version"])
        self.assertEqual(self.router.current(self.family)["route_version"], second["route_version"])

    def test_unhealthy_successor_is_rejected_and_pointer_unchanged(self):
        first = self.router.commit_transition(draft(self.family), healthy=True)
        with self.assertRaises(RouterFailure):
            self.router.commit_transition(draft(self.family), healthy=False,
                                          expect_version=first["route_version"])
        self.assertEqual(self.router.current(self.family)["route_version"], first["route_version"])

    def test_history_chain_and_signatures_verify(self):
        first = self.router.commit_transition(draft(self.family), healthy=True)
        self.router.commit_transition(draft(self.family), healthy=True, expect_version=first["route_version"])
        route = self.router.current(self.family, verify_chain=True)
        self.assertEqual(route["family"], self.family)
        # A mutated history row must fail chain/signature verification.
        self.router.connection.execute("UPDATE history SET value=replace(value,'user-a','user-z') "
                                       "WHERE rowid=1")
        with self.assertRaises(RouterFailure):
            self.router.current(self.family, verify_chain=True)

    def test_cas_rejection_leaves_no_stranded_history_row(self):
        first = self.router.commit_transition(draft(self.family), healthy=True)
        with self.assertRaises(RouterFailure):
            self.router.commit_transition(draft(self.family), healthy=True, expect_version="wrong")
        count = self.router.connection.execute("SELECT count(*) AS n FROM history").fetchone()[0]
        self.assertEqual(count, 1)
        # A rejected transition can never later be selected by a rollback.
        self.assertEqual(self.router.previous_active(
            self.family, expect_version=first["route_version"]), None)

    def test_cross_family_pointer_repoint_is_detected(self):
        other = hashlib.sha256(b"family-z").hexdigest()[:32]
        self.router.commit_transition(draft(other), healthy=True)
        # Repoint this family's pointer at the OTHER family's real row (both
        # the hash and the row's own route_version are consistent) — only the
        # family-isolation check can catch this.
        other_row = self.router.connection.execute(
            "SELECT hash FROM history ORDER BY rowid ASC LIMIT 1").fetchone()[0]
        other_version = json.loads(self.router.connection.execute(
            "SELECT value FROM history WHERE hash=?", (other_row,)).fetchone()[0])["value"]["route_version"]
        self.router.connection.execute("UPDATE pointer SET family=?, route_version=?, hash=?",
                                       (self.family, other_version, other_row))
        with self.assertRaises(RouterFailure) as caught:
            self.router.current(self.family, verify_chain=True)
        self.assertIn("another family", str(caught.exception))

    def test_stale_pointer_behind_a_newer_transition_is_detected(self):
        first = self.router.commit_transition(draft(self.family), healthy=True)
        self.router.commit_transition(draft(self.family), healthy=True,
                                      expect_version=first["route_version"])
        # Roll the pointer back to the older row without updating the chain.
        self.router.connection.execute("UPDATE pointer SET route_version=?, hash="
                                       "(SELECT hash FROM history ORDER BY rowid ASC LIMIT 1)",
                                       (first["route_version"],))
        with self.assertRaises(RouterFailure):
            self.router.current(self.family, verify_chain=True)

    def test_tail_truncation_is_detected_by_the_checkpoint(self):
        router = Router(self.path, self.key, checkpoint_path=self.path.with_suffix(".ckpt"),
                        now=self.router._now)
        try:
            first = router.commit_transition(draft(self.family), healthy=True)
            router.commit_transition(draft(self.family), healthy=True,
                                     expect_version=first["route_version"])
            router.current(self.family, verify_chain=True)  # head matches checkpoint
            # A rewound database (newest row dropped, pointer forced back to
            # the retained row) leaves the owner-held checkpoint stale;
            # verification must fail closed.
            router.connection.execute("DELETE FROM history WHERE rowid = "
                                      "(SELECT max(rowid) FROM history)")
            router.connection.execute("UPDATE pointer SET hash=(SELECT hash FROM history "
                                      "ORDER BY rowid DESC LIMIT 1)")
            with self.assertRaises(RouterFailure):
                router.current(self.family, verify_chain=True)
        finally:
            router.close()

    def test_rollback_returns_to_prior_active_route_and_is_cas_guarded(self):
        first = self.router.commit_transition(draft(self.family), healthy=True)
        second = self.router.commit_transition(draft(self.family), healthy=True,
                                               expect_version=first["route_version"])
        with self.assertRaises(RouterFailure):
            self.router.rollback(self.family, expect_version=second["route_version"], healthy=False)
        self.assertEqual(self.router.current(self.family)["route_version"], second["route_version"])
        restored = self.router.rollback(self.family, expect_version=second["route_version"], healthy=True)
        self.assertNotEqual(restored["route_version"], first["route_version"])
        self.assertEqual(restored["world_version"], first["world_version"])
        with self.assertRaises(RouterFailure):
            self.router.rollback(self.family, expect_version=second["route_version"], healthy=True)
        self.assertEqual(self.router.current(self.family)["route_version"], restored["route_version"])

    def test_retire_or_rollback_on_unrouted_family_is_refused(self):
        with self.assertRaises(RouterFailure):
            self.router.retire(self.family, expect_version="x")
        with self.assertRaises(RouterFailure):
            self.router.rollback(self.family, expect_version="x", healthy=True)

    def test_missing_configured_checkpoint_fails_closed(self):
        router = Router(self.path, self.key, checkpoint_path=self.path.with_suffix(".ckpt"),
                        now=self.router._now)
        try:
            router.commit_transition(draft(self.family), healthy=True)
            self.path.with_suffix(".ckpt").unlink()
            with self.assertRaises(RouterFailure):
                router.current(self.family, verify_chain=True)
        finally:
            router.close()

    def test_history_bound_fails_closed(self):
        import chakravyuh.router as router_module
        original = router_module.HISTORY_BOUND
        try:
            router_module.HISTORY_BOUND = 1
            self.router.commit_transition(draft(self.family), healthy=True)
            with self.assertRaises(RouterFailure):
                self.router.commit_transition(draft(self.family), healthy=True,
                                              expect_version=self.router.current(self.family)["route_version"])
        finally:
            router_module.HISTORY_BOUND = original
        self.assertEqual(self.router.current(self.family)["state"], "active")

    def test_rollback_without_prior_route_is_refused(self):
        self.router.commit_transition(draft(self.family), healthy=True)
        with self.assertRaises(RouterFailure):
            self.router.rollback(self.family, expect_version=self.router.current(self.family)["route_version"],
                                 healthy=True)

    def test_retire_makes_family_explicitly_unrouted(self):
        route = self.router.commit_transition(draft(self.family), healthy=True)
        self.router.retire(self.family, expect_version=route["route_version"])
        retired = self.router.current(self.family)
        self.assertEqual(retired["state"], "retired")
        self.assertNotEqual(retired["route_version"], route["route_version"])

    def test_plan_requires_operator_approval_and_full_binding(self):
        with self.assertRaises(RouterFailure):
            Router.plan(self.family, "user-a", WORLD, operator_approved=False)
        for field in ("world_version", "credential_version", "decoy_seed", "sandbox_instance_id"):
            broken = {**WORLD, field: None}
            with self.assertRaises(RouterFailure):
                Router.plan(self.family, "user-a", broken, operator_approved=True)

    def test_forged_or_mismatched_pointer_is_detected(self):
        self.router.commit_transition(draft(self.family), healthy=True)
        self.router.connection.execute("UPDATE pointer SET route_version='forged'")
        with self.assertRaises(RouterFailure):
            self.router.current(self.family)


class BodySerializationTests(unittest.TestCase):
    def test_bodies_are_serialized_not_passed_as_dicts(self):
        from chakravyuh.router_lab import serialize_body
        self.assertIsNone(serialize_body(None))
        encoded = serialize_body({"customer_id": "a"})
        self.assertIsInstance(encoded, (bytes, bytearray))
        self.assertEqual(json.loads(encoded), {"customer_id": "a"})


class DecisionTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.dir = tempfile.TemporaryDirectory()
        self.router = Router(Path(self.dir.name) / "routes.sqlite3", self.key,
                             now=lambda: 1_000_000.0,
                             checkpoint_path=Path(self.dir.name) / "routes.ckpt")
        self.family = hashlib.sha256(b"family-b").hexdigest()[:32]

    def tearDown(self):
        self.router.close()
        self.dir.cleanup()

    def decide(self, health="healthy", now=None):
        return self.router.decide(self.family, eligible=True, world_health=health, now=now)

    def test_ineligible_family_always_takes_real_branch(self):
        branch, route = self.router.decide(self.family, eligible=False, world_health="healthy")
        self.assertEqual((branch, route), (REAL, None))

    def test_eligible_without_route_takes_real_branch(self):
        self.assertEqual(self.decide(), (REAL, None))

    def test_active_healthy_route_goes_to_decoy(self):
        self.router.commit_transition(draft(self.family), healthy=True)
        branch, route = self.decide()
        self.assertEqual(branch, DECOY)
        self.assertEqual(route["world_version"], WORLD["world_version"])

    def test_expired_route_denies_instead_of_real_fallback(self):
        self.router.commit_transition(draft(self.family, ttl=10), healthy=True)
        branch, route = self.decide(now=1_000_011.0)
        self.assertEqual(branch, DENY)
        self.assertEqual(route["route_version"],
                         self.router.current(self.family)["route_version"])

    def test_unreachable_world_denies_instead_of_real_fallback(self):
        self.router.commit_transition(draft(self.family), healthy=True)
        self.assertEqual(self.decide(health="unreachable")[0], DENY)
        self.assertEqual(self.decide(health=None)[0], DENY)

    def test_retired_route_denies(self):
        route = self.router.commit_transition(draft(self.family), healthy=True)
        self.router.retire(self.family, expect_version=route["route_version"])
        self.assertEqual(self.decide()[0], DENY)


class EligibilityTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.key = Ed25519PrivateKey.generate()
        self.path = Path(self.dir.name) / "eligibility.json"
        from chakravyuh.evidence import signed
        family = hashlib.sha256(b"family-c").hexdigest()[:32]
        self.family = family
        value = {"kind": "decoy-eligibility", "families": [family]}
        self.path.write_text(json.dumps({"value": value,
                                         "signature": self.key.sign(b"CHAKRAVYUH-ROUTER-v1\0" + canonical(value)).hex()}))

    def tearDown(self):
        self.dir.cleanup()

    def test_membership_is_eligibility(self):
        policy = Eligibility.load(self.path, self.key.public_key())
        self.assertTrue(policy.check(self.family))
        self.assertFalse(policy.check("f" * 32))

    def test_suspicion_score_cannot_create_eligibility(self):
        policy = Eligibility.load(self.path, self.key.public_key())
        self.assertFalse(policy.check("f" * 32, suspicion_score=0.99))
        self.assertTrue(policy.check(self.family, suspicion_score=0.0))

    def test_malformed_envelope_is_refused(self):
        self.path.write_text(json.dumps(["not", "an", "object"]))
        with self.assertRaises(RouterFailure):
            Eligibility.load(self.path, self.key.public_key())

    def test_tampered_policy_is_refused(self):
        document = json.loads(self.path.read_text())
        document["value"]["families"].append("f" * 32)
        self.path.write_text(json.dumps(document))
        with self.assertRaises(RouterFailure):
            Eligibility.load(self.path, self.key.public_key())



class CheckpointWriteFailureTests(unittest.TestCase):
    """A failed post-COMMIT checkpoint write is reported distinctly (the
    mutation IS committed) and never masks as a refused transition."""

    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.dir = tempfile.TemporaryDirectory()
        self.path = Path(self.dir.name) / "routes.sqlite3"
        self.ckpt = self.path.with_suffix(".ckpt")
        self.family = hashlib.sha256(b"family-d").hexdigest()[:32]
        import chakravyuh.router as router_module
        self.router_module = router_module
        self.real_write = router_module.write_private

    def tearDown(self):
        self.router_module.write_private = self.real_write
        self.dir.cleanup()

    def counting_router(self, succeed_through):
        calls = {"n": 0}

        def counting_write(path, value):
            calls["n"] += 1
            if calls["n"] > succeed_through:
                raise OSError("disk full")
            self.real_write(path, value)

        self.router_module.write_private = counting_write
        return Router(self.path, self.key, checkpoint_path=self.ckpt, now=lambda: 1_000_000.0)

    def test_commit_checkpoint_failure_reports_committed(self):
        router = self.counting_router(succeed_through=0)
        with self.assertRaises(RouterFailure) as caught:
            router.commit_transition(draft(self.family), healthy=True)
        self.assertIn("transition committed but checkpoint update failed", str(caught.exception))
        # The state IS committed: history and pointer advanced.
        self.assertEqual(len(router.connection.execute("SELECT * FROM history").fetchall()), 1)
        self.assertIsNotNone(router.connection.execute(
            "SELECT route_version FROM pointer WHERE family=?", (self.family,)).fetchone())

    def test_retire_checkpoint_failure_reports_committed(self):
        router = self.counting_router(succeed_through=1)
        router.commit_transition(draft(self.family), healthy=True)
        pointer = router.current(self.family)["route_version"]
        with self.assertRaises(RouterFailure) as caught:
            router.retire(self.family, expect_version=pointer)
        self.assertIn("retire committed but checkpoint update failed", str(caught.exception))
        self.assertEqual(router.current(self.family)["state"], "retired")

    def test_rollback_checkpoint_failure_reports_committed(self):
        router = self.counting_router(succeed_through=2)
        first = router.commit_transition(draft(self.family), healthy=True)
        router.commit_transition(draft(self.family), healthy=True,
                                 expect_version=first["route_version"])
        second_version = router.current(self.family)["route_version"]
        with self.assertRaises(RouterFailure) as caught:
            router.rollback(self.family, expect_version=second_version, healthy=True)
        self.assertIn("rollback committed but checkpoint update failed", str(caught.exception))
        self.assertNotEqual(router.current(self.family)["route_version"], first["route_version"])
        self.assertEqual(router.current(self.family)["world_version"], first["world_version"])


class DecisionLogBoundTests(unittest.TestCase):
    def test_decision_log_byte_bound_fails_visibly(self):
        from unittest.mock import patch
        key = Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as directory:
            log = DecisionLog(Path(directory) / "decisions.json", key)
            with patch('chakravyuh.decision_log.MAX_LOG_BYTES', 1024):
                log.append({"decision": "x" * 300})
                before = log.entries()
                with self.assertRaises(RouterFailure):
                    log.append({"decision": "y" * 300})
                self.assertEqual(log.entries(), before)
                self.assertTrue(log.verify(key.public_key()))

    def test_log_chain_and_signature_verification(self):
        key = Ed25519PrivateKey.generate()
        log_dir = tempfile.TemporaryDirectory()
        log_path = Path(log_dir.name) / "decisions.json"
        log = DecisionLog(log_path, key)
        log.append({"a": 1})
        log.append({"b": 2})
        self.assertTrue(log.verify(key.public_key()))
        events = log.entries()
        events[0]["value"]["decision"]["a"] = 999
        import sqlite3
        with sqlite3.connect(log.path) as db:
            db.execute('UPDATE journal SET envelope=? WHERE sequence=1', (canonical(events[0]),))
        self.assertFalse(log.verify(key.public_key()))


class AuditDegradedResponseTests(unittest.TestCase):
    """A failing decision-log write must set the visible audit_degraded flag on
    the response; a healthy log must not."""

    def setUp(self):
        import contextlib
        import types
        from chakravyuh import router_lab
        self.router_lab = router_lab
        self.dir = tempfile.TemporaryDirectory()
        self.family = hashlib.sha256(b"family-e").hexdigest()[:32]
        self.key = Ed25519PrivateKey.generate()

        class FakeRegistry:
            @contextlib.contextmanager
            def guard(self, token, csrf=None):
                yield {"family": self.family, "principal": "user-a"}

        self.registry = FakeRegistry()
        self.registry.family = self.family

        self.service = router_lab.RoutingService.__new__(router_lab.RoutingService)
        self.service.auth_manifest = {}
        self.service.registry = self.registry
        self.service.worlds = {}
        self.service.router = Router(Path(self.dir.name) / "routes.sqlite3", self.key,
                                     checkpoint_path=None)
        self.service.eligibility = router_lab.Eligibility([self.family])
        self.service.decision_log = router_lab.DecisionLog(Path(self.dir.name) / "d.json", self.key)
        self.service.pki = Path(self.dir.name)
        self.service.real_identity = "client"
        self.service.audit_degraded = False
        self.service.treasury = None
        self.service.real_branch = lambda token, method, suffix, body: (
            200, {"record": {"name": "Synthetic Ada"}})

    def tearDown(self):
        self.dir.cleanup()

    def test_audit_failure_is_visible_and_success_is_clean(self):
        status, payload = self.service.workspace("token", "GET", "customers/a")
        self.assertEqual((status, payload["branch"]), (200, REAL))
        self.assertNotIn("audit_degraded", payload)
        # A failing audit write degrades visibly on the response.
        self.service.decision_log.append = lambda decision: (_ for _ in ()).throw(
            RouterFailure("decision log bound reached"))
        status, payload = self.service.workspace("token", "GET", "customers/a")
        self.assertEqual(status, 200)
        self.assertTrue(payload["audit_degraded"])


class RollbackTTLTests(unittest.TestCase):
    def test_rollback_restores_the_target_rows_own_lifetime(self):
        key = Ed25519PrivateKey.generate()
        log_dir = tempfile.TemporaryDirectory()
        router = Router(Path(log_dir.name) / "routes.sqlite3", key,
                        checkpoint_path=Path(log_dir.name) / "routes.ckpt",
                        now=lambda: 1_000_000.0)
        family = hashlib.sha256(b"family-f").hexdigest()[:32]
        try:
            # A short-lived first route and a long-lived successor: the
            # rollback restores the first route's own ttl semantics instead of
            # silently resetting the lifetime to the default.
            first = router.commit_transition(draft(family, ttl=60), healthy=True)
            router.commit_transition(draft(family, ttl=3600), healthy=True,
                                     expect_version=first["route_version"])
            restored = router.rollback(family, expect_version=router.current(family)["route_version"],
                                       healthy=True)
            self.assertNotEqual(restored["route_version"], first["route_version"])
            self.assertEqual(restored["world_version"], first["world_version"])
            self.assertEqual(restored["ttl"], 60)
        finally:
            router.close()


class RollbackRegressionTests(unittest.TestCase):
    setUp = RouterStateTests.setUp
    tearDown = RouterStateTests.tearDown

    def test_rollback_does_not_revalidate_stale_aba_expectation(self):
        first=self.router.commit_transition(draft(self.family,world_version='world-a'),healthy=True)
        second=self.router.commit_transition(draft(self.family,world_version='world-b'),healthy=True,expect_version=first['route_version'])
        restored=self.router.rollback(self.family,expect_version=second['route_version'],healthy=True)
        self.assertEqual(restored['world_version'],first['world_version'])
        with self.assertRaises(RouterFailure):
            self.router.commit_transition(draft(self.family,world_version='world-c'),healthy=True,expect_version=first['route_version'])
        self.assertNotEqual(restored['route_version'],first['route_version'])

    def test_repeated_rollback_consumes_ancestry_without_forward_toggle(self):
        current=None
        for world in ('world-a','world-b','world-c'):
            current=self.router.commit_transition(draft(self.family,world_version=world),healthy=True,
                expect_version=current['route_version'] if current else None)
        for world in ('world-b','world-a'):
            current=self.router.rollback(self.family,expect_version=current['route_version'],healthy=True)
            self.assertEqual(current['world_version'],world)
        with self.assertRaises(RouterFailure):self.router.rollback(self.family,expect_version=current['route_version'],healthy=True)

    def test_committed_transition_identity_cannot_be_reused(self):
        first=self.router.commit_transition(draft(self.family),healthy=True)
        repeated=draft(self.family);repeated['route_version']=first['route_version']
        with self.assertRaises(RouterFailure):self.router.commit_transition(repeated,healthy=True,expect_version=first['route_version'])
