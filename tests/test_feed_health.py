"""Signed local feed contract checks with a controlled clock."""

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.evidence import signed
from chakravyuh.feed_health import DOMAIN, Feed, FeedHealth


SEC = 1_000_000_000


class FeedHealthTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.now = 1000 * SEC
        self.clock = lambda: self.now
        self.keys = [Ed25519PrivateKey.generate() for _ in range(4)]
        self.feeds = [Feed(owner * 64, str(index % 2) * 32, str(index) * 32, key.public_key())
                      for index, (owner, key) in enumerate(zip("aabb", self.keys))]
        self.ledger = FeedHealth(self.root / "feeds.sqlite", self.feeds, clock=self.clock, monotonic=self.clock)

    def sample(self, feed=0, *, epoch=1, sequence=1, observed=None, state="ready"):
        item = self.feeds[feed]
        value = {
            "schema": "feed-heartbeat-v1", "owner_id": item.owner_id,
            "system_id": item.system_id, "source_id": item.source_id,
            "epoch": epoch, "sequence": sequence,
            "observed_ns": self.now if observed is None else observed,
            "state": state, "binding_sha256": "d" * 64,
            "evidence_sha256": "c" * 64 if state == "ready" else None,
        }
        return signed(value, self.keys[feed], domain=DOMAIN)

    def health(self, index=0, ledger=None):
        view = (ledger or self.ledger).describe(self.feeds[index].identity[:2], "d" * 64)
        self.assertEqual(view["current_protection"], "unknown")
        return view["feeds"][0]

    def test_four_feeds_with_sixty_steady_heartbeats_each(self):
        for sequence in range(1, 61):
            self.now += 5 * SEC
            for index in range(4):
                self.assertEqual(self.ledger.record(self.sample(index, sequence=sequence)), "recorded")
                self.assertEqual(self.health(index)["state"], "healthy")
        self.assertEqual(self.ledger.describe(("f" * 64, "0" * 32), "d" * 64)["feeds"], [])

    def test_backward_wall_step_cannot_resurrect_a_stale_receipt(self):
        boot = [self.now]
        ledger = FeedHealth(self.root / "different-clocks.sqlite", self.feeds,
                            clock=self.clock, monotonic=lambda: boot[0])
        ledger.record(self.sample())
        self.now += 16 * SEC
        boot[0] += 16 * SEC
        self.assertEqual(self.health(ledger=ledger)["reason"], "stale")
        self.now -= 6 * SEC
        boot[0] += SEC
        self.assertEqual(self.health(ledger=ledger)["reason"], "clock_discontinuity")
        self.now += 7 * SEC
        self.assertEqual(self.health(ledger=ledger)["reason"], "clock_discontinuity")

    def test_replacement_cannot_inherit_health(self):
        self.ledger.record(self.sample())
        view = self.ledger.describe(self.feeds[0].identity[:2], "e" * 64)
        self.assertEqual(view["feeds"][0]["reason"], "registration_changed")

    def test_quiet_stale_and_duplicate_does_not_refresh(self):
        message = self.sample()
        self.ledger.record(message)
        self.now += 14 * SEC
        self.assertEqual(self.health()["state"], "healthy")
        self.assertEqual(self.ledger.record(message), "duplicate")
        self.now += SEC
        self.assertEqual(self.health()["reason"], "stale")

    def test_sequence_gaps_late_records_and_epoch_recovery(self):
        self.ledger.record(self.sample())
        self.now += SEC
        self.ledger.record(self.sample(sequence=3))
        self.assertEqual(self.health()["reason"], "sequence_gap")
        self.assertEqual(self.ledger.record(self.sample(sequence=2)), "out_of_order")
        self.assertEqual(self.health()["reason"], "sequence_gap")
        self.assertEqual(self.ledger.record(self.sample(epoch=2, sequence=1)), "recorded")
        self.assertEqual(self.health()["state"], "healthy")
        self.assertEqual(self.ledger.record(self.sample(sequence=4)), "old_epoch")
        self.assertEqual(self.health()["epoch"], 2)

    def test_conflicting_signed_observation_remains_unknown(self):
        self.ledger.record(self.sample())
        self.assertEqual(self.ledger.record(self.sample(state="permission_denied")), "conflicting")
        self.assertEqual(self.health()["reason"], "conflicting")
        self.ledger.record(self.sample(sequence=2))
        self.assertEqual(self.health()["reason"], "conflicting")

    def test_unavailable_permission_clock_and_delivery_lag(self):
        self.ledger.record(self.sample(state="permission_denied"))
        self.assertEqual(self.health()["reason"], "permission_denied")
        self.ledger.record(self.sample(sequence=2, state="unavailable"))
        self.assertEqual(self.health()["reason"], "unavailable")
        self.now += 7 * SEC
        self.ledger.record(self.sample(sequence=3, observed=self.now - 6 * SEC))
        self.assertEqual(self.health()["reason"], "delivery_lag")
        self.ledger.record(self.sample(sequence=4, observed=self.now + SEC))
        self.assertEqual(self.health()["reason"], "clock_discontinuity")

    def test_restart_requires_fresh_observation(self):
        self.ledger.record(self.sample())
        self.now += SEC
        restarted = FeedHealth(self.ledger.path, self.feeds, clock=self.clock, monotonic=self.clock)
        self.assertEqual(self.health(ledger=restarted)["reason"], "awaiting_observation_after_restart")
        restarted.record(self.sample(sequence=2))
        self.assertEqual(self.health(ledger=restarted)["state"], "healthy")

    def test_restart_after_wall_correction_does_not_refresh_old_receipt(self):
        original = self.sample()
        self.ledger.record(original)
        self.now -= 5 * SEC
        restarted = FeedHealth(self.ledger.path, self.feeds, clock=self.clock, monotonic=self.clock)
        self.now += 6 * SEC
        self.assertEqual(restarted.record(original), "duplicate")
        self.assertEqual(self.health(ledger=restarted)["reason"], "awaiting_observation_after_restart")
        restarted.record(self.sample(sequence=2))
        self.assertEqual(self.health(ledger=restarted)["state"], "healthy")

    def test_wrong_source_signature_and_tampered_projection(self):
        normal = self.sample()
        with self.assertRaises(ValueError):
            self.ledger.record(signed(normal["value"], self.keys[1], domain=DOMAIN))
        self.ledger.record(normal)
        with sqlite3.connect(self.ledger.path) as db:
            db.execute("UPDATE head SET observed_ns=observed_ns+1")
        self.assertEqual(self.health()["reason"], "integrity_failure")
        with sqlite3.connect(self.ledger.path) as db:
            db.execute("UPDATE head SET observed_ns=observed_ns-1, issue='untrusted text'")
        self.assertEqual(self.health()["reason"], "integrity_failure")

    def test_saturated_journal_surfaces_unknown(self):
        with patch("chakravyuh.feed_health.MAX_RECORDS", 1):
            self.ledger.record(self.sample())
            self.assertEqual(self.ledger.record(self.sample(sequence=2)), "capacity")
        self.assertEqual(self.health()["reason"], "capacity")

    def test_nine_fault_or_control_scenarios_on_each_scoped_feed(self):
        cases = {
            "quiet": None, "duplicate": "stale", "reorder": "sequence_gap",
            "conflict": "conflicting", "restart": None, "disconnect": None,
            "permission": "permission_denied", "clock": "clock_discontinuity",
            "capacity": "capacity",
        }
        for index in range(4):
            for case, reason in cases.items():
                with self.subTest(feed=index, case=case):
                    ledger = FeedHealth(self.root / f"{index}-{case}.sqlite", self.feeds, clock=self.clock, monotonic=self.clock)
                    initial = self.sample(index)
                    ledger.record(initial)
                    self.now += 5 * SEC
                    if case == "quiet":
                        ledger.record(self.sample(index, sequence=2))
                    elif case == "duplicate":
                        self.now += 10 * SEC
                        ledger.record(initial)
                    elif case == "reorder":
                        ledger.record(self.sample(index, sequence=3))
                        ledger.record(self.sample(index, sequence=2))
                    elif case == "conflict":
                        ledger.record(self.sample(index, state="unavailable"))
                    elif case == "restart":
                        ledger.record(self.sample(index, epoch=2))
                    elif case == "disconnect":
                        self.now += 25 * SEC
                        self.assertEqual(self.health(index, ledger)["reason"], "stale")
                        ledger.record(self.sample(index, sequence=2))
                    elif case == "permission":
                        ledger.record(self.sample(index, sequence=2, state="permission_denied"))
                    elif case == "clock":
                        ledger.record(self.sample(index, sequence=2, observed=self.now + SEC))
                    elif case == "capacity":
                        with patch("chakravyuh.feed_health.MAX_RECORDS", 1):
                            ledger.record(self.sample(index, sequence=2))
                    self.assertEqual(self.health(index, ledger)["reason"], reason)
