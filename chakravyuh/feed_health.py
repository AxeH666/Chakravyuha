"""Local evidence journal for authenticated collector health.

The collector's key can attest observations only. Neither admission nor the
resulting health projection is consulted by native policy or response writers.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sqlite3
import threading
import time

from chakravyuh.adapters.registry import identifier
from chakravyuh.decision_log import _private
from chakravyuh.evidence import authentic, canonical, digest


DOMAIN = b"CHAKRAVYUH-FEED-HEARTBEAT-v1\0"
MAX_RECORDS = 8192
LAG_NS = 5_000_000_000
STALE_NS = 15_000_000_000
CLOCK_TOLERANCE_NS = 250_000_000
FIELDS = {
    "schema", "owner_id", "system_id", "source_id", "epoch", "sequence",
    "observed_ns", "state", "binding_sha256", "evidence_sha256",
}
SOURCE_STATES = {"ready", "permission_denied", "unavailable"}
ISSUES = {None, "capacity", "conflicting", "sequence_gap", "clock_discontinuity"}


@dataclass(frozen=True)
class Feed:
    owner_id: str
    system_id: str
    source_id: str
    key: object

    @property
    def identity(self):
        return self.owner_id, self.system_id, self.source_id


class FeedHealth:
    def __init__(self, path, feeds, *, clock=time.time_ns, monotonic=time.monotonic_ns):
        self.path = Path(path).absolute()
        self.clock = clock
        self.monotonic = monotonic
        self._clock_lock = threading.Lock()
        self._admission_lock = threading.Lock()
        self._admitted = {}
        self.started_ns = clock()
        self._start_monotonic = self.monotonic()
        self._wall_high = self.started_ns
        self._clock_valid = True
        self._feeds = {}
        keys = set()
        for feed in feeds:
            if (not isinstance(feed, Feed) or len(self._feeds) >= 64
                    or not identifier(feed.owner_id, 64)
                    or not identifier(feed.system_id)
                    or not identifier(feed.source_id)
                    or feed.identity in self._feeds):
                raise ValueError("invalid feed configuration")
            key = feed.key.public_bytes_raw().hex()
            if key in keys:
                raise ValueError("distinct feed keys required")
            self._feeds[feed.identity] = feed
            keys.add(key)
        trust = digest(sorted([*identity, feed.key.public_bytes_raw().hex()]
                              for identity, feed in self._feeds.items()))
        _private(self.path.parent, directory=True)
        try:
            descriptor = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(descriptor)
        with self._db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS trust(pin TEXT PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS observation(
                    owner TEXT, system TEXT, source TEXT, epoch INTEGER, sequence INTEGER,
                    envelope TEXT, digest TEXT, received_ns INTEGER,
                    PRIMARY KEY(owner, system, source, epoch, sequence)
                );
                CREATE TABLE IF NOT EXISTS head(
                    owner TEXT, system TEXT, source TEXT, epoch INTEGER, sequence INTEGER,
                    received_ns INTEGER, observed_ns INTEGER, state TEXT, issue TEXT,
                    PRIMARY KEY(owner, system, source)
                );
                CREATE TABLE IF NOT EXISTS conflict(
                    owner TEXT, system TEXT, source TEXT, epoch INTEGER, sequence INTEGER,
                    envelope TEXT, digest TEXT,
                    PRIMARY KEY(owner, system, source, epoch, sequence, digest)
                );
            """)
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT pin FROM trust").fetchall() == []:
                db.execute("INSERT INTO trust VALUES (?)", (trust,))
            if db.execute("SELECT pin FROM trust").fetchall() != [(trust,)]:
                raise ValueError("feed trust configuration changed")
            db.commit()

    @contextmanager
    def _db(self, *, only_read=False, timeout=1.7):
        _private(self.path)
        uri = self.path.as_uri() + ("?mode=ro" if only_read else "?mode=rw")
        db = sqlite3.connect(uri, uri=True, timeout=timeout)
        try:
            yield db
        finally:
            db.close()

    def _sample_clock(self):
        with self._clock_lock:
            wall = self.clock()
            elapsed = self.monotonic() - self._start_monotonic
            if (elapsed < 0 or wall < self._wall_high
                    or abs(wall - self.started_ns - elapsed) > CLOCK_TOLERANCE_NS):
                self._clock_valid = False
            self._wall_high = max(self._wall_high, wall)
            return wall, self._clock_valid

    def _verify(self, envelope):
        if len(canonical(envelope)) > 4096:
            raise ValueError("feed envelope capacity")
        payload = envelope["value"]
        if (not isinstance(payload, dict) or set(payload) != FIELDS
                or not identifier(payload["owner_id"], 64)
                or not identifier(payload["system_id"])
                or not identifier(payload["source_id"])):
            raise ValueError("invalid heartbeat binding")
        identity = payload["owner_id"], payload["system_id"], payload["source_id"]
        feed = self._feeds.get(identity)
        if feed is None:
            raise ValueError("unregistered feed")
        value = authentic(envelope, feed.key, domain=DOMAIN)
        if (value["schema"] != "feed-heartbeat-v1"
                or value["state"] not in SOURCE_STATES
                or not identifier(value["binding_sha256"], 64)
                or not all(type(value[key]) is int and 0 < value[key] < 2**63
                           for key in ("epoch", "sequence", "observed_ns"))
                or (value["state"] == "ready" and not identifier(value["evidence_sha256"], 64))
                or (value["evidence_sha256"] is not None
                    and not identifier(value["evidence_sha256"], 64))):
            raise ValueError("invalid heartbeat")
        return identity, value

    def record(self, envelope):
        identity, value = self._verify(envelope)
        received, clock_valid = self._sample_clock()
        epoch, sequence, observed = value["epoch"], value["sequence"], value["observed_ns"]
        cursor = (*identity, epoch, sequence)
        body, evidence = canonical(envelope).decode(), digest(envelope)
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            head = db.execute(
                "SELECT epoch, sequence, received_ns, observed_ns, issue FROM head "
                "WHERE owner=? AND system=? AND source=?", identity).fetchone()
            prior = db.execute(
                "SELECT digest FROM observation WHERE owner=? AND system=? AND source=? AND epoch=? AND sequence=?",
                cursor).fetchone()
            if prior == (evidence,):
                return "duplicate"
            count = db.execute("SELECT (SELECT count(*) FROM observation) + (SELECT count(*) FROM conflict)").fetchone()[0]
            if count >= MAX_RECORDS:
                db.execute("UPDATE head SET issue='capacity' WHERE owner=? AND system=? AND source=?", identity)
                db.commit()
                return "capacity"
            if prior is not None:
                db.execute("INSERT OR IGNORE INTO conflict VALUES (?,?,?,?,?,?,?)", (*cursor, body, evidence))
                if head is not None and epoch == head[0]:
                    db.execute("UPDATE head SET issue='conflicting' WHERE owner=? AND system=? AND source=?", identity)
                db.commit()
                return "conflicting"
            if head is not None and epoch < head[0]:
                return "old_epoch"
            if head is not None and epoch > head[0] and (epoch != head[0] + 1 or sequence != 1):
                raise ValueError("unbound feed restart")
            db.execute("INSERT INTO observation VALUES (?,?,?,?,?,?,?,?)", (*cursor, body, evidence, received))
            if head is not None and epoch == head[0] and sequence < head[1]:
                db.commit()
                return "out_of_order"
            issue = None
            if head is None or epoch != head[0]:
                if sequence != 1:
                    issue = "sequence_gap"
            else:
                issue = head[4]
                if issue is None and sequence != head[1] + 1:
                    issue = "sequence_gap"
            if not clock_valid or observed > received or (head is not None and
                    (observed < head[3] or received < head[2])):
                issue = "clock_discontinuity"
            db.execute("INSERT OR REPLACE INTO head VALUES (?,?,?,?,?,?,?,?,?)",
                       (*cursor, received, observed, value["state"], issue))
            db.commit()
        with self._admission_lock:
            current = self._admitted.get(identity)
            if current is None or (epoch, sequence) > current[:2]:
                self._admitted[identity] = (epoch, sequence, evidence)
        return "recorded"

    def describe(self, identity, binding_sha256, *, timeout=1.7):
        now, clock_valid = self._sample_clock()
        results = []
        with self._db(only_read=True, timeout=timeout) as db:
            rows = db.execute("""
                SELECT h.source, h.epoch, h.sequence, h.received_ns, h.observed_ns, h.state,
                       h.issue, o.envelope, o.digest, o.received_ns
                FROM head h LEFT JOIN observation o
                  USING(owner, system, source, epoch, sequence)
                WHERE h.owner=? AND h.system=?
            """, identity)
            by_source = {source: rest for source, *rest in rows}
            for owner, system, source in sorted(self._feeds):
                if (owner, system) != identity:
                    continue
                row = by_source.get(source)
                item = {"source_id": source, "state": "unknown", "reason": "awaiting_observation"}
                if row is not None:
                    epoch, sequence, received, observed, state, issue, body, reference, recorded_receipt = row
                    try:
                        envelope = json.loads(body)
                        original_identity, original = self._verify(envelope)
                        expected = dict(owner_id=owner, system_id=system, source_id=source,
                                        epoch=epoch, sequence=sequence, observed_ns=observed, state=state)
                        if (original_identity != (owner, system, source)
                                or issue not in ISSUES
                                or digest(envelope) != reference or received != recorded_receipt
                                or any(original[field] != value for field, value in expected.items())):
                            raise ValueError("feed projection differs from signed receipt")
                    except (TypeError, ValueError, KeyError):
                        item["reason"] = "integrity_failure"
                        results.append(item)
                        continue
                    item.update(epoch=epoch, sequence=sequence, observed_ns=observed,
                                received_ns=received)
                    with self._admission_lock:
                        fresh = self._admitted.get((owner, system, source)) == (epoch, sequence, reference)
                    if not clock_valid:
                        item["reason"] = "clock_discontinuity"
                    elif original["binding_sha256"] != binding_sha256:
                        item["reason"] = "registration_changed"
                    elif issue is not None:
                        item["reason"] = issue
                    elif not fresh:
                        item["reason"] = "awaiting_observation_after_restart"
                    elif now < received:
                        item["reason"] = "clock_discontinuity"
                    elif now - observed >= STALE_NS:
                        item["reason"] = "stale"
                    elif state != "ready":
                        item["reason"] = state
                    elif received - observed > LAG_NS:
                        item["reason"] = "delivery_lag"
                    else:
                        item.update(state="healthy", reason=None)
                results.append(item)
        return {"schema": "system-feed-health-v1", "owner_id": identity[0],
                "system_id": identity[1], "feeds": results, "current_protection": "unknown"}
