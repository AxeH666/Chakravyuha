"""Append-only, hash-chained archive for natively closed credential handles.

Only rows whose lifecycle reached `phase='closed'` with a real `closed_at` may
leave the hot `sessions.crypto_handles` table. The archive is a verifiable local
record, not independent custody: it improves lifetime management and keeps
historical correlations, but it does not satisfy G11.

Crash policy: archive rows (and the state row) commit before the hot rows are
deleted, and the exact signed head is written before the delete. A crash after
the archive commit leaves both the archive and the hot row, so the next run is
idempotent. A head file behind a valid database chain is a recoverable write
failure (the database chain is re-verified and the head is advanced); a head
file ahead of the database or a broken chain fails closed.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh.evidence import canonical
from chakravyuh.runtime import RuntimeFailure

ZERO = "0" * 64
SCHEMA = "credential-archive-v1"
DOMAIN = b"CHAKRAVYUH-CREDENTIAL-ARCHIVE-v1\0"
BATCH = 64
# Finite safety valves, not acceptance targets. When either is reached the
# archive refuses further reclamation and issuance stops at the live/history
# bound; nothing unresolved or archived is deleted to make room.
MAX_ARCHIVE_ROWS = 100_000
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024


class ArchiveFull(RuntimeFailure):
    """Finite archive capacity reached; refuse, never delete evidence."""


class ArchiveInvalid(RuntimeFailure):
    """Chain, head or key evidence cannot be verified."""


def item(sequence, previous, record):
    digest = hashlib.sha256(canonical(record)).hexdigest()
    body = dict(sequence=sequence, previous=previous, digest=digest, record=record)
    return dict(body, id=record["id"], head=hashlib.sha256(canonical(body)).hexdigest())


def verify_items(rows):
    """Verify a sequence of archive rows without trusting the database order."""
    head, expected, seen = ZERO, 1, set()
    total = 0
    for row in rows:
        record = row["record"]
        sequence, previous = row["sequence"], row["previous"]
        digest = hashlib.sha256(canonical(record)).hexdigest()
        if (sequence != expected or previous != head or row["digest"] != digest
                or row.get("id") != record.get("id") or record.get("id") in seen):
            raise ArchiveInvalid("credential archive chain invalid")
        head = hashlib.sha256(canonical(dict(sequence=sequence, previous=previous,
            digest=digest, record=record))).hexdigest()
        seen.add(record["id"])
        total += len(canonical(record))
        expected += 1
    return dict(sequence=expected - 1, head=head, rows=len(seen), bytes=total)


class Archive:
    def __init__(self, registry, directory, *, rows=MAX_ARCHIVE_ROWS, limit=MAX_ARCHIVE_BYTES):
        self.registry = registry
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.key_path = self.directory / "archive.key"
        self.pub_path = self.directory / "archive.pub"
        self.head_path = self.directory / "archive-head.json"
        self.max_rows, self.max_bytes = rows, limit
        self.lock = threading.Lock()
        self.key, self.public = self._key()

    # -- key and head -----------------------------------------------------
    def _key(self):
        if self.key_path.exists() != self.pub_path.exists():
            raise ArchiveInvalid("credential archive key pair incomplete")
        if self.key_path.exists():
            key = Ed25519PrivateKey.from_private_bytes(self.key_path.read_bytes())
            if key.public_key().public_bytes_raw() != self.pub_path.read_bytes():
                raise ArchiveInvalid("credential archive key binding mismatch")
            return key, key.public_key().public_bytes_raw()
        state = self._state()
        if state["sequence"] != 0 or state["rows"] != 0:
            raise ArchiveInvalid("credential archive key missing for existing archive")
        key = Ed25519PrivateKey.generate()
        self._atomic(self.key_path, key.private_bytes_raw())
        self._atomic(self.pub_path, key.public_key().public_bytes_raw())
        return key, key.public_key().public_bytes_raw()

    def _atomic(self, path, raw):
        fd, name = tempfile.mkstemp(dir=self.directory, prefix=".archive-")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            os.replace(name, path)
            directory = os.open(self.directory, os.O_RDONLY)
            try: os.fsync(directory)
            finally: os.close(directory)
        finally:
            try: os.unlink(name)
            except FileNotFoundError: pass

    def _state(self):
        with self.registry.connect() as db:
            row = db.execute("SELECT sequence,head,rows,bytes FROM sessions.crypto_archive_state "
                             "WHERE singleton").fetchone()
        if row is None:
            raise ArchiveInvalid("credential archive state missing")
        return dict(row)

    def _write_head(self, value):
        body = dict(value, schema=SCHEMA)
        envelope = {"value": body, "signature": self.key.sign(DOMAIN + canonical(body)).hex()}
        self._atomic(self.head_path, canonical(envelope) + b"\n")

    def _read_head(self):
        if not self.head_path.exists():
            return None
        try:
            envelope = json.loads(self.head_path.read_bytes())
            if set(envelope) != {"value", "signature"}:
                raise ValueError("head envelope")
            Ed25519PublicKey.from_public_bytes(self.public).verify(
                bytes.fromhex(envelope["signature"]), DOMAIN + canonical(envelope["value"]))
            value = envelope["value"]
            if (set(value) != {"schema", "sequence", "head", "rows", "bytes"}
                    or value["schema"] != SCHEMA or type(value["sequence"]) is not int
                    or type(value["rows"]) is not int or type(value["bytes"]) is not int
                    or not isinstance(value["head"], str) or len(value["head"]) != 64):
                raise ValueError("head schema")
            return value
        except (InvalidSignature, TypeError, KeyError, ValueError) as error:
            raise ArchiveInvalid("credential archive head unverified") from error

    # -- verification -----------------------------------------------------
    def verify(self):
        """Deep-verify the full chain and reconcile state/head.

        The database chain is authoritative only after every row verifies. A
        signed head behind a valid chain is a recoverable interrupted head
        write and is advanced; a head ahead of the database is a rollback and is
        rejected without changing anything.
        """
        with self.lock:
            with self.registry.connect() as db:
                rows = [dict(r) for r in db.execute("SELECT id,sequence,record,digest,previous "
                    "FROM sessions.crypto_archive ORDER BY sequence").fetchall()]
            verified = verify_items(rows)
            state = self._state()
            if (state["sequence"], state["head"], state["rows"]) != (
                    verified["sequence"], verified["head"], verified["rows"]):
                raise ArchiveInvalid("credential archive state disagrees with chain")
            if state["bytes"] != verified["bytes"]:
                raise ArchiveInvalid("credential archive byte count disagrees with chain")
            head = self._read_head()
            if head is None:
                if verified["rows"]:
                    raise ArchiveInvalid("credential archive head missing")
                head = {"schema": SCHEMA, "sequence": 0, "head": ZERO, "rows": 0, "bytes": 0}
            if head["sequence"] > verified["sequence"]:
                raise ArchiveInvalid("credential archive head is ahead of the database chain")
            if head["sequence"] == verified["sequence"]:
                if (head["head"], head["rows"], head["bytes"]) != (
                        verified["head"], verified["rows"], verified["bytes"]):
                    raise ArchiveInvalid("credential archive head disagrees with chain")
            else:
                # Database ahead of a signed head: a valid chain that was
                # committed before a failed head write. Advance only after the
                # full chain verification above.
                self._write_head(dict(sequence=verified["sequence"], head=verified["head"],
                    rows=verified["rows"], bytes=verified["bytes"]))
            return verified

    # -- reclamation ------------------------------------------------------
    def reclaim(self, limit=BATCH):
        with self.lock:
            state = self._state()
            full = state["rows"] >= self.max_rows or state["bytes"] >= self.max_bytes
            # Orphaned hot rows are rows whose archive commit succeeded but
            # whose delete did not (crash/lost reply). They must be retried even
            # when no new rows are eligible and even when the archive is full,
            # because their evidence is already durable.
            with self.registry.connect() as db:
                orphan_ids = [r["id"] for r in db.execute(
                    "SELECT h.id FROM sessions.crypto_handles h "
                    "JOIN sessions.crypto_archive a ON a.id=h.id "
                    "WHERE h.phase='closed' AND h.closed_at IS NOT NULL "
                    "ORDER BY h.closed_at,h.id LIMIT %s FOR UPDATE OF h SKIP LOCKED",
                    (limit,)).fetchall()]
                rows = [] if full else [dict(r) for r in db.execute(
                    "SELECT to_jsonb(h) AS record,h.id FROM sessions.crypto_handles h "
                    "WHERE h.phase='closed' AND h.closed_at IS NOT NULL "
                    "AND NOT EXISTS (SELECT 1 FROM sessions.crypto_archive a WHERE a.id=h.id) "
                    "ORDER BY h.closed_at,h.id LIMIT %s FOR UPDATE SKIP LOCKED", (limit,)).fetchall()]
                if not rows and not orphan_ids:
                    if full:
                        raise ArchiveFull("credential archive capacity reached")
                    return 0
                head, sequence, total, added = state["head"], state["sequence"], state["rows"], state["bytes"]
                items = []
                for row in rows:
                    value = item(sequence + 1, head, row["record"])
                    if total + 1 > self.max_rows or added + len(canonical(row["record"])) > self.max_bytes:
                        raise ArchiveFull("credential archive capacity reached")
                    items.append(value)
                    head, sequence = value["head"], value["sequence"]
                    total += 1; added += len(canonical(row["record"]))
                for value in items:
                    db.execute("INSERT INTO sessions.crypto_archive(sequence,id,record,digest,previous) "
                        "VALUES(%s,%s,%s::jsonb,%s,%s)", (value["sequence"], value["record"]["id"],
                        json.dumps(value["record"], sort_keys=True, separators=(",", ":")),
                        value["digest"], value["previous"]))
                if items:
                    db.execute("UPDATE sessions.crypto_archive_state SET sequence=%s,head=%s,rows=%s,bytes=%s "
                        "WHERE singleton", (sequence, head, total, added))
            # The archive commit is durable. Write the signed head before any
            # hot-row deletion; a failed head write leaves the hot rows in place.
            if items:
                self._write_head(dict(sequence=sequence, head=head, rows=total, bytes=added))
            ids = [value["record"]["id"] for value in items] + orphan_ids
            with self.registry.connect() as db:
                removed = db.execute("DELETE FROM sessions.crypto_handles WHERE id=ANY(%s) "
                    "AND phase='closed'", (ids,)).rowcount
            if removed != len(ids):
                raise RuntimeFailure("credential archive delete count mismatch")
            return removed

    def lookup(self, identifier):
        with self.registry.connect() as db:
            row = db.execute("SELECT record,digest FROM sessions.crypto_archive WHERE id=%s",
                             (identifier,)).fetchone()
        if row is None:
            return None
        if hashlib.sha256(canonical(row["record"])).hexdigest() != row["digest"]:
            raise ArchiveInvalid("archived credential record changed")
        return row["record"]

    def stats(self):
        return self._state()
