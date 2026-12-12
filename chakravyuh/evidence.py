"""Authenticated, append-only evidence records and pinned-key verification."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import time
from pathlib import Path

import psycopg
from psycopg_pool import ConnectionPool
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ZERO = "0" * 64
DOMAIN = b"CHAKRAVYUH-EVIDENCE-v1\0"
KINDS = {"request", "credential_use", "network_deny", "runtime_observation", "authorization", "vault_operation"}
OUTCOMES = {"allowed", "denied", "unknown", "failed"}
ADMISSION_LIMITS = frozenset({"unknown_principal", "principal_rate", "principal_concurrency",
                              "principal_rate_and_concurrency", "executor_concurrency"})
RESOURCES = {"health", "synthetic_sink", "runtime", "session", "customer_a", "customer_b",
             "billing_a", "billing_b", "config_a", "config_b", "unknown_resource", "vault"}
SUBJECTS = {"probe", "legitimate_probe", "negative_probe", "user-a", "user-b", "service-a", "service-b", "synthetic-admin", "drona", "decoy"}


class EvidenceFailure(ValueError):
    """Messages contain only fixed diagnostics, never submitted content."""


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(value: object) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def signed(value: dict, key: Ed25519PrivateKey, *, domain: bytes = DOMAIN) -> dict:
    return {"value": value, "signature": key.sign(domain + canonical(value)).hex()}


def authentic(envelope: dict, key: Ed25519PublicKey, *, domain: bytes = DOMAIN) -> dict:
    try:
        if set(envelope) != {"value", "signature"} or not isinstance(envelope["value"], dict):
            raise EvidenceFailure("invalid signature envelope")
        key.verify(bytes.fromhex(envelope["signature"]), domain + canonical(envelope["value"]))
        return envelope["value"]
    except (InvalidSignature, TypeError, KeyError, ValueError, RecursionError) as exc:
        raise EvidenceFailure("invalid signature envelope") from exc


def sanitize(event: dict) -> dict:
    """Project a closed typed vocabulary. Raw paths/headers/bodies never persist."""
    if not isinstance(event, dict):
        raise EvidenceFailure("invalid event")
    for field, allowed in (("kind", KINDS), ("outcome", OUTCOMES),
                           ("resource", RESOURCES), ("subject", SUBJECTS)):
        if not isinstance(event.get(field), str) or event[field] not in allowed:
            raise EvidenceFailure("invalid event field")
    for field, lower, upper in (("sequence", 1, 2**31 - 1), ("status", 100, 599),
                                 ("latency_us", 0, 10**9)):
        if type(event.get(field)) is not int or not lower <= event[field] <= upper:
            raise EvidenceFailure("invalid event number")
    if not isinstance(event.get("correlation_id"), str) or not re.fullmatch(r"[a-f0-9]{32}", event["correlation_id"]):
        raise EvidenceFailure("invalid correlation id")
    timing_status = event.get("timing_status", "measured")
    if timing_status not in ("measured", "not_measured") or (timing_status == "not_measured" and event["latency_us"] != 0):
        raise EvidenceFailure("invalid timing status")
    fields = {"kind", "outcome", "resource", "subject", "sequence", "status", "latency_us", "correlation_id"}
    result = {name: event[name] for name in fields}
    if "action" in event:
        if event["action"] not in ("login", "renew", "revoke", "disable", "admit", "deny", "read", "update", "delete", "encrypt", "decrypt", "key_rotate", "unsupported"):
            raise EvidenceFailure("invalid lifecycle action")
        result["action"] = event["action"]
    result["timing_status"] = timing_status
    optional = {"producer", "timing_status", "action", "workload", "stage", "policy_revision", "admission_limit"}
    for name, allowed in (("workload", {"browser", "service-a", "service-b", "unknown"}),
                          ("stage", {"edge", "execution"})):
        if name in event:
            if not isinstance(event[name], str) or event[name] not in allowed:
                raise EvidenceFailure("invalid authorization context")
            result[name] = event[name]
    if "policy_revision" in event:
        if not isinstance(event["policy_revision"], str) or not re.fullmatch(r"[a-f0-9]{64}", event["policy_revision"]):
            raise EvidenceFailure("invalid policy revision")
        result["policy_revision"] = event["policy_revision"]
    if "admission_limit" in event:
        limit = event["admission_limit"]
        if (not isinstance(limit, str) or limit not in ADMISSION_LIMITS
                or event["kind"] != "authorization" or event["outcome"] != "denied"
                or event["status"] != 429 or "stage" not in result):
            raise EvidenceFailure("invalid admission limit")
        result["admission_limit"] = limit
    result["discarded_field_count"] = len(set(event) - fields - optional)
    return result


class Recorder:
    def __init__(self, connection: dict, key: Ed25519PrivateKey, stream: str, *, pool_size=0):
        if not re.fullmatch(r"[a-f0-9]{32}", stream):
            raise EvidenceFailure("invalid stream")
        self.connection, self.key, self.stream = connection, key, stream
        self.options = dict(connection, connect_timeout=3, options="-c statement_timeout=3000 -c lock_timeout=2000")
        self.pool = ConnectionPool(kwargs=self.options, min_size=1, max_size=pool_size, timeout=.5, max_waiting=16,
            check=ConnectionPool.check_connection,
            max_lifetime=120, max_idle=30, reconnect_timeout=5, open=True) if pool_size else None

    def connect(self):
        # Every lease still commits/rolls back its own transaction. No receipt,
        # sequence, policy or producer identity is cached in this transport pool.
        return self.pool.connection() if self.pool else psycopg.connect(**self.options)

    def checkpoint(self, count: int, head: str) -> dict:
        return signed({"type": "checkpoint", "stream": self.stream, "count": count, "head": head}, self.key)

    def append(self, producer: str, event: dict) -> tuple[int, dict]:
        cleaned = sanitize(event)
        if "producer" in event and event["producer"] != producer:
            raise EvidenceFailure("producer assertion does not match authenticated identity")
        if "admission_limit" in cleaned and producer != "sessions":
            raise EvidenceFailure("admission limit requires the session producer")
        with self.connect() as connection:
            connection.execute("SELECT pg_advisory_xact_lock(72103001)")
            last = connection.execute("SELECT ordinal, digest FROM evidence.records ORDER BY ordinal DESC LIMIT 1").fetchone()
            count, previous = last if last else (0, ZERO)
            if count >= 100000:
                raise EvidenceFailure("evidence capacity reached")
            prior = connection.execute(
                "SELECT body FROM evidence.records WHERE (body::jsonb)->>'producer' = %s "
                "AND (body::jsonb)->>'kind' <> 'sequence_rejected' ORDER BY ordinal DESC LIMIT 1", (producer,)).fetchone()
            expected = json.loads(prior[0])["sequence"] + 1 if prior else 1
            rejected = cleaned["sequence"] != expected
            if rejected:
                cleaned = {"kind": "sequence_rejected", "outcome": "unknown", "expected": expected,
                           "received": cleaned["sequence"], "correlation_id": cleaned["correlation_id"]}
            body = dict(cleaned, producer=producer, ordinal=count + 1, previous=previous,
                        stream=self.stream, received_ns=time.time_ns(), monotonic_ns=time.monotonic_ns())
            envelope = signed(body, self.key)
            hashed = digest(envelope)
            connection.execute("INSERT INTO evidence.records (ordinal, body, digest, signature) VALUES (%s,%s,%s,%s)",
                               (count + 1, canonical(body).decode(), hashed, envelope["signature"]))
            checkpoint = self.checkpoint(count + 1, hashed)
        return (409 if rejected else 201), checkpoint

    def count(self) -> int:
        with self.connect() as connection:
            return connection.execute("SELECT count(*) FROM evidence.records").fetchone()[0]

    def receipt(self, producer: str, correlation: str) -> dict | None:
        if not re.fullmatch(r"[a-f0-9]{32}", correlation):
            raise EvidenceFailure("invalid receipt reference")
        with self.connect() as connection:
            row = connection.execute("SELECT ordinal,body,digest,signature FROM evidence.records "
                "WHERE (body::jsonb)->>'producer'=%s AND (body::jsonb)->>'correlation_id'=%s "
                "AND (body::jsonb)->>'kind'<>'sequence_rejected' ORDER BY ordinal DESC LIMIT 1",
                (producer, correlation)).fetchone()
        if not row:
            return None
        ordinal, body, hashed, signature = row
        return {"record": {"value": json.loads(body), "signature": signature},
                "checkpoint": self.checkpoint(ordinal, hashed)}

    def export(self):
        """Stream a consistent snapshot without materializing history in the collector."""
        with self.connect() as connection:
            connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            with connection.cursor(name="evidence_export") as cursor:
                cursor.execute("SELECT body, signature FROM evidence.records ORDER BY ordinal")
                yield b'{"schema_version":1,"entries":['
                count, head = 0, ZERO
                for body, signature in cursor:
                    entry = {"value": json.loads(body), "signature": signature}
                    yield (b"," if count else b"") + canonical(entry)
                    count, head = count + 1, digest(entry)
                yield b'],"checkpoint":' + canonical(self.checkpoint(count, head)) + b"}"


def verify(bundle: dict, key: Ed25519PublicKey, trusted_checkpoint: dict) -> dict:
    """A caller-held checkpoint is mandatory to detect whole-tail rollback."""
    try:
        if set(bundle) != {"schema_version", "entries", "checkpoint"} or type(bundle["schema_version"]) is not int or bundle["schema_version"] != 1:
            raise EvidenceFailure("invalid bundle")
        checkpoint = authentic(bundle["checkpoint"], key)
        trusted = authentic(trusted_checkpoint, key)
        if checkpoint != trusted or checkpoint.get("type") != "checkpoint":
            raise EvidenceFailure("checkpoint rollback or mismatch")
        entries = bundle["entries"]
        if not isinstance(entries, list) or len(entries) > 100000 or len(entries) != checkpoint.get("count"):
            raise EvidenceFailure("missing evidence records")
        previous = ZERO
        sequences = {}
        gaps = 0
        for ordinal, entry in enumerate(entries, 1):
            body = authentic(entry, key)
            if body.get("ordinal") != ordinal or body.get("previous") != previous or body.get("stream") != checkpoint.get("stream"):
                raise EvidenceFailure("evidence chain mismatch")
            producer = body["producer"]
            if body["kind"] == "sequence_rejected":
                gaps += 1
            else:
                if body["sequence"] != sequences.get(producer, 0) + 1:
                    raise EvidenceFailure("producer sequence mismatch")
                sanitize(body)
                sequences[producer] = body["sequence"]
            previous = digest(entry)
        if previous != checkpoint.get("head"):
            raise EvidenceFailure("evidence head mismatch")
        return {"integrity": "VERIFIED", "records": len(entries), "sequence_rejections": gaps,
                "coverage": "UNKNOWN" if gaps else "OBSERVED_RECORDS_ONLY",
                "product_acceptance": "NOT TESTED", "off_system_protection": "NOT TESTED"}
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise EvidenceFailure("evidence verification failed") from exc


def protected_copy(bundle: dict, key: Ed25519PublicKey, checkpoint: dict,
                   destination: Path, receipt_key: Ed25519PrivateKey) -> dict:
    """Local append-only copy protocol; filesystem custody is externally supplied."""
    verify(bundle, key, checkpoint)
    if destination.is_symlink() or not destination.is_dir():
        raise EvidenceFailure("invalid copy destination")
    blob = canonical(bundle)
    name = hashlib.sha256(blob).hexdigest() + ".json"
    target = destination / name
    # O_EXCL prevents replacing an existing protected copy. No overwrite/delete API.
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    # Preserve incomplete copies as failures; never issue a receipt for one.
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(blob)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(destination, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return signed({"type": "copy_receipt", "bundle_sha256": name[:-5],
                   "checkpoint_sha256": digest(checkpoint), "storage_scope": "local_only"}, receipt_key)


def main() -> int:
    from chakravyuh.acceptance import read_json
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--public-key", required=True, type=Path)
    parser.add_argument("--checkpoint", required=True, type=Path)
    args = parser.parse_args()
    try:
        # Ingestion caps streams at 100,000 bounded records; envelope validator's
        # original 4 MiB default is unchanged for its distinct format.
        result = verify(read_json(args.bundle, max_bytes=128 * 1024 * 1024), Ed25519PublicKey.from_public_bytes(args.public_key.read_bytes()),
                        read_json(args.checkpoint))
        print(json.dumps(result))
        return 0
    except (OSError, ValueError):
        print(json.dumps({"integrity": "FAILED", "product_acceptance": "NOT TESTED"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
