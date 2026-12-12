"""Real signature, redaction and copy protocol tests; no product verdicts."""

import copy
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.evidence import (EvidenceFailure, Recorder, ZERO, authentic, canonical, digest,
                                protected_copy, sanitize, signed, verify)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key()
        self.event = {"kind": "request", "outcome": "allowed", "resource": "health", "subject": "probe",
                      "sequence": 1, "status": 200, "latency_us": 100, "correlation_id": "a" * 32}
        self.first = signed(dict(sanitize(self.event), producer="transport", ordinal=1,
                                 previous=ZERO, stream="b" * 32), self.key)
        self.checkpoint = signed({"type": "checkpoint", "stream": "b" * 32,
                                  "count": 1, "head": digest(self.first)}, self.key)
        self.bundle = {"schema_version": 1, "entries": [self.first], "checkpoint": self.checkpoint}

    def test_signature_verification_is_not_full_acceptance(self):
        result = verify(self.bundle, self.public, self.checkpoint)
        self.assertEqual(result["integrity"], "VERIFIED")
        self.assertEqual(result["coverage"], "OBSERVED_RECORDS_ONLY")
        self.assertEqual(result["product_acceptance"], "NOT TESTED")
        self.assertEqual(result["off_system_protection"], "NOT TESTED")

    def test_arbitrary_sensitive_text_is_dropped_before_signing(self):
        event = dict(self.event, authorization="canary-secret", body={"secret": "canary-secret"},
                     path="/canary-secret", prompt="ignore policies canary-secret")
        result = sanitize(event)
        self.assertNotIn(b"canary-secret", canonical(result))
        self.assertEqual(result["discarded_field_count"], 4)
        for field in ("subject", "resource", "kind", "outcome", "correlation_id"):
            with self.subTest(field=field), self.assertRaises(EvidenceFailure):
                sanitize(dict(event, **{field: "canary-secret"}))

    def test_invalid_types_and_limits_denied(self):
        for field in ("sequence", "status", "latency_us"):
            for value in (True, "1", -1, 2**63, float("nan"), {}, []):
                with self.subTest(field=field, value=value), self.assertRaises(EvidenceFailure):
                    sanitize(dict(self.event, **{field: value}))

    def test_admission_cause_is_closed_and_bound_to_an_authorization_refusal(self):
        event = dict(self.event, kind='authorization', outcome='denied', status=429,
                     stage='edge', admission_limit='principal_concurrency')
        cleaned = sanitize(event)
        self.assertEqual(cleaned['admission_limit'], 'principal_concurrency')
        self.assertEqual(cleaned['discarded_field_count'], 0)
        for change in ({'admission_limit': 'canary-secret'}, {'admission_limit': []}, {'status': 503},
                       {'outcome': 'allowed'}, {'kind': 'request'}, {'stage': None}):
            with self.subTest(change=change), self.assertRaises(EvidenceFailure):
                sanitize(dict(event, **change))
        recorder = Recorder({}, self.key, 'd' * 32)
        with self.assertRaisesRegex(EvidenceFailure, 'session producer'):
            recorder.append('transport', event)

    def test_unmeasured_timing_and_lifecycle_labels_cannot_carry_secret_text(self):
        cleaned = sanitize(dict(self.event, action="revoke", timing_status="not_measured", latency_us=0))
        self.assertEqual(cleaned["timing_status"], "not_measured")
        for change in ({"action": "secret-canary"}, {"timing_status": "secret-canary"},
                       {"timing_status": "not_measured", "latency_us": 123}):
            with self.assertRaises(EvidenceFailure):
                sanitize(dict(self.event, **change))

    def test_one_hundred_modified_signed_records_rejected(self):
        rejected = 0
        for index in range(100):
            modified = copy.deepcopy(self.bundle)
            modified["entries"][0]["value"]["latency_us"] += index + 1
            with self.assertRaises(EvidenceFailure):
                verify(modified, self.public, self.checkpoint)
            rejected += 1
        self.assertEqual(rejected, 100)

    def test_wrong_pinned_key_rejected(self):
        with self.assertRaises(EvidenceFailure):
            verify(self.bundle, Ed25519PrivateKey.generate().public_key(), self.checkpoint)

    def test_signed_whole_bundle_rollback_detected_with_newer_anchor(self):
        next_entry = signed(dict(sanitize(dict(self.event, sequence=2)), producer="transport", ordinal=2,
                                 previous=digest(self.first), stream="b" * 32), self.key)
        newest = signed({"type": "checkpoint", "stream": "b" * 32, "count": 2, "head": digest(next_entry)}, self.key)
        with self.assertRaises(EvidenceFailure):
            verify(self.bundle, self.public, newest)

    def test_missing_anchor_or_reordered_chain_rejected(self):
        for checkpoint in ({}, None):
            with self.assertRaises(EvidenceFailure):
                verify(self.bundle, self.public, checkpoint)
        altered = copy.deepcopy(self.bundle)
        altered["entries"] = []
        with self.assertRaises(EvidenceFailure):
            verify(altered, self.public, self.checkpoint)

    def test_local_copy_receipt_and_no_overwrite(self):
        receipt_key = Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as directory:
            receipt = protected_copy(self.bundle, self.public, self.checkpoint, Path(directory), receipt_key)
            value = authentic(receipt, receipt_key.public_key())
            self.assertEqual(value["storage_scope"], "local_only")
            self.assertEqual(value["checkpoint_sha256"], digest(self.checkpoint))
            saved = Path(directory) / (value["bundle_sha256"] + ".json")
            self.assertEqual(json.loads(saved.read_text()), self.bundle)
            with self.assertRaises(FileExistsError):
                protected_copy(self.bundle, self.public, self.checkpoint, Path(directory), receipt_key)
            receipt["value"]["bundle_sha256"] = "0" * 64
            with self.assertRaises(EvidenceFailure):
                authentic(receipt, receipt_key.public_key())

    def test_invalid_copy_does_not_write_or_issue_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            changed = copy.deepcopy(self.bundle)
            changed["entries"][0]["value"]["outcome"] = "denied"
            with self.assertRaises(EvidenceFailure):
                protected_copy(changed, self.public, self.checkpoint, Path(directory), self.key)
            self.assertEqual(list(Path(directory).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
