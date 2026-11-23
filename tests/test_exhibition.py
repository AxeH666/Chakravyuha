"""Hermetic checks for the signed seven-layer exhibition report."""
import contextlib
import io
import json
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import exhibition


class DatabasePrimingTests(unittest.TestCase):
    def test_prime_starts_only_final_database_and_waits_for_principals(self):
        manifest = {"project": "owned-fixture"}
        with patch.object(exhibition.business_lab, "compose") as compose, \
                patch.object(exhibition.session_lab, "registry") as registry, \
                patch.object(exhibition.time, "sleep") as sleep:
            db = registry.return_value.connect.return_value.__enter__.return_value
            db.execute.return_value.fetchone.side_effect = [{"n": 0}, {"n": 5}]
            exhibition._prime_database(manifest)
        compose.assert_called_once_with(manifest, "up", "-d", "--no-build", "evidence-db")
        self.assertEqual(db.execute.call_count, 2)
        sleep.assert_called_once_with(.1)


class FailurePathTests(unittest.TestCase):
    def test_failed_bootstrap_reports_and_cleans_every_candidate(self):
        def run(*args, **kwargs):
            if args[:3] == ("git", "rev-parse", "HEAD"):
                return "0" * 40
            if args[:3] == ("git", "status", "--porcelain"):
                return ""
            return ""

        with patch.object(exhibition.runtime, "preflight",
                          return_value={"engine": "test", "cgroup_version": "2"}), \
                patch.object(exhibition.runtime, "run", side_effect=run), \
                patch.object(exhibition.escape_lab, "bootstrap",
                             side_effect=RuntimeError("bootstrap failed")):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = exhibition.run(1)
        report = json.loads(output.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(report["component_result"], "FAIL")
        self.assertEqual(len(report["setup_errors"]), 3)
        self.assertTrue(report["checks"]["owned_fixtures_cleaned"])
        self.assertTrue(all(not value for row in report["cleanup_remaining"].values()
                            for value in row.values()))


class CleanupClaimTests(unittest.TestCase):
    def test_leftover_candidate_container_fails_the_cleanup_check(self):
        def run(*args, **kwargs):
            if args[:3] == ("git", "rev-parse", "HEAD"):
                return "0" * 40
            if args[:3] == ("git", "status", "--porcelain"):
                return ""
            if args[0] == "docker" and "ls" in args and args[1] in ("container", "ps"):
                return "a" * 64
            return ""

        with patch.object(exhibition.runtime, "preflight",
                          return_value={"engine": "test", "cgroup_version": "2"}), \
                patch.object(exhibition.runtime, "run", side_effect=run), \
                patch.object(exhibition.escape_lab, "bootstrap",
                             side_effect=RuntimeError("bootstrap failed")):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = exhibition.run(1)
        report = json.loads(output.getvalue())
        self.assertEqual(code, 1)
        self.assertFalse(report["checks"]["owned_fixtures_cleaned"])
        self.assertTrue(any(row["container"] for row in report["cleanup_remaining"].values()))

    def test_source_binding_failure_still_emits_a_fail_report(self):
        with patch.object(exhibition.runtime, "run",
                          side_effect=RuntimeError("git unavailable")):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = exhibition.run(1)
        report = json.loads(output.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(report["component_result"], "FAIL")
        self.assertIn("source binding", report["detail"])


class EvidenceTests(unittest.TestCase):
    def value(self):
        return {"run_id": "a" * 32, "component_result": "PASS",
                "layers": [{"layer": number, "name": str(number)} for number in range(1, 8)]}

    def signed(self, key):
        value = self.value()
        value["public_key"] = key.public_key().public_bytes_raw().hex()
        value["signing_key_sha256"] = __import__("hashlib").sha256(
            key.public_key().public_bytes_raw()).hexdigest()
        return exhibition.sign(value, key)

    def test_signed_report_verifies_and_binds_the_run(self):
        key = Ed25519PrivateKey.generate()
        envelope = self.signed(key)
        verified = exhibition.verify(envelope, key.public_key().public_bytes_raw(), "a" * 32)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["layers"], list(range(1, 8)))
        with self.assertRaises(ValueError):
            exhibition.verify(envelope, key.public_key().public_bytes_raw(), "b" * 32)

    def test_tampered_or_malformed_report_is_rejected(self):
        key = Ed25519PrivateKey.generate()
        envelope = self.signed(key)
        tampered = json.loads(json.dumps(envelope))
        tampered["value"]["component_result"] = "FAIL"
        with self.assertRaises(ValueError):
            exhibition.verify(tampered, key.public_key().public_bytes_raw(), "a" * 32)
        for value in ({}, {"value": {}, "signature": "0" * 128}, None,
                      {"value": [], "signature": "0" * 128}):
            with self.assertRaises(ValueError):
                exhibition.verify(value, key.public_key().public_bytes_raw(), "a" * 32)

    def test_embedded_key_substitution_is_rejected(self):
        trusted, attacker = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        forged = self.signed(attacker)
        with self.assertRaises(ValueError):
            exhibition.verify(forged, trusted.public_key().public_bytes_raw(), "a" * 32)
        with self.assertRaises(ValueError):
            exhibition.verify(forged, attacker.public_key().public_bytes_raw(), "b" * 32)

    def test_source_input_set_is_present(self):
        names = exhibition.inputs()
        self.assertIn("chakravyuh/exhibition.py", names)
        self.assertTrue(all(len(value) == 64 for value in names.values()))


if __name__ == "__main__":
    unittest.main()
