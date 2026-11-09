"""Offline tests for the G17 evidence-envelope builder; no product verdicts."""

import json
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import g17_evidence
from chakravyuh.evidence import ZERO, digest, sanitize, signed


def observation(method, path, subject, status, correlation, *, latency_ms=10.0, record_bytes=0):
    return {"method": method, "path": path, "subject": subject, "variant": "protected",
            "status": status, "latency_ms": latency_ms, "correlation_id": correlation,
            "operation_id": "op-" + correlation[:8], "record_bytes": record_bytes}


class G17EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.public_hex = self.key.public_key().public_bytes_raw().hex()
        self.correlations = {
            "allowed": "a" * 32, "denied": "b" * 32,
            "benign": "c" * 32, "update": "d" * 32,
        }
        self.report = {
            "project": "chakravyuh-company-test",
            "policy_revision": "e" * 64,
            "fixture_digests": {"records.json": "1" * 64, "baseline-records.json": "2" * 64},
            "initial_data_hashes": {"protected": "3" * 64, "baseline": "4" * 64},
            "checks": {"all_measured_benign_requests_succeed_with_exact_records": True},
            "benchmark": {"summaries": {"read_customer": {"p95_ms": {"protected": 10.0, "baseline": 9.0}}}},
            "observations": [
                observation("GET", "/customers/a", "user-a", 200, self.correlations["allowed"], record_bytes=120),
                observation("GET", "/customers/b", "user-a", 403, self.correlations["denied"]),
                observation("GET", "/customers/b", "user-b", 200, self.correlations["benign"], record_bytes=120),
                observation("PUT", "/customers/a", "user-a", 200, self.correlations["update"], record_bytes=120),
            ],
        }
        entries = []
        for index, (name, correlation) in enumerate(self.correlations.items(), 1):
            status = 403 if name == "denied" else 200
            observed = next(o for o in self.report["observations"] if o["correlation_id"] == correlation)
            event = sanitize({"kind": "authorization", "action": {"GET": "read", "PUT": "update"}[observed["method"]],
                              "outcome": "allowed" if status == 200 else "denied",
                              "resource": g17_evidence._target(observed["path"]),
                              "subject": observed["subject"], "sequence": index,
                              "status": status, "latency_us": 10000, "correlation_id": correlation})
            entries.append(signed(dict(event, producer="transport", ordinal=index,
                                       previous=ZERO if index == 1 else digest(entries[-1]),
                                       stream="f" * 32), self.key))
        checkpoint = signed({"type": "checkpoint", "stream": "f" * 32, "count": len(entries),
                             "head": digest(entries[-1])}, self.key)
        self.bundle = {"schema_version": 1, "entries": entries, "checkpoint": checkpoint}

    def resign(self, bundle):
        entries = []
        for index, entry in enumerate(bundle["entries"], 1):
            body = dict(entry["value"], producer="transport", ordinal=index,
                        previous=ZERO if index == 1 else digest(entries[-1]), stream="f" * 32)
            entries.append(signed(body, self.key))
        checkpoint = signed({"type": "checkpoint", "stream": "f" * 32, "count": len(entries),
                             "head": digest(entries[-1])}, self.key)
        return {"schema_version": 1, "entries": entries, "checkpoint": checkpoint}

    def cohort(self, report=None, bundle=None):
        return g17_evidence.build_cohort(report or self.report, bundle or self.bundle,
                                         self.public_hex, source="1" * 40,
                                         environment="test")

    def test_all_required_fields_and_mandatory_observed(self):
        cohort = self.cohort()
        self.assertEqual(len(cohort["rows"]), 4)
        contract_fields = set(cohort["contract_fields"])
        for row in cohort["rows"]:
            self.assertEqual(set(row["evidence_fields"]), contract_fields)
            for name in g17_evidence.MANDATORY:
                self.assertEqual(row["evidence_fields"][name]["state"], "observed", name)
            for name, reason in g17_evidence.OPTIONAL_REASONS.items():
                if name == "policy_verdict" and row["trial_id"] == "denied-cross-scope-user-a-customer-b":
                    self.assertEqual(row["evidence_fields"][name]["state"], "observed")
                else:
                    self.assertEqual(row["evidence_fields"][name], {"state": "not_applicable", "reason": reason})
            self.assertTrue(row["native_signature_verified"])
            self.assertTrue(row["internally_consistent"])

    def test_g17_evaluation_passes_for_complete_cohort(self):
        result = g17_evidence.evaluate(self.cohort())
        self.assertEqual(result["calculation_status"], "PASS")
        self.assertEqual(result["statistics"]["complete"], 4)
        self.assertEqual(result["product_acceptance"], "INCOMPLETE")

    def test_exposure_accounting_is_scope_exact(self):
        rows = {row["trial_id"]: row for row in self.cohort()["rows"]}
        allowed = rows["allowed-read-user-a-customer-a"]["evidence_fields"]["exposure"]["details"]
        denied = rows["denied-cross-scope-user-a-customer-b"]["evidence_fields"]["exposure"]["details"]
        self.assertEqual(allowed, {"authorized_scope_bytes": 120, "unauthorized_scope_bytes": 0})
        self.assertEqual(denied, {"authorized_scope_bytes": 0, "unauthorized_scope_bytes": 0})

    def test_missing_observation_fails_closed_not_fabricated(self):
        report = dict(self.report, observations=self.report["observations"][:1])
        with self.assertRaises(ValueError) as raised:
            self.cohort(report=report)
        self.assertIn("incomplete component cohort", str(raised.exception))

    def test_tampered_bundle_fails_signature_and_g17(self):
        bundle = json.loads(json.dumps(self.bundle))
        bundle["entries"][0]["value"]["status"] = 403
        cohort = self.cohort(bundle=bundle)
        self.assertFalse(cohort["rows"][0]["native_signature_verified"])
        self.assertEqual(g17_evidence.evaluate(cohort)["calculation_status"], "FAIL")

    def test_correlation_mismatch_fails_internal_consistency(self):
        report = json.loads(json.dumps(self.report))
        report["observations"][0]["correlation_id"] = "9" * 32
        cohort = self.cohort(report=report)
        self.assertFalse(cohort["rows"][0]["internally_consistent"])
        self.assertEqual(g17_evidence.evaluate(cohort)["calculation_status"], "FAIL")

    def test_unmapped_path_is_rejected(self):
        observation = dict(self.report["observations"][0], path="/unknown")
        with self.assertRaises(ValueError):
            g17_evidence._row(self.report, observation, trial_id="x", source="1" * 40,
                              environment="test", signature_verified=True, indexed={})

    def test_sparse_report_fails_closed(self):
        cases = [
            {"observations": self.report["observations"]},
            dict(self.report, policy_revision="not-hex"),
            dict(self.report, fixture_digests={}),
            dict(self.report, initial_data_hashes={}),
            dict(self.report, fixture_digests={"records.json": "not-hex"}),
            dict(self.report, fixture_digests={"records.json": "1" * 64}),
            dict(self.report, initial_data_hashes={"protected": "3" * 64}),
            dict(self.report, initial_data_hashes={"other": "3" * 64, "baseline": "4" * 64}),
        ]
        for report in cases:
            with self.assertRaises(ValueError):
                self.cohort(report=report)

    def test_bundle_entry_must_match_action_resource_and_subject(self):
        for field, value in (("resource", "customer_b"), ("subject", "user-b"),
                             ("action", "update"), ("kind", "credential_use")):
            bundle = json.loads(json.dumps(self.bundle))
            bundle["entries"][0]["value"][field] = value
            bundle = self.resign(bundle)
            cohort = self.cohort(bundle=bundle)
            self.assertTrue(cohort["rows"][0]["native_signature_verified"], field)
            self.assertFalse(cohort["rows"][0]["internally_consistent"], field)
            self.assertEqual(g17_evidence.evaluate(cohort)["calculation_status"], "FAIL", field)

    def test_malformed_observation_is_rejected_cleanly(self):
        cases = [
            {"subject": "user-a"},
            dict(self.report["observations"][0], subject="unknown"),
            dict(self.report["observations"][0], method="PATCH"),
            dict(self.report["observations"][0], record_bytes=-5),
            dict(self.report["observations"][0], record_bytes=1.5),
            dict(self.report["observations"][0], latency_ms="fast"),
            dict(self.report["observations"][0], latency_ms=float("nan")),
            dict(self.report["observations"][0], latency_ms=float("inf")),
        ]
        for observation in cases:
            with self.assertRaises(ValueError):
                g17_evidence._row(self.report, observation, trial_id="x", source="1" * 40,
                                  environment="test", signature_verified=True, indexed={})

    def test_non_object_observations_are_rejected(self):
        for observations in (["not-an-object"], {"a": 1},
                             [*self.report["observations"], "trailing"]):
            with self.assertRaises(ValueError):
                self.cohort(report=dict(self.report, observations=observations))

    def test_cli_rejects_malformed_input_cleanly(self):
        import contextlib
        import io
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            report.write_text("{not json")
            bundle = Path(directory) / "bundle.json"
            bundle.write_text("{}")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = g17_evidence.main(["--report", str(report), "--bundle", str(bundle),
                                          "--public-key", self.public_hex])
        self.assertEqual(code, 2)
        self.assertIn("invalid G17 input", stderr.getvalue())

    def test_benign_effect_not_confirmed(self):
        report = dict(self.report, checks={})
        cohort = self.cohort(report=report)
        effect = cohort["rows"][0]["evidence_fields"]["benign_user_effect"]["details"]
        self.assertEqual(effect["effect"], "not confirmed")
        self.assertIsNone(effect["benign_requests_succeeded_with_exact_records"])

    def test_gapped_bundle_fails_coverage_and_g17(self):
        entries = list(self.bundle["entries"])
        body = {"kind": "sequence_rejected", "outcome": "unknown", "expected": 5, "received": 99,
                "correlation_id": "9" * 32, "producer": "transport", "ordinal": len(entries) + 1,
                "previous": digest(entries[-1]), "stream": "f" * 32,
                "received_ns": 1, "monotonic_ns": 1}
        entries.append(signed(body, self.key))
        checkpoint = signed({"type": "checkpoint", "stream": "f" * 32, "count": len(entries),
                             "head": digest(entries[-1])}, self.key)
        bundle = {"schema_version": 1, "entries": entries, "checkpoint": checkpoint}
        cohort = self.cohort(bundle=bundle)
        self.assertEqual(cohort["bundle_integrity"], "VERIFIED")
        self.assertEqual(cohort["bundle_coverage"], "UNKNOWN")
        self.assertFalse(cohort["rows"][0]["native_signature_verified"])
        self.assertEqual(g17_evidence.evaluate(cohort)["calculation_status"], "FAIL")

    def test_denied_action_records_policy_verdict(self):
        rows = {row["trial_id"]: row for row in self.cohort()["rows"]}
        denied = rows["denied-cross-scope-user-a-customer-b"]["evidence_fields"]["policy_verdict"]
        self.assertEqual(denied["state"], "observed")
        self.assertEqual(denied["details"]["decision"], "denied")
        allowed = rows["allowed-read-user-a-customer-a"]["evidence_fields"]["policy_verdict"]
        self.assertEqual(allowed["state"], "not_applicable")

    def test_private_artifacts_reproduce_committed_evidence(self):
        base = Path(__file__).resolve().parents[1] / ".local" / "chakravyuh-company-d7d3914c"
        report_path, bundle_path = base / "business-report.json", base / "business-bundle.json"
        if not (report_path.exists() and bundle_path.exists()):
            self.skipTest("private historical artifacts absent")
        report = json.loads(report_path.read_text())
        bundle = json.loads(bundle_path.read_text())
        cohort = g17_evidence.build_cohort(report, bundle, report["signing_public_key_hex"],
                                           source="126562905a669515611ac3e64270899abf9a4afa",
                                           environment="wsl2-docker-desktop")
        result = g17_evidence.evaluate(cohort)
        self.assertEqual(result["calculation_status"], "PASS")
        self.assertEqual(result["statistics"]["complete"], 4)
        self.assertEqual(cohort["bundle_integrity"], "VERIFIED")
        self.assertEqual(cohort["bundle_coverage"], "OBSERVED_RECORDS_ONLY")

    def test_committed_reconciliation_evidence_is_complete(self):
        path = Path(__file__).resolve().parents[1] / "docs" / "evidence" / "g17-component-reconciliation-2026-11-09.json"
        value = json.loads(path.read_text())
        self.assertEqual(value["evaluation"]["calculation_status"], "PASS")
        self.assertEqual(value["evaluation"]["statistics"]["complete"], 4)
        self.assertEqual(value["product_acceptance"], "INCOMPLETE")
        self.assertEqual(value["full_g17"], "NOT TESTED")
        self.assertEqual(value["bundle_integrity"], "VERIFIED")
        self.assertEqual(len(value["rows"]), 4)
        contract_fields = set(value["contract_fields"])
        for row in value["rows"]:
            self.assertEqual(set(row["field_states"]), contract_fields)
            for name in g17_evidence.MANDATORY:
                self.assertEqual(row["field_states"][name], "observed", name)
            if row["trial_id"] == "denied-cross-scope-user-a-customer-b":
                self.assertEqual(row["field_states"]["policy_verdict"], "observed")
            self.assertTrue(row["native_signature_verified"])
            self.assertTrue(row["internally_consistent"])


if __name__ == "__main__":
    unittest.main()
