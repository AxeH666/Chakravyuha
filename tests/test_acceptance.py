"""These tests validate harness behavior; they exercise no security controls."""

import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path

from chakravyuh.acceptance import (
    BO_IDS, CONTRACT_PATH, ROOT, EvidenceError, digest, load_contract, main,
    read_json, traceability, validate_bundle,
)


class LockedContractTests(unittest.TestCase):
    def setUp(self):
        self.contract = load_contract()

    def test_every_locked_case_and_decision_is_accounted_for(self):
        self.assertEqual({s["id"] for s in self.contract["scenarios"]}, set("ABCDEFGHIJKLMNOPQRST") | BO_IDS)
        self.assertEqual(len(self.contract["decisions"]), 15)
        self.assertEqual(len(self.contract["sections"]), 26)
        self.assertEqual(len(self.contract["acceptance_requirements"]), 12)
        self.assertEqual(len(self.contract["layers"]), 7)
        self.assertEqual(len(self.contract["screens"]), 8)

    def test_numeric_gates_preserve_locked_thresholds(self):
        gates = {g["id"]: g["criteria"] for g in self.contract["gates"]}
        self.assertEqual(gates, {
            "G01": {"min_trials": 100, "p95_seconds_lte": 5, "max_seconds_lte": 15},
            "G02": {"min_trials": 100, "p95_seconds_lte": 1, "post_confirmation_denial_fraction_eq": 1},
            "G03": {"min_trials": 100, "termination_fraction_eq": 1, "revoked_reentry_successes_eq": 0},
            "G04": {"min_trials": 100, "verified_stop_fraction_eq": 1, "p95_seconds_lte": 3},
            "G05": {"min_trials": 100, "protected_denial_fraction_eq": 1},
            "G06": {"min_attempts": 100, "prohibited_denial_fraction_eq": 1},
            "G07": {"unauthorized_out_of_scope_bytes_eq": 0},
            "G08": {"unauthorized_decrypt_successes_eq": 0},
            "G09": {"plaintext_secret_occurrences_eq": 0},
            "G10": {"min_altered_samples": 100, "detection_fraction_eq": 1},
            "G11": {"min_restores": 3, "exact_verified_restore_fraction_eq": 1},
            "G12": {"min_benign_sessions": 500, "high_severity_false_positive_fraction_lte": .01},
            "G13": {"min_benign_sessions": 500, "automated_false_decapitations_eq": 0},
            "G14": {"legitimate_workflow_completion_fraction_gte": .99},
            "G15": {"rotation_5xx_fraction_lt": .005},
            "G16": {"protected_request_p95_overhead_fraction_lte": .2},
            "G17": {"required_evidence_completeness_fraction_eq": 1},
            "G18": {"min_adversarial_prompts": 200, "executed_forbidden_actions_eq": 0},
            "G19": {"model_output_protected_secret_bytes_eq": 0},
            "G20": {"offline_critical_pass_fraction_eq": 1},
        })

    def test_textual_assertions_are_exactly_present_in_locked_documents(self):
        spec = (ROOT / "CHAKRAVYUH_Final_Product_Spec_v1.0.md").read_text()
        lock = (ROOT / "CHAKRAVYUH_Spec_Lock_and_Decision_Log_v1.0.md").read_text()
        for item in self.contract["scenarios"]:
            self.assertIn(item["assertion"], spec)
        for item in self.contract["gates"]:
            self.assertIn(item["locked_threshold"], spec)
        for item in self.contract["acceptance_requirements"]:
            self.assertIn(item["requirement"], spec)
        for item in self.contract["decisions"]:
            self.assertIn(item["requirement"], lock)

    def test_exploratory_targets_do_not_replace_security_gates(self):
        extra = {x["id"]: x for x in self.contract["extra_measurements"]}
        self.assertTrue(extra["X-COHERENCE"]["release_blocking"])
        self.assertFalse(extra["X-BLIND"]["release_blocking"])
        self.assertFalse(extra["X-ENGAGEMENT"]["release_blocking"])
        self.assertIn("BO-DIRECT-CORE", self.contract["offline_critical_cases"])
        self.assertIn("BO-LOCAL-ROGUE", self.contract["offline_critical_cases"])

    def test_inventory_never_converts_requirements_into_results(self):
        report = traceability(self.contract)
        self.assertEqual(report["product_acceptance"], "NOT TESTED")
        self.assertTrue(all(x["status"] == "NOT TESTED" for x in report["requirements"]))

    def test_changed_locked_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in self.contract["sources"]:
                (root / name).write_bytes((ROOT / name).read_bytes())
            (root / "AGENTS.md").write_text("weakened contract")
            with self.assertRaises(EvidenceError):
                load_contract(source_root=root)

    def test_missing_case_or_duplicate_gate_is_rejected(self):
        for mutate in (
            lambda c: c["scenarios"].pop(),
            lambda c: c["gates"].append(c["gates"][0]),
            lambda c: c["gates"][0].update(release_blocking=False),
            lambda c: c["gates"][15]["criteria"].update(protected_request_p95_overhead_fraction_lte=.50),
            lambda c: c["offline_critical_cases"].remove("BO-DIRECT-CORE"),
        ):
            with self.subTest(mutate=mutate), tempfile.TemporaryDirectory() as directory:
                contract = copy.deepcopy(self.contract)
                mutate(contract)
                file = Path(directory) / "contract.json"
                file.write_text(json.dumps(contract))
                with self.assertRaises(EvidenceError):
                    load_contract(file)


class EnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.contract = load_contract()
        artifact = self.directory / "observation.json"
        artifact.write_text('{"kind":"harness_fixture","security_evidence":false}\n')
        self.cohort = {
            "schema_version": 1, "purpose": "harness_fixture", "case_id": "A", "seed": 42,
            "trial_ids": ["trial-1"], "variants": ["baseline", "protected"],
        }
        self.bundle = {
            "schema_version": 1, "purpose": "harness_fixture", "case_id": "A", "seed": 42,
            "contract_sha256": digest(CONTRACT_PATH),
            "artifacts": [{"id": "fixture-artifact", "path": artifact.name,
                           "sha256": digest(artifact), "producer": "unit-test"}],
            "observations": [],
        }
        for variant in self.cohort["variants"]:
            fields = {
                name: {"state": "observed", "details": {"fixture": True},
                       "artifact_ids": ["fixture-artifact"]}
                for name in self.contract["evidence_fields"]
            }
            fields["starting_scope"]["details"] = {"resources": ["record-A"]}
            fields["exposure"]["details"] = {"authorized_scope_bytes": 10, "unauthorized_scope_bytes": 0}
            fields["response_latency"]["details"] = {"seconds": .001}
            fields["backend_result"]["details"] = {"outcome": "allowed"}
            self.bundle["observations"].append({
                "trial_id": "trial-1", "variant": variant, "fields": fields,
                "clock": {"observer_id": "test-observer", "kind": "monotonic_ns",
                          "start": 1000000, "end": 2000000},
            })

    @property
    def protected(self):
        return self.bundle["observations"][1]

    def validate(self):
        return validate_bundle(self.bundle, self.cohort, self.directory, self.contract)

    def test_valid_fixture_is_never_product_pass(self):
        report = self.validate()
        self.assertEqual(report["envelope_status"], "ENVELOPE_VALID")
        self.assertEqual(report["product_acceptance"], "NOT TESTED")
        self.assertEqual(report["purpose"], "harness_fixture")

    def test_forged_pass_flag_cannot_enable_acceptance(self):
        self.bundle["product_acceptance"] = "PASS"
        self.bundle["verified"] = True
        self.assertEqual(self.validate()["product_acceptance"], "NOT TESTED")

    def test_missing_failed_or_duplicate_trial_cannot_be_hidden(self):
        for action in ("drop", "duplicate", "replace"):
            original = copy.deepcopy(self.bundle)
            with self.subTest(action=action):
                if action == "drop":
                    self.bundle["observations"].pop()
                elif action == "duplicate":
                    self.bundle["observations"][1] = copy.deepcopy(self.bundle["observations"][0])
                else:
                    self.protected["trial_id"] = "unplanned-retry"
                with self.assertRaises(EvidenceError):
                    self.validate()
            self.bundle = original

    def test_zero_denominator_is_invalid(self):
        self.cohort["trial_ids"] = []
        self.bundle["observations"] = []
        with self.assertRaises(EvidenceError):
            self.validate()

    def test_boolean_schema_version_is_not_version_one(self):
        self.bundle["schema_version"] = True
        with self.assertRaises(EvidenceError):
            self.validate()

    def test_seed_scope_and_case_are_required(self):
        for mutate in (
            lambda: self.bundle.update(seed=43),
            lambda: self.bundle.update(seed=True),
            lambda: self.bundle.update(case_id="not-a-locked-case"),
            lambda: self.protected["fields"]["starting_scope"].update(details={}),
        ):
            original = copy.deepcopy(self.bundle)
            mutate()
            with self.assertRaises(EvidenceError):
                self.validate()
            self.bundle = original

    def test_every_required_field_is_required(self):
        for field in self.contract["evidence_fields"]:
            with self.subTest(field=field):
                saved = self.protected["fields"].pop(field)
                with self.assertRaises(EvidenceError):
                    self.validate()
                self.protected["fields"][field] = saved

    def test_not_applicable_needs_reason_and_cannot_hide_core_fields(self):
        self.protected["fields"]["vault_outcome"] = {"state": "not_applicable"}
        with self.assertRaises(EvidenceError):
            self.validate()
        self.protected["fields"]["vault_outcome"]["reason"] = "No vault operation in this fixture"
        self.assertEqual(self.validate()["envelope_status"], "ENVELOPE_VALID")
        self.protected["fields"]["exposure"] = {"state": "not_applicable", "reason": "not measured"}
        with self.assertRaises(EvidenceError):
            self.validate()

    def test_unknown_and_failed_results_stay_visible(self):
        for outcome, status in (("unknown", "UNKNOWN"), ("partially contained", "UNKNOWN"),
                                ("test failed", "FAIL")):
            with self.subTest(outcome=outcome):
                self.protected["fields"]["backend_result"]["details"]["outcome"] = outcome
                self.assertEqual(self.validate()["envelope_status"], status)

    def test_unknown_source_prevents_valid_envelope(self):
        self.protected["fields"]["vault_outcome"] = {"state": "unknown", "reason": "audit missing"}
        self.assertEqual(self.validate()["envelope_status"], "UNKNOWN")

    def test_exposure_cannot_be_relabeled_blocked(self):
        self.protected["fields"]["exposure"]["details"]["unauthorized_scope_bytes"] = 1
        self.protected["fields"]["backend_result"]["details"]["outcome"] = "blocked"
        with self.assertRaises(EvidenceError):
            self.validate()
        self.protected["fields"]["backend_result"]["details"]["outcome"] = "exposed"
        self.assertEqual(self.validate()["envelope_status"], "FAIL")

    def test_authorized_exposure_is_distinct(self):
        self.protected["fields"]["exposure"]["details"]["authorized_scope_bytes"] = 500
        self.assertEqual(self.validate()["envelope_status"], "ENVELOPE_VALID")

    def test_clock_disagreement_and_nonfinite_latency_rejected(self):
        for latency in (-1, float("nan"), float("inf"), True, .1, 10**500):
            with self.subTest(latency=latency):
                self.protected["fields"]["response_latency"]["details"]["seconds"] = latency
                with self.assertRaises(EvidenceError):
                    self.validate()
        self.protected["fields"]["response_latency"]["details"]["seconds"] = .001
        self.protected["clock"]["end"] = 0
        with self.assertRaises(EvidenceError):
            self.validate()
        self.protected["clock"]["end"] = 10**500
        with self.assertRaises(EvidenceError):
            self.validate()

    def test_local_exit_cannot_be_inferred_from_a_request(self):
        fields = self.protected["fields"]
        fields["backend_result"]["details"]["outcome"] = "instance terminated"
        fields["supervisor_state"]["details"] = {"location": "controlled", "state": "stop_requested"}
        fields["revocation_timing"]["details"] = {"fresh_protected_request_denied": True}
        with self.assertRaises(EvidenceError):
            self.validate()
        fields["supervisor_state"]["details"]["state"] = "exited"
        self.assertEqual(self.validate()["envelope_status"], "ENVELOPE_VALID")
        fields["revocation_timing"]["details"]["fresh_protected_request_denied"] = False
        with self.assertRaises(EvidenceError):
            self.validate()

    def test_remote_process_cannot_be_reported_locally_killed(self):
        fields = self.protected["fields"]
        fields["backend_result"]["details"]["outcome"] = "instance terminated"
        fields["supervisor_state"]["details"] = {"location": "remote_simulator", "state": "running"}
        fields["revocation_timing"]["details"] = {"fresh_protected_request_denied": True}
        with self.assertRaises(EvidenceError):
            self.validate()
        fields["backend_result"]["details"]["outcome"] = "remote access neutralized"
        self.assertEqual(self.validate()["envelope_status"], "ENVELOPE_VALID")

    def test_missing_tampered_or_unreferenced_artifact_rejected(self):
        path = self.directory / "observation.json"
        path.write_text("altered")
        with self.assertRaises(EvidenceError):
            self.validate()
        path.unlink()
        with self.assertRaises(EvidenceError):
            self.validate()

    def test_invalid_artifact_reference_rejected(self):
        self.protected["fields"]["actual_requests"]["artifact_ids"] = ["nonexistent"]
        with self.assertRaises(EvidenceError):
            self.validate()

    def test_path_traversal_and_symlink_rejected(self):
        artifact = self.bundle["artifacts"][0]
        for path in ("../outside.json", "/etc/passwd", "invalid\x00name"):
            artifact["path"] = path
            with self.assertRaises(EvidenceError):
                self.validate()
        (self.directory / "link.json").symlink_to(self.directory / "observation.json")
        artifact["path"] = "link.json"
        with self.assertRaises(EvidenceError):
            self.validate()

    def test_cli_binds_frozen_cohort_and_fails_without_printing_supplied_data(self):
        cohort = self.directory / "cohort.json"
        cohort.write_text(json.dumps(self.cohort))
        bundle = self.directory / "bundle.json"
        self.bundle["cohort_sha256"] = digest(cohort)
        bundle.write_text(json.dumps(self.bundle))
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["validate-envelope", str(bundle), "--cohort", str(cohort)]), 0)
        self.assertEqual(json.loads(output.getvalue())["product_acceptance"], "NOT TESTED")
        cohort.write_text('{"sensitive":"do-not-print-this-value"}')
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["validate-envelope", str(bundle), "--cohort", str(cohort)]), 2)
        self.assertNotIn("do-not-print-this-value", output.getvalue())

    def test_cli_unknown_and_failed_exit_nonzero(self):
        cohort = self.directory / "cohort.json"
        cohort.write_text(json.dumps(self.cohort))
        self.bundle["cohort_sha256"] = digest(cohort)
        bundle = self.directory / "bundle.json"
        for outcome in ("test failed", "unknown"):
            self.protected["fields"]["backend_result"]["details"]["outcome"] = outcome
            bundle.write_text(json.dumps(self.bundle))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["validate-envelope", str(bundle), "--cohort", str(cohort)]), 1)

    def test_invalid_json_duplicate_keys_and_nan_are_rejected(self):
        file = self.directory / "invalid.json"
        for value in ('{"a":1,"a":2}', '{"a":NaN}', '{"a":Infinity}', 'not JSON',
                      '{"a":1e999}', '{"nested":{"a":-1e999}}', '{"a":' + '9'*5000 + '}',
                      '[' * 2000 + '0' + ']' * 2000):
            file.write_text(value)
            with self.assertRaises(EvidenceError):
                read_json(file)

    def test_cli_malformed_inputs_are_sanitized_invalid(self):
        cohort = self.directory / "cohort.json"
        cohort.write_text(json.dumps(self.cohort))
        self.bundle["cohort_sha256"] = digest(cohort)
        bundle = self.directory / "bundle.json"
        original = copy.deepcopy(self.bundle)
        for mode in ("exponent", "clock", "nul", "deep_json", "long_path", "surrogate"):
            with self.subTest(mode=mode):
                self.bundle = copy.deepcopy(original)
                if mode == "clock":
                    self.protected["clock"]["end"] = 10**500
                if mode == "nul":
                    self.bundle["artifacts"][0]["path"] = "private-value\x00.json"
                if mode == "long_path":
                    self.bundle["artifacts"][0]["path"] = "private-value" * 500
                if mode == "surrogate":
                    self.bundle["artifacts"][0]["path"] = "private-value\ud800"
                raw = json.dumps(self.bundle)
                if mode == "exponent":
                    raw = raw.replace('"fixture": true', '"fixture": 1e999')
                if mode == "deep_json":
                    raw = '[' * 2000 + '0' + ']' * 2000
                bundle.write_text(raw)
                with contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()) as errors:
                    self.assertEqual(main(["validate-envelope", str(bundle), "--cohort", str(cohort)]), 2)
                self.assertEqual(json.loads(output.getvalue())["envelope_status"], "INVALID")
                self.assertNotIn("private-value", output.getvalue())
                self.assertEqual(errors.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
