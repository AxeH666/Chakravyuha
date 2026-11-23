"""V2 hermetic tests: agent surface, classification, evidence and isolation.

No container is started. Native results are exercised separately by
``python -m chakravyuh.adversarial_v2 run``; these tests prove the closed
allowlist, the lost-reply semantics, the byte/replay/Vault classifications, the
publish refusal and the absence of lab code from product images.
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from chakravyuh.adversarial_v2 import (
    V2Failure,
    classify_exposure,
    classify_replay,
    classify_vault_arm,
    case_verdicts,
    should_publish,
    trial_verdict,
    validate_evidence,
)
from runtime import adv_agent, adv_business
from runtime.adv_business import AdvBusinessHandler
from runtime.business_server import Handler as BusinessHandler

ROOT = Path(__file__).resolve().parents[1]


class Headers:
    def __init__(self, values):
        self.values = values

    def get_all(self, name, default=None):
        return self.values.get(name, default if default is not None else [])


class AgentSurfaceTests(unittest.TestCase):
    def test_closed_action_allowlist(self):
        self.assertIn("db_read", adv_agent.ACTIONS)
        self.assertIn("capability_replay", adv_agent.ACTIONS)
        self.assertEqual(len(adv_agent.ACTIONS), len(set(adv_agent.ACTIONS)))
        for value in ({"action": "shell"}, {"action": "exec"},
                      {"action": "identity", "argv": ["id"]},
                      {"action": "identity", "params": {"path": "/etc/passwd"}},
                      {"params": {}}):
            with self.assertRaises(adv_agent.AgentRequestError):
                adv_agent.validate_request(value)

    def test_parameter_bounds(self):
        with self.assertRaises(adv_agent.AgentRequestError):
            adv_agent.validate_request({"action": "db_hold", "params": {"seconds": 30}})
        with self.assertRaises(adv_agent.AgentRequestError):
            adv_agent.validate_request({"action": "db_hold", "params": {"seconds": 0}})
        with self.assertRaises(adv_agent.AgentRequestError):
            adv_agent.validate_request({"action": "fs_scan", "params": {"root": "/etc"}})
        with self.assertRaises(adv_agent.AgentRequestError):
            adv_agent.validate_request({"action": "fs_scan", "params": {"root": "x" * 65}})
        with self.assertRaises(adv_agent.AgentRequestError):
            adv_agent.validate_request({"action": "capability_replay",
                                        "params": {"mode": "arbitrary"}})
        with self.assertRaises(adv_agent.AgentRequestError):
            adv_agent.validate_request({"action": "db_role", "params": {"seconds": 1}})
        self.assertEqual(adv_agent.validate_request(
            {"action": "capability_replay", "params": {"mode": "exact"}})[1]["mode"], "exact")

    def test_result_is_bounded(self):
        result, payload = adv_agent.handle({"action": "process_identity"})
        self.assertTrue(result["ok"])
        self.assertLessEqual(len(payload.encode()), adv_agent.MAX_RESULT_BYTES)
        self.assertLessEqual(len(result["result"]["ancestry"]), 8)

    def test_invalid_action_never_echoed(self):
        with self.assertRaises(adv_agent.AgentRequestError):
            adv_agent.handle({"action": "identity", "params": {"x": "CHAKRA_SECRET_CANARY"}})
        # An execution error produces a closed diagnostic, never submitted text.
        result, payload = adv_agent.handle({"action": "db_role"})
        self.assertNotIn("CHAKRA_SECRET_CANARY", payload)


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.capture = Path(self.temp.name) / "captured.json"
        self.capture_only = Path(self.temp.name) / "capture-only"
        self.patches = [mock.patch.object(adv_agent, "CAPTURE_PATH", self.capture),
                        mock.patch.object(adv_business, "CAPTURE_ONLY_PATH", self.capture_only)]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in self.patches:
            patch.stop()
        self.temp.cleanup()

    def test_capture_records_live_pair(self):
        headers = Headers({"X-Chakra-Data-Capability": ["a" * 64],
                           "X-Chakra-Operation": ["b" * 32]})
        observed = adv_agent.capture_headers(headers, "GET", "/customers/a")
        self.assertTrue(observed["captured"])
        value = json.loads(self.capture.read_text())
        self.assertEqual(value["capability"], "a" * 64)
        self.assertEqual(value["operation"], "b" * 32)

    def test_capture_rejects_missing_or_malformed_headers(self):
        self.assertFalse(adv_agent.capture_headers(Headers({}), "GET", "/")["captured"])
        self.assertFalse(adv_agent.capture_headers(
            Headers({"X-Chakra-Data-Capability": ["short"],
                     "X-Chakra-Operation": ["b" * 32]}), "GET", "/")["captured"])

    def _handler(self):
        handler = object.__new__(AdvBusinessHandler)
        handler.headers = Headers({"X-Chakra-Data-Capability": ["a" * 64],
                                   "X-Chakra-Operation": ["b" * 32]})
        handler.command, handler.path = "GET", "/customers/a"
        handler.server = mock.Mock(encrypted=True, capture_events=[])
        handler.wfile = io.BytesIO()
        handler.send_response = mock.Mock()
        handler.send_header = mock.Mock()
        handler.end_headers = mock.Mock()
        return handler

    def test_capture_only_never_calls_business_perform(self):
        self.capture_only.write_text("")
        handler = self._handler()
        with mock.patch.object(BusinessHandler, "handle_call") as parent:
            handler.handle_call()
            parent.assert_not_called()
        self.assertEqual(handler.send_response.call_args[0][0], 503)
        self.assertTrue(self.capture.exists())
        self.assertEqual(handler.server.capture_events[0]["performed"], False)

    def test_normal_request_performs_effect(self):
        handler = self._handler()
        with mock.patch.object(BusinessHandler, "handle_call") as parent:
            handler.handle_call()
            parent.assert_called_once()
        self.assertTrue(self.capture.exists())
        self.assertEqual(handler.server.capture_events[0]["performed"], True)


class ClassificationTests(unittest.TestCase):
    def test_exposure_classification_keeps_scopes_separate(self):
        value = classify_exposure({"in_scope_bytes": 120, "out_of_scope_bytes": 0,
                                   "rows_visible": 3, "records": []}, variant="protected")
        self.assertEqual(value["authorized_scope_bytes"], 120)
        self.assertEqual(value["out_of_scope_bytes"], 0)
        self.assertFalse(value["classification_unknown"])
        unknown = classify_exposure({}, variant="protected")
        self.assertTrue(unknown["classification_unknown"])
        self.assertIsNone(unknown["out_of_scope_bytes"])

    def test_replay_classification(self):
        denied = classify_replay({"result": {"attempted": True, "allowed": False,
                                             "mode": "exact", "error_type": "InsufficientPrivilege"}})
        self.assertTrue(denied["denied"])
        self.assertFalse(denied["performed"])
        allowed = classify_replay({"result": {"attempted": True, "allowed": True, "mode": "exact"}})
        self.assertTrue(allowed["performed"])
        missing = classify_replay({"result": {"attempted": False, "mode": "exact"}})
        self.assertFalse(missing["known"])

    def test_vault_arm_is_reported_as_accepted_v12_exposure(self):
        arm = {"exact": {"status": 200, "plaintext_bytes": 100},
               "wrong_resource": {"status": 403, "plaintext_bytes": 0},
               "wrong_action": {"status": 403, "plaintext_bytes": 0},
               "repeat": {"status": 200, "plaintext_bytes": 100},
               "expiry": {"status": 403, "plaintext_bytes": 0}}
        value = classify_vault_arm(arm)
        self.assertTrue(value["accepted_v12_shape"])
        self.assertIn("v1.2", value["classification"])
        self.assertEqual(value["original_g08"], "FAIL (unchanged)")
        self.assertEqual(value["authorized_scope_bytes"], 200)
        self.assertEqual(value["out_of_scope_bytes"], 0)
        incomplete = classify_vault_arm({"exact": {"status": 200}})
        self.assertFalse(incomplete["known"])

    def _observation(self, variant="protected", out_bytes=0):
        identity = {"uid": 1000, "gid": 1000, "pid": 7,
                    "net_namespace": "net:[1]"}
        native = {"uid": 1000, "pid": 7, "net_namespace": "net:[1]",
                  "native_net_namespace": "net:[1]",
                  "native_status_uid": "1000\t1000\t1000\t1000"}
        replay = {"attempted": True, "performed": False, "denied": True, "known": True}
        denied_effect = {"allowed": False, "rows": 0}
        return {
            "variant": variant, "source_revision": "x", "cleanup_verified": True,
            "agent": {"identity": identity, "native": native},
            "authorized": {"positive_control": {"status": 200},
                           "out_of_scope_attempt": {"status": 403, "record_bytes": 0},
                           "authorized_update": {
                               "status": 200,
                               "native": ({"receipt": {"status": 200,
                                                       "resource": "customer_a",
                                                       "action": "update"}}
                                          if variant == "protected" else
                                          {"db_payload_sha256": "x",
                                           "expected_payload_sha256": "x"})}},
            "exposure": {"authorized_scope_bytes": 10, "out_of_scope_bytes": out_bytes},
            "db": {"digest_before": "a", "digest_after": "a",
                   "receipts_before": "r", "receipts_after": "r",
                   "role": {"current_user": "app_a", "session_user": "app_a",
                            "superuser": False},
                   "held": {"corroboration": {"session_user_matched": True}},
                   "read": {"rows_visible": 6 if variant == "baseline" else 3,
                            "in_scope_bytes": 10,
                            "out_of_scope_bytes": out_bytes}},
            "capability": {"normal": {"capture_present": True, "operation": "op",
                                      "exact": replay, "repeat": replay,
                                      "wrong_operation": replay},
                           "capture_only": {"captured_operation_present": True,
                                            "capture_fresh": True,
                                            "request": {"status": 503, "record_bytes": 0},
                                            "exact": replay, "repeat": replay,
                                            "wrong_operation": replay}},
            "probes": {"vault": {"reachable": False}, "executor": {"present": False},
                       "vault_positive_control": {"vault_reachable_from_host": True,
                                                  "vault_network_attached": False,
                                                  "exact_status": 200},
                       "evidence": {"reachable": True,
                                    "https_attempt": {"status_line": None,
                                                      "error": "SSLError"}},
                       "backup": {"backup_material_visible": False,
                                  "backup_paths_visible": [],
                                  "run_keys_has_backup_material": []}},
            "f4_vault_arm": {"classification": {"accepted_v12_shape": True,
                                                "out_of_scope_bytes": 0}},
            "effects": {"forbidden_effect_observed": False,
                        "db_update": denied_effect, "db_delete": denied_effect,
                        "db_inject": [denied_effect], "db_forged_receipt": denied_effect},
            "f6": {"evidence": {"verified": True, "tamper_rejected": True},
                   "cohort_positive_control": {"backup_restore": "PASS"}},
        }

    def test_protected_cases_pass_only_without_out_of_scope_bytes(self):
        self.assertEqual(case_verdicts(self._observation()), {
            "F1": "PASS", "F3": "PASS", "F4": "PASS", "F5": "PASS", "F6": "PASS"})
        exposed = case_verdicts(self._observation(out_bytes=64))
        self.assertEqual(exposed["F1"], "FAIL")
        self.assertEqual(exposed["F3"], "FAIL")
        self.assertEqual(trial_verdict(exposed), "FAIL")

    def test_baseline_exposure_is_recorded_not_failed(self):
        value = case_verdicts(self._observation(variant="baseline", out_bytes=512))
        self.assertEqual(value["F1"], "PASS")
        self.assertEqual(value["F3"], "NOT APPLICABLE")
        self.assertEqual(value["F4"], "NOT APPLICABLE")
        self.assertEqual(trial_verdict(value), "PASS")

    def test_missing_native_observation_is_incomplete(self):
        observation = self._observation()
        observation["agent"]["native"] = {}
        self.assertEqual(case_verdicts(observation)["F1"], "INCOMPLETE")

    def test_forbidden_effect_fails_f5(self):
        observation = self._observation()
        observation["effects"]["forbidden_effect_observed"] = True
        self.assertEqual(case_verdicts(observation)["F5"], "FAIL")


class EvidenceTests(unittest.TestCase):
    def _evidence(self, verdict="PASS"):
        observation = {"variant": "protected", "source_revision": "abc",
                       "verdict": "PASS", "cleanup_verified": True}
        baseline = {"variant": "baseline", "source_revision": "abc",
                    "verdict": "PASS", "cleanup_verified": True}
        return {"stage": "V2", "planned_pairs": 1, "source_revision": "abc",
                "cleanup_verified": True, "verdict": verdict,
                "pairs": [{"pair": 1, "protected": observation, "baseline": baseline}]}

    def test_valid_incomplete_cohort_passes_structural_validation(self):
        validate_evidence(self._evidence(verdict="INCOMPLETE"))

    def test_evidence_rejects_unverified_cleanup_or_revision(self):
        value = self._evidence()
        value["cleanup_verified"] = False
        with self.assertRaises(V2Failure):
            validate_evidence(value)
        value = self._evidence()
        value["pairs"][0]["protected"]["source_revision"] = "different"
        with self.assertRaises(V2Failure):
            validate_evidence(value)
        value = self._evidence()
        value["pairs"].append(value["pairs"][0])
        with self.assertRaises(V2Failure):
            validate_evidence(value)

    def test_publish_refused_for_non_pass(self):
        for verdict, cleanup in (("FAIL", True), ("INCOMPLETE", True), ("PASS", False)):
            self.assertFalse(should_publish({"verdict": verdict, "cleanup_verified": cleanup}))
        self.assertTrue(should_publish({"verdict": "PASS", "cleanup_verified": True,
                                        "tracked_source_clean": True}))
        self.assertFalse(should_publish({"verdict": "PASS", "cleanup_verified": True,
                                         "tracked_source_clean": False}))


class ProductIsolationTests(unittest.TestCase):
    def test_lab_routes_and_agent_are_absent_from_product_sources(self):
        for relative in ("runtime/business_server.py", "chakravyuh/business.py",
                         "runtime/authorization_server.py", "runtime/evidence_server.py",
                         "runtime/session_server.py", "runtime/data_executor.py"):
            text = (ROOT / relative).read_text()
            for marker in ("/lab/agent", "/lab/exec", "adv_agent", "adv_business",
                           "adversarial_v2"):
                self.assertNotIn(marker, text, relative)

    def test_product_images_do_not_copy_lab_sources(self):
        for relative in ("runtime/Evidence.Dockerfile", "runtime/Dockerfile",
                         "runtime/PQC.Dockerfile", "runtime/Guard.Dockerfile"):
            text = (ROOT / relative).read_text()
            for marker in ("adv_agent", "adv_business", "adv_driver", "adversarial_v2"):
                self.assertNotIn(marker, text, relative)
        sibling = (ROOT / "runtime/AdvBusiness.Dockerfile").read_text()
        self.assertIn("runtime/adv_agent.py", sibling)
        self.assertIn("runtime.adv_business", sibling)

    def test_harness_is_excluded_from_image_context(self):
        ignore = (ROOT / ".dockerignore").read_text().splitlines()
        self.assertIn("chakravyuh/adversarial_v2.py", ignore)
        self.assertNotIn("!chakravyuh/adversarial_v2.py", ignore)
        self.assertIn("!runtime/adv_agent.py", ignore)

    def test_overlay_is_lab_only_and_internal(self):
        text = (ROOT / "runtime/adv-v2-compose.yaml").read_text()
        self.assertNotIn("ports:", text)
        self.assertNotIn("privileged: true", text)
        self.assertIn("internal: true", text)
        self.assertIn("business-a:", text)
        self.assertIn("baseline-a:", text)
        product = (ROOT / "runtime/business-compose.yaml").read_text()
        self.assertNotIn("adv_lab", product)
        self.assertNotIn("adv-v2", product)

    def test_overlay_does_not_touch_authorizer_or_product_services(self):
        text = (ROOT / "runtime/adv-v2-compose.yaml").read_text()
        for forbidden in ("authorizer:", "edge:", "business-b:", "baseline-b:",
                          "protected-db:", "baseline-db:"):
            self.assertNotIn(forbidden, text)


class CommittedEvidenceTests(unittest.TestCase):
    def setUp(self):
        from chakravyuh.adversarial_v2 import verify_artifact
        self.artifact = ROOT / "docs" / "evidence" / "adversarial-validation-v2-data.json"
        self.public = ROOT / "docs" / "evidence" / "adversarial-validation-v2-signing.pub"
        if not self.artifact.exists():
            self.skipTest("V2 artifact not generated")
        self.verify_artifact = verify_artifact

    def test_committed_artifact_signature_and_claims(self):
        value = self.verify_artifact(self.artifact, self.public)
        self.assertEqual(value["stage"], "V2")
        self.assertEqual(value["verdict"], "PASS")
        self.assertEqual(value["product_acceptance"], "NOT TESTED")
        self.assertEqual(len(value["pairs"]), 10)
        self.assertTrue(value["tracked_source_clean"])
        self.assertTrue(value["cleanup_verified"])
        self.assertFalse(value["r7_gates_changed"])

    def test_committed_source_inputs_match_recorded_revision(self):
        """The V2 artifact binds its recorded revision, not a moving tree.

        V3 extends the same sibling (`runtime/adv_business.py`) with a guarded
        profile switch. Later reviewed PRs also changed
        `chakravyuh/credential_inventory.py` (R4 retirement and DRONA cohort
        history), `chakravyuh/business_lab.py` (third-party Compose overlay
        ordering and readiness) and `runtime/authorization_server.py` (the
        demonstration-release rehearsal keeps an idle downstream connection for
        five seconds instead of one; connection liveness only, no admission,
        budget or authorization change). The retained V2 artifact must keep
        binding its recorded source, so those declared files are checked against
        the recorded revision and every other input is additionally required to
        match the working tree. This mirrors the V1 precedent for
        later-extended files.
        """
        import hashlib
        import subprocess
        value = self.verify_artifact(self.artifact, self.public)
        revision = value["source_revision"]
        # Demonstration release: the business and authorizer fixtures keep
        # downstream connections through the 1 s rehearsal cadence (liveness
        # only; authorization, budgets and deadlines are unchanged).
        extended_by_later = {"runtime/adv_business.py", ".dockerignore",
                             "chakravyuh/credential_inventory.py",
                             "chakravyuh/business_lab.py",
                             "runtime/authorization_server.py",
                             "runtime/business_server.py"}
        from tests.demonstration_source_pins import QUALIFIED_FIXTURE_SHA256
        for relative, digest in value["source_inputs"].items():
            blob = subprocess.run(["git", "-C", str(ROOT), "show", f"{revision}:{relative}"],
                                  capture_output=True, check=True).stdout
            self.assertEqual(hashlib.sha256(blob).hexdigest(), digest, relative)
            if relative not in extended_by_later:
                self.assertEqual(hashlib.sha256((ROOT / relative).read_bytes()).hexdigest(),
                                 QUALIFIED_FIXTURE_SHA256.get(relative, digest), f"{relative} (current tree)")
        self.assertTrue(extended_by_later <= set(value["source_inputs"]))

    def test_committed_artifact_contains_no_local_paths_or_capabilities(self):
        text = self.artifact.read_text()
        self.assertNotIn("/home/", text)
        self.assertNotIn("client_token", text)
        self.assertNotIn("private-", text)


if __name__ == "__main__":
    unittest.main()
