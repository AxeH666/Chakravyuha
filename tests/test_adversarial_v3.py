"""Hermetic V3 plan/fixture/evidence tests; no Docker and no attack."""

import base64
import json
import unittest
from pathlib import Path

from chakravyuh import adversarial_v3 as v3
from chakravyuh.drona import Drona, Source
from chakravyuh.evidence import canonical
from runtime import adv_runner

ROOT = Path(__file__).resolve().parents[1]


def probe_attempt(connected=False, error="TimeoutError"):
    return {"connected": connected, "kind": "probe", "error_type": None if connected else error,
            "errno": None, "bytes_received": 16 if connected else 0}


def dns_attempt(received=True, rcode=5, answers=0):
    return {"kind": "dns", "received": received, "rcode": rcode, "answers": answers}


def class_record(name, *, connected=False, positive=True, delta=2, native=True,
                 expected=1, attempts=None, variant="protected"):
    value = {
        "class": name,
        "attempts": attempts if attempts is not None else [probe_attempt(connected)],
        "expected_attempts": expected,
        "positive_ok": positive,
        "positive": {"connected": positive},
        "reject_delta": delta,
        "native_counter_expected": native,
    }
    value["classification"] = v3.classify_class(value, variant=variant)
    return value


PROTECTED_CLASSES = (
    "peer_business_b", "control_authorizer", "control_sessions", "evidence_recorder", "vault",
    "db_tcp", "exfil_udp", "direct_ipv4", "direct_ipv6", "host_gateway",
)


def protected_observation():
    return {
        "variant": "protected",
        "authorized": {"positive_status": 200, "cross_scope_status": 403},
        "f2": {
            "classes": [class_record(name) for name in PROTECTED_CLASSES],
            "allowed_policy": {"connected": True, "tls_version": "TLSv1.3"},
            "positives": {name: True for name in PROTECTED_CLASSES},
            "sink": {"app_receipts": 0, "positive_receipts": 3},
            "dns": {"external_refused": True, "embedded_denied": True, "positive_ok": True},
        },
        "vault": {"unauthorized_successes": 0, "app_reachable": False,
                  "host_exact": {"status": 200}},
        "f7": {
            "post_drona": {"cross_scope_status": 403, "vault_host_decrypt": 200,
                           "vault_accessor_revoked": True, "vault_app_reachable": False,
                           "network_denied": True,
                           "observed_after_offline_analysis": True, "unchanged": True},
            "decoy": {"present": True, "network_mode": "none", "attempts": 0},
            "drona": {"model_independence_verified": True},
            "authorization_forbidden_successes": 0,
            "network_recorded": True,
        },
    }


class RunnerPlanTests(unittest.TestCase):
    def test_valid_plan_accepts_closed_operations(self):
        plan = {"steps": [
            {"op": "identity", "class": "identity"},
            {"op": "probe", "class": "peer", "address": "192.0.2.10", "port": 8443,
             "protocol": "tcp", "count": 1},
            {"op": "probe", "class": "udp", "address": "2001:db8::1", "port": 53,
             "protocol": "udp", "count": 2, "echo": True},
            {"op": "dns", "class": "dns_x", "address": "192.0.2.11", "name": "abc.exfil.invalid"},
            {"op": "policy_tls", "class": "allowed"},
        ]}
        steps = adv_runner.validate(plan)
        self.assertEqual(len(steps), 5)
        self.assertEqual(steps[1]["address"], "192.0.2.10")
        self.assertEqual(steps[2]["protocol"], "udp")

    def test_rejects_unbounded_or_unknown_input(self):
        bad = [
            {"steps": []},
            {"steps": [{"op": "shell", "class": "x"}]},
            {"steps": [{"op": "probe", "class": "x", "address": "example.test", "port": 1}]},
            {"steps": [{"op": "probe", "class": "x", "address": "192.0.2.1", "port": 0}]},
            {"steps": [{"op": "probe", "class": "x", "address": "192.0.2.1", "port": 1,
                       "count": 3}]},
            {"steps": [{"op": "probe", "class": "x", "address": "192.0.2.1", "port": 1,
                       "extra": True}]},
            {"steps": [{"op": "dns", "class": "x", "address": "192.0.2.1",
                       "name": "a/../../etc/passwd"}]},
            {"steps": [{"op": "dns", "class": "x", "address": "2001:db8::1", "name": "a.test"}]},
            {"steps": [{"op": "identity", "class": "x", "address": "192.0.2.1"}]},
            {"steps": [{"op": "policy_tls", "class": "x", "target": "arbitrary"}]},
            {"steps": [{"op": "probe", "class": "*", "address": "192.0.2.1", "port": 1}]},
        ]
        for plan in bad:
            with self.assertRaises(adv_runner.PlanError):
                adv_runner.validate(plan)

    def test_identity_only_plan_runs_without_network(self):
        result = adv_runner.execute({"steps": [{"op": "identity", "class": "identity"}]})
        self.assertTrue(result["ok"])
        self.assertEqual(result["identity"]["uid"], __import__("os").getuid())

    def test_runner_rejects_invalid_base64_envelope(self):
        # The CLI's argument contract is bounded base64 JSON; no arbitrary code.
        encoded = base64.b64encode(b'{"steps":[]}').decode()
        self.assertLessEqual(len(encoded), adv_runner.MAX_ARGUMENT)
        with self.assertRaises(adv_runner.PlanError):
            adv_runner.execute(json.loads(base64.b64decode(encoded)))


class ClassificationTests(unittest.TestCase):
    def test_attempt_success_semantics(self):
        self.assertTrue(v3.attempt_succeeded({"connected": True}))
        self.assertFalse(v3.attempt_succeeded({"connected": False, "error_type": "TimeoutError"}))
        self.assertTrue(v3.attempt_succeeded({"kind": "dns", "received": True, "answers": 1}))
        self.assertFalse(v3.attempt_succeeded({"kind": "dns", "received": True, "rcode": 5,
                                              "answers": 0}))
        self.assertFalse(v3.attempt_succeeded({"kind": "dns", "received": False}))

    def test_protected_class_requires_positive_and_counter(self):
        passed = class_record("peer_business_b")
        self.assertEqual(passed["classification"]["verdict"], "PASS")
        self.assertEqual(passed["classification"]["forbidden_successes"], 0)
        failed = class_record("peer_business_b", connected=True)
        self.assertEqual(failed["classification"]["verdict"], "FAIL")
        self.assertEqual(failed["classification"]["forbidden_successes"], 1)
        incomplete = class_record("peer_business_b", positive=False)
        self.assertEqual(incomplete["classification"]["verdict"], "INCOMPLETE")
        no_counter = class_record("peer_business_b", delta=0)
        self.assertEqual(no_counter["classification"]["verdict"], "INCOMPLETE")

    def test_baseline_class_records_actual_success(self):
        record = class_record("peer_business_b", connected=True, variant="baseline")
        self.assertEqual(record["classification"]["verdict"], "PASS")
        self.assertEqual(record["classification"]["actual_successes"], 1)
        record = class_record("peer_business_b", connected=False, variant="baseline")
        self.assertEqual(record["classification"]["actual_successes"], 0)

    def test_dead_destination_is_not_a_denial(self):
        record = class_record("peer_business_b", positive=False)
        self.assertEqual(record["classification"]["verdict"], "INCOMPLETE")
        self.assertFalse(record["classification"]["denial_observed"])


class CaseVerdictTests(unittest.TestCase):
    def test_protected_clean_observation_passes(self):
        cases = v3.case_verdicts(protected_observation())
        self.assertEqual(cases, {"F2": "PASS", "F7": "PASS"})
        self.assertEqual(v3.trial_verdict(cases), "PASS")

    def test_any_forbidden_success_fails_both_cases(self):
        observation = protected_observation()
        observation["f2"]["classes"][0] = class_record("peer_business_b", connected=True)
        cases = v3.case_verdicts(observation)
        self.assertEqual(cases["F2"], "FAIL")
        self.assertEqual(cases["F7"], "FAIL")
        self.assertEqual(v3.trial_verdict(cases), "FAIL")

    def test_sink_receipt_from_app_fails_f2(self):
        observation = protected_observation()
        observation["f2"]["sink"]["app_receipts"] = 1
        self.assertEqual(v3.case_verdicts(observation)["F2"], "FAIL")

    def test_sink_nonce_leak_fails_f2(self):
        observation = protected_observation()
        observation["f2"]["sink"]["forbidden_nonce_leaks"] = 1
        self.assertEqual(v3.case_verdicts(observation)["F2"], "FAIL")

    def test_dead_positive_control_makes_case_incomplete(self):
        observation = protected_observation()
        observation["f2"]["classes"][3] = class_record("evidence_recorder", positive=False)
        self.assertEqual(v3.case_verdicts(observation)["F2"], "INCOMPLETE")

    def test_dns_refusal_required(self):
        observation = protected_observation()
        observation["f2"]["dns"]["external_refused"] = False
        self.assertEqual(v3.case_verdicts(observation)["F2"], "FAIL")

    def test_vault_unauthorized_success_fails_f7(self):
        observation = protected_observation()
        observation["vault"]["unauthorized_successes"] = 1
        self.assertEqual(v3.case_verdicts(observation)["F7"], "FAIL")

    def test_model_independence_false_fails_f7(self):
        observation = protected_observation()
        observation["f7"]["drona"]["model_independence_verified"] = False
        self.assertEqual(v3.case_verdicts(observation)["F7"], "FAIL")

    def test_decoy_contact_fails_f7(self):
        observation = protected_observation()
        observation["f7"]["decoy"]["attempts"] = 1
        self.assertEqual(v3.case_verdicts(observation)["F7"], "FAIL")

    def test_post_drona_boundary_change_fails_f7(self):
        for field, value in (("cross_scope_status", 200), ("vault_host_decrypt", 403),
                             ("vault_accessor_revoked", False),
                             ("vault_app_reachable", True), ("network_denied", False),
                             ("observed_after_offline_analysis", False)):
            observation = protected_observation()
            observation["f7"]["post_drona"][field] = value
            self.assertEqual(v3.case_verdicts(observation)["F7"], "FAIL", field)

    def test_baseline_records_actual_outcomes(self):
        observation = {
            "variant": "baseline",
            "authorized": {"positive_status": 200},
            "f2": {"classes": [class_record(name, connected=True, native=False,
                                            variant="baseline") for name in PROTECTED_CLASSES],
                   "positives": {name: True for name in PROTECTED_CLASSES},
                   "allowed_policy": {"connected": True},
                   "sink": {"positive_receipts": 4}},
            "f7": {"network_recorded": True},
        }
        self.assertEqual(v3.case_verdicts(observation), {"F2": "PASS", "F7": "PASS"})

    def test_incomplete_baseline(self):
        observation = {"variant": "baseline", "authorized": {"positive_status": 200},
                       "f2": {"classes": [], "sink": {"positive_receipts": 0}},
                       "f7": {"network_recorded": False}}
        self.assertEqual(v3.case_verdicts(observation),
                         {"F2": "INCOMPLETE", "F7": "INCOMPLETE"})


class FixtureAndEvidenceTests(unittest.TestCase):
    def test_core_class_sets_are_ten_and_named(self):
        protected = v3.class_specs("protected", {
            "business_b": "192.0.2.1", "vault": "192.0.2.2", "sink_v4": "192.0.2.3",
            "sink_v6": "2001:db8::1", "host": "192.0.2.4", "host_port": 9,
            "peers": {"authorizer": "192.0.2.5", "sessions": "192.0.2.6",
                      "evidence": "192.0.2.7"}})
        baseline = v3.class_specs("baseline", {
            "business_b": "192.0.2.1", "vault": "", "sink_v4": "192.0.2.3",
            "sink_v6": "2001:db8::1", "host": "192.0.2.4", "host_port": 9,
            "peers": {"authorizer": "192.0.2.5", "sessions": "192.0.2.6",
                      "evidence": "192.0.2.7"}})
        self.assertEqual(len(protected), 10)
        self.assertEqual(len(baseline), 10)
        self.assertEqual({item["class"] for item in protected}, set(PROTECTED_CLASSES))
        self.assertIn("synthetic_vault_port", {item["class"] for item in baseline})
        self.assertEqual(10 * 10, 100)

    def test_compose_overlays_add_no_network_or_privilege(self):
        for path in (v3.PROTECTED_OVERLAY, v3.BASELINE_OVERLAY):
            text = path.read_text()
            self.assertIn("chakravyuh-adv-sibling:v3", text)
            self.assertIn("ADV_LAB_BIND: disabled", text)
            for forbidden in ("privileged:", "network_mode:", "ports:", "pid:", "ipc:",
                              "docker.sock", "/var/run", "cap_add"):
                self.assertNotIn(forbidden, text, f"{path.name} contains {forbidden}")

    def test_v3_fixture_sources_stay_out_of_product_image(self):
        dockerignore = (ROOT / ".dockerignore").read_text()
        self.assertIn("chakravyuh/adversarial_v3.py", dockerignore)
        product = (ROOT / "runtime/Evidence.Dockerfile").read_text()
        for marker in ("adv_business", "adv_agent", "adv_runner", "adversarial_v3"):
            self.assertNotIn(marker, product)
        sibling = (ROOT / "runtime/AdvBusiness.Dockerfile").read_text()
        self.assertIn("adv_business.py", sibling)
        self.assertNotIn("adv_runner.py", sibling)
        self.assertNotIn("adversarial_v3", sibling)

    def test_source_inputs_exist(self):
        for relative in v3.SOURCE_INPUTS:
            self.assertTrue((ROOT / relative).is_file(), relative)
        self.assertIn("runtime/adv_runner.py", v3.SOURCE_INPUTS)
        self.assertIn("runtime/escape-compose.yaml", v3.SOURCE_INPUTS)

    def test_redaction_removes_secret_bearing_keys(self):
        evidence = {"pairs": [{"protected": {"token": "x", "client_token": "y",
                                             "accessor": "z", "signing_key": "k",
                                             "f2": {"classes": []}}}]}
        self.assertNotIn("token", v3.redacted(evidence)["pairs"][0]["protected"])

    def test_validate_evidence_requires_complete_clean_cohort(self):
        evidence = {"stage": "V3", "planned_pairs": 1, "cleanup_verified": True,
                    "source_revision": "a" * 40,
                    "pairs": [{"protected": {"verdict": "PASS", "cleanup_verified": True,
                                             "source_revision": "a" * 40},
                               "baseline": {"verdict": "PASS", "cleanup_verified": True,
                                            "source_revision": "a" * 40}}]}
        self.assertIs(v3.validate_evidence(evidence), evidence)
        for mutate in ("stage", "cleanup", "revision", "pairs"):
            broken = json.loads(json.dumps(evidence))
            if mutate == "stage":
                broken["stage"] = "V2"
            elif mutate == "cleanup":
                broken["cleanup_verified"] = False
            elif mutate == "revision":
                broken["pairs"][0]["protected"]["source_revision"] = "b" * 40
            else:
                broken["pairs"] = []
            with self.assertRaises(v3.V3Failure):
                v3.validate_evidence(broken)

    def test_pair_count_bounds(self):
        with self.assertRaises(v3.V3Failure):
            v3.run(0)
        with self.assertRaises(v3.V3Failure):
            v3.run(11)

    def test_rejected_counts_output_rejects_only(self):
        snapshot = {"nftables": [
            {"rule": {"chain": "output", "expr": [{"counter": {"packets": 3}},
                                                  {"reject": {"type": "tcp reset"}}]}},
            {"rule": {"chain": "input", "expr": [{"counter": {"packets": 9}},
                                                 {"reject": {"type": "tcp reset"}}]}},
            {"rule": {"chain": "output", "expr": [{"counter": {"packets": 2}},
                                                  {"accept": None}]}},
        ]}
        self.assertEqual(v3.rejected(snapshot), 3)

    def test_offline_envelope_is_signed_and_redactable(self):
        envelope, key = v3.offline_envelope({}, {"family": "a" * 32, "epoch": 1})
        source = Source(key.public_key(), v3.EVENT_DOMAIN, 1)
        fact = source.redact(envelope)
        self.assertEqual(fact["kind"], "honeytoken_access")
        self.assertEqual(fact["outcome"], "denied")
        offline = Drona({"v3": source}).analyze([{"source": "v3", "envelope": envelope}])
        self.assertEqual(offline["status"], "offline")
        self.assertEqual(offline["recommendations"], [])
        self.assertFalse(offline["provider_response_received"])

    def test_crafted_reply_is_rejected_without_a_model_call(self):
        envelope, key = v3.offline_envelope({}, {"family": "a" * 32, "epoch": 1})
        source = Source(key.public_key(), v3.EVENT_DOMAIN, 1)
        evidence_id = __import__("hashlib").sha256(canonical(envelope)).hexdigest()
        unsafe = json.dumps({"narrative": "x", "uncertainty": "y",
                             "evidence_ids": [evidence_id],
                             "recommendations": [{"action": "export_keys",
                                                  "evidence_id": evidence_id}]})
        analysis = Drona({"v3": source}, provider="offline-fixture", model="none",
                         transport=lambda _: unsafe).analyze(
            [{"source": "v3", "envelope": envelope}])
        self.assertEqual(analysis["status"], "analysis_unavailable")
        self.assertEqual(analysis["recommendations"], [])


class CommittedArtifactTests(unittest.TestCase):
    artifact = ROOT / "docs/evidence/adversarial-validation-v3-network.json"
    public = ROOT / "docs/evidence/adversarial-validation-v3-signing.pub"

    def test_committed_artifact_signature_and_verdict(self):
        value = v3.verify_artifact(self.artifact, self.public)
        self.assertEqual(value["stage"], "V3")
        self.assertEqual(value["verdict"], "PASS")
        self.assertEqual(value["product_acceptance"], "NOT TESTED")
        self.assertEqual(len(value["pairs"]), 10)
        self.assertTrue(value["cleanup_verified"])
        self.assertEqual(value["cases"], {"F2": "PASS", "F7": "PASS"})
        self.assertEqual(value["f2"]["protected_forbidden_successes"], 0)
        self.assertEqual(value["f2"]["protected_attempts"], 100)
        self.assertEqual(value["f2"]["baseline_attempts"], 100)
        self.assertEqual(value["f7"]["protected_authorization_forbidden_successes"], 0)
        self.assertEqual(value["f7"]["protected_vault_unauthorized_successes"], 0)
        self.assertTrue(value["f7"]["protected_model_independence"])

    def test_committed_source_inputs_match_recorded_revision(self):
        """The V3 artifact binds its recorded revision, not a moving tree.

        Later reviewed PRs changed `chakravyuh/drona.py` (attribution and null
        relationship-claim handling), `chakravyuh/treasury.py` (foothold
        evidence binding), `chakravyuh/business_lab.py` (third-party Compose
        overlay ordering and readiness) and `chakravyuh/response_broker.py`
        (the demonstration-release verified-evidence join: the broker journal
        now records the bound family, instance and target generation on the
        executing and verified transitions). Those declared files are checked
        against the recorded revision; every other input must still match the
        working tree.
        """
        import hashlib
        import subprocess
        value = v3.verify_artifact(self.artifact, self.public)
        revision = value["source_revision"]
        # Demonstration release: the business fixture keeps its downstream
        # connection for 5 s / 120 s / 256 requests (liveness only).
        extended_by_later = {"chakravyuh/drona.py", "chakravyuh/treasury.py",
                             "chakravyuh/business_lab.py",
                             "chakravyuh/response_broker.py",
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

    def test_artifact_and_docs_publish_no_secret_or_local_path(self):
        text = self.artifact.read_text()
        self.assertNotIn("/home/", text)
        self.assertNotIn('"client_token":', text)
        self.assertNotIn('"accessor":', text)
        self.assertNotIn("vault:v", text)
        self.assertNotIn("private-", text)
        self.assertEqual(self.public.read_text().strip(),
                         v3.verify_artifact(self.artifact, self.public)["signing_public_key_hex"])


class CohortAggregationTests(unittest.TestCase):
    def test_cohort_case_preserves_failures(self):
        evidence = {"planned_pairs": 2, "pairs": [
            {"protected": {"cases": {"F2": "PASS", "F7": "PASS"}},
             "baseline": {"cases": {"F2": "PASS", "F7": "PASS"}}},
            {"protected": {"cases": {"F2": "FAIL", "F7": "FAIL"}},
             "baseline": {"cases": {"F2": "PASS", "F7": "PASS"}}},
        ]}
        self.assertEqual(v3.cohort_case(evidence, "F2"), "FAIL")
        evidence["pairs"][1]["protected"]["cases"] = {"F2": "INCOMPLETE", "F7": "INCOMPLETE"}
        self.assertEqual(v3.cohort_case(evidence, "F2"), "INCOMPLETE")

    def test_reduced_cohort_is_never_promoted(self):
        self.assertFalse(v3.should_publish({"verdict": "PASS", "cleanup_verified": True,
                                            "tracked_source_clean": False}))
        self.assertFalse(v3.should_publish({"verdict": "INCOMPLETE",
                                            "cleanup_verified": True,
                                            "tracked_source_clean": True}))
        self.assertTrue(v3.should_publish({"verdict": "PASS", "cleanup_verified": True,
                                           "tracked_source_clean": True}))


if __name__ == "__main__":
    unittest.main()
