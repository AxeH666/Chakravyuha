"""Candidate acceptance-pack verification, negatives and fresh-checkout replay.

The committed pack is a second release-manifest-v1 evidence set. These tests
do not establish custody; they prove that the share-safe pack verifies from a
fresh worktree without ignored local state and that the verifier fails closed
on the required mutations.
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from chakravyuh import exhibition
from chakravyuh import release_manifest as manifest

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "docs/evidence/candidate-manifest.json"
EXPECT = ROOT / "docs/evidence/candidate-expectations.json"
PINS = ROOT / "docs/evidence/candidate-pins.json"
PUBLIC = ROOT / "docs/evidence/release-manifest.pub"
SUMMARY = ROOT / "docs/evidence/candidate-evidence-summary.json"
INVENTORY = ROOT / "docs/evidence/candidate-attempt-inventory.json"


def read(path):
    return json.loads(Path(path).read_text())


def pin_arguments(pins):
    values = []
    for identifier, pin in sorted(pins.items()):
        value = pin["public_key_sha256"]
        if pin.get("checkpoint_sha256"):
            value += ":" + pin["checkpoint_sha256"]
        values.extend(["--pin", f"{identifier}={value}"])
    return values


class CommittedCandidatePackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pins_record = read(PINS)
        cls.pins = cls.pins_record["artifact_pins"]
        cls.expected = read(EXPECT)
        cls.public_key = manifest.Ed25519PublicKey.from_public_bytes(
            manifest._public_key_bytes(PUBLIC.read_bytes()))

    def verify(self, path=PACK):
        return manifest.verify_manifest(
            path, self.public_key, self.pins, root=ROOT,
            expected=self.expected)

    def test_candidate_manifest_verifies(self):
        result = self.verify()
        self.assertEqual(result["result"], "PASS", result["reasons"])
        self.assertEqual(result["product_acceptance"], "INCOMPLETE")
        self.assertEqual(result["custody"],
                         "not established by this verifier")
        self.assertTrue(all(result["checks"].values()))

    def test_pins_record_binds_the_committed_pack(self):
        self.assertEqual(
            self.pins_record["candidate_manifest_sha256"],
            hashlib.sha256(PACK.read_bytes()).hexdigest())
        self.assertEqual(
            self.pins_record["candidate_expectations_sha256"],
            hashlib.sha256(EXPECT.read_bytes()).hexdigest())
        self.assertEqual(
            self.pins_record["manifest_public_key_sha256"],
            hashlib.sha256(manifest._public_key_bytes(
                PUBLIC.read_bytes())).hexdigest())
        value = read(PACK)["value"]
        self.assertEqual(value["pins"], self.pins)
        self.assertEqual(value["source"],
                         self.pins_record["source"])
        record = (ROOT / "docs/audits/CANDIDATE_TRUST_PINS.md").read_text()
        for digest in (self.pins_record["candidate_manifest_sha256"],
                       self.pins_record["candidate_expectations_sha256"],
                       self.pins_record["manifest_public_key_sha256"]):
            self.assertIn(digest, record)

    def test_expected_sets_match_manifest(self):
        value = read(PACK)["value"]
        self.assertEqual(self.expected["artifacts"],
                         [item["id"] for item in value["artifacts"]])
        self.assertEqual(self.expected["attempts"],
                         [item["id"] for item in value["attempts"]])
        self.assertEqual(self.expected["retained_failures"],
                         [item["id"] for item in value["retained_failures"]])
        self.assertEqual(len(value["artifacts"]), 20)
        self.assertEqual(len(value["attempts"]), 14)
        self.assertEqual(len(value["retained_failures"]), 15)

    def test_inventory_and_summary_counts_agree(self):
        inventory = read(INVENTORY)
        summary = read(SUMMARY)
        self.assertEqual(inventory["counts"]["candidate_attempts"],
                         len(inventory["candidate_attempts"]))
        self.assertEqual(inventory["counts"]["retained_failures"],
                         len(inventory["retained_failures"]))
        self.assertEqual(inventory["counts"]["retained_historical_attempts"],
                         summary["case_counts"]
                         ["component3_retained_package4_attempts"])
        self.assertEqual(summary["case_counts"]["component6_clauses"], 30)
        self.assertEqual(summary["case_counts"]["component6_clause_status"],
                         {"verified": 8, "partial": 19, "not_claimed": 3})
        self.assertEqual(summary["recording_status"]["state"],
                         "NOT PRODUCED")

    def test_fresh_worktree_reproduces_without_local_state(self):
        directory = tempfile.mkdtemp(
            prefix="candidate-fresh-", dir="/tmp/opencode")
        Path(directory).rmdir()
        try:
            subprocess.run(
                ["git", "-C", str(ROOT), "worktree", "add", "--detach",
                 directory, "HEAD"],
                check=True, capture_output=True, text=True, timeout=120)
            worktree = Path(directory)
            self.assertFalse((worktree / ".local").exists())
            env = dict(os.environ)
            env["PYTHONPATH"] = str(worktree)
            result = subprocess.run(
                [sys.executable, "-m", "chakravyuh.release_manifest",
                 "verify", "docs/evidence/candidate-manifest.json",
                 "--public-key", "docs/evidence/release-manifest.pub",
                 "--expect", "docs/evidence/candidate-expectations.json",
                 *pin_arguments(self.pins)],
                cwd=worktree, env=env, capture_output=True, text=True,
                timeout=180)
            self.assertEqual(result.returncode, 0,
                             result.stdout + result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["result"], "PASS", payload["reasons"])
            self.assertFalse((worktree / ".local").exists())
        finally:
            subprocess.run(
                ["git", "-C", str(ROOT), "worktree", "remove", "--force",
                 directory],
                capture_output=True, text=True, timeout=120)


class CandidateVerifierNegativeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(
            dir="/tmp/opencode", prefix="candidate-negative-")
        self.root = Path(self.temporary.name)
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)
        (self.root / "key.pub").write_bytes(self.public)
        (self.root / "contracts").mkdir()
        (self.root / "contracts/acceptance-v1.json").write_text("{}\n")
        (self.root / "uv.lock").write_text("lock\n")
        (self.root / "pyproject.toml").write_text("project\n")
        signed = {"product_acceptance": "INCOMPLETE",
                  "run_id": "a" * 32, "record": "fixture"}
        (self.root / "signed.json").write_text(json.dumps({
            "value": signed,
            "signature": self.key.sign(
                exhibition.DOMAIN + manifest.canonical(signed)).hex()}))
        evidence = {"retained_failures": [{"id": "fixture-1",
                                           "result": "FAILED"}]}
        (self.root / "evidence.json").write_text(json.dumps(evidence))
        self.subprocess(["git", "init", "-q"])
        self.subprocess(["git", "config", "user.email", "test@example.invalid"])
        self.subprocess(["git", "config", "user.name", "test"])
        self.subprocess(["git", "add", "."])
        self.subprocess(["git", "commit", "-qm", "fixture"])
        self.source = manifest.source_binding(self.root)
        key_sha = hashlib.sha256(self.public).hexdigest()
        self.artifacts = [
            {"id": "signed", "path": "signed.json", "kind": "signed_native",
             "source": "primary_signed",
             "source_revision": self.source["commit"],
             "run_id": "a" * 32, "verify": "ed25519",
             "domain": "exhibition", "public_key_path": "key.pub",
             "public_key_sha256": key_sha},
            {"id": "evidence", "path": "evidence.json",
             "kind": "redacted_summary", "source": "redacted_derivative",
             "source_revision": self.source["commit"]},
        ]
        self.pins = {"signed": {"public_key_sha256": key_sha}}
        self.replay_value = {"mode": "RECORDED_EVIDENCE_REPLAY",
                             "fixture": True}
        self.expected = {"artifacts": ["signed", "evidence"],
                         "attempts": ["fixture-a", "fixture-b"],
                         "retained_failures": ["fixture-failure"]}
        self.build()

    def tearDown(self):
        self.temporary.cleanup()

    def subprocess(self, command):
        return subprocess.run(command, cwd=self.root, check=True,
                              capture_output=True, text=True, timeout=60)

    def build(self):
        failure = {"id": "fixture-failure", "artifact": "evidence",
                   "pointer": "retained_failures", "index": 0,
                   "sha256": manifest.digest(
                       read(self.root / "evidence.json")
                       ["retained_failures"][0])}
        self.value = manifest.build_manifest(
            self.root, self.key,
            source=self.source,
            artifacts=self.artifacts,
            artifacts_required=["signed", "evidence"],
            attempts=[
                {"id": "fixture-a", "status": "PASS",
                 "started_ns": 1, "finished_ns": 2},
                {"id": "fixture-b", "status": "PASS",
                 "started_ns": 3, "finished_ns": 4}],
            attempts_required=["fixture-a", "fixture-b"],
            chronology=["fixture-a", "fixture-b"],
            retained_failures=[failure],
            recipe={"commands": ["verify"], "notes": ["fixture"]},
            pins=self.pins,
            configuration={
                "contract": {"path": "contracts/acceptance-v1.json",
                             "sha256": "0" * 64},
                "dependencies": [
                    {"path": "uv.lock", "sha256": "0" * 64},
                    {"path": "pyproject.toml", "sha256": "0" * 64}],
                "images": [{"reference": "fixture:test",
                            "digest": "sha256:" + "0" * 64}]},
            fixtures={"fixture": "candidate-negative"},
            limits=["fixture only"],
            replay={"result_sha256": manifest.digest(self.replay_value),
                    "mode": "RECORDED_EVIDENCE_REPLAY"},
        )
        self.path = self.root / "manifest.json"
        write(self.path, self.value)

    def verify(self, path=None, pins=None, expected=None):
        return manifest.verify_manifest(
            path or self.path, self.key.public_key(),
            self.pins if pins is None else pins, root=self.root,
            expected=self.expected if expected is None else expected,
            replay=lambda: self.replay_value)

    def resign(self, mutator):
        value = json.loads(json.dumps(self.value["value"]))
        mutator(value)
        path = self.root / "mutated.json"
        write(path, {"value": value,
                     "signature": self.key.sign(
                         manifest.DOMAIN
                         + manifest.canonical(value)).hex()})
        return path

    def assert_rejected(self, path, reason, **kwargs):
        result = self.verify(path, **kwargs)
        self.assertEqual(result["result"], "FAILED")
        self.assertTrue(any(reason in item for item in result["reasons"]),
                        result["reasons"])

    def test_positive_control(self):
        result = self.verify()
        self.assertEqual(result["result"], "PASS", result["reasons"])

    def test_modified_artifact_fails(self):
        path = self.resign(
            lambda value: value["artifacts"][1].update(sha256="0" * 64))
        self.assert_rejected(path, "artifact hash mismatch")

    def test_substituted_identity_fails(self):
        path = self.resign(
            lambda value: value["artifacts"][0].update(run_id="b" * 32))
        self.assert_rejected(path, "signed identity mismatch")

    def test_missing_required_artifact_fails(self):
        def mutation(value):
            value["artifacts"].pop(1)
        self.assert_rejected(self.resign(mutation), "required artifact missing")

    def test_duplicate_artifact_fails(self):
        def mutation(value):
            value["artifacts"].append(json.loads(
                json.dumps(value["artifacts"][0])))
        self.assert_rejected(self.resign(mutation), "duplicate artifact id")

    def test_unsupported_schema_fails(self):
        path = self.resign(lambda value: value.update(schema="v2"))
        self.assert_rejected(path, "unsupported manifest schema")

    def test_replay_rollback_fails(self):
        path = self.resign(
            lambda value: value["replay"].update(result_sha256="0" * 64))
        self.assert_rejected(path, "replay result digest mismatch")

    def test_missing_pin_fails(self):
        self.assert_rejected(self.path, "trusted pin missing or mismatched",
                             pins={})

    def test_omitted_attempt_fails(self):
        path = self.resign(lambda value: value["attempts"].pop())
        self.assert_rejected(path, "required retained attempt missing")

    def test_corrupt_bytes_fail(self):
        path = self.root / "corrupt.json"
        path.write_text("{not json")
        self.assert_rejected(path, "invalid JSON document")

    def test_tampered_configuration_fails(self):
        path = self.resign(
            lambda value: value["configuration"]["contract"].update(
                sha256="0" * 64))
        self.assert_rejected(path, "configuration file hash mismatch")

    def test_rolled_back_source_fails(self):
        path = self.resign(
            lambda value: value["source"].update(commit="0" * 40))
        self.assert_rejected(path, "source binding mismatch")

    def test_dirty_source_fails(self):
        path = self.resign(
            lambda value: value["source"].update(dirty=True))
        self.assert_rejected(path, "source binding mismatch")

    def test_omitted_expectation_fails(self):
        expected = dict(self.expected,
                        artifacts=self.expected["artifacts"][:-1])
        self.assert_rejected(self.path, "expected artifacts mismatch",
                             expected=expected)


def write(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    unittest.main()
