"""Offline release-manifest build, verification and redacted export."""
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from chakravyuh import evidence
from chakravyuh import release_manifest as manifest
from chakravyuh.threat_radar import DOMAIN as RADAR_DOMAIN


def _sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class ManifestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="release-manifest-",
                                                     dir="/tmp/opencode")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.git("init")
        self.git("config", "user.email", "manifest@example.invalid")
        self.git("config", "user.name", "manifest")
        (self.root / "README.md").write_text("source\n")
        self.git("add", "README.md")
        self.git("commit", "-m", "source")

        evidence_dir = self.root / "evidence"
        evidence_dir.mkdir()
        self.artifact_key = Ed25519PrivateKey.generate()
        self.artifact_public = self.artifact_key.public_key().public_bytes_raw()
        (evidence_dir / "signed.pub").write_bytes(self.artifact_public)
        self.run_id = "a" * 32
        self.other_run_id = "b" * 32
        self.envelope = self.signed_value(
            {"component": "demo", "product_acceptance": "INCOMPLETE",
             "run_id": self.run_id})
        (evidence_dir / "signed.json").write_text(json.dumps(self.envelope))
        self.retained = {"run": "retained-1", "sha256": "c" * 64}
        (evidence_dir / "summary.json").write_text(json.dumps(
            {"component": "demo", "redacted": True, "retained": [self.retained]}))
        (evidence_dir / "checkpoint.json").write_text(json.dumps({"count": 1}))
        self.stream_key = Ed25519PrivateKey.generate()
        self.stream_public = self.stream_key.public_key().public_bytes_raw()
        (evidence_dir / "stream.pub").write_bytes(self.stream_public)
        self.stream_id = "d" * 32
        self.stream_checkpoint = evidence.signed(
            {"type": "checkpoint", "stream": self.stream_id,
             "count": 0, "head": "0" * 64}, self.stream_key)
        (evidence_dir / "stream-checkpoint.json").write_text(
            json.dumps(self.stream_checkpoint))
        (evidence_dir / "stream.json").write_text(json.dumps(
            {"schema_version": 1, "entries": [],
             "checkpoint": self.stream_checkpoint}))
        (self.root / "contracts").mkdir()
        (self.root / "contracts" / "acceptance-v1.json").write_text("{\"scope\":1}\n")
        (self.root / "uv.lock").write_text("lock\n")
        self.private_digest = "0" * 64
        self.git("add", "evidence", "contracts", "uv.lock")
        self.git("commit", "-m", "evidence")

        self.manifest_key = Ed25519PrivateKey.generate()
        self.manifest_public = self.manifest_key.public_key().public_bytes_raw()
        self.source = manifest.source_binding(self.root)
        self.key_sha = hashlib.sha256(self.artifact_public).hexdigest()
        self.checkpoint_sha = _sha(evidence_dir / "checkpoint.json")
        self.stream_key_sha = hashlib.sha256(self.stream_public).hexdigest()
        self.stream_checkpoint_sha = _sha(evidence_dir / "stream-checkpoint.json")
        self.replay_result = {"mode": "RECORDED_EVIDENCE_REPLAY", "signed": "PASS"}

    def git(self, *arguments):
        return subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "-C", str(self.root), *arguments],
            capture_output=True, text=True, check=True,
            env=manifest._git_environment(), timeout=60).stdout

    def signed_value(self, value):
        return {"value": value,
                "signature": self.artifact_key.sign(
                    RADAR_DOMAIN + manifest.canonical(value)).hex()}

    def artifacts(self, **overrides):
        base = [
            {
                "id": "signed", "path": "evidence/signed.json", "kind": "signed_native",
                "source": "primary_signed", "source_revision": self.source["commit"],
                "run_id": self.run_id, "verify": "ed25519", "domain": "threat_radar",
                "public_key_path": "evidence/signed.pub",
                "public_key_sha256": self.key_sha,
                "checkpoint_path": "evidence/checkpoint.json",
                "checkpoint_sha256": self.checkpoint_sha,
            },
            {
                "id": "summary", "path": "evidence/summary.json",
                "kind": "redacted_summary", "source": "redacted_derivative",
                "source_revision": self.source["commit"], "verify": "none",
            },
            {
                "id": "private", "path": "evidence/private.raw",
                "kind": "private_source", "source": "not_included",
                "source_revision": self.source["commit"], "included": False,
                "sha256": self.private_digest,
            },
            {
                "id": "stream", "path": "evidence/stream.json",
                "kind": "signed_native", "source": "primary_signed",
                "source_revision": self.source["commit"],
                "run_id": self.stream_id, "identity_field": "stream",
                "verify": "evidence_stream", "domain": "evidence",
                "public_key_path": "evidence/stream.pub",
                "public_key_sha256": self.stream_key_sha,
                "checkpoint_path": "evidence/stream-checkpoint.json",
                "checkpoint_sha256": self.stream_checkpoint_sha,
            },
        ]
        for artifact in base:
            artifact.update(overrides.get(artifact["id"], {}))
        return base

    def configuration(self):
        return {
            "contract": {"path": "contracts/acceptance-v1.json",
                         "sha256": "0" * 64},
            "dependencies": [{"path": "uv.lock", "sha256": "0" * 64}],
            "images": [{"reference": "chakravyuh-runtime:pr02",
                        "digest": "sha256:" + "a" * 64,
                        "note": "local image ID recorded at build time"}],
        }

    def build(self, **overrides):
        arguments = {
            "source": self.source,
            "artifacts": self.artifacts(**overrides.pop("artifacts", {})),
            "artifacts_required": ["signed", "summary", "private", "stream"],
            "attempts": [
                {"id": "run-1", "status": "PASS", "started_ns": 1, "finished_ns": 2},
                {"id": "run-2", "status": "FAILED", "started_ns": 3, "finished_ns": 4,
                 "note": "expected rejection of a corrupt input; retained"},
            ],
            "attempts_required": ["run-1", "run-2"],
            "chronology": ["run-1", "run-2"],
            "retained_failures": [
                {"id": "retained-1", "artifact": "summary",
                 "pointer": "retained", "index": 0,
                 "sha256": manifest.digest(self.retained)},
            ],
            "recipe": {"commands": [
                ".venv/bin/python -m chakravyuh.release_manifest verify "
                "docs/evidence/release-manifest.json "
                "--public-key docs/evidence/release-manifest.pub"],
                "notes": ["Pins are supplied from the reviewed release record."]},
            "pins": {"signed": {"public_key_sha256": self.key_sha,
                                "checkpoint_sha256": self.checkpoint_sha},
                     "stream": {"public_key_sha256": self.stream_key_sha,
                                "checkpoint_sha256": self.stream_checkpoint_sha}},
            "configuration": self.configuration(),
            "fixtures": {"browser": "chromium"},
            "limits": ["Characterization only; no independent custody."],
            "replay": {"result_sha256": manifest.digest(self.replay_result),
                       "mode": "RECORDED_EVIDENCE_REPLAY"},
        }
        arguments.update(overrides)
        return manifest.build_manifest(self.root, self.manifest_key, **arguments)

    def write(self, envelope):
        path = self.root / "manifest.json"
        path.write_text(json.dumps(envelope))
        return path

    def verify(self, path, **overrides):
        arguments = {
            "public_key": manifest.Ed25519PublicKey.from_public_bytes(
                self.manifest_public),
            "trusted_pins": {"signed": {"public_key_sha256": self.key_sha,
                                        "checkpoint_sha256": self.checkpoint_sha},
                             "stream": {"public_key_sha256": self.stream_key_sha,
                                        "checkpoint_sha256": self.stream_checkpoint_sha}},
            "root": self.root,
            "expected": {
                "artifacts": ["signed", "summary", "private", "stream"],
                "attempts": ["run-1", "run-2"],
                "retained_failures": ["retained-1"],
            },
            "replay": lambda: self.replay_result,
        }
        arguments.update(overrides)
        return manifest.verify_manifest(path, **arguments)

    def resign(self, envelope):
        value = envelope["value"]
        return {"value": value,
                "signature": self.manifest_key.sign(
                    manifest.DOMAIN + manifest.canonical(value)).hex()}

    def test_build_and_verify_pass(self):
        path = self.write(self.build())
        result = self.verify(path)
        self.assertEqual(result["result"], "PASS", result["reasons"])
        self.assertEqual(result["product_acceptance"], "INCOMPLETE")
        self.assertNotEqual(result["custody"], "established")

    def test_dirty_source_is_refused_at_build(self):
        dirty = dict(self.source, dirty=True)
        with self.assertRaisesRegex(manifest.ManifestError, "clean"):
            self.build(source=dirty)

    def test_unsupported_schema_is_refused(self):
        envelope = self.build()
        envelope["value"]["schema"] = "release-manifest-v2"
        result = self.verify(self.write(self.resign(envelope)))
        self.assertEqual(result["result"], "FAILED")
        self.assertIn("unsupported manifest schema", result["reasons"])

    def test_omitted_required_artifact_is_refused(self):
        envelope = self.build()
        envelope["value"]["artifacts"] = [
            artifact for artifact in envelope["value"]["artifacts"]
            if artifact["id"] != "summary"]
        result = self.verify(self.write(self.resign(envelope)))
        self.assertEqual(result["result"], "FAILED")
        self.assertIn("required artifact missing", result["reasons"])

    def test_omitted_retained_attempt_is_refused(self):
        envelope = self.build()
        envelope["value"]["attempts"] = [
            attempt for attempt in envelope["value"]["attempts"]
            if attempt["id"] != "run-2"]
        envelope["value"]["chronology"] = ["run-1"]
        result = self.verify(self.write(self.resign(envelope)))
        self.assertEqual(result["result"], "FAILED")
        self.assertIn("required retained attempt missing", result["reasons"])

    def test_wrong_checkpoint_is_refused(self):
        path = self.write(self.build())
        result = self.verify(path, trusted_pins={
            "signed": {"public_key_sha256": self.key_sha,
                       "checkpoint_sha256": self.checkpoint_sha},
            "stream": {"public_key_sha256": self.stream_key_sha,
                       "checkpoint_sha256": "b" * 64}})
        self.assertEqual(result["result"], "FAILED")
        self.assertTrue(any("trusted checkpoint" in reason for reason in result["reasons"]))

    def test_missing_trusted_pin_is_refused(self):
        path = self.write(self.build())
        result = self.verify(path, trusted_pins={})
        self.assertEqual(result["result"], "FAILED")
        self.assertTrue(any("trusted pin missing" in reason for reason in result["reasons"]))

    def test_missing_external_expectations_is_refused(self):
        path = self.write(self.build())
        result = self.verify(path, expected=None)
        self.assertEqual(result["result"], "FAILED")
        self.assertIn("external expectations missing", result["reasons"])

    def test_absent_pinned_artifact_is_refused(self):
        envelope = self.build()
        envelope["value"]["artifacts"] = [
            artifact for artifact in envelope["value"]["artifacts"]
            if artifact["id"] != "signed"]
        envelope["value"]["artifacts_required"] = [
            identifier for identifier in envelope["value"]["artifacts_required"]
            if identifier != "signed"]
        result = self.verify(self.write(self.resign(envelope)), expected={
            "artifacts": ["summary", "private", "stream"],
            "attempts": ["run-1", "run-2"],
            "retained_failures": ["retained-1"],
        })
        self.assertEqual(result["result"], "FAILED")
        self.assertIn("trusted pin for absent artifact", result["reasons"])

    def test_downgraded_signature_is_refused(self):
        envelope = self.build()
        artifact = next(item for item in envelope["value"]["artifacts"]
                        if item["id"] == "signed")
        for key in ("domain", "public_key_path", "public_key_sha256",
                    "checkpoint_path", "checkpoint_sha256"):
            artifact.pop(key, None)
        artifact["verify"] = "none"
        result = self.verify(self.write(self.resign(envelope)))
        self.assertEqual(result["result"], "FAILED")
        self.assertIn("signed artifact must be verified", result["reasons"])

    def test_oversized_artifact_is_refused(self):
        with patch.object(manifest, "MAX_BYTES", 64):
            with self.assertRaisesRegex(manifest.ManifestError, "artifact size"):
                self.build()

    def test_substituted_artifact_is_refused(self):
        path = self.write(self.build())
        (self.root / "evidence" / "signed.json").write_text(
            json.dumps({"value": {"component": "other"}, "signature": "00"}))
        result = self.verify(path)
        self.assertEqual(result["result"], "FAILED")
        self.assertTrue(any("artifact hash mismatch" in reason for reason in result["reasons"]))

    def test_corrupt_artifact_is_refused(self):
        path = self.write(self.build())
        (self.root / "evidence" / "summary.json").write_bytes(b"{")
        result = self.verify(path)
        self.assertEqual(result["result"], "FAILED")
        self.assertTrue(any("artifact hash mismatch" in reason for reason in result["reasons"]))

    def test_substituted_identity_is_refused(self):
        envelope = self.build()
        replacement = self.signed_value(
            {"component": "demo", "product_acceptance": "INCOMPLETE",
             "run_id": self.other_run_id})
        path = self.root / "evidence" / "signed.json"
        path.write_text(json.dumps(replacement))
        artifact = next(item for item in envelope["value"]["artifacts"]
                        if item["id"] == "signed")
        artifact["sha256"] = _sha(path)
        result = self.verify(self.write(self.resign(envelope)))
        self.assertEqual(result["result"], "FAILED")
        self.assertTrue(any("signed identity mismatch" in reason
                            for reason in result["reasons"]))

    def test_evidence_stream_chain_tamper_is_refused(self):
        envelope = self.build()
        path = self.root / "evidence" / "stream.json"
        bundle = json.loads(path.read_text())
        bundle["entries"] = [{}]
        path.write_text(json.dumps(bundle))
        artifact = next(item for item in envelope["value"]["artifacts"]
                        if item["id"] == "stream")
        artifact["sha256"] = _sha(path)
        result = self.verify(self.write(self.resign(envelope)))
        self.assertEqual(result["result"], "FAILED")
        self.assertTrue(any("evidence stream unverified" in reason
                            for reason in result["reasons"]))

    def test_tampered_configuration_is_refused(self):
        path = self.write(self.build())
        (self.root / "uv.lock").write_text("tampered\n")
        result = self.verify(path)
        self.assertEqual(result["result"], "FAILED")
        self.assertIn("configuration file hash mismatch", result["reasons"])

    def test_tampered_retained_failure_is_refused(self):
        path = self.write(self.build())
        (self.root / "evidence" / "summary.json").write_text(json.dumps(
            {"component": "demo", "redacted": True,
             "retained": [{"run": "retained-1", "sha256": "d" * 64}]}))
        result = self.verify(path)
        self.assertEqual(result["result"], "FAILED")
        self.assertTrue(any("retained failure hash mismatch" in reason
                            for reason in result["reasons"]))

    def test_ambiguous_path_is_refused_at_build(self):
        with self.assertRaisesRegex(manifest.ManifestError, "dot segments"):
            self.build(artifacts={"summary": {"path": "../escape.json"}})

    def test_duplicate_artifact_id_is_refused_at_build(self):
        with self.assertRaisesRegex(manifest.ManifestError, "duplicate artifact id"):
            self.build(artifacts={"summary": {"id": "signed"}})

    def test_overlapping_attempts_are_refused_at_build(self):
        with self.assertRaisesRegex(manifest.ManifestError, "must not overlap"):
            self.build(attempts=[
                {"id": "run-1", "status": "PASS", "started_ns": 1, "finished_ns": 10},
                {"id": "run-2", "status": "FAILED", "started_ns": 5, "finished_ns": 11},
            ])

    def test_replay_rollback_is_refused(self):
        path = self.write(self.build())
        result = self.verify(path)
        self.assertEqual(result["result"], "PASS", result["reasons"])
        rolled = self.verify(path, replay=lambda: {
            "mode": "RECORDED_EVIDENCE_REPLAY", "signed": "FAIL"})
        self.assertEqual(rolled["result"], "FAILED")
        self.assertTrue(any("rollback" in reason for reason in rolled["reasons"]))

    def test_redacted_export_is_signed_and_keeps_originals(self):
        envelope = self.build()
        original = self.write(envelope).read_bytes()
        summary_key = Ed25519PrivateKey.generate()
        summary = manifest.redacted_export(
            envelope, summary_key,
            allowlist=["id", "kind", "sha256", "run_id"],
            provenance="allowlisted public fields only; no original bytes",
            limits=["No original bytes are included; custody is not established."])
        result = manifest.verify_summary(summary, summary_key.public_key())
        self.assertEqual(result["result"], "PASS")
        self.assertEqual(result["product_acceptance"], "INCOMPLETE")
        self.assertEqual(self.write(envelope).read_bytes(), original)
        exported = summary["value"]["artifacts"]
        self.assertTrue(all(set(item) <= {"id", "kind", "sha256", "run_id"}
                            for item in exported))
        self.assertNotIn("private", [item["id"] for item in exported])
        self.assertNotIn("evidence/signed.json", json.dumps(exported))
        self.assertEqual(summary["value"]["retained_failure_count"], 1)
        self.assertEqual(summary["value"]["source"], self.source)

    def test_summary_with_wrong_key_is_refused(self):
        envelope = self.build()
        summary_key = Ed25519PrivateKey.generate()
        summary = manifest.redacted_export(
            envelope, summary_key, allowlist=["id", "sha256"],
            provenance="allowlisted fields",
            limits=["No custody."])
        result = manifest.verify_summary(summary, Ed25519PrivateKey.generate().public_key())
        self.assertEqual(result["result"], "FAILED")

    def test_summary_refuses_private_paths(self):
        envelope = self.build()
        with self.assertRaisesRegex(manifest.ManifestError, "unsafe summary field"):
            manifest.redacted_export(
                envelope, Ed25519PrivateKey.generate(),
                allowlist=["id", "path"],
                provenance="allowlisted fields",
                limits=["No custody."])

    def test_summary_verification_rejects_unsafe_fields(self):
        envelope = self.build()
        key = Ed25519PrivateKey.generate()
        summary = manifest.redacted_export(
            envelope, key, allowlist=["id", "sha256"],
            provenance="allowlisted fields",
            limits=["No custody."])
        summary["value"]["artifacts"][0]["path"] = "private/raw.json"
        summary["signature"] = key.sign(
            manifest.SUMMARY_DOMAIN + manifest.canonical(summary["value"])).hex()
        result = manifest.verify_summary(summary, key.public_key())
        self.assertEqual(result["result"], "FAILED")
        self.assertFalse(result["checks"]["artifact_fields"])

    def test_checkpoint_pin_without_checkpoint_is_refused(self):
        envelope = self.build()
        artifact = next(item for item in envelope["value"]["artifacts"]
                        if item["id"] == "signed")
        for key in ("checkpoint_path", "checkpoint_sha256"):
            artifact.pop(key, None)
        result = self.verify(self.write(self.resign(envelope)))
        self.assertEqual(result["result"], "FAILED")
        self.assertTrue(any("trusted checkpoint for artifact without checkpoint" in reason
                            for reason in result["reasons"]))

    def test_summary_extra_top_level_field_is_refused(self):
        envelope = self.build()
        key = Ed25519PrivateKey.generate()
        summary = manifest.redacted_export(
            envelope, key, allowlist=["id", "sha256"],
            provenance="allowlisted fields",
            limits=["No custody."])
        summary["value"]["extra_claim"] = "PASS"
        summary["signature"] = key.sign(
            manifest.SUMMARY_DOMAIN + manifest.canonical(summary["value"])).hex()
        result = manifest.verify_summary(summary, key.public_key())
        self.assertEqual(result["result"], "FAILED")
        self.assertFalse(result["checks"]["summary_fields"])

    def test_duplicate_cli_pin_is_refused(self):
        with self.assertRaisesRegex(manifest.ManifestError, "duplicate pin"):
            manifest._parse_pins(["signed=" + "a" * 64,
                                  "signed=" + "b" * 64])


class CommittedManifestTests(unittest.TestCase):
    """The committed manifest is a primary deliverable; keep it regression-tested."""

    ROOT = Path(__file__).resolve().parents[1]
    RECORDED_SOURCE = "ef91bda73519c652b34e68e20180356e64612734"
    PINS = {
        "exhibition-layers": {
            "public_key_sha256":
                "97969e6345e326f3f698e1ace9a45d69f36138f5fac7ca87d227afc2237589d5"},
        "exhibition-cohort": {
            "public_key_sha256":
                "375087db5f7b18c86972bdb0c56f73b0400df2e45473e4b2332c0a946ddbec58"},
        "demo-pack-manifest": {
            "public_key_sha256":
                "cbc5e40135fac93bb2267d603d697a09c6da720b60ee87552368b415ee876b08"},
        "quantitative-scorecard": {
            "public_key_sha256":
                "2f111db262809251830351733661a5606c4eeb71107a97eba1a7a3d92bc3f594"},
        "evidence-stream": {
            "public_key_sha256":
                "617ee153f178a4dafbb714a87eca400ac9cb5ce8c04738847f61f5608da3ac9e",
            "checkpoint_sha256":
                "5379bca80774c2902db3bbcb7837ee8f492d66760f10b88289673067d9164c69"},
    }

    def test_committed_manifest_verifies_with_documented_pins(self):
        from tests.historical_manifest import assert_current_evidence_matches, historical_checkout

        public = Ed25519PublicKey.from_public_bytes(
            (self.ROOT / "docs/evidence/release-manifest.pub").read_bytes())
        expected = manifest.read_json(
            self.ROOT / "docs/evidence/release-expectations.json")
        path = self.ROOT / "docs/evidence/release-manifest.json"
        envelope = manifest.read_json(path)
        self.assertEqual(envelope["value"]["source"]["commit"], self.RECORDED_SOURCE)
        with historical_checkout(self.ROOT, self.RECORDED_SOURCE) as source:
            result = manifest.verify_manifest(path, public, self.PINS, root=source,
                                              expected=expected)
            self.assertEqual(result["result"], "PASS", result["reasons"])
            assert_current_evidence_matches(self, envelope, source, self.ROOT)
        self.assertEqual(result["product_acceptance"], "INCOMPLETE")
        self.assertEqual(result["custody"],
                         "not established by this verifier")


if __name__ == "__main__":
    unittest.main()
