#!/usr/bin/env python3
"""Build the signed, offline release-evidence manifest.

The manifest binds committed evidence to an exact clean source revision, its
configuration and dependency hashes, local image IDs, fixture aliases,
retained failures, build-time verification attempts and the offline replay
digest. It is *not* a custody proof and does not turn redacted derivatives into
primary signed sources.

The signing key stays in ignored local storage. The public key and manifest are
committed; the reviewer obtains their fingerprints and the artifact pins from
the reviewed release record or another trusted channel, not from this bundle
alone.

Usage:
  .venv/bin/python tools/build_release_manifest.py --init-key
  .venv/bin/python tools/build_release_manifest.py \
      --output /tmp/opencode/release-manifest.json

Then copy the output to docs/evidence/release-manifest.json and commit it.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey, Ed25519PublicKey,
)

from chakravyuh import release_manifest as manifest  # noqa: E402
from chakravyuh.exhibition_replay import replay  # noqa: E402

EVIDENCE = ROOT / "docs" / "evidence"
LOCAL = ROOT / ".local" / "release-manifest"
KEY_PATH = LOCAL / "signing.key"
PUBLIC_PATH = EVIDENCE / "release-manifest.pub"
OUTPUT = Path("/tmp/opencode/release-manifest.json")


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def key_sha(name):
    raw = (EVIDENCE / name).read_bytes()
    return hashlib.sha256(manifest._public_key_bytes(raw)).hexdigest()


def artifact(identifier, path, kind, source, revision, **extra):
    value = {"id": identifier, "path": path, "kind": kind, "source": source,
             "source_revision": revision}
    value.update(extra)
    return value


def artifacts():
    pack_revision = "01ece3bcc845d85dd1b8098034aeb956dae0f2ff"
    return [
        artifact(
            "exhibition-layers", "docs/evidence/exhibition-pr2-seven-layers.json",
            "signed_native", "primary_signed",
            "1bd056fa30d18afd062b27352b6e2c5d2e563439",
            run_id="ebb426ff768a4383b0d8714509d73a05", identity_field="run_id",
            verify="ed25519", domain="exhibition",
            public_key_path="docs/evidence/exhibition-pr2-signing.pub",
            public_key_sha256=key_sha("exhibition-pr2-signing.pub")),
        artifact(
            "exhibition-cohort", "docs/evidence/exhibition-pr4-export.json",
            "signed_native", "primary_signed",
            "a24d0cd3602c94fbf70934d9c1d1b98400111677",
            run_id="806708fa4e1f414bad86c4694f4913a6", identity_field="cohort_id",
            verify="ed25519", domain="exhibition_cohort",
            public_key_path="docs/evidence/exhibition-pr4-signing.pub",
            public_key_sha256=key_sha("exhibition-pr4-signing.pub")),
        artifact(
            "demo-pack-manifest", "docs/evidence/pr26-demo-pack/manifest.json",
            "signed_native", "primary_signed", pack_revision,
            run_id="59700da1abd94ff8807fda2032683e61", identity_field="run_id",
            verify="ed25519", domain="demo_pack",
            public_key_path="docs/evidence/pr26-demo-signing.pub",
            public_key_sha256=key_sha("pr26-demo-signing.pub")),
        artifact(
            "quantitative-scorecard", "docs/evidence/pr23-scorecard-final.json",
            "signed_native", "primary_signed",
            "fd371dbf4e72b51d9ea10c79fdb30986a81583ff",
            verify="ed25519", domain="quantitative_scorecard",
            public_key_path="docs/evidence/pr23-scorecard-final.pub",
            public_key_sha256=key_sha("pr23-scorecard-final.pub")),
        artifact(
            "evidence-stream", "docs/evidence/pr03-bundle.json",
            "signed_native", "primary_signed",
            "ca6fd73df930688705eeba1341ce2d0c4b47d884",
            run_id="36770566b3ce467985e42216afd8e112", identity_field="stream",
            verify="evidence_stream", domain="evidence",
            public_key_path="docs/evidence/pr03-signing.pub",
            public_key_sha256=key_sha("pr03-signing.pub"),
            checkpoint_path="docs/evidence/pr03-checkpoint.json",
            checkpoint_sha256=sha(EVIDENCE / "pr03-checkpoint.json"),
            note="Producer revision is not recorded in this historical artifact; "
                 "source_revision is the commit that added it."),
        artifact(
            "seven-layer-tour", "docs/evidence/seven-layer-proof-tour.json",
            "redacted_summary", "redacted_derivative",
            "ec66951f6d6074be5be12b7c28906fb2373e86a8"),
        artifact(
            "chakraview-real-state", "docs/evidence/chakraview-real-state.json",
            "redacted_summary", "redacted_derivative",
            "a9d41911a9c4a5c03fe66d951312cc648bc37f32"),
        artifact(
            "bounded-rehearsal",
            "docs/evidence/bounded-rehearsal-characterization.json",
            "redacted_summary", "redacted_derivative",
            "41d70e7749907436abfbeb77de2a4991ad594ed0"),
        artifact(
            "historical-drona-chain",
            "docs/evidence/exhibition-live-drona-chain-final-2026-11-05.json",
            "redacted_summary", "redacted_derivative",
            "f8a01746708157b530e6ee58458d5c4b827c1194"),
        artifact(
            "demo-desktop", "docs/evidence/pr26-demo-pack/desktop.png",
            "runner_observation", "runner_observation", pack_revision,
            note="Recording input; the signed demo pack also binds its hash."),
        artifact(
            "demo-outcomes", "docs/evidence/pr26-demo-pack/outcomes.png",
            "runner_observation", "runner_observation", pack_revision,
            note="Recording input; the signed demo pack also binds its hash."),
    ]


def pins():
    return {
        "exhibition-layers": {
            "public_key_sha256": key_sha("exhibition-pr2-signing.pub")},
        "exhibition-cohort": {
            "public_key_sha256": key_sha("exhibition-pr4-signing.pub")},
        "demo-pack-manifest": {
            "public_key_sha256": key_sha("pr26-demo-signing.pub")},
        "quantitative-scorecard": {
            "public_key_sha256": key_sha("pr23-scorecard-final.pub")},
        "evidence-stream": {
            "public_key_sha256": key_sha("pr03-signing.pub"),
            "checkpoint_sha256": sha(EVIDENCE / "pr03-checkpoint.json")},
    }


def retained_failures():
    sources = [
        ("chakraview-real-state", "docs/evidence/chakraview-real-state.json",
         "retained_failed_attempts", "run", "chakraview-"),
        ("bounded-rehearsal",
         "docs/evidence/bounded-rehearsal-characterization.json",
         "retained_failed_runs", "run", "rehearsal-"),
        ("quantitative-scorecard", "docs/evidence/pr23-scorecard-final.json",
         "value.retained_failures", "id", "scorecard-"),
    ]
    result = []
    for artifact_id, path, pointer, field, prefix in sources:
        document = json.loads((ROOT / path).read_text())
        records = document
        for segment in pointer.split("."):
            records = records[segment]
        for index, item in enumerate(records):
            stable = str(item[field]).removesuffix(".json")
            stable = "".join(character if character.isalnum() or character in "._:-"
                             else "-" for character in stable)
            result.append({
                "id": prefix + stable,
                "artifact": artifact_id,
                "pointer": pointer,
                "index": index,
                "sha256": manifest.digest(item),
            })
    return result


def configuration():
    references = [
        "chakravyuh-runtime:pr02",
        "chakravyuh-evidence:pr03",
        "chakravyuh-pqc:pr24",
        "chakravyuh-network-guard:pr12",
        "chakravyuh-lab-dns:pr12",
    ]
    images = []
    for reference in references:
        result = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", reference],
            capture_output=True, text=True, timeout=60)
        if result.returncode != 0:
            raise SystemExit(f"required local image is unavailable: {reference}")
        digest = result.stdout.strip()
        if not digest.startswith("sha256:"):
            raise SystemExit(f"unexpected image identity: {reference}")
        images.append({"reference": reference, "digest": digest,
                       "note": "local image ID recorded at build time; "
                               "offline verification does not rebuild it"})
    return {
        "contract": {"path": "contracts/acceptance-v1.json",
                     "sha256": sha(ROOT / "contracts" / "acceptance-v1.json")},
        "dependencies": [
            {"path": "uv.lock", "sha256": sha(ROOT / "uv.lock")},
            {"path": "pyproject.toml", "sha256": sha(ROOT / "pyproject.toml")},
        ],
        "images": images,
    }


def fixtures():
    return {
        "browser_alias": "chromium",
        "browser_version": "156.0.8078.4",
        "model_alias": "openrouter/drona-recorded",
        "policy_trigger": "synthetic-protected-read",
        "cohort_alias": "exhibition-pr4",
        "demo_pack_alias": "pr26",
        "evidence_stream_alias": "pr03",
        "case_counts": {"proof_tour": 9, "exhibition_layers": 7,
                        "cohort_runs": 5, "evidence_records": 4},
    }


def limits():
    return [
        "Characterization and historical replay only; this verifier establishes "
        "no independent custody.",
        "Redacted summaries are derivatives, not primary signed sources.",
        "Image IDs are recorded from the build host; offline verification checks "
        "declared digests, not rebuilt images.",
        "The live-provider DRONA chain is an unsigned redacted summary; its "
        "original stays private.",
        "A pin shipped only inside this bundle is not proof of origin; supply "
        "pins from the reviewed release record or another trusted channel.",
        "Product acceptance remains INCOMPLETE; no full v1.0 gate is claimed.",
    ]


def recipe(pin_map):
    pin_args = []
    for identifier, pin in pin_map.items():
        value = pin["public_key_sha256"]
        if "checkpoint_sha256" in pin:
            value += ":" + pin["checkpoint_sha256"]
        pin_args.append(f"--pin {identifier}={value}")
    return {
        "commands": [
            "sha256sum docs/evidence/release-manifest.pub",
            ".venv/bin/python -m chakravyuh.release_manifest verify "
            "docs/evidence/release-manifest.json "
            "--public-key docs/evidence/release-manifest.pub "
            "--expect docs/evidence/release-expectations.json "
            + " ".join(pin_args),
            ".venv/bin/python -m unittest tests.test_release_manifest -v",
            ".venv/bin/python -m chakravyuh.exhibition_replay > /dev/null",
        ],
        "notes": [
            "Run from a fresh checkout of the reviewed manifest commit with the "
            "repository-pinned .venv.",
            "Compare the manifest public-key fingerprint and every artifact pin "
            "with the reviewed release record or a separate trusted channel.",
            "The pin values above are integrity-protected by the manifest "
            "signature, but a pin present only in this bundle is insufficient "
            "to establish origin.",
            "Unknown schema and unknown signature domains are rejected; there is "
            "no fallback to an older manifest version.",
            "Replay is offline historical verification, not fresh enforcement.",
        ],
    }


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def activation_suite(key, public_key, fixed, replay_result):
    """Exercise the positive and required negative checks; record real times."""
    placeholder = [{"id": "candidate", "status": "PASS",
                    "started_ns": 1, "finished_ns": 2},
                   {"id": "candidate-2", "status": "PASS",
                    "started_ns": 3, "finished_ns": 4}]
    candidate = manifest.build_manifest(
        ROOT, key,
        artifacts=fixed["artifacts"],
        artifacts_required=fixed["artifacts_required"],
        attempts=placeholder,
        attempts_required=["candidate", "candidate-2"],
        chronology=["candidate", "candidate-2"],
        retained_failures=fixed["retained_failures"],
        recipe=fixed["recipe"],
        pins=fixed["pins"],
        configuration=fixed["configuration"],
        fixtures=fixed["fixtures"],
        limits=fixed["limits"],
        replay=fixed["replay"],
        source=fixed["source"],
    )
    temporary = Path(tempfile.mkdtemp(prefix="release-manifest-", dir="/tmp/opencode"))
    candidate_path = temporary / "candidate.json"
    write_json(candidate_path, candidate)
    candidate_expected = {
        "artifacts": fixed["artifacts_required"],
        "attempts": ["candidate", "candidate-2"],
        "retained_failures": [item["id"] for item in fixed["retained_failures"]],
    }
    attempts = []

    def resign(value):
        return {"value": value,
                "signature": key.sign(manifest.DOMAIN + manifest.canonical(value)).hex()}

    def mutated(mutator):
        value = copy.deepcopy(candidate["value"])
        mutator(value)
        path = temporary / "mutated.json"
        write_json(path, resign(value))
        return path

    def run(identifier, note, action, expected, *, should_pass=False):
        started = time.time_ns()
        result = action()
        finished = time.time_ns()
        observed = result.get("result")
        reasons = result.get("reasons", [])
        if should_pass:
            ok = observed == "PASS"
        else:
            ok = observed == "FAILED" and any(expected in reason for reason in reasons)
        attempts.append({
            "id": identifier,
            "status": "PASS" if ok else "FAILED",
            "started_ns": started,
            "finished_ns": finished,
            "note": f"{note}; expected {'PASS' if should_pass else 'rejection (' + expected + ')'}; "
                    f"observed {observed}: {'; '.join(reasons) if reasons else 'no reasons'}",
        })
        if not ok:
            raise SystemExit(f"activation check failed: {identifier}: {result}")

    def verify(path, pin_map=None, replay_callable=None, expected=None):
        return manifest.verify_manifest(
            path, public_key, pin_map if pin_map is not None else fixed["pins"],
            root=ROOT, expected=expected or candidate_expected,
            replay=replay_callable or (lambda: replay_result))

    run("verify-positive", "signed candidate, pinned keys/checkpoint, replay digest",
        lambda: verify(candidate_path), "", should_pass=True)
    run("reject-unsupported-version", "schema changed to release-manifest-v2",
        lambda: verify(mutated(lambda value: value.update(
            schema="release-manifest-v2"))), "unsupported manifest schema")
    run("reject-omitted-report", "required artifact removed and manifest re-signed",
        lambda: verify(mutated(lambda value: value.update(
            artifacts=[item for item in value["artifacts"]
                       if item["id"] != "bounded-rehearsal"]))),
        "required artifact missing")
    run("reject-omitted-attempt", "required retained attempt removed and re-signed",
        lambda: verify(mutated(lambda value: (
            value["attempts"].pop(),
            value["chronology"].pop()))), "required retained attempt missing")
    run("reject-absent-pinned-artifact",
        "pinned artifact removed from artifacts and required list; external pin remains",
        lambda: verify(
            mutated(lambda value: (
                value.update(artifacts=[
                    item for item in value["artifacts"]
                    if item["id"] != "quantitative-scorecard"]),
                value.update(artifacts_required=[
                    item for item in value["artifacts_required"]
                    if item != "quantitative-scorecard"]))),
            expected={**candidate_expected,
                      "artifacts": [item for item in candidate_expected["artifacts"]
                                     if item != "quantitative-scorecard"]}),
        "trusted pin for absent artifact")
    run("reject-downgraded-signature",
        "signed artifact downgraded to verify none",
        lambda: verify(mutated(lambda value: _downgrade(value))),
        "signed artifact must be verified")
    run("reject-wrong-checkpoint", "trusted checkpoint pin changed",
        lambda: verify(candidate_path, {
            **fixed["pins"],
            "evidence-stream": {
                "public_key_sha256": fixed["pins"]["evidence-stream"]["public_key_sha256"],
                "checkpoint_sha256": "0" * 64}}),
        "trusted checkpoint missing or mismatched")
    run("reject-substituted-identity", "signed report identity changed and re-signed",
        lambda: verify(mutated(lambda value: next(
            item for item in value["artifacts"]
            if item["id"] == "exhibition-layers").update(run_id="0" * 32))),
        "signed identity mismatch")
    run("reject-corrupt-bytes", "truncated manifest bytes",
        lambda: verify(_corrupt(candidate_path, temporary)), "invalid JSON document")
    run("reject-replay-rollback", "replay result digest changed",
        lambda: verify(candidate_path, replay_callable=lambda: {
            **replay_result, "signed_native_layers": {"component_result": "FAIL"}}),
        "rollback")
    return attempts


def _downgrade(value):
    item = next(entry for entry in value["artifacts"]
                if entry["id"] == "exhibition-layers")
    for key in ("domain", "public_key_path", "public_key_sha256"):
        item.pop(key, None)
    item["verify"] = "none"


def _corrupt(path, directory):
    target = Path(directory) / "corrupt.json"
    target.write_bytes(Path(path).read_bytes()[:17])
    return target


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--init-key", action="store_true",
                        help="create the ignored local signing key")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--expect-output", type=Path,
                        default=Path("/tmp/opencode/release-expectations.json"))
    parser.add_argument("--public-key", type=Path, default=PUBLIC_PATH)
    parser.add_argument("--key", type=Path, default=KEY_PATH)
    args = parser.parse_args(argv)

    if args.init_key:
        LOCAL.mkdir(parents=True, exist_ok=True, mode=0o700)
        if args.key.exists():
            raise SystemExit("refusing to replace an existing signing key")
        descriptor = os.open(args.key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(Ed25519PrivateKey.generate().private_bytes_raw())
        os.chmod(args.key, stat.S_IRUSR | stat.S_IWUSR)
        public = Ed25519PrivateKey.from_private_bytes(
            args.key.read_bytes()).public_key().public_bytes_raw()
        args.public_key.write_bytes(public)
        print(json.dumps({"manifest_public_key_sha256": hashlib.sha256(public).hexdigest(),
                          "public_key": str(args.public_key)}, indent=2))
        return 0

    if not args.key.exists():
        raise SystemExit("signing key missing; run --init-key once")
    key = Ed25519PrivateKey.from_private_bytes(args.key.read_bytes())
    public = key.public_key()
    public_raw = public.public_bytes_raw()
    if not args.public_key.exists() or args.public_key.read_bytes() != public_raw:
        raise SystemExit("public key does not match the local signing key")
    public_sha = hashlib.sha256(public_raw).hexdigest()

    source = manifest.source_binding(ROOT)
    if source["dirty"]:
        raise SystemExit("source must be clean before building the manifest")

    selected = artifacts()
    pin_map = pins()
    replay_result = replay()
    replay_digest = manifest.digest(replay_result)
    fixed = {
        "source": source,
        "artifacts": selected,
        "artifacts_required": [item["id"] for item in selected],
        "retained_failures": retained_failures(),
        "recipe": recipe(pin_map),
        "pins": pin_map,
        "configuration": configuration(),
        "fixtures": fixtures(),
        "limits": limits(),
        "replay": {"result_sha256": replay_digest,
                   "mode": replay_result["mode"]},
    }
    attempts = activation_suite(key, public, fixed, replay_result)
    envelope = manifest.build_manifest(
        ROOT, key,
        artifacts=fixed["artifacts"],
        artifacts_required=fixed["artifacts_required"],
        attempts=attempts,
        attempts_required=[attempt["id"] for attempt in attempts],
        chronology=[attempt["id"] for attempt in attempts],
        retained_failures=fixed["retained_failures"],
        recipe=fixed["recipe"],
        pins=fixed["pins"],
        configuration=fixed["configuration"],
        fixtures=fixed["fixtures"],
        limits=fixed["limits"],
        replay=fixed["replay"],
        source=fixed["source"],
    )
    write_json(args.output, envelope)
    final_expected = {
        "artifacts": fixed["artifacts_required"],
        "attempts": [attempt["id"] for attempt in attempts],
        "retained_failures": [item["id"] for item in fixed["retained_failures"]],
    }
    write_json(args.expect_output, final_expected)
    result = manifest.verify_manifest(
        args.output, public, pin_map, root=ROOT, expected=final_expected,
        replay=lambda: replay_result)
    if result["result"] != "PASS":
        raise SystemExit(f"final manifest failed verification: {result}")
    print(json.dumps({
        "output": str(args.output),
        "expectations": str(args.expect_output),
        "source": source,
        "manifest_public_key_sha256": public_sha,
        "replay_sha256": replay_digest,
        "artifacts": len(selected),
        "attempts": len(attempts),
        "retained_failures": len(fixed["retained_failures"]),
        "verification": result["result"],
        "custody": result["custody"],
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
