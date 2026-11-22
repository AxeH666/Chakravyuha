#!/usr/bin/env python3
"""Build the signed post-Package-6 candidate acceptance pack.

The pack is a second release-manifest-v1 evidence set. It does not rewrite or
re-sign the historical Package 6 manifest; it binds that manifest and the
post-remediation component evidence to an exact clean source revision.

The signing key stays in ignored local storage. The public key is the existing
release-manifest key, so the candidate pack inherits the same trust-material
boundary: a key shipped only inside this bundle is not proof of origin.

Usage:
  .venv/bin/python tools/build_candidate_pack.py \
      --output /tmp/opencode/candidate-manifest.json

Then copy the outputs to the paths printed by the builder and commit them.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import build_release_manifest as base  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey, Ed25519PublicKey,
)

from chakravyuh import release_manifest as manifest  # noqa: E402
from chakravyuh.exhibition_replay import replay  # noqa: E402

EVIDENCE = ROOT / "docs" / "evidence"
KEY_PATH = ROOT / ".local" / "release-manifest" / "signing.key"
PUBLIC_PATH = EVIDENCE / "release-manifest.pub"
OUTPUT = Path("/tmp/opencode/candidate-manifest.json")
EXPECT_OUTPUT = Path("/tmp/opencode/candidate-expectations.json")
PINS_OUTPUT = Path("/tmp/opencode/candidate-pins.json")


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def artifact(identifier, path, kind, source, revision, **extra):
    value = {"id": identifier, "path": path, "kind": kind, "source": source,
             "source_revision": revision}
    value.update(extra)
    return value


def candidate_artifacts(source_revision):
    historical = {item["id"]: item for item in base.artifacts()}
    selected = [
        historical["exhibition-layers"],
        historical["exhibition-cohort"],
        historical["demo-pack-manifest"],
        historical["quantitative-scorecard"],
        historical["evidence-stream"],
        historical["demo-desktop"],
        historical["demo-outcomes"],
    ]
    package6 = json.loads(
        (EVIDENCE / "release-manifest.json").read_text())["value"]
    package6_commit = package6["source"]["commit"]
    return selected + [
        artifact("candidate-attempt-inventory",
                 "docs/evidence/candidate-attempt-inventory.json",
                 "redacted_summary", "redacted_derivative", source_revision,
                 note="Share-safe execution attempt inventory; private bytes "
                      "remain in ignored local storage."),
        artifact("candidate-evidence-summary",
                 "docs/evidence/candidate-evidence-summary.json",
                 "redacted_summary", "redacted_derivative", source_revision,
                 note="Candidate sources, case counts, decisions, recording "
                      "inputs and limits."),
        artifact("layer-clause-matrix", "docs/evidence/layer-clause-matrix.md",
                 "redacted_summary", "redacted_derivative",
                 "3e5f80a5468c9f9da80f3dd4b7932646c7dcfce0"),
        artifact("containment-evidence-authority",
                 "docs/evidence/containment-evidence-authority.json",
                 "redacted_summary", "redacted_derivative",
                 "390410c5a6ca402eefe979a602ee67837887477b"),
        artifact("chakraview-incident-integrity",
                 "docs/evidence/chakraview-incident-integrity.json",
                 "redacted_summary", "redacted_derivative",
                 "5916fe55b9dc3251f55baf8cdd589cbc2c3186ed"),
        artifact("fixture-attempt-ledger",
                 "docs/evidence/fixture-attempt-ledger.json",
                 "redacted_summary", "redacted_derivative",
                 "f44e2db60a414fb9b17fe7108affac2ef23b427d"),
        artifact("chakraview-retained-attempt-ledger",
                 "docs/evidence/chakraview-retained-attempt-ledger.json",
                 "redacted_summary", "redacted_derivative",
                 "f44e2db60a414fb9b17fe7108affac2ef23b427d"),
        artifact("legitimate-workflow-continuity",
                 "docs/evidence/legitimate-workflow-continuity.json",
                 "redacted_summary", "redacted_derivative",
                 "88c04dcd17625e819c6a378ec4d363e07ab4628b"),
        artifact("pressure-shield-paired-native",
                 "docs/evidence/pressure-shield-paired-native.json",
                 "redacted_summary", "redacted_derivative",
                 "fa7166d7b67976c35189cb245a597623b9a59a12"),
        artifact("layer-proof-card-facts",
                 "docs/evidence/layer-proof-card-facts.json",
                 "redacted_summary", "redacted_derivative",
                 "3e5f80a5468c9f9da80f3dd4b7932646c7dcfce0"),
        artifact("package6-manifest", "docs/evidence/release-manifest.json",
                 "redacted_summary", "redacted_derivative", package6_commit,
                 note="Historical signed Package 6 manifest; the candidate "
                      "recipe verifies it separately, never rewrites it."),
        artifact("package6-expectations",
                 "docs/evidence/release-expectations.json",
                 "redacted_summary", "redacted_derivative", package6_commit),
        artifact("package6-pins", "docs/audits/RELEASE_TRUST_PINS.md",
                 "redacted_summary", "redacted_derivative", package6_commit),
    ]


def pins():
    return base.pins()


def retained():
    path = (EVIDENCE / "candidate-attempt-inventory.json")
    document = json.loads(path.read_text())
    entries = []
    for index, item in enumerate(document["retained_failures"]):
        stable = "candidate-" + item["id"].lower().replace("_", "-")
        entries.append({
            "id": stable,
            "artifact": "candidate-attempt-inventory",
            "pointer": "retained_failures",
            "index": index,
            "sha256": manifest.digest(item),
        })
    return entries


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
        import subprocess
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
    summary = json.loads(
        (EVIDENCE / "candidate-evidence-summary.json").read_text())
    return {
        "candidate": summary["candidate"],
        "runtime_drona": summary["runtime_drona"],
        "browser_alias": "chromium",
        "browser_version": "156.0.8078.4",
        "policy_trigger": "synthetic-protected-read",
        "analysis_fixtures": ["review_only", "containment"],
        "case_counts": summary["case_counts"],
        "recording_inputs": [item["id"] for item in summary["recording_inputs"]],
        "recording_status": summary["recording_status"]["state"],
        "package6_reference": summary["historical_reference"],
    }


def limits():
    return [
        "Candidate pack only; the owner-frozen acceptance cohort and its "
        "required repetitions have not been run.",
        "The pack binds share-safe redacted summaries; it does not turn them "
        "into primary signed producer evidence.",
        "Independent custody, a second trusted channel and standard-Linux "
        "qualification are not established.",
        "The recording is not produced; static inputs are bound only for a "
        "later separately approved ACC-10B review.",
        "G14/G16 remain failed and complete v1.0 product acceptance is "
        "INCOMPLETE.",
    ]


def recipe(pin_map):
    pin_args = []
    for identifier, pin in pin_map.items():
        value = pin["public_key_sha256"]
        if "checkpoint_sha256" in pin:
            value += ":" + pin["checkpoint_sha256"]
        pin_args.append(f"--pin {identifier}={value}")
    package_pins = []
    for identifier, pin in base.pins().items():
        value = pin["public_key_sha256"]
        if "checkpoint_sha256" in pin:
            value += ":" + pin["checkpoint_sha256"]
        package_pins.append(f"--pin {identifier}={value}")
    return {
        "commands": [
            "sha256sum docs/evidence/release-manifest.pub",
            ".venv/bin/python -m chakravyuh.release_manifest verify "
            "docs/evidence/candidate-manifest.json "
            "--public-key docs/evidence/release-manifest.pub "
            "--expect docs/evidence/candidate-expectations.json "
            + " ".join(pin_args),
            ".venv/bin/python -m chakravyuh.release_manifest verify "
            "docs/evidence/release-manifest.json "
            "--public-key docs/evidence/release-manifest.pub "
            "--expect docs/evidence/release-expectations.json "
            + " ".join(package_pins),
            ".venv/bin/python -m unittest tests.test_candidate_pack -v",
            ".venv/bin/python -m chakravyuh.exhibition_replay > /dev/null",
        ],
        "notes": [
            "Run from a fresh checkout of the reviewed candidate-pack commit "
            "with authenticated history and the repository-pinned .venv.",
            "Cross-check the public-key fingerprint, candidate manifest hash, "
            "expectation hash and every artifact pin with the reviewed record "
            "or another trusted channel.",
            "Pins inside this bundle are integrity-protected by the signature "
            "but do not establish origin by themselves.",
            "The Package 6 manifest is verified separately and remains the "
            "historical acceptance record.",
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build candidate acceptance pack")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--expect-output", type=Path, default=EXPECT_OUTPUT)
    parser.add_argument("--pins-output", type=Path, default=PINS_OUTPUT)
    parser.add_argument("--key", type=Path, default=KEY_PATH,
                        help="ignored local signing key; the default is in this checkout")
    args = parser.parse_args(argv)

    key = Ed25519PrivateKey.from_private_bytes(args.key.read_bytes())
    public_key = Ed25519PublicKey.from_public_bytes(
        manifest._public_key_bytes(PUBLIC_PATH.read_bytes()))
    source = manifest.source_binding(ROOT)
    if source["dirty"]:
        raise SystemExit("refusing to build from a dirty source tree")
    replay_value = replay()
    fixed = {
        "source": source,
        "artifacts": candidate_artifacts(source["commit"]),
        "pins": pins(),
        "retained_failures": retained(),
        "configuration": configuration(),
        "fixtures": fixtures(),
        "limits": limits(),
        "recipe": recipe(pins()),
        "replay": {"result_sha256": manifest.digest(replay_value),
                   "mode": "RECORDED_EVIDENCE_REPLAY"},
    }
    fixed["artifacts_required"] = [item["id"] for item in fixed["artifacts"]]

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
    temporary = Path(tempfile.mkdtemp(prefix="candidate-pack-", dir="/tmp/opencode"))
    candidate_path = temporary / "candidate.json"
    write_json(candidate_path, candidate)
    expected = {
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

    def run(identifier, note, action, expected_reason, *, should_pass=False):
        started = time.time_ns()
        result = action()
        finished = time.time_ns()
        observed = result.get("result")
        reasons = result.get("reasons", [])
        if should_pass:
            ok = observed == "PASS"
        else:
            ok = observed == "FAILED" and any(
                expected_reason in reason for reason in reasons)
        attempts.append({
            "id": identifier,
            "status": "PASS" if ok else "FAILED",
            "started_ns": started,
            "finished_ns": finished,
            "note": f"{note}; expected "
                    f"{'PASS' if should_pass else 'rejection (' + expected_reason + ')'}; "
                    f"observed {observed}: "
                    f"{'; '.join(reasons) if reasons else 'no reasons'}",
        })
        if not ok:
            raise SystemExit(f"candidate activation check failed: {identifier}: {result}")

    def verify(path, pin_map=None, expected_value=None):
        return manifest.verify_manifest(
            path, public_key, pin_map if pin_map is not None else fixed["pins"],
            root=ROOT, expected=expected_value or expected,
            replay=lambda: replay_value)

    run("candidate-verify-positive",
        "signed candidate, pinned historical keys/checkpoint, replay digest",
        lambda: verify(candidate_path), "", should_pass=True)
    run("candidate-missing-artifact",
        "artifact removed while still required",
        lambda: verify(mutated(lambda value: value["artifacts"].pop())),
        "required artifact missing")
    run("candidate-modified-artifact",
        "artifact SHA-256 changed after signing",
        lambda: verify(mutated(
            lambda value: value["artifacts"][0].update(sha256="0" * 64))),
        "artifact hash mismatch")
    run("candidate-substituted-identity",
        "signed artifact run identity changed",
        lambda: verify(mutated(
            lambda value: next(
                item for item in value["artifacts"]
                if item["id"] == "exhibition-layers").update(run_id="0" * 32))),
        "signed identity mismatch")
    run("candidate-incompatible-schema",
        "unsupported manifest schema",
        lambda: verify(mutated(lambda value: value.update(
            schema="release-manifest-v2"))),
        "unsupported manifest schema")
    run("candidate-replay-rollback",
        "replay digest replaced with another value",
        lambda: verify(mutated(lambda value: value["replay"].update(
            result_sha256="0" * 64))),
        "replay result digest mismatch")
    run("candidate-missing-pin",
        "trusted pin for a signed artifact removed",
        lambda: verify(candidate_path,
                       {key: value for key, value in fixed["pins"].items()
                        if key != "exhibition-layers"}),
        "trusted pin missing or mismatched")
    run("candidate-omitted-attempt",
        "verification attempt removed while required",
        lambda: verify(mutated(lambda value: value["attempts"].pop())),
        "required retained attempt missing")
    run("candidate-corrupt-bytes",
        "manifest is not valid JSON",
        lambda: (temporary.joinpath("corrupt.json").write_text("{not json"),
                 verify(temporary / "corrupt.json"))[1],
        "invalid JSON document")
    run("candidate-duplicate-artifact",
        "duplicate artifact id",
        lambda: verify(mutated(
            lambda value: value["artifacts"].append(
                copy.deepcopy(value["artifacts"][0])))),
        "duplicate artifact id")
    run("candidate-tampered-configuration",
        "contract hash changed after signing",
        lambda: verify(mutated(
            lambda value: value["configuration"]["contract"].update(
                sha256="0" * 64))),
        "configuration file hash mismatch")
    run("candidate-rolled-back-source",
        "source commit/tree pair does not match",
        lambda: verify(mutated(
            lambda value: value["source"].update(
                commit=manifest._git(ROOT, "rev-parse", "HEAD~1").stdout.strip()))),
        "source binding mismatch")
    run("candidate-dirty-source",
        "recorded source marked dirty",
        lambda: verify(mutated(
            lambda value: value["source"].update(dirty=True))),
        "source binding mismatch")
    run("candidate-omitted-expectation",
        "external expectation set omits an artifact",
        lambda: verify(candidate_path, expected_value={
            "artifacts": fixed["artifacts_required"][:-1],
            "attempts": ["candidate", "candidate-2"],
            "retained_failures": [item["id"] for item in fixed["retained_failures"]],
        }),
        "expected artifacts mismatch")

    final = manifest.build_manifest(
        ROOT, key,
        artifacts=fixed["artifacts"],
        artifacts_required=fixed["artifacts_required"],
        attempts=attempts,
        attempts_required=[item["id"] for item in attempts],
        chronology=[item["id"] for item in attempts],
        retained_failures=fixed["retained_failures"],
        recipe=fixed["recipe"],
        pins=fixed["pins"],
        configuration=fixed["configuration"],
        fixtures=fixed["fixtures"],
        limits=fixed["limits"],
        replay=fixed["replay"],
        source=fixed["source"],
    )
    final_expected = {
        "artifacts": fixed["artifacts_required"],
        "attempts": [item["id"] for item in attempts],
        "retained_failures": [item["id"] for item in fixed["retained_failures"]],
    }
    write_json(args.output, final)
    result = manifest.verify_manifest(
        args.output, public_key, fixed["pins"], root=ROOT,
        expected=final_expected, replay=lambda: replay_value)
    if result["result"] != "PASS":
        raise SystemExit(f"final candidate verification failed: {result}")
    write_json(args.expect_output, final_expected)
    pins_record = {
        "schema": "candidate-pins-v1",
        "manifest_public_key": "docs/evidence/release-manifest.pub",
        "manifest_public_key_sha256": hashlib.sha256(
            manifest._public_key_bytes(PUBLIC_PATH.read_bytes())).hexdigest(),
        "candidate_manifest_sha256": sha(args.output),
        "candidate_expectations_sha256": sha(args.expect_output),
        "source": source,
        "artifact_pins": fixed["pins"],
        "note": "A pin shipped only inside this bundle is not proof of origin; "
                "cross-check it with the reviewed record or another trusted "
                "channel.",
    }
    write_json(args.pins_output, pins_record)
    print(json.dumps({
        "result": result["result"],
        "manifest": str(args.output),
        "manifest_sha256": sha(args.output),
        "expectations": str(args.expect_output),
        "expectations_sha256": sha(args.expect_output),
        "pins": str(args.pins_output),
        "attempts": len(attempts),
        "artifacts": len(fixed["artifacts"]),
        "retained_failures": len(fixed["retained_failures"]),
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
