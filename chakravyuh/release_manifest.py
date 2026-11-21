"""Versioned, offline release-evidence manifest and verifier.

This module binds a release evidence set to an exact source revision, artifact
hashes, attempt chronology, retained failures, trusted pins and checkpoints. It
is a *recipe and verifier*, not an authority: it never establishes independent
custody, never turns a redacted derivative into a primary signed source, and
never treats a pin shipped only inside the same bundle as trusted origin.

The manifest is a signed envelope. Verification is fail-closed: unknown schema,
missing trusted pin, dirty recorded source, omitted required artifact or
attempt, duplicate or ambiguous input, hash mismatch, identity mismatch,
signature failure, checkpoint mismatch or a changed replay digest all fail the
whole manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

SCHEMA = "release-manifest-v1"
SUMMARY_SCHEMA = "release-summary-v1"
DOMAIN = b"CHAKRAVYUH-RELEASE-MANIFEST-v1\0"
SUMMARY_DOMAIN = b"CHAKRAVYUH-RELEASE-SUMMARY-v1\0"

MANIFEST_FIELDS = frozenset({
    "schema", "product", "product_acceptance", "source", "configuration",
    "artifacts", "artifacts_required", "attempts", "attempts_required",
    "chronology", "retained_failures", "recipe", "replay", "pins",
    "fixtures", "limits",
})

KINDS = frozenset({"signed_native", "redacted_summary", "runner_observation",
                   "private_source"})
SOURCES = frozenset({"primary_signed", "redacted_derivative",
                     "runner_observation", "not_included"})
STATUSES = frozenset({"PASS", "FAILED", "NOT_TESTED"})
IDENTITY_FIELDS = frozenset({"run_id", "cohort_id", "stream"})
REPLAY_MODES = frozenset({"RECORDED_EVIDENCE_REPLAY"})
SUMMARY_FIELDS = frozenset({"id", "kind", "source", "source_revision", "run_id",
                            "identity_field", "sha256", "note"})
SUMMARY_TOP_FIELDS = frozenset({
    "schema", "product", "product_acceptance", "source",
    "source_manifest_sha256", "artifact_count", "retained_failure_count",
    "artifacts", "provenance", "limits", "custody",
})
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEX32 = re.compile(r"[0-9a-f]{16,64}\Z")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
IMAGE_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
MAX_BYTES = 32 * 1024 * 1024


class ManifestError(ValueError):
    """Fixed diagnostics; never include submitted values."""


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def file_sha256(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _bounded_file_sha256(path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), "artifact must be a regular file")
    require(path.stat().st_size <= MAX_BYTES, "artifact size")
    return file_sha256(path)


def require(condition, message):
    if not condition:
        raise ManifestError(message)


def _bounded_read(path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), "artifact must be a regular file")
    require(path.stat().st_size <= MAX_BYTES, "artifact size")
    return path.read_bytes()


def _unique_pairs(pairs):
    seen = set()
    result = {}
    for key, value in pairs:
        require(key not in seen, "duplicate JSON key")
        seen.add(key)
        result[key] = value
    return result


def _reject_constant(value):
    raise ManifestError("non-finite JSON number")


def read_json(path):
    raw = _bounded_read(path)
    try:
        parsed = json.loads(raw, object_pairs_hook=_unique_pairs,
                            parse_constant=_reject_constant)
    except ManifestError:
        raise
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ManifestError("invalid JSON document") from exc
    require(isinstance(parsed, dict), "JSON document must be an object")
    return parsed


def _git_environment():
    environment = dict(os.environ)
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_INDEX_FILE",
                "GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES"):
        environment.pop(key, None)
    for key in [key for key in environment if key.startswith("GIT_CONFIG")]:
        environment.pop(key, None)
    environment["GIT_NO_REPLACE_OBJECTS"] = "1"
    environment["GIT_CONFIG_NOSYSTEM"] = "1"
    environment["GIT_CONFIG_GLOBAL"] = os.devnull
    return environment


def _git(root, *args):
    return subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-C", str(root), *args],
        capture_output=True, text=True, timeout=60,
        env=_git_environment(),
    )


def source_binding(root):
    """The exact commit, tree, branch and dirty state of the working tree."""
    root = Path(root)
    commit = _git(root, "rev-parse", "HEAD")
    tree = _git(root, "rev-parse", "HEAD^{tree}")
    branch = _git(root, "rev-parse", "--abbrev-ref", "HEAD")
    status = _git(root, "status", "--porcelain")
    for result in (commit, tree, branch, status):
        require(result.returncode == 0, "git source binding failed")
    return {
        "commit": commit.stdout.strip(),
        "tree": tree.stdout.strip(),
        "branch": branch.stdout.strip(),
        "dirty": bool(status.stdout.strip()),
    }


def _validate_relative(path):
    require(isinstance(path, str) and bool(path), "artifact path")
    require("\x00" not in path and "\\" not in path, "artifact path")
    candidate = Path(path)
    require(not candidate.is_absolute(), "artifact path must be relative")
    require(".." not in candidate.parts and "." not in candidate.parts,
            "artifact path must not contain dot segments")
    require(str(candidate) == path, "artifact path must be canonical")
    return candidate


def _resolve_under(root, relative):
    root = Path(root).resolve()
    candidate = (root / relative).resolve()
    require(candidate == root or root in candidate.parents,
            "artifact path escapes root")
    return candidate


def _validate_artifact(root, artifact):
    require(isinstance(artifact, dict), "artifact entry")
    allowed = {"id", "path", "kind", "source", "source_revision", "run_id",
               "identity_field", "attempt_id", "verify", "domain",
               "public_key_path", "public_key_sha256", "checkpoint_path",
               "checkpoint_sha256", "included", "note", "sha256"}
    require(set(artifact) <= allowed, "artifact fields")
    identifier = artifact.get("id")
    require(isinstance(identifier, str) and IDENTIFIER.fullmatch(identifier) is not None,
            "artifact id")
    kind = artifact.get("kind")
    require(kind in KINDS, "artifact kind")
    source = artifact.get("source")
    require(source in SOURCES, "artifact source")
    revision = artifact.get("source_revision")
    require(isinstance(revision, str) and HEX40.fullmatch(revision) is not None,
            "artifact source revision")
    if "sha256" in artifact:
        require(isinstance(artifact["sha256"], str)
                and HEX64.fullmatch(artifact["sha256"]) is not None,
                "artifact hash")
    relative = _validate_relative(artifact.get("path"))
    included = artifact.get("included", True)
    require(type(included) is bool, "artifact included flag")
    identity = artifact.get("run_id")
    if identity is not None:
        require(isinstance(identity, str) and HEX32.fullmatch(identity) is not None,
                "artifact identity")
        require(artifact.get("identity_field", "run_id") in IDENTITY_FIELDS,
                "artifact identity field")
    else:
        require("identity_field" not in artifact, "artifact identity field")
    verify = artifact.get("verify", "none")
    require(verify in {"none", "ed25519", "evidence_stream"}, "artifact verify mode")
    if kind == "signed_native" or source == "primary_signed":
        require(verify in {"ed25519", "evidence_stream"},
                "signed artifact must be verified")
    if verify in {"ed25519", "evidence_stream"}:
        require(kind in {"signed_native", "runner_observation"}, "signed artifact kind")
        require(source == "primary_signed", "signed artifact source")
        require(isinstance(artifact.get("domain"), str) and artifact["domain"],
                "signature domain")
        _validate_relative(artifact.get("public_key_path"))
        key_sha = artifact.get("public_key_sha256")
        require(isinstance(key_sha, str) and HEX64.fullmatch(key_sha) is not None,
                "public key pin")
        checkpoint = artifact.get("checkpoint_path")
        if verify == "evidence_stream":
            require(artifact["domain"] == "evidence", "evidence stream domain")
            require(checkpoint is not None, "evidence stream checkpoint")
        if checkpoint is not None:
            _validate_relative(checkpoint)
            checkpoint_sha = artifact.get("checkpoint_sha256")
            require(isinstance(checkpoint_sha, str)
                    and HEX64.fullmatch(checkpoint_sha) is not None,
                    "checkpoint pin")
    else:
        require(artifact.get("domain") is None, "unsigned artifact domain")
        require(artifact.get("public_key_path") is None, "unsigned artifact key")
        require(artifact.get("public_key_sha256") is None, "unsigned artifact key pin")
        require(artifact.get("checkpoint_path") is None, "unsigned artifact checkpoint")
        require(artifact.get("checkpoint_sha256") is None,
                "unsigned artifact checkpoint pin")
    if included:
        path = _resolve_under(root, relative)
        require(path.is_file() and not path.is_symlink(), "included artifact missing")
        return _bounded_file_sha256(path)
    require(kind == "private_source", "only a private source may be excluded")
    require(source == "not_included", "excluded artifact source")
    require(isinstance(artifact.get("sha256"), str)
            and HEX64.fullmatch(artifact["sha256"]) is not None,
            "excluded artifact hash")
    return None


def _validate_attempt(attempt):
    require(isinstance(attempt, dict), "attempt entry")
    allowed = {"id", "status", "started_ns", "finished_ns", "artifact", "note"}
    require(set(attempt) <= allowed, "attempt fields")
    identifier = attempt.get("id")
    require(isinstance(identifier, str) and IDENTIFIER.fullmatch(identifier) is not None,
            "attempt id")
    require(attempt.get("status") in STATUSES, "attempt status")
    for key in ("started_ns", "finished_ns"):
        value = attempt.get(key)
        require(type(value) is int and 0 < value < 2 ** 63, "attempt timestamp")
    require(attempt["finished_ns"] >= attempt["started_ns"], "attempt chronology")
    artifact = attempt.get("artifact")
    if artifact is not None:
        require(isinstance(artifact, str) and IDENTIFIER.fullmatch(artifact) is not None,
                "attempt artifact reference")
    return attempt


def _validate_configuration(root, configuration, *, fill=False):
    """Bind the acceptance contract, dependency lockfiles and image digests."""
    require(isinstance(configuration, dict), "configuration binding")
    require(set(configuration) == {"contract", "dependencies", "images"},
            "configuration fields")
    contract = configuration["contract"]
    require(isinstance(contract, dict) and set(contract) == {"path", "sha256"},
            "contract binding")
    _validate_relative(contract["path"])
    require(isinstance(contract["sha256"], str)
            and HEX64.fullmatch(contract["sha256"]) is not None,
            "contract hash")
    dependencies = configuration["dependencies"]
    require(isinstance(dependencies, list) and dependencies,
            "dependency bindings")
    seen = set()
    normalized = []
    for dependency in dependencies:
        require(isinstance(dependency, dict) and set(dependency) == {"path", "sha256"},
                "dependency binding")
        relative = _validate_relative(dependency["path"])
        require(str(relative) not in seen, "duplicate dependency path")
        seen.add(str(relative))
        require(isinstance(dependency["sha256"], str)
                and HEX64.fullmatch(dependency["sha256"]) is not None,
                "dependency hash")
        normalized.append(dict(dependency))
    images = configuration["images"]
    require(isinstance(images, list) and images, "image bindings")
    references = set()
    for image in images:
        require(isinstance(image, dict), "image binding")
        require(set(image) <= {"reference", "digest", "note"}, "image fields")
        reference = image.get("reference")
        require(isinstance(reference, str) and bool(reference), "image reference")
        require(reference not in references, "duplicate image reference")
        references.add(reference)
        require(isinstance(image.get("digest"), str)
                and IMAGE_DIGEST.fullmatch(image["digest"]) is not None,
                "image digest")
    if fill:
        for item in (contract, *normalized):
            path = _resolve_under(root, Path(item["path"]))
            require(path.is_file() and not path.is_symlink(), "configuration file missing")
            item["sha256"] = _bounded_file_sha256(path)
        configuration = {"contract": contract, "dependencies": normalized,
                         "images": [dict(image) for image in images]}
    return configuration


def _validate_retained_failure(root, retained, artifacts):
    require(isinstance(retained, dict), "retained failure entry")
    allowed = {"id", "artifact", "pointer", "index", "sha256", "note"}
    require(set(retained) <= allowed, "retained failure fields")
    identifier = retained.get("id")
    require(isinstance(identifier, str) and IDENTIFIER.fullmatch(identifier) is not None,
            "retained failure id")
    artifact_id = retained.get("artifact")
    require(isinstance(artifact_id, str) and artifact_id in artifacts,
            "retained failure artifact")
    artifact = artifacts[artifact_id]
    require(artifact.get("included", True), "retained failure artifact not included")
    pointer = retained.get("pointer")
    require(isinstance(pointer, str) and IDENTIFIER.fullmatch(pointer) is not None,
            "retained failure pointer")
    index = retained.get("index")
    require(type(index) is int and index >= 0, "retained failure index")
    expected = retained.get("sha256")
    require(isinstance(expected, str) and HEX64.fullmatch(expected) is not None,
            "retained failure hash")
    document = read_json(_resolve_under(root, Path(artifact["path"])))
    records = document
    for segment in pointer.split("."):
        require(isinstance(records, dict) and segment in records,
                "retained failure record missing")
        records = records[segment]
    require(isinstance(records, list) and index < len(records),
            "retained failure record missing")
    return digest(records[index])


def build_manifest(root, key, *, source, artifacts, artifacts_required,
                   attempts, attempts_required, chronology, retained_failures,
                   recipe, pins, configuration, fixtures, limits, replay):
    """Build a signed manifest from already-validated inputs."""
    require(isinstance(key, Ed25519PrivateKey), "signing key")
    root = Path(root)
    require(isinstance(source, dict) and set(source) == {"commit", "tree", "branch", "dirty"},
            "source binding")
    require(isinstance(source["commit"], str) and HEX40.fullmatch(source["commit"]) is not None,
            "source commit")
    require(isinstance(source["tree"], str) and HEX40.fullmatch(source["tree"]) is not None,
            "source tree")
    require(source["dirty"] is False, "source must be clean at build time")

    artifacts = [dict(artifact) for artifact in artifacts]
    for artifact in artifacts:
        require(isinstance(artifact, dict), "artifact entry")
        artifact["included"] = artifact.get("included", True)
    ids = [artifact["id"] for artifact in artifacts]
    require(len(ids) == len(set(ids)), "duplicate artifact id")
    paths = [artifact["path"] for artifact in artifacts]
    require(len(paths) == len(set(paths)), "duplicate artifact path")
    hashes = {}
    by_id = {}
    for artifact in artifacts:
        computed = _validate_artifact(root, artifact)
        artifact["sha256"] = computed if computed is not None else artifact.get("sha256")
        if artifact["included"]:
            require(artifact["sha256"] == computed, "artifact hash")
        hashes[artifact["id"]] = artifact["sha256"]
        by_id[artifact["id"]] = artifact
    require(isinstance(artifacts_required, list) and artifacts_required,
            "required artifacts")
    require(len(artifacts_required) == len(set(artifacts_required)),
            "duplicate required artifact")
    require(set(artifacts_required) <= set(hashes), "required artifact missing")

    attempts = [_validate_attempt(dict(attempt)) for attempt in attempts]
    attempt_ids = [attempt["id"] for attempt in attempts]
    require(len(attempt_ids) == len(set(attempt_ids)), "duplicate attempt id")
    require(isinstance(attempts_required, list) and attempts_required,
            "required attempts")
    require(len(attempts_required) == len(set(attempts_required)),
            "duplicate required attempt")
    require(set(attempts_required) <= set(attempt_ids), "required attempt missing")
    require(isinstance(chronology, list) and len(chronology) == len(attempts),
            "chronology must list every attempt exactly once")
    require(set(chronology) == set(attempt_ids), "chronology mismatch")
    for attempt in attempts:
        if attempt.get("artifact") is not None:
            require(attempt["artifact"] in hashes, "attempt artifact missing")
    ordered = [next(a for a in attempts if a["id"] == identifier) for identifier in chronology]
    for previous, current in zip(ordered, ordered[1:]):
        require(current["started_ns"] >= previous["finished_ns"],
                "attempts must not overlap")

    require(isinstance(retained_failures, list), "retained failures")
    retained_ids = [item.get("id") for item in retained_failures]
    require(len(retained_ids) == len(set(retained_ids)), "duplicate retained failure id")
    normalized_retained = []
    for item in retained_failures:
        record = dict(item)
        actual = _validate_retained_failure(root, record, by_id)
        require(record["sha256"] == actual, "retained failure hash mismatch")
        normalized_retained.append(record)

    require(isinstance(pins, dict) and set(pins) <= set(hashes), "pin set")
    for identifier, pin in pins.items():
        require(isinstance(pin, dict), "pin entry")
        require(set(pin) <= {"public_key_sha256", "checkpoint_sha256"}, "pin fields")
        artifact = by_id[identifier]
        if "public_key_sha256" in pin:
            require(artifact.get("public_key_sha256") == pin["public_key_sha256"],
                    "pin mismatch")
        if "checkpoint_sha256" in pin:
            require(artifact.get("checkpoint_sha256") == pin["checkpoint_sha256"],
                    "pin mismatch")

    require(isinstance(recipe, dict) and set(recipe) <= {"commands", "notes"},
            "recipe fields")
    require(isinstance(recipe.get("commands"), list) and recipe["commands"],
            "recipe commands")
    require(all(isinstance(command, str) and command for command in recipe["commands"]),
            "recipe command")
    require(isinstance(recipe.get("notes"), list)
            and all(isinstance(note, str) and note for note in recipe["notes"]),
            "recipe notes")
    require(isinstance(replay, dict) and set(replay) == {"result_sha256", "mode"},
            "replay binding")
    require(isinstance(replay["result_sha256"], str)
            and HEX64.fullmatch(replay["result_sha256"]) is not None,
            "replay digest")
    require(replay["mode"] in REPLAY_MODES, "replay mode")
    configuration = _validate_configuration(root, configuration, fill=True)
    require(isinstance(fixtures, dict) and fixtures, "fixture aliases")
    require(isinstance(limits, list) and limits
            and all(isinstance(item, str) and item for item in limits), "limits")

    value = {
        "schema": SCHEMA,
        "product": "CHAKRAVYUH",
        "product_acceptance": "INCOMPLETE",
        "source": source,
        "configuration": configuration,
        "artifacts": artifacts,
        "artifacts_required": artifacts_required,
        "attempts": attempts,
        "attempts_required": attempts_required,
        "chronology": chronology,
        "retained_failures": normalized_retained,
        "recipe": recipe,
        "replay": replay,
        "pins": pins,
        "fixtures": fixtures,
        "limits": limits,
    }
    return {"value": value, "signature": key.sign(DOMAIN + canonical(value)).hex()}


def _signature_ok(envelope, public_key, domain):
    try:
        require(isinstance(envelope, dict) and set(envelope) == {"value", "signature"},
                "signature envelope")
        require(isinstance(envelope["value"], dict), "signature value")
        require(isinstance(envelope["signature"], str), "signature bytes")
        public_key.verify(bytes.fromhex(envelope["signature"]),
                          domain + canonical(envelope["value"]))
        return True
    except (InvalidSignature, ValueError, TypeError, RecursionError):
        return False


def verify_manifest(path, public_key, trusted_pins, *, root, expected=None,
                    replay=None, expected_schema=SCHEMA):
    """Verify a manifest offline. Returns a fail-closed result dictionary."""
    checks = {}
    reasons = []
    artifacts_report = []
    try:
        envelope = read_json(path)
        checks["manifest_envelope"] = _signature_ok(envelope, public_key, DOMAIN)
        if not checks["manifest_envelope"]:
            reasons.append("manifest signature failed")
            return _result(checks, reasons, artifacts_report)
        value = envelope["value"]
        checks["schema"] = value.get("schema") == expected_schema
        if not checks["schema"]:
            reasons.append("unsupported manifest schema")
            return _result(checks, reasons, artifacts_report)
        checks["manifest_fields"] = set(value) == MANIFEST_FIELDS
        if not checks["manifest_fields"]:
            reasons.append("unexpected manifest fields")
        checks["product_acceptance"] = value.get("product_acceptance") == "INCOMPLETE"
        if not checks["product_acceptance"]:
            reasons.append("product acceptance overclaim")
        checks["product"] = value.get("product") == "CHAKRAVYUH"
        if not checks["product"]:
            reasons.append("product identity mismatch")

        source = value.get("source")
        checks["source_binding"] = _verify_source(root, source)
        if not checks["source_binding"]:
            reasons.append("source binding mismatch")

        configuration = value.get("configuration")
        try:
            _validate_configuration(root, configuration)
            checks["configuration"] = _verify_configuration(root, configuration)
        except ManifestError as exc:
            checks["configuration"] = False
            reasons.append(f"configuration binding failed: {exc}")
        if not checks["configuration"]:
            reasons.append("configuration file hash mismatch")

        artifact_checks = _verify_artifacts(root, value.get("artifacts"),
                                            value.get("artifacts_required"),
                                            trusted_pins)
        checks.update(artifact_checks["checks"])
        reasons.extend(artifact_checks["reasons"])
        artifacts_report = artifact_checks["artifacts"]

        attempt_checks = _verify_attempts(value.get("attempts"),
                                          value.get("attempts_required"),
                                          value.get("chronology"))
        checks.update(attempt_checks["checks"])
        reasons.extend(attempt_checks["reasons"])

        retained_checks = _verify_retained(root, value.get("retained_failures"),
                                           value.get("artifacts"))
        checks.update(retained_checks["checks"])
        reasons.extend(retained_checks["reasons"])

        expected_checks = _verify_expected(value, expected)
        checks.update(expected_checks["checks"])
        reasons.extend(expected_checks["reasons"])

        recipe = value.get("recipe")
        checks["recipe"] = (isinstance(recipe, dict)
                            and isinstance(recipe.get("commands"), list)
                            and bool(recipe["commands"])
                            and all(isinstance(c, str) and c for c in recipe["commands"]))
        if not checks["recipe"]:
            reasons.append("recipe missing")
        checks["fixtures"] = isinstance(value.get("fixtures"), dict) and bool(value["fixtures"])
        if not checks["fixtures"]:
            reasons.append("fixtures missing")
        checks["pins"] = isinstance(value.get("pins"), dict)
        if not checks["pins"]:
            reasons.append("pins missing")
        checks["limits"] = (isinstance(value.get("limits"), list)
                            and bool(value["limits"])
                            and all(isinstance(item, str) and item
                                    for item in value["limits"]))
        if not checks["limits"]:
            reasons.append("limits missing")

        binding = value.get("replay")
        if not isinstance(binding, dict):
            checks["replay_binding"] = False
            reasons.append("replay binding missing")
        else:
            callable_replay = replay
            if callable_replay is None:
                callable_replay = _default_replay
            replay_checks = _verify_replay(callable_replay, binding)
            checks.update(replay_checks["checks"])
            reasons.extend(replay_checks["reasons"])
    except ManifestError as exc:
        reasons.append(str(exc))
    except Exception as exc:  # noqa: BLE001 - fail closed on unexpected input
        reasons.append(f"verification error: {type(exc).__name__}")
    return _result(checks, reasons, artifacts_report)


def _result(checks, reasons, artifacts):
    return {
        "result": "PASS" if checks and all(checks.values()) and not reasons else "FAILED",
        "checks": checks,
        "reasons": reasons,
        "artifacts": artifacts,
        "product_acceptance": "INCOMPLETE",
        "custody": "not established by this verifier",
    }


def _verify_source(root, source):
    if not isinstance(source, dict) or set(source) != {"commit", "tree", "branch", "dirty"}:
        return False
    if not isinstance(source["commit"], str) or HEX40.fullmatch(source["commit"]) is None:
        return False
    if not isinstance(source["tree"], str) or HEX40.fullmatch(source["tree"]) is None:
        return False
    if source["dirty"] is not False:
        return False
    present = _git(root, "cat-file", "-e", f"{source['commit']}^{{commit}}")
    if present.returncode != 0:
        return False
    tree = _git(root, "rev-parse", f"{source['commit']}^{{tree}}")
    return tree.returncode == 0 and tree.stdout.strip() == source["tree"]


def _verify_configuration(root, configuration):
    try:
        normalized = _validate_configuration(root, configuration)
    except ManifestError:
        return False
    for item in (normalized["contract"], *normalized["dependencies"]):
        path = _resolve_under(root, Path(item["path"]))
        try:
            actual = _bounded_file_sha256(path)
        except ManifestError:
            return False
        if actual != item["sha256"]:
            return False
    return True


def _verify_artifacts(root, artifacts, artifacts_required, trusted_pins):
    checks = {}
    reasons = []
    report = []
    if not isinstance(artifacts, list) or not artifacts:
        return {"checks": {"artifacts": False}, "reasons": ["artifacts missing"],
                "artifacts": []}
    ids = []
    paths = []
    by_id = {}
    for artifact in artifacts:
        try:
            _validate_artifact(root, artifact)
        except ManifestError as exc:
            reasons.append(str(exc))
            checks["artifacts"] = False
            return {"checks": checks, "reasons": reasons, "artifacts": report}
        ids.append(artifact["id"])
        paths.append(artifact["path"])
        by_id[artifact["id"]] = artifact
    checks["artifact_ids_unique"] = len(ids) == len(set(ids))
    checks["artifact_paths_unique"] = len(paths) == len(set(paths))
    if not checks["artifact_ids_unique"]:
        reasons.append("duplicate artifact id")
    if not checks["artifact_paths_unique"]:
        reasons.append("duplicate artifact path")
    pinned = set(trusted_pins) if isinstance(trusted_pins, dict) else set()
    checks["trusted_pins_known"] = pinned <= set(ids)
    if not checks["trusted_pins_known"]:
        reasons.append("trusted pin for absent artifact")
    checks["trusted_pins_verified_artifacts"] = all(
        by_id[identifier].get("verify") in {"ed25519", "evidence_stream"}
        for identifier in pinned if identifier in by_id)
    if not checks["trusted_pins_verified_artifacts"]:
        reasons.append("trusted pin for unverified artifact")
    checks["artifacts_required_present"] = (isinstance(artifacts_required, list)
                                            and bool(artifacts_required)
                                            and len(artifacts_required) == len(set(artifacts_required))
                                            and set(artifacts_required) <= set(ids))
    if not checks["artifacts_required_present"]:
        reasons.append("required artifact missing")

    for artifact in artifacts:
        identifier = artifact["id"]
        item = {"id": identifier, "kind": artifact["kind"], "source": artifact["source"],
                "sha256": artifact.get("sha256"), "result": "UNKNOWN"}
        if artifact.get("included", True):
            try:
                actual = _bounded_file_sha256(
                    _resolve_under(root, Path(artifact["path"])))
            except (ManifestError, OSError):
                actual = None
            if actual != artifact.get("sha256"):
                reasons.append(f"artifact hash mismatch: {identifier}")
                item["result"] = "FAILED"
                checks[f"artifact:{identifier}"] = False
            else:
                checks[f"artifact:{identifier}"] = True
                item["result"] = "HASH_OK"
        else:
            checks[f"artifact:{identifier}"] = True
            item["result"] = "NOT_INCLUDED"
        if artifact.get("verify") == "ed25519":
            verified = _verify_signed_artifact(root, artifact, trusted_pins)
            checks[f"signature:{identifier}"] = verified["ok"]
            if not verified["ok"]:
                reasons.append(f"{verified['reason']}: {identifier}")
                item["result"] = "FAILED"
            elif item["result"] == "HASH_OK":
                item["result"] = "SIGNED"
        elif artifact.get("verify") == "evidence_stream":
            verified = _verify_evidence_stream(root, artifact, trusted_pins)
            checks[f"signature:{identifier}"] = verified["ok"]
            if not verified["ok"]:
                reasons.append(f"{verified['reason']}: {identifier}")
                item["result"] = "FAILED"
            elif item["result"] == "HASH_OK":
                item["result"] = "SIGNED_STREAM"
        report.append(item)
    return {"checks": checks, "reasons": reasons, "artifacts": report}


def _public_key_bytes(raw):
    """Accept raw Ed25519 bytes or the hex text used by older evidence files."""
    stripped = raw.strip()
    if len(stripped) == 64:
        try:
            return bytes.fromhex(stripped.decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            pass
    return raw


def _verify_signed_artifact(root, artifact, trusted_pins):
    key_bytes, reason = _pinned_key(root, artifact, trusted_pins)
    if key_bytes is None:
        return {"ok": False, "reason": reason}
    try:
        envelope = read_json(_resolve_under(root, Path(artifact["path"])))
        public_key = Ed25519PublicKey.from_public_bytes(key_bytes)
        domain = _domain_bytes(artifact["domain"])
        if not _signature_ok(envelope, public_key, domain):
            return {"ok": False, "reason": "signature verification failed"}
        value = envelope["value"]
        if value.get("product_acceptance") not in (None, "INCOMPLETE"):
            return {"ok": False, "reason": "signed acceptance overclaim"}
        if artifact.get("run_id") is not None:
            field = artifact.get("identity_field", "run_id")
            if value.get(field) != artifact["run_id"]:
                return {"ok": False, "reason": "signed identity mismatch"}
        return {"ok": True, "reason": ""}
    except (ManifestError, ValueError, TypeError):
        return {"ok": False, "reason": "signature verification failed"}


def _domain_bytes(name):
    """Map a closed domain name to its module constant."""
    from chakravyuh import (demo_pack, evidence, exhibition, exhibition_demo,
                            incident_report, scorecard, threat_radar)
    domains = {
        "threat_radar": threat_radar.DOMAIN,
        "evidence": evidence.DOMAIN,
        "exhibition": exhibition.DOMAIN,
        "exhibition_cohort": exhibition_demo.DOMAIN,
        "incident_report": incident_report.DOMAIN,
        "demo_pack": demo_pack.DOMAIN,
        "quantitative_scorecard": scorecard.DOMAIN,
    }
    require(name in domains, "unknown signature domain")
    return domains[name]


def _pinned_key(root, artifact, trusted_pins):
    identifier = artifact["id"]
    try:
        key_bytes = _public_key_bytes(_bounded_read(
            _resolve_under(root, Path(artifact["public_key_path"]))))
    except ManifestError:
        return None, "public key unavailable"
    key_sha = hashlib.sha256(key_bytes).hexdigest()
    if key_sha != artifact.get("public_key_sha256"):
        return None, "public key pin mismatch"
    trusted = trusted_pins.get(identifier) if isinstance(trusted_pins, dict) else None
    if not isinstance(trusted, dict) or trusted.get("public_key_sha256") != key_sha:
        return None, "trusted pin missing or mismatched"
    if "checkpoint_sha256" in artifact:
        try:
            checkpoint_sha = hashlib.sha256(_bounded_read(
                _resolve_under(root, Path(artifact["checkpoint_path"])))).hexdigest()
        except ManifestError:
            return None, "checkpoint unavailable"
        if checkpoint_sha != artifact["checkpoint_sha256"]:
            return None, "checkpoint mismatch"
        if trusted.get("checkpoint_sha256") != checkpoint_sha:
            return None, "trusted checkpoint missing or mismatched"
    elif trusted.get("checkpoint_sha256") is not None:
        return None, "trusted checkpoint for artifact without checkpoint"
    return key_bytes, ""


def _verify_evidence_stream(root, artifact, trusted_pins):
    """Verify a signed append-only evidence bundle against a pinned checkpoint."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from chakravyuh import evidence

    key_bytes, reason = _pinned_key(root, artifact, trusted_pins)
    if key_bytes is None:
        return {"ok": False, "reason": reason}
    try:
        bundle = read_json(_resolve_under(root, Path(artifact["path"])))
        checkpoint = read_json(_resolve_under(root, Path(artifact["checkpoint_path"])))
        public_key = Ed25519PublicKey.from_public_bytes(key_bytes)
        result = evidence.verify(bundle, public_key, checkpoint)
        if result.get("integrity") != "VERIFIED":
            return {"ok": False, "reason": "evidence stream unverified"}
        if artifact.get("run_id") is not None:
            field = artifact.get("identity_field", "run_id")
            if checkpoint.get("value", {}).get(field) != artifact["run_id"]:
                return {"ok": False, "reason": "signed identity mismatch"}
        return {"ok": True, "reason": ""}
    except (ManifestError, ValueError, KeyError, TypeError):
        return {"ok": False, "reason": "evidence stream unverified"}


def _verify_attempts(attempts, attempts_required, chronology):
    checks = {}
    reasons = []
    if not isinstance(attempts, list) or not attempts:
        return {"checks": {"attempts": False}, "reasons": ["attempts missing"]}
    ids = []
    for attempt in attempts:
        try:
            _validate_attempt(attempt)
        except ManifestError as exc:
            reasons.append(str(exc))
            return {"checks": {"attempts": False}, "reasons": reasons}
        ids.append(attempt["id"])
    checks["attempt_ids_unique"] = len(ids) == len(set(ids))
    checks["attempts_required_present"] = (isinstance(attempts_required, list)
                                           and bool(attempts_required)
                                           and len(attempts_required) == len(set(attempts_required))
                                           and set(attempts_required) <= set(ids))
    checks["chronology_complete"] = (isinstance(chronology, list)
                                     and len(chronology) == len(attempts)
                                     and set(chronology) == set(ids))
    if not checks["attempt_ids_unique"]:
        reasons.append("duplicate attempt id")
    if not checks["attempts_required_present"]:
        reasons.append("required retained attempt missing")
    if not checks["chronology_complete"]:
        reasons.append("chronology mismatch")
    ordered = [next(a for a in attempts if a["id"] == identifier)
               for identifier in chronology] if checks["chronology_complete"] else []
    chronological = all(current["started_ns"] >= previous["finished_ns"]
                        for previous, current in zip(ordered, ordered[1:]))
    checks["attempts_non_overlapping"] = chronological
    if not chronological:
        reasons.append("attempt chronology overlap")
    return {"checks": checks, "reasons": reasons}


def _verify_retained(root, retained, artifacts):
    checks = {}
    reasons = []
    if not isinstance(retained, list):
        return {"checks": {"retained_failures": False},
                "reasons": ["retained failures missing"]}
    if not isinstance(artifacts, list):
        return {"checks": {"retained_failures": False},
                "reasons": ["retained failure artifact missing"]}
    by_id = {artifact.get("id"): artifact for artifact in artifacts
             if isinstance(artifact, dict)}
    ids = []
    failed = 0
    for record in retained:
        try:
            actual = _validate_retained_failure(root, record, by_id)
            ids.append(record["id"])
            if record["sha256"] != actual:
                failed += 1
                reasons.append(f"retained failure hash mismatch: {record['id']}")
        except ManifestError as exc:
            failed += 1
            reasons.append(f"retained failure invalid: {exc}")
    checks["retained_failure_ids_unique"] = len(ids) == len(set(ids))
    if not checks["retained_failure_ids_unique"]:
        reasons.append("duplicate retained failure id")
    checks["retained_failures_bound"] = failed == 0
    return {"checks": checks, "reasons": reasons}


def _default_replay():
    from chakravyuh.exhibition_replay import replay
    return replay()


def _verify_expected(value, expected):
    """Anchor completeness in an expectation set supplied outside the manifest."""
    if not isinstance(expected, dict) or set(expected) != {
            "artifacts", "attempts", "retained_failures"}:
        return {"checks": {"external_expectations": False},
                "reasons": ["external expectations missing"]}
    actual = {
        "artifacts": [item.get("id") for item in value.get("artifacts", [])
                      if isinstance(item, dict)],
        "attempts": [item.get("id") for item in value.get("attempts", [])
                     if isinstance(item, dict)],
        "retained_failures": [item.get("id") for item in value.get("retained_failures", [])
                              if isinstance(item, dict)],
    }
    checks = {}
    reasons = []
    for key, observed in actual.items():
        wanted = expected.get(key)
        ok = (isinstance(wanted, list) and bool(wanted)
              and all(isinstance(item, str) and item for item in wanted)
              and len(wanted) == len(set(wanted))
              and len(wanted) == len(observed)
              and set(wanted) == set(observed))
        checks[f"expected_{key}"] = ok
        if not ok:
            reasons.append(f"expected {key} mismatch")
    return {"checks": checks, "reasons": reasons}


def _verify_replay(replay, binding):
    checks = {}
    reasons = []
    if not isinstance(binding, dict):
        return {"checks": {"replay": False}, "reasons": ["replay binding missing"]}
    try:
        result = replay()
        actual = digest(result)
        checks["replay_digest"] = actual == binding.get("result_sha256")
        if not checks["replay_digest"]:
            reasons.append("replay result digest mismatch (possible rollback)")
        checks["replay_mode"] = (isinstance(result, dict)
                                 and result.get("mode") in REPLAY_MODES
                                 and result.get("mode") == binding.get("mode"))
        if not checks["replay_mode"]:
            reasons.append("replay mode mismatch")
    except Exception as exc:  # noqa: BLE001 - fail closed
        checks["replay"] = False
        reasons.append(f"replay failed: {type(exc).__name__}")
    return {"checks": checks, "reasons": reasons}


def redacted_export(manifest, key, *, allowlist, provenance, limits):
    """A separately signed summary over an allowlist; originals stay untouched."""
    require(isinstance(manifest, dict) and "value" in manifest, "manifest envelope")
    require(isinstance(key, Ed25519PrivateKey), "summary key")
    require(isinstance(allowlist, list) and allowlist, "allowlist")
    require(all(isinstance(field, str) and field for field in allowlist),
            "allowlist field")
    require(set(allowlist) <= SUMMARY_FIELDS, "unsafe summary field")
    require(isinstance(provenance, str) and provenance, "summary provenance")
    require(isinstance(limits, list) and limits
            and all(isinstance(item, str) and item for item in limits),
            "summary limits")
    value = manifest["value"]
    artifacts = []
    for artifact in value.get("artifacts", []):
        if not artifact.get("included", True):
            continue
        artifacts.append({field: artifact[field] for field in allowlist
                          if field in artifact})
    summary = {
        "schema": SUMMARY_SCHEMA,
        "product": "CHAKRAVYUH",
        "product_acceptance": "INCOMPLETE",
        "source": value.get("source"),
        "source_manifest_sha256": digest(manifest),
        "artifact_count": len(artifacts),
        "retained_failure_count": len(value.get("retained_failures", [])),
        "artifacts": artifacts,
        "provenance": provenance,
        "limits": limits,
        "custody": "not established by this summary",
    }
    return {"value": summary, "signature": key.sign(SUMMARY_DOMAIN + canonical(summary)).hex()}


def verify_summary(summary, public_key):
    value = summary.get("value", {}) if isinstance(summary, dict) else {}
    signature = _signature_ok(summary, public_key, SUMMARY_DOMAIN)
    schema = value.get("schema") == SUMMARY_SCHEMA
    acceptance = value.get("product_acceptance") == "INCOMPLETE"
    source_digest = (isinstance(value.get("source_manifest_sha256"), str)
                     and HEX64.fullmatch(value["source_manifest_sha256"]) is not None)
    provenance = isinstance(value.get("provenance"), str) and bool(value["provenance"])
    limits = (isinstance(value.get("limits"), list) and bool(value["limits"])
              and all(isinstance(item, str) and item for item in value["limits"]))
    artifacts = value.get("artifacts", [])
    allowlisted = (isinstance(artifacts, list)
                   and all(isinstance(item, dict) and set(item) <= SUMMARY_FIELDS
                           for item in artifacts))
    exact_fields = set(value) == SUMMARY_TOP_FIELDS
    checks = {"signature": signature, "schema": schema,
              "product_acceptance": acceptance, "source_manifest_sha256": source_digest,
              "provenance": provenance, "limits": limits,
              "artifact_fields": allowlisted, "summary_fields": exact_fields}
    return {
        "result": "PASS" if all(checks.values()) else "FAILED",
        "checks": checks,
        "product_acceptance": "INCOMPLETE",
        "custody": "not established by this verifier",
    }


def _parse_pins(items):
    pins = {}
    for item in items:
        identifier, separator, rest = item.partition("=")
        require(separator and identifier and rest, "pin argument")
        require(identifier not in pins, "duplicate pin argument")
        key_sha, _, checkpoint_sha = rest.partition(":")
        require(HEX64.fullmatch(key_sha) is not None, "pin argument key")
        pins[identifier] = {"public_key_sha256": key_sha}
        if checkpoint_sha:
            require(HEX64.fullmatch(checkpoint_sha) is not None,
                    "pin argument checkpoint")
            pins[identifier]["checkpoint_sha256"] = checkpoint_sha
    return pins


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline release-evidence manifest")
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify", help="verify a manifest offline")
    verify.add_argument("manifest")
    verify.add_argument("--public-key", required=True)
    verify.add_argument("--expect", required=True,
                        help="external expectation set (artifact/attempt/retained IDs)")
    verify.add_argument("--pin", action="append", default=[],
                        help="artifact-id=public_key_sha256[:checkpoint_sha256]")
    verify.add_argument("--root", default=".")
    args = parser.parse_args(argv)
    if args.command == "verify":
        try:
            pins = _parse_pins(args.pin)
            expected = read_json(args.expect)
            public_key = Ed25519PublicKey.from_public_bytes(
                _public_key_bytes(_bounded_read(Path(args.public_key))))
            result = verify_manifest(args.manifest, public_key, pins,
                                     root=args.root, expected=expected)
        except (ManifestError, ValueError, OSError) as exc:
            result = {"result": "FAILED", "reasons": [str(exc)],
                      "product_acceptance": "INCOMPLETE",
                      "custody": "not established by this verifier"}
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["result"] == "PASS" else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
