# Package 6 — release manifest — self-review

**Author:** implementing agent (self-review, not independent review).
**Date:** 21 November 2026.
**Branch:** `feature/package-6-acceptance`; base `main` at `3639746`.
**Implementation commit:** `7c4437b`. **Manifest commit:** `f61c34d`.
**Manifest source binding:** commit `7c4437b`, tree `beb309d8`, clean.

## Scope reviewed

- `chakravyuh/release_manifest.py` — signed `release-manifest-v1` build,
  fail-closed verification, signed `release-summary-v1` export and CLI.
- `tests/test_release_manifest.py` — 27 hermetic tests in a temporary git
  repository under `/tmp/opencode`.
- `tools/build_release_manifest.py` — clean-source build, local image identity
  capture, activation suite and final verification.
- `docs/evidence/release-manifest.json` and `.pub`; `docs/release-manifest.md`;
  `docs/audits/RELEASE_TRUST_PINS.md`; owning-record updates.

## Security and correctness checks

- **Source binding:** build refuses `dirty` source; verification requires the
  recorded commit to exist and its tree to match. The manifest commit is
  necessarily one commit after the recorded source commit.
- **Artifact binding:** every included artifact is hashed from its exact bytes;
  duplicate IDs/paths and dot/absolute/backslash paths are refused. A required
  artifact list catches omission.
- **Signed identity:** signed reports must match their recorded `run_id`,
  `cohort_id` or evidence `stream`, and a signed `product_acceptance` other than
  `INCOMPLETE` is rejected. Signatures use a closed domain registry.
- **Pins:** the verifier requires caller-supplied key and checkpoint pins; a
  pin shipped only inside the bundle is never treated as origin. The manifest
  key is local and ignored; only its public key is committed.
- **Checkpoint:** the `pr03` bundle is verified with
  `chakravyuh.evidence.verify` against the pinned signed checkpoint, including
  the whole-chain head and count.
- **Retained failures:** 21 records across three evidence sets have stable IDs,
  explicit pointers/indices and canonical record hashes; changing or reordering
  a record fails verification.
- **Attempts:** ten real build-time checks have nanosecond chronology:
  positive verification, unsupported version, omitted report, omitted attempt,
  absent pinned artifact, downgraded signature, wrong checkpoint, substituted
  identity, corrupt bytes and replay rollback.
- **Replay:** the verifier recomputes the offline replay digest and rejects a
  rollback or mode mismatch. Replay remains historical, not fresh enforcement.
- **Redacted export:** separately signed; skips excluded private artifacts;
  restricts the allowlist to safe metadata fields (no paths or key locations);
  carries source manifest digest, source binding, counts, provenance and
  limits; never rewrites the original envelope.
- **Fail-closed:** unknown schema/domain, malformed JSON, duplicate keys,
  non-finite numbers, missing files, oversized files, bad pins, bad signatures
  and unexpected exceptions all fail the result.

## Evidence

- `tests.test_release_manifest`: 27 tests OK.
- Full suite: 1034 tests, 0 failures, exit 0; log
  `.local/package6/full-suite-final3.log`, SHA-256
  `2dd28ae3ce53aecb481d1c8bd5419737265efe8cdfb54c99c41d99ae267fd3b6`.
- CLI verification of the committed manifest with the documented pins:
  `PASS`, `product_acceptance: INCOMPLETE`,
  `custody: not established by this verifier`.
- CLI negatives: wrong public-key pin exits 1 with `FAILED`; a detached
  worktree with one appended byte in `exhibition-pr2-seven-layers.json` exits 1
  with `artifact hash mismatch`.
- The committed manifest is verified by
  `CommittedManifestTests.test_committed_manifest_verifies_with_documented_pins`.
- Manifest public-key fingerprint:
  `678d9bb50927e27c0ac18b92a302285a0cf27d0547ac6a19d424a3fa4e951b5b`.
- Replay digest:
  `09e34a35079448360bce51950f37e7923491be84fcb45fb491b24d173480d2a0`.
- Secret scan of staged changes found no credential or private key; the
  signing key is in ignored `.local/release-manifest/signing.key` with mode
  `0600`.

## Non-blocking notes

- The recorded branch name is informational; verification checks commit/tree,
  not branch existence, because the feature branch is deleted after merge.
- Image IDs are build-host observations and are not rebuilt offline.
- The redacted live-provider summary remains a derivative; its original stays
  private.
- The summary verifier does not fetch the source manifest; it checks the
  summary's own signature, schema, provenance, limits and source digest format.
- Standard Linux reproduction and independent custody remain NOT TESTED.

## Verdict

The five blocking findings from the first independent review are addressed
and covered by focused tests. Ready for re-review at the final pushed head. This record does not replace that review and does not
establish product acceptance or custody.
