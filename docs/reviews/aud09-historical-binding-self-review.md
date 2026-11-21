# AUD-09 historical binding — self-review

**Author:** implementation agent (self-review; not independent review).
**Date:** 21 November 2026. **PR:** #106. **Branch:** `feature/aud09-historical-binding`.
**Source head reviewed:** `edfd400`.
**Base:** `main` at `33c3a11` (PR #105 merged).
This record and the disposition are packaging commits; the independent review of
the final pushed head is recorded in
[the independent review](aud09-historical-binding-independent-review.md).

## Scope

Demonstration Release v1.1 package 5: dispose AUD-09 in isolation. Coverage:
ACC-07.

## Change summary

- Added `historical_blob(repo, revision, relative)`: resolves the exact bytes of
  a path at a full 40-character commit id; a missing commit/object, a short
  revision or a missing path raises a precise `AssertionError` and never falls
  back to the working tree.
- Replaced the plan comparison in
  `CommittedEvidenceTests.test_committed_artifact_binds_contract_and_plan` with
  the historical binding; the contract remains a current-tree check.
- Added `HistoricalPlanBindingTests` with seven local unit cases: exact
  historical bytes after the tree moves, a missing revision, a missing path, a
  short revision, a non-hex 40-character revision, a non-commit object, and a
  hash from another revision.
- Disabled replacement refs (`GIT_NO_REPLACE_OBJECTS=1`) and signing in the
  historical lookups, and added a positive control asserting the current plan
  differs from the signed digest, so the binding is exercised rather than
  trivially satisfied.
- The signed artifact, its signature, the recorded revision, the contract and
  the audit's original failure are unchanged.

## Verification performed

- `tests.test_adversarial_v1`: 48 tests OK, including the historical binding and
  the seven negative cases.
- Full regression: 1007 tests, 0 failures (the first green run at the candidate).
- Historical proof: `git show ca78c0ce:docs/adversarial-validation-plan.md`
  hashes to `79c0aa3208244e8c146428cc0c09e16c70255f5cf6b612b787688bab3efcec3f`;
  the current plan hashes to `0cb33465…` and is intentionally different.
- No container is started by the new tests.

## Risks and limitations accepted

- The check requires authenticated history; a shallow or pruned checkout fails
  loudly and is never a pass.
- The artifact remains a local signed record; independent custody and standard
  Linux remain NOT TESTED.
- This resolves the regression/reproducibility item only; full v1.0 acceptance
  remains INCOMPLETE.

## Self-review checks

- No artifact byte, signature, revision or contract was modified.
- No test skip, expected failure or generated substitute evidence was added.
- No secret, private path or unrelated change was introduced.
