# AUD-09 disposition — historical-as-recorded plan binding

**Status:** resolved by a reviewed test-only change; the historical artifact, its
signature and the original failure are preserved. **Date:** 21 November 2026.
**PR:** #106. **Owner decision:** historical-as-recorded binding, 20 November
2026 (`pending_answers.md`).

## What the artifact binds

| Item | Value |
|---|---|
| Signed artifact | `docs/evidence/adversarial-validation-v1-foothold.json` (unchanged) |
| Signature | Ed25519 over the artifact; verified by the existing test |
| Recorded source revision | `ca78c0ce4cc2e57b2caf0e72c4aa29335a062814` |
| `plan_sha256` | `79c0aa3208244e8c146428cc0c09e16c70255f5cf6b612b787688bab3efcec3f` |
| Historical blob at the recorded revision | `docs/adversarial-validation-plan.md`, whose exact bytes hash to the same value |
| Current plan | `0cb33465…`, later extended by `533c5cb`; intentionally different |
| Contract | `contracts/adversarial-validation-v1.json`, unchanged and still matched |

## The change

The test now resolves the exact historical blob from the recorded revision with
`git show <revision>:<path>` and compares its bytes to the signed `plan_sha256`.
The contract assertion remains a current-tree check.

Failure modes are explicit:

- a missing commit or object raises "unavailable" and cannot pass;
- a revision that is not a full 40-character id is refused;
- a digest from another revision does not satisfy the binding;
- a shallow or pruned checkout without the authenticated history fails loudly.

Five local unit tests exercise the exact historical bytes, a moving working
tree, a missing revision, a missing path, a short revision and a hash from
another revision. No container is started.

## Results

- Before: the audit's historical suite recorded 941 passes and one failure
  (`plan_sha256`), retained in `docs/audits/TEST_EXECUTION.md`.
- Candidate: `tests.test_adversarial_v1` 46 tests OK; full suite **1005 tests,
  0 failures**.
- The artifact bytes, signature, recorded revision and contract are unchanged.

## Limits

- The check requires authenticated history. A shallow or pruned checkout fails
  with a precise explanation; it is not treated as a pass.
- The artifact remains a local signed record; independent custody and standard
  Linux remain NOT TESTED.
- This resolves the regression/reproducibility item, not full v1.0 acceptance.
