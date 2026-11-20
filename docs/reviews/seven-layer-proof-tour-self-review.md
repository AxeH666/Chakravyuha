# Seven-layer proof tour — self-review

**Author:** implementation agent (self-review; not independent review).
**Date:** 20 November 2026. **PR:** #104. **Branch:** `feature/seven-layer-proof-tour`.
**Source head reviewed:** `ec66951` (single source commit).
**Base:** `main` at `ae2aa21` (PR #103 merged).
This record and the evidence/documentation commit are packaging commits; the
independent review of the final pushed head is recorded separately.

## Scope

Demonstration Release v1.1 package 3: assemble the seven-layer proof tour and
the two standalone checks. Coverage: L1–L7, VAULT-01, REMOTE-01, ACC-01/02.

## Change summary

- `chakravyuh/proof_tour.py`: nine stable case IDs, each with requirement IDs,
  producer, workload, expected/observed fields, scope and provenance. The
  packager never executes; missing fields are partial/unknown, mismatches are
  failed, and only a complete exact match is verified.
- `docs/evidence/seven-layer-proof-tour.md`: the required
  requirement-to-evidence map, including the partial and missing areas.
- `docs/evidence/seven-layer-proof-tour.json`: redacted proof record from the
  three native producers, with raw-report hashes and per-case provenance.
- `tests/test_proof_tour.py`: 10 tests for the complete match, missing source,
  missing layer, failed effect, partial field, empty value, pressure scope,
  Vault failure, remote process kill and the separate local outcome.

## Verification performed

- `tests/test_proof_tour`: 10 tests pass.
- Focused layer modules (`test_treasury`, `test_escape_registry`,
  `test_pressure`, `test_trap_registry`, `test_router`, `test_vault_transport`,
  `test_exhibition_drona`): 91 tests pass.
- Full regression: 981 tests, one failure, the known AUD-09 `plan_sha256`.
- Native seven-layer exhibition at `ec66951`: PASS, all seven layers effect and
  denial true, legitimate continuity, source clean, zero remaining fixtures.
- Native Vault probe: PASS, 41/41 checks.
- Native remote exhibition: PASS, 7/7 checks, `INTRUSION_NEUTRALIZED` with the
  remote PID alive and a separate `AGENT_INSTANCE_TERMINATED` case.
- The packager verified all nine cases with no missing or mismatched fields.
- Daemon inventory returned to baseline after every run.

## Partial and missing areas recorded

L2 bounded substitute-identity refusal, L3 full Pressure Shield, L4 neighboring
workload non-disturbance, L5 explicit route expiry, L6 expired/wrong-scope/old
session denials, and L7 explicit time inconsistency are outside the scoped case
claims and are listed in the map. The Vault reusable-leaf exposure is disclosed.

## Risks and limitations accepted

- The layer cases use the owned synthetic exhibition fixture; they do not prove
  arbitrary application behavior.
- The Vault case binds the authorized/denied pair to the same native service but
  does not prove independent custody.
- The remote case is an owned simulation; `INTRUSION_NEUTRALIZED` means
  protected access was lost, not that the remote process was killed.
- G14 and G16 remain failed and are separate from this tour.
- Raw producer reports remain private; the committed record is an unsigned index
  with hashes.

## Self-review checks

- No secret, bearer material, token or private path added to the record.
- The packager cannot execute, approve, dispatch or repair.
- No enforcement, approval, evidence-domain or budget rule was weakened.
- Cleanup was verified against the daemon inventory before and after each run.
