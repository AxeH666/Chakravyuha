# Candidate evidence and independent reproduction — self-review

**Author:** implementation agent (self-review; not independent review).
**Date:** 22 November 2026. **Branch:**
`feature/candidate-evidence-reproduction`.
**Base:** `main` at `74b16f6` (post-PR-113 ledger).
**Tested source:** `914f76d` (inventory, summary, builder, count corrections),
with packaging-only commits `b2f2c08` (first pack + tests), `8e46ff0`
(test-argument fix), `5ade7b0` (first docs/records), `37a952c` (rebuilt pack)
and the final records commit. Independent review is recorded separately.

## Scope

Post-Package-6 remediation component 7: candidate evidence and independent
reproduction. Coverage: AUD-10, EVID-01, QA-ATT-01, ACC-08/10A and the
recording-input recipe.

## Change summary

- `docs/evidence/candidate-attempt-inventory.json`: every remediation
  candidate execution attempt recorded in component evidence (12 final
  attempts), 15 retained failures, 15 retained PR4 historical attempts, prior
  source observations and explicit limits.
- `docs/evidence/candidate-evidence-summary.json`: tested sources, case
  counts, decisions, recording inputs/status, trust material, Package 6
  reference and limits.
- `tools/build_candidate_pack.py`: builds a second signed
  `release-manifest-v1` pack, runs the positive verification and 13 re-signed
  negative mutations, records real timestamps and emits the external
  expectations and machine pin record.
- `docs/evidence/candidate-manifest.json`,
  `candidate-expectations.json`, `candidate-pins.json`: the signed pack and
  its external completeness/pin inputs.
- `docs/audits/CANDIDATE_TRUST_PINS.md`: reviewed pin record and reproduction
  recipe.
- `tests/test_candidate_pack.py`: 19 tests covering the committed pack, pins,
  expectations, inventory/summary counts, a fresh detached worktree with no
  `.local`, and all required negative mutations.
- `docs/evidence/candidate-acceptance-pack.md`: claim and limitation record.

The Package 6 manifest, its expectations, public keys and historical evidence
were not modified or re-signed.

## Verification performed

- Candidate manifest verify: **PASS**, 52 checks true, no reasons,
  `product_acceptance: INCOMPLETE`,
  `custody: not established by this verifier`.
- Package 6 manifest verify: **PASS, 43/43 checks**.
- Offline replay: `RECORDED_EVIDENCE_REPLAY`.
- `tests.test_candidate_pack` + `tests.test_release_manifest`: **48 tests OK**.
- Full suite at the final tested head: **1,079 tests, 0 failures**.
- Fresh detached worktree at the pack source with no `.local` directory:
  candidate verify **PASS**.
- 14 signed verification attempts: positive plus 13 negative mutations, all
  rejected for the expected reason.

## Failed attempts retained

- An initial builder run failed because the main checkout contained untracked
  owner drafts, so the source was not clean. It produced no pack. The builder
  now supports an ignored key path and is run from a clean detached worktree.
- The first independent review found low-severity count labels inside the
  signed pack (served-cases vs recorded-events, historical cohorts mixed into
  the candidate-failure total, and no machine anchor for the reviewed pin
  document). The pack was rebuilt and re-signed; the old head is retained.
- An initial activation build failed the omitted-attempt negative because the
  fixture had only one attempt. The placeholder was changed to two attempts;
  the failed build produced no pack and is not counted as clean.
- The first fresh-worktree test failed because `--pin` and its value were passed
  as one argv string. The test fix passes them as separate arguments; the
  focused test then passed.

## Risks and limitations accepted

- This is a candidate pack, not the owner-frozen acceptance cohort. It does not
  freeze thresholds, host/fixture identities or required repetitions.
- Independent custody and a second trusted channel are unavailable; pins are
  cross-checked against the reviewed Package 6 record, not independently
  obtained. The candidate manifest reuses the Package 6 release key.
- Component evidence is a redacted derivative; private reports and ledgers
  remain in ignored local storage. The pack does not turn them into primary
  signed sources.
- The recording is not produced; static recording inputs are bound only for a
  later ACC-10B review.
- Standard-Linux qualification, G14/G16, component 6's 19 partial/3 not-claimed
  clauses, recording and public release remain open.

## Self-review checks

- No secret, private key, credential or private evidence path added to tracked
  material.
- The historical Package 6 manifest and expectations are byte-identical and
  still pass their own verifier.
- The negative mutations are re-signed; a modified pack cannot pass by simply
  carrying stale expectations.
- All candidate attempt IDs and retained-failure IDs are enumerated in the
  external expectation set.
- The fresh-checkout test has no `.local` directory and uses no provider call.
