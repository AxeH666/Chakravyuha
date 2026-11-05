# PR #76 final independent review — OpenRouter live cohort and exhibition chain

**Reviewer:** independent subagent reviewer, not a human. OpenRouter
`deepseek/deepseek-v4.1-flash-1017` (DeepSeek V4.1 Flash 1017), separate review
session. No separate human reviewer identity exists.
**Exact reviewed code head:** `e82b604f94ffbcd90682fd45f3ac56f9c05c61fa`
(code fixes at `56f559f`; `e82b604` is docs-only). Branch
`drona/openrouter-live`, base `main` at `b66900de163be1221412ae30c9c6c6e40b836f91`.
**Verdict:** **APPROVE WITH NON-BLOCKING.**

The earlier blocking verdict at `239e1b9` was re-reviewed after the author fixes:

- B1 cross-scope 403 authorization is enforced before the paid call.
- B2 the secret scan covers the full lossless nested provider body and returns
  UNKNOWN on truncation/non-lossless.
- B3 unvalidated raw provider citations are removed.
- B4 a single retained child whose signed parent was deleted is rejected.
- B5 live mode requires a signed cohort ledger anchor and refuses a reset or
  mismatched attempts/reserved state.
- H1 only `awaiting_approval` requests are selected and re-checked.
- H2 the legitimate `/billing/b` sibling is checked before approval/effect.
- Medium items (offline lease, public-key parent, network ownership, expanded
  `SOURCE`, `seven_layers='FAIL'`, cleanup/reporting catches, stale wording,
  source-revision clarification) are fixed.

## Verification limits

The reviewer did not execute shell commands or the test suite; the review
session had no shell/execute tool. The author-run exact-head result was:

```sh
.venv/bin/python -m unittest tests.test_drona_cohort tests.test_drona_startup \
  tests.test_backup_store tests.test_drona_evaluation tests.test_drona_corpus \
  tests.test_credential_capacity tests.test_exhibition_live
# 85 tests OK at e82b604
```

The final offline exhibition rehearsal at code `56f559f` passed with seven
layers, authorization scope, denial before approval, synthetic operator
signature, native `AGENT_INSTANCE_TERMINATED`, `/billing/b` sibling 200/200/fresh
200, full scan completeness, verified cleanup and zero provider calls.

The live cohort/exhibition calls were made at code `eaebaee` / evidence
`3c3c996` and were not replayed. The reviewed code at `56f559f`/`e82b604` is
**NOT TESTED** with a live provider response. The historical live evidence
remains INCOMPLETE and is not evidence for the merged code.

## Non-blocking residual findings

- **NB1 — evidence-preservation gap in the one-prior transition.** The fix
  rejects a retained child whose parent is missing. It does not detect deleting
  the latest child, deleting all priors, or a signed self-link/cycle with one
  other root. These require deleting/forging private local evidence and do not
  consume paid attempts or bypass the spend cap. A signed append-only cohort
  index would close the path; record as deferred.
- **NB2 — anchor binds attempts/reserved, not receipt content.** A coordinated
  rewrite of receipt results preserving attempts/reserved would pass the anchor.
  The spend cap is enforced, but receipt-content binding/prefix reconciliation is
  a follow-up.
- **NB3 — missing integration tests.** No direct `run()`/signed-anchor
  integration test, zero-prior/all-priors-deleted test, latest-child deletion
  test, or public-key-write failure test. The 85-test suite is author-run.
- **NB4 — `/customers/b` 503 after containment remains unresolved.** The
  PR1 `/billing/b` legitimate workflow passes before/after/fresh; the protected
  path 503 is retained and is not claimed as full sibling continuity.
- **Minor — public-key write after cleanup check.** `owned_fixtures_cleaned` is
  computed before the optional public-key write; a write failure appends
  `cleanup_errors` after that check. The report itself contains `public_key`, so
  verification is unaffected. Recorded as a non-blocking reporting nit.

## Author dispositions

- Record NB1–NB4 and the public-key nit in `LIMITATIONS.md` and
  `Future Work.md`.
- Add the missing integration tests and a signed append-only cohort index in a
  follow-up; they are not required to merge the corrected code.
- Do not replay the consumed live calls; do not reset the ledger or claim a live
  pass at the reviewed code. G18/G19, the Exhibition MVP and full V1 remain
  INCOMPLETE.

## Merge and cleanup

Merged as PR #76 at `0e441a5c1c05415fa74a44f9052504f129be39dc` after the
docs-only final-head confirmation at `928a525cabd3fbafe84cc6a1fb70bb1bf6229348`.
The remote feature branch and its local counterpart were deleted and stale
remote-tracking references pruned. This is a merge of the corrected code plus
the recorded INCOMPLETE live evidence; it is not live-pass or full-acceptance
approval.
