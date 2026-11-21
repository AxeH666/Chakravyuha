# AUD-09 historical binding — independent review

**Reviewer:** separate reviewer agent (not the author), `chakravyuh-reviewer`,
running the owner-designated OpenRouter model
`openrouter/deepseek/deepseek-v4.1-flash-1017`. Read-only tools; shell, edit,
delegation and network probing denied. The shared owner GitHub account is not
claimed as a separate human reviewer identity.

**Date:** 21 November 2026. **PR:** #106. **Branch:** `feature/aud09-historical-binding`.
**Reviewed head:** `932777e43dd30628e555c972e1193205360c2b9f`.
**Base:** `main` at `33c3a11` (PR #105 merged).

## Verdict

**PASS** at `932777e`, after one BLOCKED round at `003d888`. That earlier record
is retained in the review session.

## Round 1 — `003d888` — BLOCKED

The binding itself was sound, but the source-inputs test still used a raw
`git show` without `GIT_NO_REPLACE_OBJECTS`, the timeout, the gpgsign flag or
full-revision validation, contradicting the "all historical lookups" claim.

## Round 2 — `932777e` — PASS

The source-inputs test now calls `historical_blob`, so every historical lookup
in the changed file is hardened. The lookup environment also drops
repository-redirecting and config-injecting variables and disables system/global
config. The local test repo prefers `/tmp/opencode`. The disposition and
Future Work wording is qualified as implemented pending review.

## Evidence accepted

- `tests.test_adversarial_v1`: 48 tests OK, including the historical binding,
  the positive control and the seven negative cases.
- Full suite: 1007 tests, 0 failures.
- Retained log `.local/aud09/full-suite.log` (git-ignored), SHA-256
  `b4b4fa1d4e422807a5534a75da317f491a59a1feefd299db9dcc6072b75142e4`.
- Historical blob `79c0aa3208244e8c146428cc0c09e16c70255f5cf6b612b787688bab3efcec3f`;
  current plan `0cb33465…`, intentionally different.
- Artifact `f9099c0058b8eff2584638079d74d9867f413240336ef424a275200a011dbae5`
  and contract `4dc3bf7c89134a6636a052af2299eb3cef235d2f298ff2afdb4d75efa30dbb7e`
  unchanged; the original failure remains in `docs/audits/TEST_EXECUTION.md`.

## Conditions and non-blocking notes

- The check requires authenticated history; a shallow or pruned checkout fails
  loudly and is never a pass.
- The environment filter covers the redirect/config vectors but leaves other
  git-control variables (for example `GIT_TEMPLATE_DIR`, `GIT_EXEC_PATH`) intact;
  a minimal environment would be stronger test isolation. Not blocking.
- The artifact remains a local signed record; independent custody and standard
  Linux remain NOT TESTED.
- This resolves the regression/reproducibility item only; full v1.0 acceptance
  remains INCOMPLETE.
