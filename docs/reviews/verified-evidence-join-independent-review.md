# Verified-evidence join — independent review

**Reviewer:** separate reviewer agent (not the author), `chakravyuh-reviewer`,
running the owner-designated OpenRouter model
`openrouter/deepseek/deepseek-v4.1-flash-1017` (DeepSeek V4.1 Flash 1017).
Read-only review tools; shell, edit, delegation and network probing denied. The
shared owner GitHub account is not claimed as a separate human reviewer identity.

**Date:** 20 November 2026. **PR:** #102. **Branch:** `feature/verified-evidence-join`.
**Reviewed head:** `d347f7740655fc4bfacb77c2ee66a80f2333ef4d`.
**Source head:** `0819c067ea6d6632be459ad2923ef07dc57a16c2` (the reviewed head adds
documentation only). **Base:** `main` at `071e8b755c9868f0366ea505a74a2a63af694b71`.

## Verdict

**PASS** at `d347f77`, after two earlier rounds at `d69b9d9` and `e2e6754` that
returned BLOCKED. Both earlier records are retained in the review session; this
document records the final verdict and the dispositions it depends on.

## Round 1 — `d69b9d9` — BLOCKED

No blocking code defect in the join. Blocked on missing test evidence (B1) and
stale component records (B2): `Future Work.md` AUD-06, `RISK_REGISTER.md`
R1/R2/R9, `RELEASE_READINESS.md`, no `IMPLEMENTATION_PLAN.md` entry and no
self-review record.

Non-blocking findings raised: self-derived journal tail, weaker model-mode join,
duplicate-approval tolerance, `analysis_attempt_recorded` semantics, verified
detail using the current rather than dispatch epoch, `scope` key overwrite,
malformed-capture aborts, test gaps and documentation precision.

## Round 2 — `e2e6754` — BLOCKED

B1 closed: 99 focused tests OK, 952 full-suite tests with only AUD-09, and the
V3 recorded-revision digest pair (`595c7ffe…` recorded == artifact,
`8323c656…` current) proving the `response_broker.py` registration was caused by
this PR. B2 not closed: records still bound `d69b9d9`/`ed40504` and 949 tests,
the model-mode action claim was overstated (the production row carries the
action only in `intent`), the `scope` residual was unrecorded and the
`_dispatch_epoch` rationale was inverted.

## Round 3 — `d347f77` — PASS

Source commit `0819c06` addressed the substantive findings:

- `_journal_binding` reads the model-mode action from `intent.action`; the test
  uses the production row shape and adds a family-negative case.
- `_dispatch_epoch` keeps the generation recorded at dispatch; a fault test
  advances the target epoch during reconciliation and asserts the verified
  detail stays at epoch 1.
- A rebuilt-chain test isolates the generation-mismatch branch with
  `detail == result`.
- Non-string analysis modes, non-dict `stopped`, and boolean `False` pids are
  handled as `unknown`; `facts.stopped` carries `container_id`.

Documentation commit `d347f77` is packaging-only (`git diff --name-only 0819c06
d347f77` names five documentation files and no file under `chakravyuh`, `runtime`,
`tests` or `web`), so the executed `source_inputs` describe the same tree.

## Evidence accepted

- Focused six modules: 109 tests pass; `test_threat_radar` alone 24.
- Full suite: 954 tests, one failure, AUD-09 `plan_sha256` only.
- Native policy (`review_only`, zero provider calls): PASS, 29 literal-true
  checks, `verification=verified`, contract 1, generation 1, cleanup zero.
- Native model (`containment`, zero provider calls): PASS, 24 literal-true
  checks, binding action `stop_instance` from `intent`, cleanup zero.
- Signed streams: nine events (policy), eight (model); policy export `VERIFIED`
  with the pinned observer key and checkpoint.
- Daemon inventory returned to baseline after both runs.

## Dispositions confirmed by the reviewer

- `tests/test_adversarial_v3.py` adding `chakravyuh/response_broker.py` to
  `extended_by_later` is acceptable: the recorded-revision blob check, artifact
  signature, verdict and secret checks are unchanged, and the digest pair proves
  the cause. The set must stay review-gated.
- AUD-09 remains a retained red test under the owner's historical-binding
  decision and must never be reported as green.

## Remaining non-blocking items

The journal-tail pin, duplicate-approval tolerance, `analysis_attempt_recorded`
semantics and `scope` precedence remain recorded as bounded residual in
`Future Work.md` and `RISK_REGISTER.md`. A truthy non-dict `intent` would raise
rather than project `unknown`; production always supplies a dict and the failure
is fail-closed. The runner's analysis-failure `try/except` has projection-side
tests but no runner-side unit test.
