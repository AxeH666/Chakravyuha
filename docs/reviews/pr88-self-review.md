# PR #88 self-review — DRONA high-reasoning support and fixed evaluation

**Author:** implementing agent. **Date:** 9 November 2026. **Scope:** the
uncommitted change set on `main` at `fd40abc` (attempt-217 merge).

This is the author's self-review, not independent review.

## Changed files

- `chakravyuh/drona_transport.py` — Sarvam explicit-effort rule; global
  `max_output_tokens`/`deadline_seconds` caps.
- `chakravyuh/drona_reasoning_eval.py` — new fixed six-scenario harness.
- `tests/test_drona_reasoning_eval.py` — new offline tests (29).
- `tests/test_drona_cost.py` — updated Sarvam effort test.
- `docs/drona-reasoning-evaluation.md`, `docs/README.md`,
  `IMPLEMENTATION_PLAN.md`, `Future Work.md`, `pending_answers.md` — records.

## Security and correctness checks

1. **No authority change.** The model still has no approval, execution, target
   registration or key access. The harness only calls `Drona.analyze`; the
   independent broker and separate operator approval remain the only effect
   path. Scoring never rewards containment.
2. **No credential exposure.** The harness reads the provider key only through
   the existing `ChatCompletions` path; the signed report stores hashes and
   aliases, not raw family/instance/correlation/principal values. The test
   asserts this.
3. **No ledger/config mutation.** The existing `.local/drona/sarvam/` config,
   fingerprint, ledger and attempt-217 signed report are read-only in the
   preservation test. New roots are separate and ignored.
4. **Bounded spending.** 4096 completion tokens, 60 s deadline, $0.009
   reservation, $0.054 limit per ledger. The reservation covers
   32768×175 + 4096×688 = 8,552,448 nUSD. No retry; a failed attempt is
   retained.
5. **Fail-closed parsing.** `Drona.output` still validates schema, evidence
   binding, actions and claims; the transport still rejects non-`stop`
   completions, so a reasoning-exhausted `content: null` reply is an
   `analysis_unavailable` result, not a fabricated analysis.
6. **Effort validation.** Sarvam requires exactly one explicit
   `reasoning_effort` in `none`/`low`/`high`/`max`; a missing, unknown or
   conflicting unified `reasoning` option is rejected. Non-string values are
   rejected by the tuple membership check.
7. **Cap change is bounded.** The global ceiling is 8192 tokens / 120 s; every
   existing configuration keeps its declared smaller value. No default was
   raised.
8. **Deterministic scoring.** Expected facts and `family_reference`, claim
   statuses (`SUPPORTED_EQUAL_FIELD`/`UNVERIFIABLE`/`CONTRADICTED`), rejected
   recommendations and recorded disruptive proposals. An unavailable analysis
   is scored as a failure, not a success.

## Tests run

- `tests.test_drona_reasoning_eval` — 29 OK.
- Focused suite (`test_drona`, `test_drona_cost`, `test_drona_reasoning`,
  `test_drona_reasoning_eval`, `test_drona_evaluation`, `test_drona_corpus`,
  `test_drona_cohort`, `test_drona_receipts`, `test_drona_json_recovery`,
  `test_drona_setup`, `test_drona_startup`, `test_drona_validation`,
  `test_exhibition_drona`) — 151 OK.
- `tests.test_exhibition_live` — 35 OK.
- Offline harness CLI on `.local/drona/sarvam-high/live-config.json` — 6/6
  scenarios OK, 0 factual errors, 0 unsupported recommendations, 0 disruptive
  proposals.

## Known limits / non-blocking

- Six synthetic scenarios are a diagnostic, not the 210-case cohort.
- The offline fixture proves plumbing/scoring, not model quality.
- No live call was made; the comparison awaits PA-26.
- The designated `chakravyuh-reviewer` is unavailable (PA-23); independent
  review will use a separate `general` agent, recorded as such.

## Verdict

No blocking self-review finding. Ready for independent review at the pushed
head.

## Post-review corrections (author disposition)

Independent review of `aede600` returned APPROVE WITH NON-BLOCKING, 0 blocking
findings. The author addressed the evidence-integrity and test-gap items:

- NB-1: the harness now refuses any existing evaluation ledger with attempts
  (`_existing_attempts`), so the attempt-217 ledger cannot be appended to.
- NB-2: the private signed report retains `narrative` and `uncertainty` (the
  public/redacted projection keeps only the hash).
- NB-3: `--report` now requires `--public-key`; a `--verify` mode re-checks the
  signature.
- NB-4: report/public-key parent directories must pass `files.private`.
- NB-5: a test pins the exact documented 6-call / 4096-token / 60 s / $0.009 /
  $0.054 configuration and the 8,552,448 minimum reservation.
- NB-6: the plan test count is updated to the actual 151.
- NB-7: the docs distinguish projection regression guards from model-behaviour
  metrics.
- NB-8: `disruptive_on_ambiguous` is recorded per summary.

These changes require a fresh independent review of the final pushed head.

## Second-round corrections (author disposition)

Final-head review of `e5c3a33` returned APPROVE WITH NON-BLOCKING, 0 blocking
findings. The author addressed the remaining hygiene items:

- The signing key is written exclusively and both destinations are pre-checked,
  so an earlier report/key pair cannot be silently replaced or orphaned.
- Private-directory failures surface as `DronaError`.
- `--verify` handles missing, malformed and wrong keys with `parser.error`.
- The per-row `narrative_notice` is retained.
- Tests now cover the private-directory guard and the `--verify` error paths.
- Residual concurrency, crash-recovery and custody limits are recorded in
  `docs/drona-reasoning-evaluation.md` and `Future Work.md`.

These changes require a fresh independent review of the final pushed head.

## Third-round corrections (author disposition)

Final-head review of `3486f03` returned APPROVE WITH NON-BLOCKING, 0 blocking
findings. The author addressed the remaining items:

- The report/key existence pre-check now runs before the scenario loop, so a
  live run cannot spend paid calls before refusing an existing destination.
- A failed report write removes only the files this run created, avoiding an
  orphan key in the normal failure path.
- The non-verify CLI path reports `DronaError`/`OSError` as a bounded
  `parser.error` instead of a traceback.
- Tests cover the report-exists/key-absent branch and a `--verify` report
  outside the private root.
- The residual orphan-key/report case is recorded in the docs and
  `Future Work.md`.

Reviewed head for this round: `3486f03`. These changes require a fresh
independent review of the final pushed head.

## Fourth-round corrections (author disposition)

Final-head review of `bd89144` returned APPROVE WITH NON-BLOCKING, 0 blocking
findings. The author addressed the remaining robustness items:

- `--verify` now treats malformed scalar/deep JSON as a clean `parser.error`.
- The non-verify CLI path also handles `runtime.RuntimeFailure` (for example a
  ledger outside the private root) without a traceback.
- Tests cover malformed report bodies and the live-path refusal before a ledger
  is created.
- The orphan-key wording is qualified and the reviewed-head references are
  corrected.

Reviewed head for this round: `bd89144`. These changes require a fresh
independent review of the final pushed head.

## Fifth-round corrections (author disposition)

Final-head review of `6737a4c` returned APPROVE WITH NON-BLOCKING, 0 blocking
findings. The author addressed the test-adequacy items:

- The malformed-report fixtures are now mode 0600 and the test asserts the
  expected exception type, so the `TypeError`/`RecursionError` catches are
  actually exercised.
- A CLI test covers the `runtime.RuntimeFailure` catch, and a positive
  `--verify` test covers the success path.
- `Budget` open errors are wrapped as `DronaError`.

Reviewed head for this round: `6737a4c`. These changes require a fresh
independent review of the final pushed head.

## Sixth-round corrections (author disposition)

Final-head review of `d9c9020` returned APPROVE WITH NON-BLOCKING, 0 blocking
findings. The author addressed the remaining robustness items:

- `_finish_reason` tolerates a deeply nested provider body (`RecursionError`).
- The source inputs are re-verified before the report is written and a change
  is refused.
- The `--verify` public-key read is bounded.
- Tests cover the deep-body, `Budget` open-error, unreadable-ledger and
  source-change paths.

Reviewed head for this round: `d9c9020`. These changes require a fresh
independent review of the final pushed head.
