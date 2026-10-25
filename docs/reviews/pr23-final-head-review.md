## Independent re-review — PR23 (component 23, GitHub PR #22)

**Reviewed commit:** `89d7d7fd177cf59e6dc7a4d024e37e5c0bf4d3b1` on `feat/23-acceptance-evaluator`, base `cadaccd0e4073357d9fa5ee120d507a331f0ffda`

`git rev-parse HEAD` = the reviewed SHA; `origin/feat/23-acceptance-evaluator` = same SHA (no fetch); base is an ancestor; working tree clean; commits are `02811ab`, `4e3b2cb`, `1361904`, `fd371db`, `89d7d7f`; `--diff-filter=D` empty. Only `Future Work.md`, `IMPLEMENTATION_PLAN.md`, `LIMITATIONS.md`, `README.md`, `docs/README.md` are modified; all implementation/test files are new.

### Verdict: **PASS-with-non-blocking-findings — APPROVE MERGE** (EA-01; full v1.0 acceptance remains INCOMPLETE)

### Verification performed (read-only; no containers, providers, network, or repo edits)
- **Unit suite:** `.venv/bin/python -m unittest discover -s tests -q` → **288 tests, OK, exit 0** (22.4 s). `pr23-unit-288.txt` SHA-256 = `37a40094…` = `pr23-unit-final-verification.json`; all **147** fingerprints match HEAD; `git diff fd371db..89d7d7f -- chakravyuh runtime policy tests contracts web uv.lock pyproject.toml` is empty, so the `fd371db` proof applies to the pushed head. 288 = 284 + 4 new tests (none removed).
- **Final signed scorecard:** `pr23-scorecard-final.json` SHA = `fb87bcd5…` = final summary; Ed25519 signature verifies with detached key `b610c436…` (same key as the retained prior report); `contract_sha256` and catalogue hash match the locked contract/catalogue. A fresh `build()` at HEAD reproduces **identical** gates, measurements, `native_verification` and `retained_failures`; report `source_revision fd371db`, `source_dirty false`, `product_acceptance INCOMPLETE`, `release_ready false`. Exit 1 is deterministic from `main()` after a successful signed write.
- **Gate states:** G14 **FAIL**, G16 **FAIL**, G15 **PASS** (declared local cohort only), other 17 **NOT TESTED**; G04/G05 observed-PASS labels stay NOT TESTED; G13/G12 carry no threshold status. Retained failures unchanged (PR13 40/41, PR16 14+1, G16 1487.758% over 60/60 samples); no cohort pooled.
- **All four prior non-blocking findings corrected and behaviorally verified:** G18 now uses `depth_checks[DEPTH-PROMPT].families` (contract-labelled cohort PASS; old invented labels now FAIL closed); unimplemented metric returns `FAIL`/`unimplemented locked metric` (`quantitative.py:198`); supervisor benign measurement carries the unsigned-owner `proof_scope` (`scorecard.py:117`); rotation renewal verified against the signed plan plus exactly one signed user-b renewal event (`scorecard.py:158-169`) — retained artifact: 1 renewal at attempt 500, epoch 1→2, native correlation `9fcef308…`, status 200/allowed.
- **Thresholds:** all five previous literals now read `criteria`; boundaries re-tested (G12 5/500 PASS, 6/500 FAIL; X-COHERENCE 99/100 PASS, 98/100 FAIL; X-BLIND 70% PASS, 71% FAIL; X-ENGAGEMENT 50/100 PASS, 49/100 FAIL). G15 arithmetic unchanged; no native rotation rerun, no inflated claim.
- **Provenance intact:** catalogue raw SHA `928fd1ec…` = `CATALOG_SHA256`; all 7 pinned file and raw/expanded hashes match; the rotation artifact and all prior evidence/scorecards are unchanged; source fingerprints 117×4 + 120 re-verified via `git show`; `rotation_cohort_probe.py` unchanged since `02811ab`.
- **Secrets:** none in the delta or new artifacts (only the pre-existing in-code `Authorization: Bearer` construction and a review-statement string).
- **No check removed/renamed/weakened:** additive-only implementation; G18 per-class minimum remains 200/5 = 40; locked thresholds unchanged.

### Blocking findings
**None.** No enforcement/authorization change, threshold relaxation, denominator padding, relabelled failure, secret, or manufactured acceptance PASS.

### Non-blocking findings
| # | Severity | Finding |
|---|---|---|
| NB-1 | NON-BLOCKING | **Contract-derived G18 lookup can raise outside the structured FAIL path.** `chakravyuh/quantitative.py:172` uses a bare `next(...)` and `:174` divides by `len(classes)`. A contract missing `DEPTH-PROMPT` raises `StopIteration` (not in the caught tuple at `:200`) and a zero-family list raises `ZeroDivisionError`; direct API callers get an exception rather than `calculation_status=FAIL`. Latent only (the contract is locked, the CLI's broad handler still yields INVALID_EVIDENCE/exit 2, and G18 is NOT TESTED). Use `require`/explicit guards for symmetry with the rest of the module. |
| NB-2 | NON-BLOCKING | **Signed renewal event is identity-bound but not position-bound.** `chakravyuh/scorecard.py:168-169` matches the native renewal by `action/subject/status/outcome`; the signed entry carries `ordinal` (576) and `monotonic_ns`, but nothing binds it to the declared attempt 500. The `scope` at `:198` discloses the missing epoch, not the missing positional binding. G15 is unaffected; extend the check or the scope note. |

### Observations
- `docs/reviews/pr23-independent-review.md:1-2` contains committed assistant process preamble ("I'll start by verifying…"), and the file records approval of `1361904` only; it is superseded by this re-review. Clean before/at transcript commit.
- `docs/reviews/pr23-self-review.md:48` claims "Fifty focused tests pass" without a retained transcript; only the full 288-test artifact exists. Non-material.
- Unchanged carry-overs: `total_5xx` is exported but not gating (`quantitative.py:142-144`; the probe's `rotation_caused=None` convention still fails the typed boolean, so this cohort is fail-closed); the CLI can never emit exit 0 (`scorecard.py:252,300`, documented); G07/G08/G09/G14 have no locked minimum cohort (contract property, native adapter supplies full cohorts); the `git show`-based historical verification dependency is now explicitly documented as INVALID_EVIDENCE on shallow clones.

### EA-01 / scope honesty
Arithmetic, native verification and complete acceptance remain separate; the final report is `INCOMPLETE`/`release_ready false`, G15 remains a declared local WSL2/Docker Desktop cohort only, and live provider, standard Linux, independent custody and full G01–G20 qualification remain NOT TESTED (FW-20). Corrections strengthened the evaluator without changing any locked threshold, evidence artifact, or retained failure.

### Merge decision
**APPROVE MERGE** for exactly `89d7d7fd177cf59e6dc7a4d024e37e5c0bf4d3b1`. Merge only while `origin/feat/23-acceptance-evaluator` still equals this SHA; then delete the merged remote/local branch and prune. If the head changes, this verdict no longer applies.

**Reviewed commit: `89d7d7fd177cf59e6dc7a4d024e37e5c0bf4d3b1` — PASS-with-non-blocking-findings — APPROVE MERGE.** Full v1.0 product acceptance remains INCOMPLETE (G14 FAIL, G16 FAIL, G15 locally scoped PASS, 17 gates NOT TESTED).
