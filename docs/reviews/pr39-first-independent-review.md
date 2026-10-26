# PR39 initial independent review — retained BLOCKED

Exact reviewed head: `923418d8cc5a864f4cab1d8b52db4c5da2286bdc`.
Designated Fireworks DeepSeek reviewer; read-only checks delegated within OpenCode
to explore agents using the same verified Fireworks model. No alternate model,
permission change, native container or live DRONA call was used. This is independent
source review and offline verification, not independent native execution/custody.
Full411 tests remain author-run; reviewer independently ran the31 focused tests.
This initial verdict does not approve any later source.

## Verbatim assessment

I'll start by verifying the repository state and the exact pushed head.

## Independent review — PR39

**Reviewed commit (exact pushed head):** `923418d8cc5a864f4cab1d8b52db4c5da2286bdc`
**Base:** `b61d9188859869ea8bf0cf72d56ea4cddc0cebc6`
**Branch:** `fix/scorecard-policy-binding`

### Head / tree verification
- `git rev-parse HEAD` = `git rev-parse fix/scorecard-policy-binding` = `923418d8…`; `git status --porcelain` empty (clean tree, so committed bytes = reviewed bytes).
- Diff range is a single commit, 30 files, +2847/−6. Only one production file: `chakravyuh/scorecard.py` (+55/−6). One test file added. The rest is documentation/evidence plus the PR38 closure carryover (all new files, no prior evidence modified).

### Independent executions I performed (read-only; no `.local/` reads, no containers, no network/provider calls, no permission changes)
```sh
git rev-parse HEAD
git status --porcelain=v1
git diff --name-status b61d918..923418d
sha256sum chakravyuh/scorecard.py tests/test_scorecard_policy.py tests/test_scorecard.py \
  docs/evidence/scorecard-policy-binding/{reconcile.py,result.json,unit-results.json,index.json,focused.stderr,full.stderr,focused.stdout,full.stdout}
git show b61d918:chakravyuh/scorecard.py | sha256sum
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python docs/evidence/scorecard-policy-binding/reconcile.py
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s tests -p 'test_scorecard*.py' -v
# direct probe of the default call on the committed v3 cohort
python -c "load docs/evidence/response-policy-v3-qualification/supervisor/child.json.gz; native_supervisor(report)"
# synthetic fault-isolation probe: move the only 'executing' event after the first 'verified', append a repeat 'verified', re-sign
```
Results: all evidence hashes match `index.json`; `scorecard.py` = `c32292662bd2…` (= evidence `current_evaluator_sha256`); base blob = `2afcffcb7907…` (= `prior_evaluator_sha256`); `test_scorecard_policy.py` = `d7d139cfc0…` (= unit-results). Differential replay reproduces `result.json` exactly (`status PASS`, 100/100/500 both cohorts, 99/100 for all invalid v3 authorities, 20 gates unchanged). Focused suite: **31 tests OK**. No secret-shaped strings in any added file.

---

## Verdict: **BLOCKED**

One confirmed blocking regression, one non-blocking semantic gap.

### F1 — BLOCKING — the committed policy-v3 provenance verifier can no longer verify its supervisor cohort
`docs/evidence/response-policy-v3-qualification/provenance/verify-policy-v3-native.py:108`

```python
if m['module']=='supervisor_probe':
  recomputed=native_supervisor(r);summary['native_supervisor']=recomputed
```

This call site was **not** updated. The new guard at `chakravyuh/scorecard.py:87,92-93` defaults `expected_policy` to `SUPERVISOR_POLICY_V2` and rejects any journal whose entries are not that policy. The pinned v3 supervisor cohort is `module: supervisor_probe`, revision `be7f2de…`, journal policy `7711910c…` (`…/supervisor/manifest.json`; `…/supervisor/child.json.gz`). I executed the exact call against the committed public artifact:

```
DEFAULT_CALL: raised CohortError supervisor journal differs from expected producer policy
EXPLICIT_V3: local/remote/benign = 100 100 500
```

Because `CohortError` subclasses `ValueError`, the script’s own handler catches it (`verify-policy-v3-native.py:127-128`) and now writes `producer_verification_status: UNVERIFIED` and exits `1`, where the published `supervisor/qualification-verification-v2.json` records `VERIFIED` with `native_supervisor`/`remote_operator_signatures: 100`. So the pinned verifier (hash `ca7afdab…` in `docs/evidence/response-policy-v3-qualification/index.json:374-377`) is deterministically broken at this head, and this is also the program PR36 cited as the closure evidence for N3 (`docs/reviews/pr36-final-independent-review.md:37,47,73`).

This is a regression, not a documented bounded limitation: it appears nowhere in `LIMITATIONS.md`, `docs/scorecard-policy-binding.md`, or `Future Work.md`, and no test covers the call site. It fails closed (no false PASS), but a previously reproducible committed check no longer completes.

Minimal remediation (bounded): update the call to `native_supervisor(r, expected_policy=SUPERVISOR_POLICY_V3)`, publish it as a versioned verifier (preserving the old pinned artifact) and record the new hash/note in the v3 index, or explicitly record the supersession as a reviewed limitation. Add a regression that exercises the `supervisor_probe` branch with the explicit policy so this cannot silently recur.

### F2 — NON-BLOCKING — “approval → dispatch → verified, in that order” still admits a dispatch after verification
`chakravyuh/scorecard.py:119-123` (`verified_at = max(verified_sequences, default=0)`)

Using `max` lets a dispatch that occurs **after** a verification pass, provided the same outcome is re-verified afterwards (the comment at `:117` explicitly allows repeated verification). I confirmed this by fault-isolation on the public v3 report (re-signed synthetic chain, per the project’s own convention that re-signing tests semantics, not signature validity):

```
MUTATED_ORDER: approved, executed, verified, executing, verified
CURRENT_CODE_REMOTE_SUCCESSES: 100 failures: 0
STRICT_MIN_VERIFIED_WOULD_ALLOW: False
```

The documented invariant is “signed approval, dispatch action and matching verified outcome, **in that order**” (`docs/scorecard-policy-binding.md:13-18`). Using `min(verified_sequences)` would enforce the first verification as the boundary and reject this order. This does not affect the retained 100/100 cohorts or create a false native PASS (the outcome still needs a signed approval and a matching signed verification; a broker able to sign this journal could also sign a valid order), so it is defense-in-depth, not an exploit. Recommend the `min` change plus a `test_signed_dispatch_after_verification_does_not_authorize_it`.

### OBSERVATIONS
- **O1** — `tests/test_scorecard_policy.py` covers approval-after-dispatch (`:108-115`) but not dispatch-after-verification, and has no case evaluating the legacy v2 report with `expected_policy=V3`. The 20-gate “unchanged” invariant exists only in the evidence script (`reconcile.py:49`), not as a unit test; the script is hash-pinned but not executed by `tests/`.
- **O2** — Provenance of the test claims: `unit-results.json` binds the **full 411** run to final file hashes (all 13 new tests appear in `full.stderr`, count 13), but the focused entry records no source hashes and the scope note says it preceded the call-site selection. I independently reproduced the 31 focused tests; I did **not** rerun the 411 full suite, so that number remains hash-pinned author evidence, not my execution. The diff does not modify `tests/test_scorecard.py`.
- **O3** — Correctly disclosed scope, not a defect: operator approval envelopes are not exported, so this is signed-broker-assertion + ordering verification, not independent operator-signature verification (`docs/scorecard-policy-binding.md:21-25`, `scorecard.py:157-158`); no new native acceptance, G01/G04/G05 remain NOT TESTED, G14/G16 remain FAIL. The PR38 closure carryover files are additive and consistent with `LIMITATIONS.md:1194-1200` (272/274, 325/328, 21/22 preserved).

### Check-integrity assessment
- Historical v2 catalogue remains pinned (`SUPERVISOR_POLICY_V2`, `scorecard.py:31`; `reconcile` call site `:266`); v3 requires explicit selection and unknown/mixed/downgraded policies fail closed (`:88-93`, `:105-107`).
- Missing/wrong authority keeps the row in the denominator (99/100, failures counted) — matches the stated rule.
- No gate name, threshold, cohort count, or historical measurement was renamed, removed, padded, or weakened: all 20 historical gate records are byte-identical before/after (reproduced), G14/G16 FAIL and G17 NOT TESTED are retained, and the new `response-policy-v3-*` labels are a new cohort rather than a rename of `pr22-*`.
- No secrets committed in the diff; evidence hashes and byte counts verify.

**Merge readiness:** **NOT READY.** F1 must be corrected (or explicitly adjudicated as a reviewed supersession) and re-reviewed at the resulting head; F2 should be fixed in the same pass since it is a two-line change plus one regression. Full acceptance remains INCOMPLETE, as the PR itself states.