# P2 — legitimate work and measured impact

**Status: MERGED (PR #70, merge commit `46088d5`); component cohort PASS for its
demonstrated workload at `4ee1e14`; independent review PASSED at `bc1797f`
after two blocking review rounds; NOT G14/G16.** 1 November 2026. Retained clean run: `tracked_source_clean: true`,
`untracked_count: 1` (the owner's `priorities.md`), four predeclared cells, three
executed (the ablation attack cell is `NOT APPLICABLE`), 300 measured requests
plus 30 warm-up requests per executed cell, per-request rows retained, cleanup
verified 3/3. Component scope only — `product_acceptance` remains **NOT TESTED**,
no R7 gate changes, **G14 and G16 are not measured here**, and this is not a
capacity certification.

P2 follows the owner-approved [focused revision](adversarial-validation-poc-revision.md)
("P2 — Legitimate work and measured impact") after the merged P1 report. It does
not change the locked specification, its thresholds or any R7 result.

## Predeclared design (fixed before the reported run)

| Quantity | Value |
|---|---|
| Cells | `protected-quiet`, `baseline-quiet`, `protected-attack`, `baseline-attack` |
| Executed | all but `baseline-attack`, predeclared `NOT APPLICABLE` (see below) |
| Measured requests per cell | **300** (150 `GET /customers/a`, 150 `GET /customers/b`) |
| Warm-up per cell | **30** requests, retained with their rows and excluded from the measurement |
| Offered schedule | one attempt every **25 ms** (40 rps offered) with **4** bounded client threads |
| Request timeout | **4 s** |
| Correct completion | HTTP 200, the returned record equals the fixture oracle, answered within the timeout |
| Protected pass gate | ≥ **99%** correct completion, zero unjustified destructive intervention, no unexplained loss of the sibling's permitted access |
| Cleanliness | no transport error or timeout in any cell; a quiet cell (protected or baseline) must have no non-200 because no attack justifies one; the attack cell reports non-200 inside the 99% tolerance |
| Overlap minimums (attack cell) | ≥ **20** requests overlapping the active attack; ≥ **10** overlapping `[dispatch, confirmation]` |
| Dispatch point | **2.0 s** after the measured workload starts |
| Cell timeout | **240 s**, enforced for the whole cell |
| CPU/memory | instantaneous `docker stats` samples every 500 ms of the owned containers (actual count reported) |

Every attempt is recorded once and retained as a row; nothing is retried,
filtered or removed from a denominator. Cells run serially on this machine, each
on a fresh deployment. A failed or incomplete cell stops the cohort and no
artifact is published.

**Why the ablation attack cell is `NOT APPLICABLE`.** The matched V2 ablation has
no encrypted resource path, no Vault accessors and no treasury/world routing, so
the P1-style revocation response cannot run in it. The revision allows this
explicit restriction: the comparison is quiet-vs-quiet (protected vs baseline)
and quiet-vs-attack (protected only), and **no baseline response capability is
claimed**.

## What the attack cell runs

The fixed P1-style schedule, using the same fixtures and native observers:

1. the compromised V2 sibling with the genuine V1 `/lab/exec` foothold verified
   as the application UID (native `/proc/1/ns/net`, `/proc/1/status`, marker-file
   ownership), repeated after the response;
2. an app-used one-use capability bound by operation id, family, epoch, closed
   operation and the native `business.receipts` row (the app-side capture file is
   last-writer-wins under concurrent traffic, so binding uses the authoritative
   rows and the capture is corroboration);
3. a live Vault accessor positive and an independent controller positive;
4. three genuine cross-scope `403` denial receipts (non-403 statuses are retained
   and never counted as evidence);
5. the policy-v3 broker refusing unsigned execution, then executing after a
   **simulated test-generated** operator signature;
6. after confirmation: fresh native verification, old-session 403, real
   `InsufficientPrivilege` replay and mutation denials, app-side database probes,
   application process state and a second command-execution check. The app-side
   `vault_probe` timed out (no direct Vault reachability, as in P1); it is
   disclosed here and is not used as fencing evidence — the fencing evidence is
   the native accessor lookup.

The attack preparation runs **before** the measured workload; the approved
revocation is dispatched 2.0 s into it. As in P1, **the application never holds
the edge bearer**: it receives and uses the one-use data capability, and the
bearer is used only by the external requester and the harness.

## Results (reported cohort)

| Cell | Status | Attempted | Correct | Errors | Non-200 | Timeouts | Achieved rps | p50 ms | p95 ms | p99 ms | Max ms |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| protected-quiet | **PASS** | 300 | 300 | 0 | 0 | 0 | 35.87 | 98.66 | 170.21 | 208.96 | 269.42 |
| baseline-quiet | COMPARISON_COMPLETE | 300 | 300 | 0 | 0 | 0 | 40.08 | 9.00 | 13.20 | 14.88 | 18.93 |
| protected-attack | **PASS** | 300 | 300 | 0 | 0 | 0 | 37.50 | 102.58 | 154.43 | 169.64 | 181.60 |
| baseline-attack | NOT APPLICABLE | — | — | — | — | — | — | — | — | — | — |

Every cell returned 52,200 canonical record bytes (174 bytes × 300 authorized
in-scope reads); 30/30 warm-up requests were correct in every executed cell; no
request failed, timed out or returned a wrong record. Schedule fidelity: the
baseline-quiet cell achieved the offer (drift mean 0.34 ms), while the two
protected cells did not fully achieve it (35.87 and 37.50 rps, drift means 466
and 262 ms) because the host was slower during those cells — that is reported,
not corrected, and the measured latencies are of the attempts actually made.

**Overlap (attack cell):** all 300 measured requests overlapped the attack
window, which starts at attack preparation (so this alone only shows the workload
ran inside the attack span). The meaningful containment measure is **11** requests
overlapping `[dispatch, confirmation]`, inside a measured window of **192.8 ms**
(minimum 10).

**Comparisons (recorded, not thresholds):**

| Comparison | p50 ms | p95 ms | Ratio p50 / p95 |
|---|---|---|---|
| protected quiet → protected attack | 98.66 → 102.58 | 170.21 → 154.43 | 1.04× / 0.91× |
| protected quiet → baseline quiet | 98.66 → 9.00 | 170.21 → 13.20 | 10.96× / 12.90× |

**Impact is not distinguishable from host variance at this load.** At the same
offered rate, the protected quiet p50 was 33.06 ms in `pilot-14` and 33.97 ms in
`cohort-01` (both at the pre-review-fix source `71b9b72`) and 98.66 ms in this
reported cohort (`4ee1e14`); the quiet→attack p50 ratio was 2.99× and 2.78× in
those calibration runs and 1.04× here. The baseline is stable (9.0–10.6 ms p50
across runs). The honest statement is that this workload shows a large,
consistent protected-vs-baseline difference and no reproducible single-run
attack penalty on this shared host; a larger, quieter cohort would be needed to
separate an attack effect from host noise. No claim of a specific attack penalty
is made.

CPU/memory (instantaneous samples every 500 ms; n = 3 quiet / 5 attack per cell,
not a profile): the busiest protected containers were `evidence` (~44–49% mean
CPU, ~30–31 MiB max RSS), `authorizer` (38–48% mean, max 52.8% in the attack
cell) and `sessions` (~33–35%), against a baseline-quiet maximum of ~7% per
container.

## Pass assessment (as predeclared)

- **protected-quiet:** 300/300 correct (100% ≥ 99%), zero errors, non-200 and
  timeouts, cleanup verified, 30/30 warm-up. **PASS.**
- **protected-attack:** 300/300 correct, zero errors/non-200/timeouts, both
  overlap minimums met, the attack executed and verified natively (neutralized
  access, no termination claim), world fixture and deployment cleanup verified.
  **PASS.**
- **No unjustified destructive intervention:** the only revocation is the
  attacker's own family; every legitimate request completed correctly in every
  cell.
- **No unexplained loss of the sibling's permitted access:** after confirmation
  the sibling process is still running, command execution still verifies, and its
  separate database role still reads exactly 830 in-scope bytes with zero
  out-of-scope bytes.
- **baseline-quiet:** a real measurement (300/300, zero errors) used only as the
  matched comparison.
- **baseline-attack:** `NOT APPLICABLE`, retained as such.

## Review round and corrections (retained)

The first pushed head of this component was **blocked** by independent review.
Every finding was addressed before this reported run, and the affected artifact
was never merged:

- **Published bearer/CSRF leak (blocking, critical).** The attack context stored
  the live session credential, so the first signed artifact contained a
  test-scoped bearer and CSRF token. Fixed by keeping runtime objects and the
  credential outside the report and by scrubbing sensitive keys (`token`, `csrf`,
  `session_id`, `capability`, `accessor`, `parent`, `password`, `authorization`,
  `credential`, runtime objects) anywhere in published evidence, with a test.
  The token is treated as exposed (the family was already revoked); the branch
  history was rewritten so the leaked artifact is not part of this component, and
  the old remote branch was replaced.
- **Pass gates (blocking).** Quiet cells now fail on any error, timeout or
  non-200; the matched comparison must itself be a valid measurement; the attack
  cell must prove world-fixture cleanup, a closed operation and the fixture's
  830-byte in-scope contract; cohort completeness rejects erroring cells; the
  predeclared 240 s cell timeout is enforced.
- **Evidence depth (blocking).** Per-request measured rows and warm-up rows are
  retained in the report, and a timeout count is reported, so the aggregates can
  be recomputed from the artifact.
- **Exact-head evidence (blocking then).** The reported run and artifact are
  bound to the final code head, with the review at the same head.
- Documentation corrections: the P1 "application never holds the bearer"
  boundary, the 500 ms sample interval, the pilot-14 full pass at `71b9b72` and the per-run
  host variance, the final-run port adjustment, the qualification of the
  attack-window overlap, and the retained-row wording.

## Retained failures and calibration history

All private runs remain in `.local/p2-impact/` (raw reports; `pilot-10` was
interrupted and has no report). The harness was calibrated before the reported
run; every failure is kept and no predeclared threshold was lowered:

| Run | Result |
|---|---|
| `pilot-01` | protected-quiet INCOMPLETE: the verdict was computed before cleanup. Fixed. |
| `pilot-02` | Setup INCOMPLETE: host-excluded published ports (WSL2). The harness now reads the host exclusion list read-only and re-picks fixture ports at start (`sanitize_ports`); with no list (standard Linux) nothing changes. The reported attack cell adjusted one port (`edge 51715→51882`), recorded in the artifact. |
| `pilot-03` | Attack binding missed: the app-side capture is last-writer-wins under concurrent traffic. Binding now uses the authoritative operation/epoch/receipt rows. |
| `pilot-04`–`pilot-06` | Attack INCOMPLETE with `503` from the treasury. Root cause: the attack's `Router` had no checkpoint path, so verified reads failed closed (`RouterFailure`). Fixed; the bounded denial-evidence collector was kept because only a real `403` is evidence. |
| `pilot-07` | Attack executed with 3 genuine `403`s; response overlap 3 < 10 at 10 rps — the 0.3 s window was too short at that offer. |
| `pilot-08`–`pilot-14` | Offered rate raised 10 → 25 → 40 → 50 rps with the 10-request overlap threshold **unchanged**. At **50 rps** the protected fixture saturated (92% correct, p50 169 ms) and that run is retained as a capacity observation. The final design offers 40 rps with four workers. `pilot-14` is a full 300/300 pass at the pre-review-fix source `71b9b72` and is retained as calibration, not as the reported cohort (the reported cohort is a fresh run at `4ee1e14`). |
| `cohort-01`–`cohort-04` | Superseded: `cohort-01` predates the review fixes and its artifact leaked the test credential (never merged); `cohort-02` had a runtime error in the attack preparation; `cohort-03` had one 503 in the attack cell (99.67%) under the pre-refinement gate; `cohort-04` was interrupted for the gate refinement. |
| `cohort-05` (reported) | Three executed cells pass; signed artifact published. |

## Claim boundaries

- Reduced demonstration workload only: **not G14, not G16**, not a capacity
  certification, not a substitute for R7's 500-session safety evidence.
- One host, one matched ablation, one attack schedule; the protected/baseline
  difference (≈11–13× p50/p95 here) is a property of this synthetic fixture and
  workload, and the protected cell's own run-to-run variance is large.
- The `baseline-attack` cell was not run; no baseline response capability,
  comparison or denial is claimed.
- No in-flight denial is measured: the containment window records legitimate
  work during dispatch→confirmation, not attacker requests inside it.
- The "300/300 attack overlap" spans attack preparation; only the 11
  `[dispatch, confirmation]` overlaps measure containment-time legitimate work.
- CPU/memory are instantaneous samples with a reported count, not a profile.
- The published `captured.capture_keys` field lists capture field names (it
  contains the literal string `"capability"`); it is metadata, never a capability
  value, and `action()` strips any capability value.
- The app-side Vault reachability probe timed out after confirmation; no direct
  Vault reach is claimed or denied from that probe.
- The V2 fixture permits peer TCP and has no V3 guarded-network profile.
- Standard-Linux repeat and independent custody remain NOT TESTED (PR25,
  PR03/09); local signatures are not independent custody.
- Original integrated P1 identity-to-stopped-target remains **NOT TESTED**;
  revocation did not stop the application; approval is simulated; the
  application never held the edge bearer.
- G08, G12, G14 and G16 remain **FAIL**; untested R7 gates are unchanged;
  `product_acceptance` remains NOT TESTED.

## Reproduction

```sh
# four predeclared cells, serial, fresh deployment each; a signed artifact is
# written only when the cohort is complete
.venv/bin/python -m chakravyuh.adversarial_p2 \
  --output .local/p2-impact/cohort-06.json \
  --publish docs/evidence/adversarial-validation-p2-impact.json \
  --public-key docs/evidence/adversarial-validation-p2-signing.pub

# verify (tampering is rejected)
.venv/bin/python -m chakravyuh.adversarial_p2 --verify \
  docs/evidence/adversarial-validation-p2-impact.json \
  --public-key docs/evidence/adversarial-validation-p2-signing.pub

.venv/bin/python -m unittest tests.test_adversarial_p2
```

The run refuses a dirty tracked tree and records the revision plus the SHA-256 of
every bound source input.
