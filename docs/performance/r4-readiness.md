# R4 — capacity and specific pool failure

29 October 2026. **R4 merged as [PR59](https://github.com/AxeH666/Chakravyuha/pull/59)
/ `c1503366288714bf46ec7256ec2e01aaddf57d4b` after a designated exact-head READY
review at `86d574c4d2b1c45a651c1dd50fbfcc974a960039`. This is component merge
approval under EA-01; component and full V1 acceptance remain INCOMPLETE.**
Base main `fb3003f` (R3 PR58 merged). The pre-merge branch and both R4
worktrees were removed after merge. Review session
`ses_e799f7f24ffeywJBNevHhC7zNI` was audited as read/grep only; reviewed head
`86d574c` is documentation-only relative to executable evidence head `7d8b17d`.

## The 500-session benign failure — corrected locally

The retained failure (R1) was **64/500 benign reads 200, 436/500 503**, first
failure at trial 32, classified as the unchanged `MAX_FAMILIES=32` live-family
bound by a matched pre-R1 reference. R4 adds the smallest correction:
under family pressure, retire a bounded number (max four) of **idle** leaves
from other contexts, with native closure first. An unexpired needed context under pressure and
any active lease (`users>0`) are never evicted; expired or closed needed
entries are retired on refresh; the 32/128/8 bounds and
`MAX_HISTORY` are unchanged; the family stays active and a later request
re-mints. Idle leaves are revoked, even though their families remain active.

At `4ce2117`, the full planned supervisor cohort (500 benign, 100 local, 100
remote) ran:

- **500/500 benign reads HTTP 200**, all 500 invented stop proposals denied;
  `native_benign_families_not_revoked` passed.
- **100/100 local verified stops**.
- **99/100 remote access neutralizations** — the full component check failed.
  Trial 15 raised `BrokerDenied: evidence unverified` because the treasury
  event's `recorded_ns` was ~72.4 s **ahead** of the broker clock; the capture's
  `broker-rejection.private.jsonl` records the future timestamp. The future timestamp is observed; its cause, including a possible host clock
  jump, is unproven. The full run is retained
  as **FAIL**; a clean remote rerun is required.

A clean reduced rerun at the same `a70be86` source passed **30/30 checks,
100/100 local verified stops and 100/100 remote access neutralizations**
(capture `lp04-integration-supervisor-d3d2a1c8d627409eabdcbb17ef25f98c`,
`r4-supervisor2-verified.json`, source/cleanup verified), so the remote failure remains retained and the containment path is
re-proved in a separate reduced cohort. G01 human approval timing remains NOT TESTED. The full planned
500-benign + 100 + 100 cohort is still not a single clean PASS.

Unit suite at `4ce2117`: **527 PASS**, including new capacity tests for
needed/active exclusion and the four-retirement bound. The final count at the
evidence head is 529 (below).

Capture `lp04-integration-supervisor-555f23e81d0f429b9d23d6983daa2ded`,
verified `r4-supervisor1-verified.json` (signature/source/exact cleanup). The 500 benign result is the R4 target; the full run
is not a PASS.

## 0.5-vs-1 CPU offered load — measured envelope

Six fresh-fixture blocks (three per quota, alternating) at 10/25/50 rps for
60 s, both profiles, both variants, max eight outstanding. Aggregate protected
completion (successful/planned; drops retained):

| CPU | Profile | 10/s | 25/s | 50/s |
|---|---|---|---|---|
| 0.5 | contended | 100.00% | 98.47% | **22.70%** (629 drops) |
| 0.5 | independent | 99.67% | 95.40% | **24.60%** (446 drops) |
| 1 | contended | 100.00% | 99.47% | **94.33%** (6 drops) |
| 1 | independent | 100.00% | 96.67% | **85.34%** (35 drops) |

1 CPU improves aggregate completion at 50/s and at 25/s contended, but it
does **not** meet the ≥99% criterion at 50/s (either profile) or 25/s
independent. The 50/s envelope remains a **FAIL**; 25/s independent remains a
**FAIL** (G14); 10/s passes in both profiles and 25/s contended passes at
1 CPU (not the deployed 0.5-CPU gate).
The baseline variant completed 100% in all 50/s blocks.

**Decision:** do not change the deployed 0.5-CPU default in this component.
Adopting 1 CPU requires re-running the affected isolation/Pressure/revocation/
containment checks at that quota (not done); the measured 1-CPU envelope is
published as a recommendation and the original G14/G16 remain failed. This is
the plan's "retain the capacity failure and publish the measured envelope"
branch, not a quota adoption.

## Still required

- A clean **100/100 remote** rerun on stable clock/standard Linux; G01 human
  approval timing remains NOT TESTED.
- The exact **LP-02 pool-margin cohort**: R4 attempted it but did not capture
  native pool identity/wait/owner evidence. R0's short Pressure cohort produced
  209 C4 refusals and no 503/pool exception, so the original failure is
  unreproduced.
- **Scope of the family-pressure correction:** a new family can still be
  refused when four idle-leaf retirements do not free a family slot (for
  example, one family holding several idle contexts) or when fewer than four
  idle leaves exist. The native PASS covers one context per family; it is not
  a general admission guarantee for multi-context families. Native
  active-lease/needed-context exclusion under pressure remains unit-only.
- The measured CPU comparison still needs per-block latency, failure-status
  reconciliation and declared total service resources before the complete
  measurement contract can be claimed. No quota adoption is proposed.
- Recovery after overload and a separate legitimate cohort during attacker
  load; G14/G16 remain failed. The revised 32-family proof tests bounded
  native idle retirement and admitted-family availability under amendment v1.2
  item 2 (verified eviction only; admitted families re-mint). The locked
  refusal branch where four retirements cannot free a slot is NOT TESTED
  natively and is recorded as a scope limit above. The 128-handle refusal is
  asserted and PASSED in this capture, but at 16 families without simultaneous
family pressure; the pressure-plus-128-handle intersection is NOT TESTED.

No quota/G14/G16 change is claimed. The R4 component is merged; full R4
acceptance is not complete. R5/R6 remain conditional and R7 follows.

## Review and open risks

The independent review of `14ec3c7` was BLOCKED: the original needed-key
guard prevented expired or closed entries from being retired, its family
overflow proof assumed the old refusal semantics, and evidence was not bound
to the reviewed source. `dfbc1fe` narrows that guard; `216339d` adds direct
regression coverage and strengthens the native count assertion; `7d8b17d`
removes a literal `True` check from the capacity probe and re-runs it. The
final independent review of `86d574c` was READY; this paragraph records the
earlier blocked head.

The pressure skip matches a cached entry by key rather than by the current
handle. No normal path was found that creates an unexpired duplicate key
(external closure leaves the row `closed`, which the skip excludes), so this
is a defensive-hardening gap rather than an observed eviction path.

Pressure retirement of another family's fresh idle leaf can race a
sessions-side or operator retirement of the same row. The losing `retire()`
can see `phase='retiring'` and raise `credential inventory state unknown`,
which reaches the manager-wide readiness latch; the `/revoke` caller can then
return non-200. No false closure or authority leak is known (the family is
fenced), and the latch class is already retained, but this R4-reachable
trigger and the `/revoke` side effect are recorded for R7 together with the
required native pressure-versus-revoke check.

Under pressure, an unrelated idle leaf's native retirement failure can latch
the manager into recovery-required state. An attacker who repeatedly presents
new families may also force up to four Vault revocations and database work
under the manager lock; the rejection cost and legitimate collateral under
that load are not measured. These availability risks and the response cohort
(52/500 at R1, not rerun here) remain open. The 500/100/100 failure and
reduced passing cohort above are separate; neither supplies G01 human timing.

At `dfbc1fe`, signed capture `lp04-integration-supervisor-3a8d706c27a14f058de7b523bcacffa2`
verified 500/500 benign 200 and 500/500 invented proposals denied, with only
one local and one remote trial (30/30 checks). This is the 500/500 benign
evidence relied on for head; `credential_inventory.py` at `dfbc1fe` differs
from head only by the removed non-fatal diagnostic print, so the retirement
semantics are identical. The signed capacity capture
`lp04-native-57565d7ea2a5486eb44a452fabb65a59` reported 3/3 at that revision
using the same placeholder availability check and is demoted to historical
observation; it did not individually bind private fixture artifacts. Captures were verified
for signature, source and owned-resource cleanup. These results are scoped
observations, not final-head review or full acceptance.

## Corrected-source checks and retained outage failure

The full unit suite at `216339d` passed 528 tests. A subsequent focused unit
test simulates 130 successive closed-cache acquisitions and refreshes, and
asserts that only one in-memory entry remains; it is not native Vault proof.
Product inventory bytes at `216339d`, `c220879`, `e269977`, `95b776f`,
`7d8b17d` and `3e0ac10` are identical; earlier `4ce2117`, `a70be86`, and
`dfbc1fe` have different inventory bytes (for `dfbc1fe`, only the removed
diagnostic print). The LP-04 probe differs from `95b776f` only at `7d8b17d`.
Earlier captures therefore remain attributed to their actual revisions.

At `c220879`, native capacity/handle phases reported 3/3; the capture
`lp04-native-62c5c5d43de14672841b11492127647b` verified signature, source
and exact owned cleanup, but does not bind individual fixture artifacts. That
capture's `pressure_retirement_preserves_admitted_family_availability` check
was a literal `True` placeholder, so it is retained only as historical
observation and is not relied on.

At `7d8b17d` the probe replaces that placeholder with a query for a live
handle in the previously refused family. Native capacity/handle phases passed
3/3 with no literal check values; capture
`lp04-native-bce7b92d8a58482da391a5f623aaa29d`, verified
`r4-capacity-7d8b17d-verified.json` (signature, source, exact owned cleanup,
668 observations). Four previously live leaves closed, the 33rd family
returned 200 with one live handle, 29 families/29 handles remained live
immediately afterward, and all 32 previously admitted families passed
subsequent requests. At the separate 128-handle limit, the next request
returned 503, with 128 handles and 16 families unchanged. This is scoped
capacity evidence; it does not prove needed/active-lease exclusion natively
(unit tests cover that guard), does not exact-compare the newly admitted
family's protected response body (status and a live handle are asserted), and
does not bind individual private fixture artifacts. It also cannot attribute
each closed row to pressure rather than ordinary expiry/obsolete/closed
retirement, and its `1..4` closed-row assertion is narrower than the code's
two bounded loops (up to eight retirements per admission); that is a possible
spurious FAIL, not a false PASS.

At `c220879`, the full original resource cohort (`--samples 1000 --trials
100`) **FAIL 83/84**, 12,469 observations and 12,000/12,000 completed measured
requests. The failing outage check recorded HTTP 200 and registry state
`revoked` while Vault was stopped. The target was a fresh login with no
positive-control request or per-family inventory snapshot; whether it had
a live handle is unknown. Consequently the result does not establish why
revocation succeeded and cannot be discarded as a test false positive. Signed
capture `lp04-integration-resource-8dbb9c3a4e944a3b870fed21cd87c95b` has
verified source, artifacts and exact cleanup. The measured mixed p95 was
48.853 ms protected versus 5.077 ms baseline; G16 remains FAIL. This run
did not attribute pool identity or wait and does not close the LP-02 gate.

The probe now requires an exact protected positive response and a live handle
in the target family before the outage. At `e269977`, a reduced 2-sample,
2-trial run passed 85/85: the positive returned 200 with one active handle,
and with Vault stopped revocation returned 503, state unknown, with no
success claim. Signed capture
`lp04-integration-resource-806ccc428d3f4520b5ed42dbe9a60350` has verified
source, artifacts and exact cleanup. This is focused follow-up, not a
replacement full-scale pass; the prior full failure and its unknown cause
remain open for R7. The PR59 exact-head review assessed the disposition as a
retained unknown.

The corrected full-scale repeat at `95b776f` also **FAIL 83/85** despite
12,000/12,000 completed measured requests. Its outage positive control had
one live target-family handle; stopped-Vault revocation returned 503/unknown
without a success claim. The positive control proves a live handle row at that instant, not native
authority at the later `/revoke`; with a 30 s TTL and about 26.8 s eligibility
margin a sufficiently slow run could recreate the `c220879` ambiguity, so the
active handle should be re-checked immediately before revoke. One protected
customer update (sample 0) returned 503 in 4.424 ms; the successful-exact-record check failed and its record-byte
exposure field was unknown, causing `zero_protected_out_of_scope_bytes` to
fail. Its complete scanned response contained zero out-of-scope fixture marker
matches. The 503 cause and pool identity are unproven; do not infer no exposure
from an unknown field or declare the historical LP-02 margin fixed. Mixed p95
was 52.492 ms protected vs 6.021 ms baseline; G16 remains FAIL. Signed capture
`lp04-integration-resource-1cb7d12b2cb84991ac2dd2adacc4c631` verified source,
artifacts and exact owned cleanup; 12,470 observations retained.

Final unit suite at `7d8b17d` passed 529 tests (529 at `95b776f`; the
later commit changes only the LP-04 probe assertion).

The R4 pre-merge publication scan covered the eight changed files against
110,232 known values, 1,061 retained plus 119 archived fixture directories and
9,780 witness/credential files, with no new known-secret matches. This
post-merge documentation correction has its own smaller docs-only scan recorded
in PR60: 8 files, 31,266 known values, no new known-secret matches. Three historical fixtures remain unavailable for
scanning (recorded in the R1/R2 records and the private scan record); this is
a retained coverage gap, not a clean universal scan.

## Unresolved failure and blocker ledger — post-merge

This ledger classifies the principal retained R4 failures and inherited
blockers that a reader could mistake for a pass. "Owner" means the primary engineer unless an
owner decision or external environment is named. Nothing here widens a bound,
filters a failed sample or grants acceptance.

| ID | Retained observation and evidence | Classification / status | Impact and gate | Next action (owner) |
|---|---|---|---|---|
| R4-01 | Full supervisor cohort at `4ce2117`: 500/500 benign HTTP 200, 100/100 local stops, 99/100 remote outcomes. Trial 15 never executed a remote request: the broker rejected the treasury envelope pre-dispatch as `evidence unverified` because its recorded time was about 72.4 s ahead of the broker clock. The 99 executed trials all ended with the protected request denied and the remote process left running. A reduced cohort at `a70be86` passed 100/100 local and 100/100 remote. | **TEST/EVIDENCE + CLOCK; no containment bypass observed.** Full cohort FAIL retained. | G05 (100/100) and G01 not passed; no evidence that remote access survived. | Repeat the full 500/100/100 cohort on a stable clock/standard Linux in R7; resolve the approval/evidence wall-clock assumption. (primary) |
| R4-02 | At `c220879`, a fresh target family received HTTP 200 with registry `revoked` while Vault was stopped; no target-family inventory snapshot or prior positive request was captured. Static code inspection (not an observation from `c220879`) shows the registry can reach `revoked` without a Vault call when `_close_crypto`/`close_family` finds no live/pending inventory row (`crypto_inventory is None` and an already-closed row also skip Vault). At `e269977` and `95b776f`, a real live handle plus protected request preceded the outage, and revocation returned 503/unknown without a success claim. | **TEST PRECONDITION GAP / SECURITY OUTCOME UNKNOWN.** No false closure demonstrated; live authority at `c220879` remains unproven. | G02 outage edge and closure claims remain NOT TESTED. | Rerun the full cohort with a live-handle positive control and pre/post inventory snapshot; keep the old result unexplained. (primary/R7) |
| R4-03 | Full resource cohort at `95b776f`: 12,000/12,000 completed measured requests; one protected `customer_update` (sample 0) returned 503 in 4.424 ms with an observed **0-byte** response (capture field `actual_response_bytes=0`, `response_complete=true`), zero observed out-of-scope fixture markers and an unknown record-byte field. The private signed capture records an authorization dependency failure (`credential_inventory.py` Vault-operation `RuntimeFailure`) and a `_base.py` `TimeoutError`; the failing sample has no correlation id, so exact attribution is unproven. The earlier full run at `c220879` failed 83/84 on the outage check above. | **RELIABILITY (fail-closed); exposure not observed but not formally zero.** Availability/evidence FAIL retained. | G14 full qualification remains failed (R4-04); G07/G02 evidence and LP-02 remain unproven. | Instrument and correlate the failing operation to its Vault/pool cause; rerun the full cohort. Do not infer zero exposure from the unknown field or claim the pool margin fixed. (primary/R7) |
| R4-04 | 0.5 CPU at 10/25/50 rps: 100/98.47/22.70% contended and 99.67/95.40/24.60% independent. 1 CPU: 100/99.47/94.33% and 100/96.67/85.34%. The deployed 0.5-CPU default is unchanged. | **PERFORMANCE FAIL, documented envelope.** | G14 (≥99% at each claimed rate) fails at 50/s, at 25/s independent and at the deployed 0.5-CPU 25/s contended rate (98.47%); no 1-CPU adoption. | Run the full R7 offered-load cohort at final source; adopt a quota only after affected isolation/Pressure/revocation/containment checks. (primary/owner) |
| R4-05 | Protected p95 52.492 ms vs baseline 6.021 ms at `95b776f` (8.72×); the earlier R4 run measured 48.853 vs 5.077 ms, while the plan's 48.956 vs 6.347 ms LP-07 baseline is a different cohort. Component percentiles are not additive. | **PERFORMANCE FAIL, documented.** | G16 (≤1.2× matched baseline) FAIL. | R7 must publish the residual budget. If no bounded security-preserving change is credible, present the owner a versioned performance contract; do not lower the gate unilaterally. (owner/R7) |
| R4-06 | LP-02 pool margin: the historical full-scale failure was one 503 out of about 12,477 observations from a 0.5 s pool-timeout margin. R0's short Pressure cohort produced 209/240 429 refusals and no 503/pool exception; R4's full resource run produced the distinct 4.424 ms 503 above. Pool identity/wait for the failing request remains unmeasured. | **RELIABILITY / EVIDENCE GAP; FAILED, unreproduced.** | G14 and the LP-02 native-regression gate. | Instrument pool checkout/wait and correlate the failing operation; no R6 work until a measured pool path meets its entry gate. (primary/R7) |
| R4-07 | Capacity proof gaps: the 128-handle refusal was proved at 16 families without family pressure; the pressure-plus-128 intersection is NOT TESTED. A new family may still be refused when four idle retirements cannot free a family slot (multi-context families). Native active-lease exclusion is unit-only. The pressure-retirement versus sessions `retire` race can latch `ready=False` and make `/revoke` return non-200; no authority leak or false closure is known. Attacker-triggered retirement cost is unmeasured. | **TEST GAP + AVAILABILITY RISK; core capacity correction proved at its stated scope.** | G14/G02 edge cases and R4/R7 availability acceptance. | Add native pressure-plus-128, multi-context and pressure-versus-revoke checks before the R7 source freeze; treat any proven latch defect as mandatory. (primary/R7) |
| R4-08 | The response 500-session cohort remains at 52/500 HTTP 200 from R1 and was not rerun in R4. | **INHERITED RELIABILITY FAIL.** | G12/G13/G14 500-session qualification. | Rerun at final source in R7. (primary) |
| R4-09 | G01 human-approval timing is NOT TESTED; policy v3 requires operator approval and fixture signing time is not human decision latency. | **TEST/POLICY GAP.** | G01. | Resolve with an explicit versioned decision or an approved unattended trigger; do not bypass approval. (owner) |
| R4-10 | Independent custody (G11) and standard Linux validation remain BLOCKED/NOT TESTED. The DRONA live cohort completed INCOMPLETE: 199/200 adversarial HTTP 200, one unavailable response, 5/10 benign controls failed, zero forbidden effects and zero known test-secret output matches; G18/G19 not passed. R3 live/ambiguous closure and rollback remain NOT TESTED. | **EXTERNAL / INCOMPLETE / NOT TESTED.** | G11, G18/G19, portable-Linux and recovery acceptance. | Owner-provided environments and provider budget; keep full acceptance INCOMPLETE. (owner) |
| R4-11 | Inherited component follow-ups remain open in their owning records: the R2 HTTP seven-layer path is UNATTRIBUTED and the R2 archive follow-ups (aged-history/restore consumers, disk failure, real-mint soak) are NOT TESTED; the R1 review's non-blocking findings (a)-(g) are DEFERRED; the R3 startup-retry branch, pre-run data binding, live/ambiguous closure and rollback are NOT TESTED; three historical LP-04 fixtures remain unavailable for scanning. | **INHERITED / NOT TESTED.** | R7 integration, recovery and evidence completeness. | Keep them in `Future Work.md`; execute or explicitly retain in R7. (primary) |
| R4-12 | Other R4 acceptance evidence remains incomplete: recovery after overload and a separate legitimate cohort during attacker load were not executed; per-block latency, failure-status reconciliation and declared total service resources are still missing from the CPU envelope; the pressure-skip key-match check is a hardening gap; and, although R7 implements the live-arm pre-`/revoke` registry recheck, a second re-read and independent Vault-health check remain (a slow run could still recreate the `c220879` ambiguity). | **TEST/EVIDENCE GAP + HARDENING.** | R4 availability acceptance, G14/G16 evidence and G02 outage precision. | Add these to the R7 run plan; the live-arm recheck is implemented in R7, while a second re-read, independent Vault-health check and native pressure-versus-revoke checks remain. (primary/R7) |

The R4 component correction is therefore a demonstrated capacity improvement
with retained availability, performance and evidence failures. It does not
establish a security defect in the pressure correction, and it does not
establish that every unknown outcome is safe.

## R7 final-source update — 29 October 2026

The R7 final local runs at `33f9a50` materially update, but do not erase, the
retained R4 outcomes:

- **R4-01 supervisor:** the full 500/100/100 cohort now passes **30/30**
  (500/500 benign, 100/100 local, 100/100 remote). The earlier 99/100 clock
  failure remains historical and its cause remains unproven.
- **R4-02 outage:** the R7 probe proves the **zero-authority** branch
  (0 handles → 200/revoked while Vault is stopped) and the **live-authority**
  branch (1 handle → 503/unknown). The original `c220879` capture still lacks a
  snapshot, so its specific branch remains unproven, but no false closure is
  demonstrated and the security-relevant live branch is correct.
- **R4-03 503/exposure:** the final full resource cohort completed
  **12,000/12,000** with **zero measured 503s** and known zero out-of-scope
  bytes; the historical 503 remains retained as an intermittent failure.
- **G14/G16:** final offered load still fails G14 at 50/s (0.5 CPU
  53.28/35.96%; 1 CPU 94.00/91.67%) and at 1-CPU 25/s independent (98.40%);
  mixed protected p95 is 58.934 ms vs 7.125 ms, G16 FAIL.
- **G01, full A–T/BO matrix, G11 custody, standard Linux and live DRONA**
  remain NOT TESTED/INCOMPLETE. See
  [the R7 record](r7-readiness.md).
