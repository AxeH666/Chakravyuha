# R4 — capacity and specific pool failure

29 October 2026. **R4 component is merge-ready pending the exact-head
independent review of the final pushed head; full acceptance remains
INCOMPLETE.** Base main `fb3003f` (R3 PR58 merged).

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
- The exact **LP-02 pool-margin cohort** after R1/R2, with native pool
  identity/wait/owner evidence; R0's short Pressure cohort produced 209 C4
  refusals and no 503/pool exception, so the original failure is unreproduced.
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

No quota/G14/G16 change is claimed. R4 is not complete; R5/R6 remain
conditional and R7 follows.

## Review and open risks

The independent review of `14ec3c7` was BLOCKED: the original needed-key
guard prevented expired or closed entries from being retired, its family
overflow proof assumed the old refusal semantics, and evidence was not bound
to the reviewed source. `dfbc1fe` narrows that guard; `216339d` adds direct
regression coverage and strengthens the native count assertion; `7d8b17d`
removes a literal `True` check from the capacity probe and re-runs it. A
fresh final-pushed-head independent review remains required.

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
remain open for independent review and R7.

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

The final publication scan covered the eight changed files against 110,232
known values, 1,061 retained plus 119 archived fixture directories and 9,780
witness/credential files, with no new known-secret matches. Three historical fixtures remain unavailable for
scanning (recorded in the R1/R2 records and the private scan record); this is
a retained coverage gap, not a clean universal scan.
