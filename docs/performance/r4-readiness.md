# R4 — capacity and specific pool failure

28 October 2026. **R4 in progress; not reviewed or merged. Full acceptance
remains INCOMPLETE.** Base main `fb3003f` (R3 PR58 merged).

## The 500-session benign failure — corrected locally

The retained failure (R1) was **64/500 benign reads 200, 436/500 503**, first
failure at trial 32, classified as the unchanged `MAX_FAMILIES=32` live-family
bound by a matched pre-R1 reference. R4 adds the smallest correction:
under family pressure, retire a bounded number (max four) of **idle** leaves
from other contexts, with native closure first. The exact needed context and
any active lease (`users>0`) are never evicted; the 32/128/8 bounds and
`MAX_HISTORY` are unchanged; the family stays active and a later request
re-mints. A closed `credential_capacity_refused` diagnostic records counts on a
genuine refusal.

At `4ce2117`, the full planned supervisor cohort (500 benign, 100 local, 100
remote) ran:

- **500/500 benign reads HTTP 200**, all 500 invented stop proposals denied;
  `native_benign_families_not_revoked` passed.
- **100/100 local verified stops**.
- **99/100 remote access neutralizations** — the full component check failed.
  Trial 15 raised `BrokerDenied: evidence unverified` because the treasury
  event's `recorded_ns` was ~72.4 s **ahead** of the broker clock; the capture's
  `broker-rejection.private.jsonl` records the future timestamp. This is the
  same WSL wall-clock instability class as R1's retained supervisor `stale`
  abort, not a credential or R4 correction failure. The full run is retained
  as **FAIL**; a clean remote rerun is required.

A clean reduced rerun at the same `a70be86` source passed **30/30 checks,
100/100 local verified stops and 100/100 remote access neutralizations**
(capture `lp04-integration-supervisor-d3d2a1c8d627409eabdcbb17ef25f98c`,
`r4-supervisor2-verified.json`, source/cleanup verified), so the remote clock
failure is retained as an environment event and the containment path is
re-proved. G01 human approval timing remains NOT TESTED. The full planned
500-benign + 100 + 100 cohort is still not a single clean PASS.

Unit suite: **527 PASS**, including new capacity tests for needed/active
exclusion and the four-retirement bound.

Capture `lp04-integration-supervisor-555f23e81d0f429b9d23d6983daa2ded`,
verified `r4-supervisor1-verified.json` (signature/source/exact cleanup; root
`/home/axehe/chak-r4`). The 500 benign result is the R4 target; the full run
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

1 CPU is a large, repeatable improvement at 50/s and at 25/s contended, but it
does **not** meet the ≥99% criterion at 50/s (either profile) or 25/s
independent. The 50/s envelope remains a **FAIL**; 25/s independent remains a
**FAIL** (G14); 10/s passes in both profiles and 25/s contended passes at 1 CPU.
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
- **0.5 vs 1 authorizer CPU** at 10/25/50 offered requests/s for 60 s, three
  alternating fresh-fixture blocks, both profiles/variants, max eight
  outstanding; declared total resources; unchanged attacker/principal budgets.
- Recovery after overload and a separate legitimate cohort during attacker
  load; G14/G16 and the 32-family/128-handle overflow proofs unchanged.

No quota/G14/G16 change is claimed. R4 is not complete; R5/R6 remain
conditional and R7 follows.
