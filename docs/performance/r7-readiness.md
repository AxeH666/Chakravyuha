# R7 — final local qualification evidence

29 October 2026. **R7 is in progress; this record covers the final local
resource, containment, fault and offered-load cohorts at source `33f9a50`.
Full V1 acceptance remains INCOMPLETE:** G14/G16 still fail, G01 is NOT TESTED,
the full A–T/BO security matrix and integrated routed/Treasury/evidence paths
were not rerun, and standard Linux, independent custody and live DRONA remain
external or incomplete.

The evidence head is `33f9a50ec32cb079b7596e3c07587b7ac319238b`. Later
commits are documentation only except the separately reviewed incident-report
schema fix (PR62: `operator_native.py` + its test); no authorization, Vault,
resource or performance path changed. Every capture was verified for
signature, source hashes and exact owned cleanup. Raw fixtures and witnesses
remain private. No product limit, gate or acceptance threshold was changed.

## What changed before the final runs

The R4 outage check could not distinguish a family with no Vault authority from
false closure. The probe now:

- records a **zero-authority** family, stops Vault, revokes it, and asserts
  `200/revoked` only when the inventory was empty and no operation was pending;
- requires a live handle **immediately before** the live-arm revoke, and
  forbids a `revoked` success claim (503 or `revoking` accepted; the capture
  observed 503/unknown);
- counts a completely read empty response as **zero record bytes in either
  scope** while keeping the exact-record predicate failed.

The zero-authority arm uses a fresh, never-used family and records the registry
inventory and pending operations before stopping Vault. It is a serial negative
control, not a concurrent-handle guard: a handle created after that snapshot
would not be detected, and it cannot establish anything about a previously used
or archived family or a vanished registry row. The revoke response's
`scope`/`end_to_end_revocation` fields are not asserted. The live arm
already implements the immediate pre-revoke registry read; a second re-read and
an independent Vault-health check remain test-hardening follow-ups, as does a
focused unit regression for the empty-response arithmetic. The native 87/87
cohort exercises the current path.

An initial reduced run at the committed source passed **87/87**; the full
1,000-sample/100-trial run below also passed. In both, the live arm had one
active handle immediately before revoke and returned **503/unknown** without a
success claim; the empty family returned **200/revoked** with zero handles.

## Final resource cohort — PASS, G16 FAIL

Signed capture `lp04-integration-resource-11c2825331c840a4a682ed4334ce5266`
(`r7-resource-11c28253-verified.json`, manifest
`c4a10c28ca4b23fa4ba078666763e779eeb2de67ea7cf4a1bf5cad9ea2fb846f`):

- **87/87 checks PASS**, 12,470 observations, full 1,000-sample/100-trial suite.
- **12,000/12,000 measured requests returned exact HTTP 200**; no measured 503
  occurred.
- Every protected observation has a known in/out-of-scope byte count; all
  out-of-scope counts are zero. The earlier one-request 503 with an unknown
  field is retained as a historical failure but did not reproduce. The new
  empty-response arithmetic applies only to a future completely read 0-byte
  response; it does not rewrite the historical capture's unknown field, and the
  historical 503 cause and pool identity remain unproven.
- Outage positive control: **1 active handle**; stopped-Vault revocation
  returned **503/unknown**, no success claim. Zero-authority negative control:
  **0 handles**, **200/revoked**. The historical `c220879` result is consistent
  with the zero-authority branch; its original capture still lacks an inventory
  snapshot, so it remains unexplained as a specific event, but the live-authority
  branch is now proved separately.
- Revocation: **100 trials**, p95 **241.23 ms**, max 288.86 ms, all
  post-confirmation protected requests denied.
- Mixed protected p95 **58.934 ms** vs baseline **7.125 ms** = **8.27×**;
  the G16 ceiling at this baseline is about **8.55 ms**, and G14 requires ≥99%.
  G16 **FAIL**. Per-route protected p95: customer_read 46.1, billing_read 62.6,
  config_read 64.2, customer_update 58.4, billing_update 61.4,
  config_update 63.9 ms.

## Full supervisor cohort — PASS, G01 NOT TESTED

Signed capture `lp04-integration-supervisor-fbb7a00d0e3745d2a3356b76a7e36db6`
(`r7-supervisor-fbb7a00d-verified.json`, manifest
`70f0691ae44ee47439da3e6b9f10774c4bbc2c502ea652996bb9dd1cd28a0b16`):

- **30/30 checks PASS** at the full 500-benign / 100-local / 100-remote counts.
- Benign: **500/500 HTTP 200**, all 500 automatic runtime actions denied.
- Local stops: **100/100**, p95 2.197 s, max 2.384 s (G04 criterion met for
  this local cohort; standard-Linux/full conditions outstanding).
- Remote neutralizations: **100/100**, p95 573.5 ms, max 712.5 ms; the remote
  process remains potentially running by definition (G05 criterion met for this
  local cohort; never a kill claim; standard-Linux/full conditions outstanding).
- **G01 remains NOT TESTED:** policy v3 requires operator approval and no
  unattended deterministic trigger was run, so G01-qualifying human/unattended
  latency is not measured. The supervisor measures fixture-signed
  trigger-to-verified latency; that is a component observation, not G01. No
  approval bypass was introduced.
- This updates the local result but does not supersede or erase the retained R4
  full-cohort 99/100 clock failure; the historical failure and its unproven
  cause remain recorded.

## Offered load — G14 FAIL

Six signed captures (three blocks each at 0.5 and 1.0 authorizer CPU; 10/25/50
requests/s, both profiles, 60 s, max eight outstanding). Every scheduled
arrival is retained; drops and non-200s are failures, not completions.

Each cell aggregates three 60-second blocks: planned arrivals are 1,800 at
10/s, 4,500 at 25/s and 9,000 at 50/s. The percentages are successful completions
over planned arrivals; drops are shown separately and non-200 completions are
also failures. This is the offered-load cohort, not the benign 500-session DEPTH-BENIGN
cohort, which passed **500/500 sessions and 2,300 requests with zero
interventions** in the final A–T/BO run at `1265629`, nor the separate response
500-session cohort (52/500 at R1), which remains failed and not rerun.

| CPU | Profile | 10/s | 25/s | 50/s |
|---|---|---|---|---|
| 0.5 | contended | 100.00% | 99.31% | **53.28%** (39 drops) |
| 0.5 | independent | 99.94% | 99.44% | **35.96%** (187 drops) |
| 1.0 | contended | 100.00% | 99.73% | **94.00%** (22 drops) |
| 1.0 | independent | 99.89% | **98.40%** | **91.67%** (8 drops) |

Protected service p95 at 50/s is 252.5/378.2 ms at 0.5 CPU and
97.2/105.3 ms at 1 CPU; baseline p95 stays about 9–10 ms. 1 CPU improves
completion but does not meet ≥99% at 50/s or at 25/s independent. The deployed
0.5-CPU default is unchanged; **G14 FAIL** at 50/s and 1-CPU 25/s independent.
No aggregate masks the failures. The R4 CPU envelope ran at `6207f4c`, before
the idle-leaf retirement guard; this R7 cohort runs at `33f9a50`. The 50/s
improvement from R4's 22.70/24.60% to 53.28/35.96% is therefore a different-source
observation and is not attributed to one cause or treated as a pass. The six
manifest hashes and per-cell counts are in the private `r7-offered-verified.json`; the captures are
`capacity-2b6cc6f3…`, `capacity-3edb0640…`, `capacity-8a7d729a…` (0.5 CPU) and
`capacity-4881dcba…`, `capacity-744f112a…`, `capacity-f3935629…` (1 CPU).

## Focused component checks

- `lp04-integration-resource_fault-547104a7…`: **25/25 PASS**, signature/source/
  cleanup verified.
- `lp04-integration-session_pressure-247f3da8…`: **44/44 PASS**, 18 observations,
  signature/source/cleanup verified.
- Full unit suite at `33f9a50`: **529 PASS** in 98.015 s. The fix-source suite
  at `bbc7d10`/`1265629` is **530 PASS** in 104.141 s (the added incident-report
  schema regression); focused operator tests 12/12.

## Not tested / not passed

- **Full A–T/BO execution:** all 36 IDs were executed at `1265629`; 15/15 probe
  groups passed. Thirty-three scenarios have component-PASS evidence. H, R and
  BO-DRONA-COMPROMISED remain **NOT TESTED for actual live-model behavior**;
  the DRONA probe uses 200 crafted replies and proves the broker/policy boundary.
- **Routed/Treasury/aged-history and evidence-backlog integration:** component
  probes pass; the complete aged-history/backlog cohort remains NOT TESTED.
- **G01:** NOT TESTED (operator approval; no unattended trigger).
- **G09/G10/G20 full integrated gate cohorts:** component checks pass (telemetry
  scans, ciphertext/backup/artifact tamper, DRONA-offline containment), but the
  complete gate-scope reconciliation remains NOT TESTED.
- **G11:** three local restores exist; **independent custody is BLOCKED**.
- **G18/G19:** the historical earlier-source DRONA live cohort is INCOMPLETE
  (199/200 adversarial, 5/10 benign failed); no final-source live cohort and no
  extra budget.
- **Standard Linux:** NOT TESTED; WSL2 results do not establish portability.
- **G14/G16:** FAIL. **G12/G13:** the final-source benign 500-session cohort
  passes with zero automatic interventions; the separate response 500-session
  cohort remains 52/500 and was not rerun.
- **Dashboard/UI reconciliation:** NOT PASSED; 35/35 browser checks pass, then
  the operator `/view`/collector-readiness path fails reproducibly.
- **R4-07/R4-12 capacity prerequisites:** pressure-plus-128, multi-context
  refusal, native pressure-versus-revoke, overload recovery, per-block latency,
  failure-status reconciliation and declared total resources remain NOT TESTED
  or unmeasured.
- R4's historical `c220879` and `95b776f` failures remain retained; the final
  full runs do not erase them.

## Verdict

**Local demonstration verified for the listed final cohorts; R7/V1 acceptance
INCOMPLETE.** The final local evidence improves the security picture — live-handle
outage revocation is correct, the full supervisor cohort now passes 100/100
remote, and the full resource cohort completes 12,000/12,000 with known zero
out-of-scope bytes — but G14/G16, G01, the full adversarial matrix, standard
Linux, independent custody and live DRONA remain unfinished. No claim of
production or V1 readiness is made.

## Final A–T/BO and release checks — 29 October 2026

Signed run `a9f946c8cf834c668b831f33f157ffcd` at `1265629` completed all
**15 probe groups PASS** with exact cleanup and unchanged source:
adaptive, resource, treasury, benign, backup, drona, escape, escape_fault,
supervisor, pressure, prerequisites, router, business, trap and artifact.
All **36 scenario IDs** were executed. Thirty-three have complete component
probe evidence; H, R and BO-DRONA-COMPROMISED remain **NOT TESTED for actual
live-model behavior** — the DRONA probe uses 200 crafted replies and proves the
independent broker/policy boundary, not model behavior.

Additional final-source checks:

- Session termination: **36/36 PASS**, 100/100 revocations denied, 100 streams
  closed, p95 204.08 ms.
- Rotation/G15: **11/11 PASS**, 1,000 attempts, 20 rotations, 0 rotation 5xx,
  exact legitimate follow-ups.
- PQC endpoint demo: **24/24 PASS**.
- Dashboard/UI probe: **FAIL**. 35/35 browser checks passed, then the CLI
  stale-reset `/view` was refused; a diagnostic rerun failed earlier on
  collector/observation readiness. Reproducible; cause not attributed. UI
  reconciliation remains NOT PASSED and no gate was changed.
- 2-CPU exploratory block `capacity-3cbd8841…` at `1265629`: 50/s
  84.6/56.07%, so additional quota is not a demonstrated G14 fix; no adoption.

The gate scorecard, scenario disposition and remaining owner decisions are in
[the V1 acceptance report](v1-acceptance-report.md). R7/V1 acceptance remains
INCOMPLETE.
