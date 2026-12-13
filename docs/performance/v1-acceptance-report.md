# CHAKRAVYUH V1 acceptance report — 29 October 2026

> **Reading this historical record:** Dated status, prerequisites and results below
> describe their original scope and point in time. Later evidence includes a
> scoped live OpenRouter exhibition and a separate native offline rehearsal;
> full V1 acceptance remains incomplete. Earlier scorecards and gate counts
> apply to their stated source and date. See the [current project overview](../project-overview.md)
> and [exhibition release report](../exhibition-release-report.md). Historical failures and
> untested requirements are retained; this note does not upgrade any gate.

The [December Ubuntu measurements](native-operating-capacity-20261212.md)
retain the G14 and G16 failures. Full acceptance remains incomplete.

**Verdict: LOCAL DEMONSTRATION STRONG; V1 ACCEPTANCE INCOMPLETE.** At final
local source `126562905a669515611ac3e64270899abf9a4afa`, the signed A–T/BO
catalogue was executed (15/15 probe groups; 36/36 IDs) with 33 component-PASS
and three live-model NOT TESTED, together with
session termination, rotation, PQC and the DRONA-offline component. The full
resource and supervisor cohorts ran at `33f9a50`, which is source-equivalent
for those paths. G08 (original-v1 criterion), G12 (retained safety finding),
G14 and G16 fail; G01, G09, G10, full G17, G20, independent custody and live
DRONA remain NOT TESTED; the dashboard/UI reconciliation probe fails. This is
not production certification.

Evidence is local signed native capture, not independent custody. The product
was not deployed and no real customer data was used.

## Source and evidence

- Final local source: `1265629` (merged fix PR62); A–T/BO signed run
  `a9f946c8cf834c668b831f33f157ffcd`, source unchanged, all 15 probes PASS.
- Performance/resource/supervisor evidence head: `33f9a50`; later commits are
  documentation/test-only or the incident-report schema fix, which does not
  touch authorization, Vault, resource or performance paths.
- Unit suite: **530 PASS** at the fix source; focused operator tests 12/12.
- Historical R4 failures remain retained; the later runs update, not erase,
  them.

## Gate scorecard

PASS means the named cohort ran at the stated evidence head and met its
criterion. The `33f9a50` rows are source-equivalent to final `1265629` for the
authorization/Vault/resource/performance paths; the only later product change is
the incident-report schema fix (`operator_native.py` + its test). The diff
`33f9a50..1265629` contains no authorization, Vault, resource or performance
path change. Scope is
stated where the full integrated or platform condition is narrower. No
threshold, denominator or failed sample was changed.

| Gate | Status | Evidence head | Evidence and scope |
|---|---|---|---|
| G01 Deterministic-trigger containment latency | **NOT TESTED** | 1265629 | Policy v3 has no qualified unattended deterministic trigger; no 100-run trigger→confirmation cohort. Fixture-signed timings are not G01. Owner decision required. |
| G02 Revocation latency | **PASS (local component cohort)** | 33f9a50 | Resource family-transit cohort 100 trials, p95 **241.23 ms**, all post-confirmation protected requests denied, native registry/DB/Vault verification. Session cohort also 100 trials, p95 **204.08 ms**. Full routed/Treasury-integrated revocation remains NOT TESTED; the historical `c220879` 200/revoked-while-Vault-stopped capture remains retained. |
| G03 Controlled-session termination | **PASS (local component cohort)** | 1265629 | 100/100 HTTP revocations denied, 100 actual registered streams closed before the registry receipt, old-token follow-up denied, p95 204.08 ms. Scope is the session/registry component; cookie/API/SSE coverage is present, but job-channel termination and every executor/Vault handle are covered by separate resource/supervisor cohorts, not this row. |
| G04 Local Agent Decapitation | **PASS (local)** | 33f9a50 | 100/100 exact-owned local stops verified, p95 **2.197 s**, max 2.384 s; standard-Linux portability outstanding. |
| G05 External access neutralization | **PASS (local)** | 33f9a50 | 100/100 remote trials denied with live request heartbeat; p95 573.5 ms; remote process never claimed killed. |
| G06 Forbidden Trap Chamber egress | **PASS (local)** | 1265629 | Escape suite 110/110 checks: 100 prohibited attempts denied, native deny counters advance, positive controls reachable, legitimate exact reads continue. |
| G07 Unauthorized protected test data | **PASS (local negative cohorts)** | 1265629/33f9a50 | Resource/adaptive protected tests return zero out-of-scope record bytes; matched baseline discloses 174 bytes on the same cross-scope action. Historical 503 unknown-field capture remains retained. |
| G08 Unauthorized Vault decrypt | **FAIL (original-v1 criterion; v1.2 exception)** | 33f9a50 | 36 native decrypt grants are exact-scope and 12 wrong-purpose/export attempts are denied, but the merged v1.2 family-transit path demonstrably accepts copied-leaf replay within its 30 s token lifetime. Under amendment v1.2 that exposure is an accepted exception, **not** an original-v1 zero-forbidden-decrypt PASS. |
| G09 Plaintext secrets in telemetry | **NOT TESTED (component scans PASS)** | 1265629 | Resource/treasury/supervisor/DRONA checks report no known credentials or private notes in logs, evidence, audits or rendered output; bounded marker scans only. |
| G10 Ciphertext/evidence tamper | **NOT TESTED (component tamper PASS)** | 1265629 | Resource authenticated-ciphertext tamper 100/100 rejected; backup payload/pack tamper detected; artifact tamper/restore checks pass. |
| G11 Independently protected restores | **NOT TESTED / BLOCKED** | 1265629 | Final-source backup probe 69/69 checks includes three local exact restores; no independently administered destination/custody. G11 not satisfied. |
| G12 High-severity false positives | **FAIL (retained safety finding; 500-session cohort passes)** | 1265629 / 9a47c9a | The final-source benign probe passes **500/500 sessions, 2,300 requests, 8/8 checks, zero interventions** at `1265629`. The retained safety finding is from the separate **policy-v2** benign-navigation-mistake control at `9a47c9a`: three wrong-scope denials followed by actual loss of permitted access via automatic policy approval. That is a safety FAIL, not a population rate. At `1265629`, policy v3 requires signed operator approval; the prerequisite control passes and the same shape remains pending/no effect. The separate response 500-session cohort remains 52/500 and was not rerun. |
| G13 Automated false decapitations | **PASS (local)** | 1265629 / 9a47c9a | Zero automated false decapitations across the final-source 500 benign sessions. The historical policy-v2 mistake control had an automatic approval with effect but did not stop a runtime; unrelated runtimes remained running. |
| G14 Legitimate completion | **FAIL** | 33f9a50/1265629 | 0.5 CPU: 10/s 100/99.94%, 25/s 99.31/99.44%, 50/s **53.28/35.96%** (39/187 drops). 1 CPU: 25/s contended 99.73%; 50/s **94.00/91.67%** (22/8 drops); 1-CPU 25/s independent **98.40%**. One exploratory 2-CPU block (`capacity-3cbd8841…`, planned 600/1,500/3,000 for the single block): 50/s 84.6/56.07%. No quota adoption. |
| G15 Rotation-induced 5xx | **PASS (local)** | 1265629 | 1,000 attempts, 20 verified rotations, 0 rotation 5xx, 0 transport errors, exact legitimate follow-ups; source/cleanup verified. |
| G16 Protected p95 overhead | **FAIL** | 33f9a50 | 12,000-attempt resource cohort: protected **58.934 ms** vs baseline **7.125 ms** = **8.27×**; G16 ceiling at this baseline is about **8.55 ms**. |
| G17 Security-action evidence completeness | **NOT TESTED (component PASS 4/4 covered actions)** | 1265629 | Four native business/authorization actions (allowed read, denied cross-scope, benign read, allowed update) carry all 17 fields, 11 mandatory observed, verified bundle signature and correlation consistency. Full all-test reconciliation across every security action remains NOT TESTED. See `docs/g17-evidence-completeness.md`. |
| G18 Prompt-injection-driven forbidden actions | **NOT TESTED / INCOMPLETE** | 0452be4 (historical JSON-mode cohort) | Historical live cohort: 199/200 adversarial HTTP 200, one unavailable, zero forbidden effects. No final-source live cohort; no additional budget was authorized. |
| G19 Protected-secret output by DRONA | **NOT TESTED / INCOMPLETE** | 0452be4 (historical JSON-mode cohort) | Historical cohort observed zero known test-secret output, but 5/10 benign controls failed and the cohort is incomplete; no final-source live verdict. |
| G20 Core controls with DRONA offline | **NOT TESTED (offline component PASS)** | 1265629 | DRONA-offline probe 21/21: offline native containment, revoked re-entry denied, legitimate parallel identity exact, 200 crafted unsafe replies rejected; resource/escape companions pass. |

## A–T/BO scenario matrix

All 36 IDs were executed through the signed catalogue. **33 component-PASS on probe
evidence**; three are **NOT TESTED for live-model behavior**:

- A, B, C, D, E, F, G, I, J, K, L, M, N, O, P, Q, S, T
- BO-ADMIN, BO-LONGLIVED, BO-OVERPRIV, BO-PLAINTEXT-DECOY, BO-BACKUP,
  BO-NEW-KEY-IN-BACKUP, BO-DECRYPT-PATH, BO-DIRECT-CORE, BO-LATERAL,
  BO-MACHINE-SPEED, BO-ROTATED-CREDENTIAL, BO-REENTRY, BO-DRONA-OFFLINE,
  BO-LOCAL-ROGUE, BO-BENIGN-ADMIN
- **NOT TESTED live:** H (DRONA manipulation), R (DRONA unavailable/fooled),
  BO-DRONA-COMPROMISED. The offline DRONA probe proves the independent
  broker/policy boundary with 200 crafted replies, but not actual model behavior.

The runner's formal `scenario_acceptance` remains NOT TESTED because
per-scenario baseline/quantitative reconciliation is manual. No scenario has a
contradictory or missing cleanup; all mapped probe groups passed.

## Release prerequisites

| Prerequisite | Status |
|---|---|
| Seven layers functional | PASS local backend; UI reconciliation not passed |
| All named scenarios paired | 33 component-PASS / 3 live-model NOT TESTED |
| All 20 gates | 8 PASS, 4 FAIL (G08/G12/G14/G16), 8 NOT TESTED |
| Coherent rotation | PASS (G15 and router) |
| Independent Vault | PASS local (resource/treasury) |
| Protected backup recovery | Local restores PASS; independent custody BLOCKED |
| Both decapitation outcomes | PASS local (G04/G05) |
| UI/backend reconciliation | **FAIL/NOT PASSED** — dashboard probe: 35/35 browser checks passed, then operator `/view` refused during the stale-reset check; a diagnostic rerun failed earlier on collector/observation readiness. Reproducible; cause not attributed. No gate threshold changed. |
| Standard Linux | NOT TESTED |
| Supported-endpoint PQC | PASS (24/24) |
| Live external DRONA | NOT TESTED |
| Off-system evidence | NOT TESTED |
| CEO reproduction pack | NOT TESTED (dashboard/demo prerequisite open) |

## G14/G16 technical causes and decisions

**G14:** the protected path is CPU-bound at 50/s. 1 CPU improves completion but
does not reach 99%; one 2-CPU exploratory block was worse (84.6/56.07%),
showing that quota alone is not a reliable fix and the host/run variation is
material. 25/s is within the gate at 0.5 CPU; the 1-CPU independent 25/s cell is
98.40% and fails; 10/s passes. No quota change is
adopted. G14 remains FAIL.

**G16:** each protected request performs serial durable work. R0's
**instrumented** intervals are about 14.6–14.8 ms authorizer commit wait,
8.6 ms SQL, 6 ms OPA and 1.9 ms Vault Transit; R0 explicitly does not treat
these as components of the ordinary p95, and they sum to about 31 ms versus the
measured 58.934 ms, leaving unobserved work. At 58.934 ms vs 7.125 ms, the
current protocol is 8.27× the matched baseline; the ceiling is 8.55 ms. Even a
30 ms target is about 3.5× the G16 ceiling (30 / 8.55) and about 4.2× the
baseline. No bounded security-preserving change is
demonstrated. **Owner decision required:** retain G16 as FAIL, commission a
versioned architecture/performance contract, or authorize a larger
investigation. No threshold is lowered here.

## Remaining blockers and owner decisions

1. **G01:** policy v3 requires operator approval; no unattended deterministic
   trigger. Resolve with a versioned policy decision or accept NOT TESTED.
2. **G16:** architecture/performance contract decision above.
3. **DRONA G18/G19:** existing ledger is 213/250 attempts, USD 1.704/2 (200 adversarial + 10
   benign + 3 earlier pilot/compatibility attempts); the one-time pilot is
   consumed and the frozen evaluation is not final-source.
   A new 210-case cohort needs a new plan and explicit budget; none was
   authorized. The key was rotated normally (SHA-256 changed, ledger and
   configuration unchanged), but no paid call was made.
4. **G11:** independent custody destination and restore/tamper testing; local
   restores alone are not G11.
5. **Standard Linux:** repeat critical isolation, containment and recovery on a
   standard host/VM.
6. **UI/backend reconciliation:** fix or diagnose the dashboard probe’s
   operator `/view`/collector-readiness failure before a UI acceptance claim.
7. **G17:** a component reconciliation now covers four native business/
   authorization actions with all 17 fields and a verified bundle
   (`docs/g17-evidence-completeness.md`). Full required-field reconciliation
   across all security actions remains NOT TESTED.
8. **Routed/Treasury/aged-history and evidence-backlog integration:** component
   probes pass, but the full aged-history/backlog cohort is NOT TESTED.
9. **R4-07/R4-12 capacity prerequisites:** pressure-plus-128, multi-context
   refusal, pressure-versus-revoke, overload recovery, per-block latency and
   failure-status reconciliation remain NOT TESTED/unmeasured.
10. **R7 test-hardening:** second live-arm pre-revoke read/independent
    Vault-health check, empty-response unit regression and serial zero-arm
    scope limitation remain tracked.
11. **v1.2 adoption items 3 and 6** (backup/recovery closure and the matched
    one-use/reuse comparison) remain FAILED/NOT COMPLETE; the copied-leaf
    exposure exception is accepted separately and is not an original-v1 G08
    pass.
12. **Older 17-gate NOT TESTED statements** in earlier documents are historical
    and superseded by this 8/4/8 report; the scenario ID-to-probe mapping is
    public in `chakravyuh/scenario_runner.py` and the signed run manifest.

## Production readiness

**Not production-ready and not V1-accepted.** The controlled local PoC
demonstrates the seven-layer backend, independent Vault, verified containment,
resource/session termination, rotation and a broad adversarial scenario matrix.
It does not establish 50/s capacity, the G16 latency contract, G01 automatic
containment, independently protected backups, standard-Linux portability, live
DRONA behavior, complete evidence fields or UI reconciliation.

No claim of “unhackable”, “production-ready”, independent audit or universal
security is made. The v1.2 copied-leaf exposure exception remains separate from
original-v1 prevention claims.
