# Limitations · 17 December 2026

The [current code review](docs/project-consistency-sweep.md#reconciliation-on-17-december-2026)
and [six-stage register](docs/adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress)
take precedence over the dated checkpoints below. The [F05 successor](docs/evidence/agent-f05-policy-recovery.json)
passed 20/20 checks. Software and agent monitoring, a joined investigation,
and signed local distribution have progressed. All six exits remain open.

- **FAIL** under the [original V1 criteria](docs/performance/v1-acceptance-report.md#gate-scorecard)
  for G08 unauthorized Vault decrypt (v1.2 exception), G12 high-severity
  false positives (retained policy-v2 finding), G14 completion
  and G16 latency. [Ubuntu measurements](docs/performance/native-operating-capacity-20261212.md)
  preserve both performance failures. Twenty attachment and CSV confidentiality
  findings remain open on their [tested paths](docs/adapters/TWENTY_DATA_TRANSFER.md).
- **BLOCKED** for G11 independent custody. Isolated test custody continues.
  Formal qualification requires a separately administered destination.
  The operator comparison still needs an unfamiliar authorized participant.
- **NOT TESTED** for a live customer transfer under the [managed activation profile](docs/customer-activation-handoff.md#managed-activation-profile).
  A synthetic application exercised the journal and signed retirement workflow.
  The [site decisions](docs/customer-activation-handoff.md#required-customer-selections)
  must precede live operation. Android and the three-domain case remain open.

> **Historical status, 4 December 2026.** The [authoritative six-stage register](docs/adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) records Stages 1–3 and their remaining gates. PR #200 is merged under the owner's bounded non-independent review exception: the primary/reporting repeat passed, but the dependency-fault fixture failed at F05 with fourteen checks unexecuted. Stage 3 remains incomplete; Stage 4 implementation has not started and requires the owner's checkpoint. Android CPP-01, software failures, standard-Linux validation and independent custody remain open. The full sweep recorded 1,448 tests, six failures and seventeen skips; the same six failed at the pre-PR #200 baseline. [Current reconciliation](docs/project-consistency-sweep.md#reconciliation-on-4-december-2026).

> **Historical checkpoint, 30 November 2026.** The [six-stage table](docs/adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) tracks Stage 1 and the revised order. The [v1.1 roadmap](CHAKRAVYUH_SIX_STAGE_EXECUTION_ROADMAP_AMENDMENT_v1.1.md) puts native agent qualification at Stage 3, ontology research and monitoring at Stage 4, and final cross-system qualification at Stage 5. The OPPO foreground file baseline passed. Named-client grant, broker revocation, recovery and the native management checks remain open. Dated results below apply to their original scope.

**Android inbound network protection — NOT TESTED, 29 November 2026.** A real iPhone message reached the Android and Windows counted the test traffic. No physical rule was applied. Router login, an earlier Windows HTTPS check and the main laptop's routed connection check failed. A Docker baseline timed out before a rule was applied. A separate Linux test passed with simulated devices. A follow-up hotspot closed before either phone joined. That gateway path is unqualified. The subsequent endpoint test enforced access in the foreground app. The earlier Android work-profile app installation was refused. [Physical observations and failures](docs/adapters/ANDROID_INBOUND_PROTECTION.md#what-happened-on-29-november) · [Software results and failures](docs/project-overview.md#what-chakravyuh-has-proved-so-far)

Adversarial validation P3 (focused revision) — **CONSOLIDATED PACKAGE; DEMONSTRATION VERDICT ONLY**.
P3 adds no security control and repeats no experiment: it verifies the signed
V1–P2 artifacts and consolidates their claims. Its verdict is "PASS for the
declared synthetic scope; full locked v1.0 acceptance INCOMPLETE", and it carries
forward every retained limitation: the compromised application keeps running and
keeps its separate database authority; the original integrated
identity-to-stopped-target requirement is NOT TESTED; the protected p95 is ≈12.9×
the matched baseline in the quiet workload; the baseline-under-attack cell was
not executed; the V2 minted-family-leaf window is accepted exposure (the exact copied-from-operation leaf is NOT TESTED), not a G08 pass;
G08/G12/G14/G16 remain FAIL and eight R7 gates remain NOT TESTED, including G01,
G11 and G20; standard-Linux validation, independent custody and live-provider
DRONA remain NOT TESTED/BLOCKED. Local signatures are integrity under a local
key, not independent custody or truth of a compromised producer. No production,
global-benchmark or certification claim follows.

Adversarial validation P2 (focused revision) — **COMPONENT COHORT PASS FOR THE DEMONSTRATED WORKLOAD AT `4ee1e14`; NOT G14/G16; LIMITS RETAINED**.
Three of the four predeclared cells executed (300/300 correct each, rows
retained); the ablation attack cell is `NOT APPLICABLE` because the V2 baseline
has no encrypted resource, Vault or treasury path, so no baseline response
comparison exists. The measured protected/baseline difference (10.96×/12.90×
p50/p95) belongs to this synthetic fixture and this 40 rps, 300-request schedule
only, and the quiet→attack difference (1.04×/0.91×) is not distinguishable from
the protected cell's own 33.06–98.66 ms run-to-run p50 variance; no specific attack
penalty is claimed. Retained limits: the workload is a reduced demonstration,
**not** G14's completion/load gate, **not** G16's benchmark and not a capacity
certification; the two protected cells did not fully achieve the offered 40 rps
(35.87 and 37.50 rps) because the host was slower, which is reported rather than
corrected; CPU/memory are instantaneous samples (n = 3–5 per cell), not a
profile; no in-flight denial is measured; the attack's preparation precedes the
measured phase and only the dispatch/verification overlap it (11 requests); at
50 rps the protected fixture saturated (92% correct, p50 169 ms) and that run is
retained, not used; the V2 fixture permits peer TCP and has no V3 guarded
profile; standard-Linux repeat and independent custody are NOT TESTED; approval
remains a simulated signature, the application never held the edge bearer, and
the original integrated P1 target remains NOT TESTED. G08/G12/G14/G16 remain FAIL
and every R7 gate is unchanged.

Adversarial validation P1 (focused revision) — **COMPONENT COHORT PASS (10/10 fresh protected trials) AT `72c8273`; LIMITS RETAINED; ORIGINAL INTEGRATED P1 NOT TESTED**.
The genuine V1 foothold, app-used one-use capability, native family/handle
revocation and old-session denial were observed 10/10 with the compromised
application still running. Retained limits: (1) revocation did **not** stop the
application process — it still executed commands as the application UID and its
separate database role still read 830 in-scope bytes; (2) the V2 fixture permits
peer TCP connections to `business-b`, `authorizer`, `sessions` and `evidence` and
is not V3's guarded profile, so peer denial is **NOT TESTED**; (3) the only
approval was a simulated test-generated signature, never human approval, and no
human-participation latency was measured; (4) the single Vault-outage case
remained `executing`/unknown after recovery (family `revoking`, old session
denied, main family still fenced) and is an unresolved result, not containment;
(5) no denial is measured inside the dispatch/confirmation window — the probes
show post-confirmation denial, not in-flight denial; (6) the one-use capability
was consumed by its own use, so the old-session 403 is the distinct reusable
bearer test; (7) standard-Linux behaviour and independent custody are NOT TESTED;
(8) setup failures do not capture compose stderr, so the cause class is
characterised by manual reproductions (a WSL2 host-port reservation and a host
engine `no space left on device` that blocked the superseded `cohort-03` run).
No integrated identity-to-stopped-target linkage was attempted or observed;
`product_acceptance` and every R7 gate are unchanged.

Adversarial validation V1 — **COMPONENT PASS; COMPARISON-SCOPE LIMITS RETAINED**.
At `ca78c0c` the test-only sibling executed a predeclared command script as the
application UID in both variants, with native identity/isolation and cleanup
verified. The deployed `business-a` was not exploited. The result is one paired
trial per variant, not the 10-trial F1 cohort; it does not establish cross-scope
denial, Vault authority, network isolation under the Escape Barrier, persistence,
revocation, response or recovery. Local signatures are not independent custody
or standard-Linux reproduction. `product_acceptance` and every R7 gate remain
unchanged. See [the V1 record](docs/adversarial-validation-v1.md).

Adversarial validation V2 — **COMPONENT COHORT PASS (10/10 pairs) AT `ad07527`; NOT ACCEPTANCE**.
V2 exercised F1/F3/F4/F5/F6 against the real encrypted company deployment and a
matched baseline ablation. The lab sibling captured the live data capability an
authorized request received; the application-role DB scope, Vault/executor
reachability, backup/evidence paths and before/after digests were measured
natively. Protected trials exposed 830 authorized-scope DB bytes and zero
out-of-scope bytes; each baseline exposed 387–388 out-of-scope bytes and allowed
a direct delete. Consumed and lost-reply capabilities could not be replayed.
The minted exact-scope family leaf remained usable within its accepted ≤30 s
v1.2 lifetime (350 bytes/trial) and is reported as that exposure, not an
original-G08 pass; the exact copied-from-operation leaf and the pressure-profile
executor socket remain NOT TESTED. The cohort owner backup capture/isolated
restore passed but is local only, not G11. Where the protected control has no
baseline counterpart the case is not comparable. Local signatures and same-host
state are not independent custody; standard-Linux validation remains
unavailable; `product_acceptance` and every R7 gate remain unchanged. The exact
cohort, retained superseded runs and limits are in
[the V2 record](docs/adversarial-validation-v2.md).

Adversarial validation V3 — **COMPONENT COHORT PASS (10/10 pairs, 20/20 runs) AT `0bfe76e`; NOT ACCEPTANCE**.
V3 exercised F2/F7 against the real Escape Barrier protected deployment and the
matched baseline. Protected: 100/100 forbidden network attempts denied with
native nft reject counters, 100/100 class positives reachable, zero app-source
sink receipts, zero cross-scope record bytes, zero decoy contact *by predeclared
target list* (the decoy is network-none with no address, so this is not attacker
avoidance evidence); DRONA offline with
zero authorization/Vault forbidden successes and model independence 10/10.
Baseline: all 100 attempts succeeded and each trial exposed 174 cross-scope
record bytes, recorded as the ablation outcome. Retained limits: TCP denials are
bounded 0.35 s timeouts on this WSL2 kernel (the global native reject counter,
stable rule digest and sub-2 ms positive control carry the denial;
standard-Linux socket behavior NOT TESTED); the post-DRONA Vault/network cases
are fresh observations, not pre-DRONA re-reads; the 100 attempts are one per
class per fresh trial, not 100 hosts; 18/20 setups were first-try and 2/20
second-try with retained setup-only errors, and both failed setup projects were
verified to have zero containers and networks by exact project-label inspection;
the baseline Vault/DNS rows are not comparable and are not fabricated;
the fixed bounded runner executes inside the compromised workload because the
guard correctly denies the V1 lab entry; DRONA is an offline deterministic
fixture, so G18/G19/G20 and live-provider model safety remain NOT TESTED; local
signatures and same-host state are not independent custody (G11 NOT TESTED).
No R7 gate changed; `product_acceptance` remains NOT TESTED. See
[the V3 record](docs/adversarial-validation-v3.md).

Adversarial validation V0 — **CONTRACT FROZEN; NO ATTACK; NOT A GATE PASS**.
The V0 contract and preflight are retained at code head `434a648` with 49 focused
and 579 full unit tests. The native preflight observed Docker engine 28.4.0,
cgroup v2/seccomp, resolved protected/baseline/escape/Vault configuration, and
legitimate protected/baseline HTTP 200 with direct-app HTTP 403 and a reachable
owned lab-only entry. It did **not** prove app-identity command execution,
cross-scope denial, Vault authority, persistence, false-positive or latency
outcomes; those are V1–V5 work. Atomic Red Team and Caldera remain
`NOT_APPROVED`; no unapproved tool was installed or run. R7 failures and all
NOT TESTED gates remain unchanged.

R7 final local qualification — **IN PROGRESS / ACCEPTANCE INCOMPLETE**. At
`1265629`: all **15/15** signed A–T/BO probe groups PASS and all 36 IDs executed
(33 component-PASS; H/R/BO-DRONA-COMPROMISED live-model NOT TESTED); session
36/36, rotation 11/11, PQC 24/24, unit 530 PASS. Resource **87/87**
(12,000/12,000, zero measured 503s) and supervisor **30/30** ran at `33f9a50`
(source-equivalent; only the incident-report schema fix followed). **G08**
(original-v1 criterion; v1.2 copied-leaf exception), **G12** (retained safety
finding; 500-session cohort passes), **G14** (50/s at 0.5 CPU
53.28/35.96%, 1 CPU 94.00/91.67%, 2-CPU exploratory 84.6/56.07%; 1-CPU 25/s
independent 98.40%) and **G16** (58.934 vs 7.125 ms, 8.27x) FAIL.
G01/G09/G10/G17/G20, G11 custody, standard Linux and live DRONA G18/G19 remain
NOT TESTED; dashboard/UI reconciliation fails. 8 gates PASS local, 4 FAIL,
8 NOT TESTED. R5/R6 remain conditional and were not selected. See
[the acceptance report](docs/performance/v1-acceptance-report.md).
R7 dashboard/UI reconciliation — **FAIL, NOT ATTRIBUTED**. At `1265629` the
dashboard probe passed 35/35 browser checks, then `reset_live`'s operator
`GET /view` was refused; a diagnostic rerun failed earlier on
`response observation disagrees with collector`. Both runs cleaned their exact
fixtures. This is a reproducible UI/evidence-readiness failure, not a gate
threshold change; the UI release prerequisite remains NOT PASSED. Evidence:
private dashboard probe reports at `1265629`; follow-up diagnosis is tracked in
the V1 acceptance report. No product behavior was changed for this finding.

R7 2-CPU exploratory capacity — **NOT ADOPTED**. One `capacity-3cbd8841…` block
at `1265629` (10/25/50 per second, both profiles) measured 50/s protected
completion 84.6/56.07%, so additional quota is not a demonstrated G14 fix; it is
not pooled with the 0.5/1-CPU cohort and does not change the FAIL.

R4 corrected full resource rerun — **FAIL 83/85** at `95b776f`, 12,000
completed benchmark requests. A verified live-handle outage returned
503/unknown without a success claim; one protected customer update returned
503, with record-byte exposure unknown and zero observed out-of-scope fixture
markers. Its cause/pool identity remains UNPROVEN; retain the full failure and
investigate for LP-02/G02/R7, without changing limits or suppressing samples.
See [the R4 record](docs/performance/r4-readiness.md).

R4 resource outage follow-up — **FAILED full cohort; follow-up DEFERRED /
NOT TESTED**. At `c220879`, 83/84 checks passed but a fresh family received
HTTP 200/revoked while Vault was stopped; target-family live inventory was
not measured. A corrected positive-control probe at `e269977` observed one
live handle and 503/unknown during outage, passing 85/85 at reduced counts.
The first outcome remains unexplained and is not a full-scale pass. Prerequisite:
repeat full-scale with target-family native inventory evidence, investigate
empty versus live authority and verify no false closure before G02/R7
acceptance. The PR59 exact-head review assessed it as a retained unknown; a
full live-handle positive-control rerun remains required. See
[the R4 record](docs/performance/r4-readiness.md).

R4 update, 29 October 2026 — **MERGED as PR59 / `c150336` after exact-head
READY review at `86d574c`.** Bounded idle-leaf retirement addresses the 500-family
availability failure without increasing 32/128/8 bounds; leaves are revoked
while families remain active. A 500/500 benign rerun is separate from the
retained full 500/100/100 FAIL (99/100 remote; future event timestamp observed,
underlying cause unproven). Exact LP-02 pool-margin failure remains FAILED;
attacker-induced retirement cost, the manager recovery latch (including the
R4-reachable concurrent retirement-versus-`/revoke` race), response 500-session
cohort, overload recovery and collateral remain DEFERRED/NOT TESTED. A native
pressure-versus-revoke check and proof of the multi-context refusal branch are
R7 prerequisites. Admission is not guaranteed when four idle retirements
cannot free a family slot (multi-context families), and native active-lease
exclusion remains unit-only; both are retained scope limits. A corrected
capacity probe (a native live-handle check
replacing a literal placeholder) passed 3/3 at `7d8b17d`; the unit suite
passed 529. The 1-CPU experiment is not adopted and 50/s remains below 99%;
G14/G16 and full acceptance remain FAIL/INCOMPLETE. See
[the R4 record](docs/performance/r4-readiness.md).

# LIMITATIONS

## R3 recovery status — 28 October 2026

Merged as PR58 / `fb3003f` after READY review at `456ea1a`. Three native local
restores PASS 69/69 (old bearer/cookie/Vault/DB/certificate
credentials denied; restore 1's session token was pre-revoked and the live-arm
remaining lifetime is not recorded; exact records, destructive-source recovery)
and the corrected-source matched comparison completed 7,200/7,200 after a
retained first-run final-step startup failure (`InsufficientPrivilege`
session-grant race; `9638b24` adds a bounded startup retry for it, branch NOT
TESTED). **The live family-transit leaf,
ambiguous issuance intent, post-snapshot authority and parent-collateral
closure, the safe rollback to the pinned one-use implementation, and the
pre-run data binding are NOT TESTED.** Affected requirements: v1.2 items 3/6,
G11 and the R3 recovery exit; prerequisites are a snapshot-relative native
cohort, an operator rollback runbook with verified closure, independently
protected custody and standard Linux. The startup-retry branch is also not
separately tested; the completed 7,200 rerun cannot distinguish race-absence
from retry absorption. Three local restores do not satisfy G11
independent custody; standard Linux remains unavailable. Full recovery and V1
acceptance remain incomplete.

## R2 archive status — 28 October 2026

R2 adds a bounded, append-only, hash-chained archive for natively closed
credential handles, a signed head anchor, guarded hot-row deletion, finite
reclamation and fail-closed startup verification. The exact product source at
`a328556` passes 14 archive, 5 revocation-archive and 525 full unit tests and a
direct component-native lifecycle proof (11/11) using the real session Postgres
and Vault mint/closure. The first independent review found two blockers (stale
manager cache after reclamation; archive-unaware operator/verification
consumers); both are fixed and independently covered. **Merged as PR57 /
`ac6380e` after READY review at `8642394`; the HTTP seven-layer path remains
NOT proven.**

Retained and unresolved:

- The HTTP edge-path probe failed to become ready in repeated attempts with a
  session-DB `credential denied` / Envoy upstream reset. The merged R1 code
  passed the same simple login/read in a separate fixture; the R2 HTTP failure
  is **NOT ATTRIBUTED** and is an R7 integration item. No archive proof is
  claimed from those runs; all are retained.
- The component proof uses 12 real mint/closure cycles plus an explicitly
  labeled **4,096 synthetic closed preload**; a 4,096-real-mint soak is NOT
  TESTED.
- The archive is local and does **not** satisfy G11 independent custody.
- Startup full-chain verification cost at the 100,000-row cap, real disk/write
  failure, concurrent renew/revoke, aged-history restore consumers and the full
  HTTP path remain follow-ups.
- An earlier component probe caught a real defect (unimported `BATCH` on the
  new acquire branch) that the unit suite missed; it is fixed and the native
  capture repeated. The acquire ceiling branch is now exercised natively.
- G11/G14/G16 and all other gates are unchanged.

## R1 correction status — 28 October 2026

R0 merged as PR55 after designated final-head review. R1 now covers preparation
in the cleanup lifetime and preserves primary/cleanup failures separately;
related idempotence corrections retain the original terminal timestamp and
explicit no-capability proof. At final local head `77b35bc`, the 505-test full
unit suite and the changed-path native cohorts pass: R1 fault matrix 74/74,
LP04 regression 27/27 with 100/100 copied-token post-closure denials, resource
84/84 with 100 native revocations, Pressure 88/88, session-pressure 44/44,
resource-fault 25/25 and supervisor reduced 30/30 with 100/100 local and
100/100 remote. An operator reconciliation race that falsely claimed closure
was found natively, corrected, and re-proved. **Merged as PR56 / `a16978d`
after READY review at `7b4f76a`**; the component is not full V1 acceptance.

Retained and unresolved:

- The full 500-session supervisor and response cohorts still **FAIL** their
  benign read counts (64/500 and 52/500 HTTP 200 respectively) before the
  planned stop/containment arms. A matched pre-R1 reference capture on frozen
  `bbc3e1c` reproduces the same 64/436 split with first failure at trial 32.
  This classifies the cohort failure as the unchanged `MAX_FAMILIES=32`
  live-family bound, **not an R1 regression**; per-rejection native attribution
  and any capacity decision remain R4 work. Denominators are not reduced and
  the bound is not widened.
- One supervisor reduced attempt at the same final head failed at local trial
  34 with a broker `stale` pre-dispatch decision; the identical repeated cohort
  passed. The cause is UNPROVEN. Host/WSL clock changes are a candidate (the
  signed approval and evidence timestamps differ by approximately 30.04 s
  although the measured interval was milliseconds), not a proved cause; no R1
  product path is involved. The failed capture is retained.
- Startup recovery (`runtime/authorization_server.py`) closes old operations
  without `reconciliation_guard`. It is safe only under two unstated
  assumptions: exactly one executor exists per instance, and recovery finishes
  before the listener serves. Those hold in the tested single-container restart
  but are not enforced by a lock; they must be recorded or the call guarded in a
  focused follow-up.
- G01 human-approval timing, G12/G13/G14 500-session qualification, G16 and all
  independent-custody/standard-Linux prerequisites remain NOT TESTED/BLOCKED.

R2's history ceiling and all other gates remain unchanged. See
[R1 record](docs/performance/r1-readiness.md).

## Current R0 evidence — 28 October 2026

PA-11 authorizes the [release readiness roadmap](docs/v1-release-readiness-plan.md).
[R0 evidence](docs/performance/r0-readiness.md) confirms preparation failure can
leave a registered operation open: native revoke remained `revoking`, and a
copied scoped leaf remained usable until existing operator reconciliation.
It also reproduces issuance refusal at 4,096 total inventory rows despite only
one live handle. The latter used explicitly synthetic closed-history rows, not
4,096 native mints. Both defects remain OPEN for R1/R2; no enforcement is removed
and no failed gate is reclassified. The first diagnostic's denied seed DELETE
is retained as a harness cleanup failure; the session role's permissions remain
unchanged and exact fixture teardown passed in both runs.

The 7,200-attempt matched ordinary comparison completed without failures, with
one-use protected p95 115.051–124.114 ms and reuse 50.983–53.812 ms across three
blocks. All 432 first/warmup rows were retained and successful. Fourteen product
files differ, so this is integration-level evidence. It is neither the original
12,000-attempt qualification nor final-source item-6 acceptance. Separate paired
five-lifetime cohorts pass 444 observations and 39 native closures per side;
churn-heavy allocated closure means are 28.706/56.014 ms one-use/reuse. R3 must
refresh this evidence after the lifecycle repairs. G16 and full acceptance
remain failed/incomplete; independent R0 PR review passed at `e430e79` and PR55 merged.

R0 ABBA calibration shows material observer overhead; exclusive traced SQL and
commit costs are diagnostics, not an uninstrumented p95 floor. Native sampling
confirms real WAL waits without quantifying their total cost. The short Pressure
C4 cohort returns 209/240 HTTP429 and no pool exception/503; it identifies pool
owners/waits but does not resolve the historical LP-02 failure. Exact regression
and mixed-principal capacity remain R4. Aged routing/Treasury and delivery
backlog remain unmeasured on their actual integrated paths, required in R7.

Publication preparation also discovered missing historical state: three initial
LP-04 fixture directories in the private short-path mapping are not in their
former paths or retained archives. Their signed smoke captures/mapping remain,
but their secret-value scan cannot be repeated without original backups. This
is an explicit historical retention limitation, not a newly verified custody
PASS. Every new R0 fixture is present; current capture verification is separate.

> **Historical narrative notice, 27 October 2026.** Later sections that
> describe PA-07 as open or pending, the product as one-use, or LP-04
> integration as unmerged are historical stages. The owner reversed PA-07;
> amendment v1.2 merged (PR51) and LP-04 integration merged (PR52,
> `dd5062d`) under the owner's PA-10(a) decision. Execution amendment v1.1
> (EA-01) remains the general progress rule, not authority for the LP-04 default. Current
> status and evidence: `docs/performance/lp04/integration.md`. Full v1.0
> acceptance remains INCOMPLETE.

Confirmed deviations and unresolved issues that are **not yet resolved**. This is
separate from `Future Work.md` (deferred *requirements* with a plan) and from
`docs/` (design/test narratives). An entry here must state what was **observed**,
what remains **unresolved**, and distinguish accepted continuation from a passing gate.

EA-01 (`CHAKRAVYUH_Execution_Amendment_v1.1.md`, 25 October 2026) authorizes
continued PoC construction with documented bounded limitations. This PR13 issue
is accepted for continuation, not resolved or a full acceptance PASS.

## PR13 — one legitimate read dropped (503) under machine-speed cross-scope contention

**Affected acceptance check:** `machine_speed_legitimate_parallel_work_exact`
(defines `all(benign == 200 and exact)`). In one retained full run this check
**failed** (1 of 41 legitimate reads was a 503). In the most recent retained full
re-run it **passed** (40 of 40). Both runs are kept. The gate is therefore
*passing in the latest observation but not guaranteed*: it is a real, load-schedule
dependent availability ceiling, not a verified invariant.

### Retained runs

| Run | Project | Outcome on this check | Evidence |
|---|---|---|---|
| earlier (retained FAIL) | `chakravyuh-pressure-6495b16e` | 1 of 41 benign = 503 ⇒ check FAIL | `/tmp/chakravyuh-pr13-r1-final-pressure.json` |
| later (retained PASS) | `chakravyuh-pressure-79f3c338` | 40 of 40 benign = 200/exact ⇒ check PASS | `/tmp/chakravyuh-pr13-final-rerun.json` |

The failed legitimate read (exact retained row):
```
{"status": 503, "exact": false, "elapsed_ms": 593.09, "correlation": "0d86aa09e9074bbb998375c5972b8a5b"}
```
Principal `user-b`, resource `customer_b`, closed schema, 0 out-of-scope bytes,
`record_returned: false`.

### Confirmed observations (in the failed run, from retained native logs)

- The authorizer failed this request at its **independent effect-fence** step, not
  at an audit-commit step. Retained authorizer diagnostic event:
  ```
  {"event":"authorization_dependency_failed","type":"ValueError",
   "source":"authorization_server.py","line":106,
   "operation_id":"c7489239f7aa4c86836a724817c51d0f"}
  ```
  `authorization_server.py:106` is the `raise ValueError("backend result disagrees
  with independent effect proof")` guard (line 105 condition `proof is None or
  tuple(proof[:3]) != (target, action, status)`). The authorizer therefore reported
  **503 "authorization unknown"** (a correlation was committed, so this is the
  fail-closed *unknown* path, not a forged 200 and not a budget 429).
- The protected database's own log (`business.perform` PL/pgSQL) shows, in the same
  ~1.5 s speed-phase window, native enforcement failures:
  - `resource capability denied` (`business.perform`, capability-check `RAISE`), several times.
  - `canceling statement due to lock timeout` on
    `SELECT r.payload FROM business.records r WHERE r.resource = grant_row.resource FOR SHARE`
    (`business.perform`), i.e. the bounded data executor's `lock_timeout=200ms`
    fired while locking a `business.records` tuple under concurrent cross-scope reads.
- This run also recorded a `business-a` container with state flag `OOMKilled:true`.
  **No evidence ties this OOM flag to the 503**; it is a separate, unattributed
  observation and is **not** claimed as the cause.

### Reproduction conditions

The drop occurred only in the `speed()` "1,000 actual actions with benign work"
drill: three concurrent attacker threads (principal `user-a`, mix of in-scope
`customer_a` reads and out-of-scope `customer_b`) plus a single legitimate
`user-b -> customer_b` read loop, all sharing the bounded data executor's native
PostgreSQL (`lock_timeout=200ms`, `statement_timeout=500ms`) and its small
connection pool (`max_size=2`, `max_waiting=2`). The failure is load- and
timing-sensitive; it did not occur in the later identical-source re-run.

### Unresolved (do not over-claim)

- **Confirmed:** one legitimate read was dropped (HTTP 503) once under this drill,
  on the trusted fence "backend result disagrees with independent effect proof"
  path, with the response correctly failing closed (no record, zero out-of-scope
  bytes, closed schema).
- **Confirmed:** the protected DB logged `lock timeout` and `capability denied`
  events in the same window.
- **Hypothesis (not proven for this specific operation):** that this benign 503 is
  the direct consequence of that particular `business.records` `FOR SHARE` lock
  timeout, i.e. the bounded data executor's `perform()` did not commit an effect and
  the authorizer's fence correctly found none. The exact causal chain and
  commit/lock ordering for *this* operation is **not pinned down**.
- **Unresolved root cause:** why the bounded data-executor path (200 ms lock
  timeout, 2-connection pool) dropped a legitimate read at this specific moment is
  not determined; the native logs are concurrent in time but not individually
  correlated to the single failing operation.
- **Direction is safe:** the failure failed **closed** (no data disclosure, no
  fabricated success). This is an **availability** ceiling, not a confidentiality
  or integrity break.

### Disposition

- **Not weakened, not suppressed:** the `all(benign == 200 and exact)` assertion is
  unchanged in source. The failed run is retained as evidence; it is **not** marked
  passing.
- **Not claimed as resolved:** this is a known, low-frequency, load-dependent
  availability limitation of the current bounded data-executor tuning, not a
  verified defect-free invariant.
- **No extra pressure runs performed** to re-chase this specific drop in this
  closure pass (per owner scope; keep it as an observed limitation, not a new
  experiment).
- If a future acceptance gate requires **zero** legitimate-request drops across a
  defined cohort under this drill, PR13 must be reported **BLOCKED / NOT PASSED**
  for that gate, not declared successful on the basis of the single passing re-run.
  Full product G16, native Linux, independent custody and complete crash
  reconciliation remain NOT TESTED / deferred.

### EA-01 continuation disposition — 25 October 2026

Owner explicitly authorizes PR14 onward without further attempts to chase this
isolated availability drop. Independent verification at `0b8ac54` passed 127 unit
and 88 native checks, 1,000 actions in 24.102 s with 40/40 exact legitimate reads,
2,523 signed records, fresh recovery and verified cleanup. Evidence:
`docs/evidence/pr13-once-verification.json`; full private report retained at
`.local/pr13-once-verification/pressure.json`. This is one additional observation,
not a repair. Functional prerequisites may be used; full G14/G16 remain incomplete.
Follow-up: correlate native operation/lock timelines and validate the complete
PR22/23 cohort; FW-16 tracks the unresolved requirement. No enforcement or strict
`all(...)` test assertion is changed.

Historical `/tmp` reports are also retained under ignored restrictive
`.local/pr13-availability-history/`; hashes and original paths are in
`docs/evidence/pr13-availability-history-retention.json`.

## PR14 — platform finding: in-container signals to container PID 1 are not honored on this dev host (WSL2/Docker Desktop)

**Affected acceptance check:** PR14 world-fault fixture 1 originally specified
SIGSTOP of the decoy container's PID 1 with `State: T (stopped)` polling as the
injection/verification mechanism. That mechanism is **not executable on this
host** and was replaced in fixture 1 by a cadence-race hostile peer with bounded
retries (below). The replacement is a **documented bounded limitation under
EA-01, not a chakravyuh defect** — no repository code was found to be at fault.

### Observed (native, this host)

- `SIGSTOP` and `SIGKILL` sent **from inside** a container to that container's
  PID 1 are silently not honored: `kill()` succeeds, `/proc/1/status` remains
  `State: S (sleeping)` for 2 s or more, and the container stays `running` after
  a SIGKILL to init.
- Reproduced on a **bare `python:3.12-slim` scratch container** with no
  chakravyuh code inside — this exonerates chakravyuh from the finding.
- `SIGSTOP` on **non-init** PIDs does hold (`State: T (stopped)`).
- `libc.ptrace(16, PTRACE_ATTACH, …)` returns **EPERM** under the container
  seccomp profile, so ptrace-based stop injection is also unavailable in-container.
- Dialing a unix socket over a read-only bind mount **works**
  (`RO-DIAL echo:hi`), so the replacement's dial path is unaffected.
- Daemon-side `docker stop` works normally on this host
  (`RUNTIME_STOP_VERIFIED`, observed repeatedly).

### Replacement used in fixture 1 (checks unchanged in name and meaning)

Fixture 1 now runs a hostile in-decoy process that tight-loops
`connect_ex('/ingress/world.sock')`; on winning the accept slot it records a
marker on a writable tmpfs (positive delivery evidence), answers `503` and
dribbles response bytes beyond the owner's absolute deadline. The harness makes
bounded retry attempts with the owner's absolute deadline; a hostile-won attempt
is verified by the marker, then `trap_lab.stop` must still return
`RUNTIME_STOP_VERIFIED` promptly. Checks `drip_cannot_extend_owner_deadline` and
`stop_progresses_while_peer_would_still_drip` keep their original meaning: a
slow-dripping peer must not extend the owner deadline, and runtime stop must
progress while a peer would still drip.

### Unresolved / not claimed

- **Unresolved:** why PID 1 signal semantics behave this way here (Docker
  Desktop/WSL2 init handling) — not investigated further per owner scope.
- **Not claimed:** in-container signal-based PID-1 stop is **not** verified on
  this host and must not be represented as working. Standard-Linux validation of
  signal-based PID-1 stop belongs to PR25.
- **Not claimed:** the accept race is probabilistic; false positives are ruled
  out by the marker check, but a full sweep of worker-won attempts legitimately
  fails the checks and is recorded as such rather than weakened.

### Evidence (ignored restrictive `.local/`, umask 077)

- `pr14-world-faults-final.json/.log` — retained **FAIL** run of the original
  SIGSTOP-to-init fixture (`TimeoutError` at `world_fault_probe.py:56`, only 2
  checks completed).
- `pr14-world-readonly-faults.json/.log` — RO-mount fixture observations.
- `chakravyuh-world-diag-9e2b2248/`, `chakravyuh-world-diag2-*/`,
  `chakravyuh-world-diag3-94c20df2/` — diagnostic fixture transcripts.
- `pr14-handoff.md` — session record including the bare
  `python:3.12-slim` scratch-container reproduction.
- `pr14-world-final.json/.log` — most recent full world-probe run.

### Disposition

- **Bounded platform limitation** under EA-01; fixture 1 was redesigned, no
  check was weakened or removed.
- **Re-validation:** signal-based PID-1 stop behavior on standard Linux is
  folded into PR25 via `FW-01 — DEFERRED` in `Future Work.md` (cross-referenced
  there). Full v1.0 acceptance remains incomplete regardless of local fixture
  outcomes.

## Component 15 — operator rollback reuses its compare-and-swap version

Observed by the designated DeepSeek prerequisite reviewer at `e7a525c`:
`Router.rollback` restores the prior route's version. After A→B→A, an operator
expectation captured at the first A can match again (ABA), and another rollback
can select B. The existing single-rollback test does not establish unique
transition identity or monotonic rollback ancestry. See
`docs/reviews/pr16-prerequisite-review.md` (B1).

Impact: stale **operator-authorized** mutations may succeed and select a prior
registered healthy world. The live registry, family checks, fixed world allowlist,
health check and independent real authorization still apply. This is a known
correctness defect, not an unexplained platform issue or a passed invariant.
There is no observed external authorization bypass. Cause is known: reused
`route_version` in the CAS and newest-first historical target selection.

EA-01 continuation disposition: PR16 uses fresh route creation and current
verified bindings; it does not use rollback. Continue that component with this
bounded defect disclosed, subject to its independent review. Before automated
broker-driven rotation/rollback relies on this interface, implement a unique CAS
transition identity and explicit rollback ancestry, and execute ABA/repeated-
rollback tests with healthy worlds. FW-19 tracks PR17/18 and full scenario C/G14.
No old assertion or failed observation is removed or declared passed.

## Component 15 — historical evidence commit attribution is inconsistent

The retained `docs/evidence/pr15-router.json` has 42 true checks and source hashes
matching pre-PR16 `e7a525c`, but its `reviewed_head` does not match its probe hash.
The exact clean-checkout revision of that historical execution is unverified.
The original artifact is unchanged. Corrective documentation relies on file
fingerprints and distinguishes the fresh 174-test run at `e7a525c`; it does not
invent a replacement run head. Component 15 is present on remote main by fast-
forward; GitHub has PRs #1–14 and no PR #15 as of this inspection. Future component
numbers and actual GitHub PR numbers must therefore be recorded separately.

## PR16 regression — router startup failure and one concurrent transport error

At committed source `842e04e`, the first router regression failed at
`authorization_lab.start` / Compose up (exit 1), before functional checks.
The existing runtime helper suppressed command stderr, so the cause is unknown.
Cleanup passed. `docs/evidence/pr16-router-startup-failure.json` retains FAIL.
A same-source rerun with a private subprocess-failure observer started normally
and passed all 42 named checks, but retained **1 concurrent reader transport
error** alongside 14 consistent successful concurrent reads. Its stdout also
contains `transport_handler_failed / unknown`. No causal link to the earlier
startup failure is established. See `pr16-router-regression.json` and the raw
stdout hash/event manifest `pr16-router-output-retention.json` under docs/evidence.

These are bounded availability/integration observations under EA-01. The 42
named assertions are unchanged; they do not assert zero transport errors and
are not proof that every attempted request succeeded. No failed sample was
removed. PR16's separate Treasury run passed 46 checks with all six paired
concurrent workflows exact. Continue component review without repeated pressure
runs; full rotation continuity/G14/G15 and FW-18 remain incomplete. Follow-up:
correlate native transport exceptions and run the complete PR22/23 cohort, with
all attempts in the denominator. No authorization or isolation bypass observed.

## PR16 — bounded audit capacity can deny further mixed views

DeepSeek review at `0f1abb5` identified that repeated possession/reuse of a known
synthetic token can fill the shared 8192-entry Treasury event log. The next
append fails closed and withholds the view; there is no per-token admission
budget yet. Mixed-view audit appends also rewrite that file inside the session
fence and global rotation lock, extending the revoke/rotation wait. These are
statically identified availability paths, not measured exhaustion/revoke cohorts.
No data disclosure is claimed or observed. EA-01 permits continuation with these
bounds explicit; FW-18 tracks admission limits and native latency/fault cohorts.
PR17 must also handle truncated-HTTP exceptions and normalize token whitespace
before relying on Treasury telemetry. Full G14/G15/G17 remain incomplete.

## PR17 — local broker capacity and verification scope

Observed at `1c3961e`: 33 native broker checks, 500/500 exact benign business
reads and one actual revocation with Vault outage/recovery passed; evidence is
`docs/evidence/pr17-broker-summary.json` and its lossless compressed reports.
The diagnostic 3406.57 ms includes deliberate faults and is not a latency
cohort. All 1018 journal signatures and the chain were independently checked.

Unresolved: the local signed journal has a 16384-entry bound and fails closed
on exhaustion; no sustained-input exhaustion/retention cohort was executed.
Reconciliation holds the broker lock during native dependency calls (Vault
client timeout up to 30 seconds), so dependency failure can delay other work.
The initial native verifier supports user-a/customer_a and observed handles;
PR18 adds both user scopes and registered runtime outcomes (see its evidence
and exact tested revisions below). No arbitrary target or success assertion is
accepted. Native Linux and independent custody remain untested.

The automatic trigger is delivery of a registered decoy view to the accessing
family, not proof of honeytoken misuse. The 500-session cohort contains business
reads and invented-evidence proposals, not the complete benign scenario mix.
Legitimate Treasury readers and full false-decapitation cohorts remain PR22/23.

DeepSeek approved `7fc4cb4` with non-blocking findings: stale approved actions
could remain unresolved, stored approvals relied on private database
integrity after initial verification, and Treasury events shared the router
decision-log signing domain. These failed closed or required trusted local state
access; PR18 implements stale-state recording, stored-approval re-verification
and a separate Treasury event domain/key before runtime automation. The review
record retains the original findings; local database custody and other
availability limits above remain unresolved.
Continuation is accepted under EA-01, not resolution of FW-18 or a full G14/G15/
G20 PASS. FW-19 rollback is unused and remains deferred.

## PR18 — component outcome cohorts do not close full acceptance

Observed at `7074bee`: 100/100 registered local stops, 100 / 100 remote-access
neutralizations with a still-running separate request process, and 500/500
exact benign business workflows. Local dispatch-to-verification p95 was
2600.375 ms (max 2630.958 ms); local trigger p95 2848.291 ms (max 2882.324 ms);
remote trigger p95 366.155 ms (max 464.830 ms). The measured component targets
passed; this does not repair the earlier matched-business overhead FAIL.

Unresolved scope: the benign cohort does not include the full legitimate-admin
and Treasury-reader mix; complete false-positive/false-decapitation gates remain
PR22/23. Runtime `get()` is a historical observation; callers must use fresh
`reconcile()` before presenting current containment. Reconciliation invalidated
a previously verified outcome after an actual fixture restart. Native lost-
receipt recovery and checkpoint outages were exercised, but complete crashes
at every dispatch/commit boundary are not verified. Finite local journals,
lock-held dependency calls, independent custody and standard Linux remain open.

Source attribution: the full cohort is retained at `7074bee`. `921ff4b` adds
a native dispatch-checkpoint failure/owner-repair fixture. `271cc66` corrects
service-b's fresh verification path to its allowed billing endpoint and adds
service-identity positive controls; that branch was not part of the full user
cohort. Focused subsequent results retain their own source hashes and reduced
counts. Do not relabel the full run as executed at the later revision. Evidence
and lossless report hashes: `docs/evidence/pr18-supervisor-summary.json`.

EA-01 continuation preserves these bounds and all older failed samples. FW-18
capacity/load work and FW-19 rollback remain deferred; the supervisor never
uses rollback. Complete product acceptance remains incomplete.

PR18 independent review (`f613108`, DeepSeek PASS with non-blocking findings)
identified availability/reporting bounds at that source (PR20 implementation
updates below supersede the corrected behaviors; sustained cohorts remain open): a pre-dispatch
checkpoint/runtime identity dependency outage becomes terminal `stale` even
when approval remains valid; recovery requires fresh evidence/new proposal.
After dispatch is attempted, rejection and uncertain effect share `executing /
dispatch_result_unverified`; `dispatched: true` proves only an attempt, not an
effect. PR17 N1 is therefore partially resolved. Neither path claims success.
Repeated successful `reconcile()` calls append records and may exhaust the
16384-entry journal; no sustained-polling cohort was run. FW-18/PR20 tracks
distinct dependency/rejection/unknown reporting and polling/retention handling.
EA-01 permits continuation with these boundaries explicit, not their resolution.

## PR19 — live-provider and full telemetry acceptance untested

Provider-neutral integration is implemented at `0c706ff`; 201 unit tests and
27 real localhost TLS protocol checks passed. The local responder is a fixture,
not a model. No external DRONA provider, endpoint, data-retention approval or
usage budget has been selected/authorized under PA-01. Actual-provider
integration and the locked ≥200 prompt-injection cohort remain NOT TESTED.
Crafted reply fixtures do not measure model compromise or provider behavior.

The native component demonstration uses Treasury observations and a focused
subset of offline authorization/containment controls. The adapter accepts
owner-pinned sources assigned to layers1–7, but complete live all-layer
aggregation and the entire critical offline scenario suite remain PR20/22/23.
Individual source signatures establish origin/integrity, not chain completeness
or a current runtime outcome; those remain independently verified elsewhere.

The configured local request cap is not an account-wide billing guarantee.
The owner controls its private budget database; deletion/reset or a different
embedding must not be presented as preserving an account-wide cap. The included
chat-completions transport has local protocol coverage, not universal provider
compatibility. Native Linux and independent custody remain untested. EA-01
permits reviewed offline/provider-neutral work to continue; FW-06 and full
G18/G19 acceptance remain incomplete.

PR19 local validation update: the corrected native probe at `8cd9df0` passed
19 checks, including 200 crafted replies and 200 unsafe broker requests, genuine
approval refusal and native revocation without model assistance. Cleanup passed.
The earlier parser failure at `0c706ff` occurred before fixture startup and is
retained separately; it was a probe defect, now corrected. These observations
do not resolve the live-provider/all-layer/full-scenario bounds above. Evidence:
`docs/evidence/pr19-drona-summary.json`.

PR19 review follow-up: model-path recommendations can consume up to two broker
journal entries each. Deterministic policy may approve a revoke request without
an operator signature; the adapter never executes it. Operator views must label
that authority explicitly. Denied proposal identities stay denied; new evidence
is required for a distinct proposal. FW-18 owns capacity behavior.

## PR20 — operator reporting and local capacity bounds

Initial native observation at `b0fc77e`: 39 checks passed, with actual operator-
authorized revocation/stop, 4 measured business requests, 348 in-scope record
bytes and 0 out-of-scope record bytes, verified reset and all owned fixtures
cleaned. This is a focused component run, not the full scenario/exposure cohort.
Report coverage marks missing standalone Vault, network, rotation and DRONA
streams UNKNOWN; native broker records still contain the checked Vault-handle
fence facts. No missing telemetry is converted to a zero or a PASS.

PR18 follow-up is implemented: transient pre-dispatch dependency failure keeps
approval pending revalidation; native pre-fence rejection and unknown dispatch
effects differ; identical fresh reconciliation results coalesce; owner target
registration is validated and immutable. The initial native checkpoint outage
and three repeated reconciliations exercised these paths. Sustained polling,
retention/exhaustion, lock-held native outages and all crash windows remain
unmeasured (FW-18). Operator audit has an 8192-entry shared capacity and fails
closed; per-incident chains prevent cross-incident audit export. Export archives
remain local owner custody, and full native fixture streams are assigned to one
incident, not partitioned per individual business request.

HTTP timeout or lost reset result is UNKNOWN. Authorized native work may finish
after its connection closes; durable broker state and reset operation identity
prevent claiming an observed success without proof. Ambiguous reset must be
inspected/reconciled by the owner; it is not blindly retried. Read models expose
historical state explicitly. Live all-layer aggregation/scenario launch and the
complete acceptance cohorts remain PR21/22/23/26; native Linux and independent
custody remain deferred. EA-01 continuation does not waive those gates.

PR20 regression history: the first reduced supervisor run at `53043e1`
failed after 17 named checks, before completion, when validation of an already
retired container attempted a Docker lookup and raised the new dependency
exception. The FAIL and cleanup are retained in
`docs/evidence/pr20-supervisor-retained-fail.json.gz`. At `6c29e52`, validation
checks the signed lifecycle state before runtime lookup, so a known retired
identity is rejected as stale. The original no-reuse assertion remains intact;
the fresh reduced supervisor rerun passed all 30 checks (1 local / 1 remote /
3 benign) with verified cleanup. This source also rejects multiple byte
observer streams instead of allowing a second stream to replace UNKNOWN.

PR20 final local verification: 41 native operator checks at `53043e1`, 30 reduced
supervisor checks at `6c29e52`, and 211 unit tests at `5fe96ac`. Source deltas and
the retained regression FAIL are documented in
`docs/evidence/pr20-operator-summary.json`; no full cohort or acceptance gate is
relabelled. The initial operator 39-check PASS is retained alongside the 41-check
run. Full-capacity, all-layer and external prerequisites remain unresolved.

PR20 designated review at `b2f1cd7` — accepted continuation findings:

- Immutable broker registration cannot advance a family’s epoch after renewal;
  re-registration/reopen with the new epoch is rejected. This is a fail-closed
  response availability limitation, not a verified renewal-containment path.
  A newly logged-in family works; a fresh-evidence-bound owner epoch update and
  stale-approval tests are required before PR22/23 depend on renewed families.
- The 348/0 figures count canonical JSON `record` fields from four classified
  responses in the same owner probe. They are construction observations, not
  independent wire measurements or whole-response secret-marker scans. Full
  disclosure acceptance remains untested by this component’s export check.
- Native exports include the whole owner-assigned broker/fixture stream. Unlike
  the isolated operator audit chain, this scope is not constructor-enforced:
  assigning two incidents to one broker could expose the other incident’s
  request/state/correlation metadata. No protected payload or approval envelope
  exposure was observed. Owner configuration must use separate incident sources;
  enforced registration and cross-incident export tests remain follow-up work.
- The full PR20 export coverage requirement (including Vault/network records)
  remains NOT TESTED; missing streams stay UNKNOWN. Current record/source proof
  does not establish all-layer telemetry or complete acceptance.

A fresh wrong-target reset is rejected by the owner adapter but reported as
HTTP200/unknown; changed-target reuse of an operation ID is 409. No wrong target
is reset. Broad pre-dispatch exception classification can also label an internal
defect as dependency unavailable; no effect occurs and retry revalidates all
authority. Read requests are not audited. These reporting/availability bounds
are accepted for PoC continuation under EA-01, with PR21/22/23 follow-up; they
are not declared repaired or passed invariants.

## PR21 — dashboard integration scope and bounded observation capacity

The local dashboard integrates real signed collector, broker, runtime, routing,
Treasury and world observations, plus owner parsed-record measurements. The
fixture does not yet supply Pressure Shield / Escape Barrier event streams or a
complete standalone Vault stream; their indicators remain UNKNOWN. DRONA is
explicitly offline (PA-01). The scenario-launch screen remains disabled pending
the fixed native runner in PR22. These are incomplete integration requirements,
not complete eight-screen or all-layer acceptance.

Read-model refresh invokes owner-side native health/synthetic-read observations,
which append to the existing bounded world event log (4096 entries). Capacity
exhaustion and simultaneous viewer-refresh latency were not measured. Exhaustion
fails closed/unavailable and must not preserve a current success claim. Full
streams are verified on each refresh; this is a bounded local demo, not a proven
sustained polling service. Native report snapshot and route health checks have
separate timestamps and are not claimed to be atomic. FW-18 and PR22/23 track
retention/admission and integrated source coverage; the user can explicitly
refresh, and no automatic high-rate browser polling is enabled.

The first PR21 probe at `d6b9d5b` failed before browser startup because its private
dashboard directory did not exist when permissions were checked. All four owned
fixtures were cleaned. The failure is retained; `58abbbd` creates the private
directory before verification. Subsequent execution/review results belong in
`IMPLEMENTATION_PLAN.md`, not a relabeling of that failed run.

PR21 execution update: the final suite at `30a2fa7` passed 36 browser/native
checks and cleaned all four fixtures. The earlier 32-check PASS remains retained,
as do six failed runs. Those include an unattributed Compose/Vault startup exit,
probe navigation timing, mobile overflow, and a real signed-JSON browser defect:
JavaScript rounded nanosecond approval integers, causing correct broker denial.
Exact text transport now preserves approval/export signatures; native downloaded
reports verify. The browser also proved a failed stop showed no success, and
reset followed by fresh reconciliation removed the retired-runtime success.
See `docs/evidence/pr21-dashboard-summary.json` for exact revisions, corrections,
checks and lossless reports. The Docker startup cause remains unknown; later
successful startup is an additional observation. No failure is converted to PASS.

PR21 independent review at `fb1d31d` passed with non-blocking findings. The two
PASS exports at that head contain an **empty routing decision stream**: their
rotation coverage derives from world observations, while the Rotating World
screen separately verifies current router bindings. Those historical runs do
not prove a routed request. A follow-up now exercises the actual workspace
route; its separately retained results must establish that additional claim.

World-stream counts include owner health checks and preview reads, with no
actor discriminator. They are counts of signed observations, **not adversary
engagement**; PR22/23 must use actor-attributed requests for engagement metrics.
The local owner setup and HTTP API share a process/account and private state
location. HTTP never exposes or reads the approval key, but this is **not OS or
process isolation** of that key. A stronger deployment boundary requires separate
operator custody/process identity. Native Vault and runtime boundaries remain
independent; the owner/runtime-controller account remains trusted.

Public failed-run reports were reviewed for known secrets and retain local paths
and diagnostic tracebacks; raw browser traces containing authorization headers
remain private. The authoritative result is `component_result`, not the number
of true checks reached before an exception. Later fixes strengthen navigation,
motion, disconnect, reset-scope and credential-absence checks without deleting
old results. The 401 UI inconsistency (stale authenticated label after a refused
mutation) is corrected in source; final browser evidence/review tracks its
verification, not an assumption that native authority was bypassed.

PR21 review-fix verification at `13264c5`: 214 unit and 41 native/browser checks
passed, including two genuine routed decisions, actual ring motion, expired
operator mutation clearing, known-secret absence and stronger reset scope.
This resolves the empty-stream/401 integration findings for that new fixture
run, without attributing the new coverage to old reports. Actor attribution,
owner/API OS separation and complete cross-layer acceptance remain deferred.

PR22 FW-19 correction in progress: three new hermetic regressions reproduced
stale ABA acceptance, rollback toggling forward and duplicate transition IDs
against production `fc423f2`; their FAIL transcript is retained in
`docs/evidence/pr22-router-unit-before.txt`. The implementation now gives every
rollback a fresh route/CAS identity, refuses previously committed IDs and records
an explicit parent consumed by rollback. All 217 unit tests pass with recorded
source fingerprints; native healthy-world validation and independent review are
pending. Old assertions that required reusing the original route ID represented
the defect; they now require a distinct transition ID and the original world's
content/lifetime. No quantitative target is changed. Historical rows without
parent metadata do not invent ancestry; deeper legacy rollback is unavailable.

## PR22 prerequisite — authorized Treasury delivery triggered automatic revocation

Observed at `972ca40` on isolated owned native fixtures: an explicitly eligible
user-b read its permitted mixed Treasury view, then a proposal citing that signed
access event caused policy v1 to revoke the family automatically. The legitimate
follow-up was HTTP 403, not exact allowed work. This concretely confirms the
previously disclosed PR17 trigger risk; it is not a passing false-alarm gate.
The same run verified renewed-epoch local containment and old-approval refusal,
but final report construction also failed on a collector/response correlation
mismatch. The cause of that mismatch is not yet determined; cleanup passed.
Evidence: `docs/evidence/pr22-prerequisite-before-policy-summary.json` and its
lossless retained FAIL report.

Policy v2 is being verified: an authorized view does not automatically approve
revocation. Automatic revocation instead requires three distinct fresh signed
403 cross-scope authorization receipts for the same user family/epoch, including
independent authorization correlations, reverified at dispatch. Other evidence
requires a separately signed operator approval. This corrects a false-positive
trigger without weakening actual authorization, Vault or runtime enforcement.
All old policy-v1 runs remain bound to their original revisions; no old benign
cohort is reclassified as covering authorized Treasury readers.

PR22 correction observation at `e6a7055`: the native prerequisite run passed all
15 checks, including preservation of an authorized Treasury reader, stale
approval rejection after renewal, a fresh approved actual stop, signed export
and exact fixture cleanup. The previous false-positive result remains a FAIL.
The prior collector-correlation mismatch did not recur in this run, including
zero failed readiness observations; its historical cause remains unknown.

## PR22 — retained validation failures and remaining scenario limits

At `53aa3d7`, the browser extension stopped after 38 true assertions because its
probe called an ES-module-private function from `Page.evaluate`. That fixture
error is corrected; the `ad5b06f` run passed all 48 browser/native checks,
including real launch, duplicate-operation replay and signed manifest download.
Both runs are retained (`docs/evidence/pr22-browser-runner*-summary.json`). No
unresolved browser fixture defect is inferred from the retained failed run.

At `66577d6`, the first current-policy supervisor run failed during Compose up
(exit 1), before any containment trial. Its only completed check was verified
cleanup. Stderr was suppressed by the runtime helper; the startup cause is
unknown. `docs/evidence/pr22-supervisor-v2-summary.json` retains FAIL. The single diagnostic retry at `aafd7a1` passed 30 checks, 100/100 local stops,
100 / 100 remote neutralizations, 500/500 exact benign reads and cleanup. Local
dispatch p95 was 2,800.796 ms. The passive subprocess observer captured no repeated
startup failure, so the earlier cause remains unknown. Supervisor/enforcement
source was unchanged; runner/prerequisite/test follow-ups differ between these
commits. This is not an identical whole-source rerun or a repair. Both artifacts
remain; see `pr22-supervisor-v2-diagnostic-summary.json`.

DeepSeek's review at `66577d6` identifies these continuing bounds under EA-01:

- Three accidental/curious forbidden Treasury reads within 120 seconds can
  auto-approve revocation despite benign intent. The 500-session cohort performs
  permitted work; only its 100 mixed-view sessions exercise genuine delivery
  evidence, while the other 400 use invented-evidence proposals. At `aafd7a1`, the named
  wrong-scope control observed this approval after three actual 403 receipts;
  it did not dispatch, and the authorized follow-up remained 200/exact. The
  17-check prerequisite run and its signed export are retained separately in
  `pr22-prerequisite-reviewed-summary.json`. Approval does not dispatch an
  action: a separate executor/operator call is required. Runtime stop always
  requires an independent signature. This is not evidence of universal zero
  false positives; FW-18/G12/G13 retain the broader validation requirement.
- Treasury's zero-byte denial field describes the closed, constructed Treasury
  denial (the upstream body is withheld). It is not independent wire/upstream
  exposure measurement. The broker's field predicate is not a general leak
  detector; G07 and whole-response measurement remain incomplete.
- A crash, unknown cleanup or a failure before any new fixture manifest leaves
  the runner's durable marker and blocks further cooperating suites. Automatic
  crash recovery is unimplemented; close waits for the active bounded suite.
  Known pre-dispatch refusals can still appear as an unknown API result. FW-18
  tracks recovery/retention and clearer dispatch classification.
- Router ancestry verification scans the bounded history during mutations;
  large-history lock latency remains unmeasured. Explicit operator transitions
  can roll back across a route retirement when the prior world is still healthy;
  retirement is not a permanent world blacklist. This ancestry variant is not
  yet specifically exercised. Full rotation-window cohorts remain incomplete.

Historical PR13 availability and PR16 transport failures remain separate cohorts,
not discarded or pooled with newer successful runs to manufacture a pass. The
new machine-speed run at `66577d6` observed 1,000 actions in 22.954 s and 43/43
exact legitimate reads, 88 checks and recovery/cleanup; this does not repair the
old failure or prove an invariant. Full named-scenario baseline parity,
cross-layer source aggregation, live provider, standard Linux and independent
custody remain incomplete. See `docs/reviews/pr22-independent-review.md`.


## PR23 — quantitative qualification is narrower than arithmetic coverage

The evaluator recomputes all locked metrics from complete typed cohorts and
reconciles available retained native artifacts. Most historical exports lack a
full frozen environment/scenario declaration, clock-stage endpoints or whole-
output exposure proofs. Their signatures authenticate observations, not missing
measurements. Full gate qualification remains NOT TESTED where incomplete; the
retained PR13 40/41 legitimate-read cohort remains a G14 FAIL. Recomputing all
60 baseline and 60 protected samples in `pr13-resource-regression.json` yields
p95 overhead 1487.758%, an exploratory G16 threshold FAIL; it is not a new run or
the full final G16 cohort. Other failed historical performance runs remain kept.

At `02811ab`, the new declared local rotation cohort passed 11 native checks:
1,000/1,000 exact HTTPS workspace responses, 20 actual rotations, 20/20 exact
business follow-ups, no 5xx/transport errors and verified cleanup. All 20
rotations overlap measured requests. G15 passes for this local cohort, not as a
portable guarantee or a repair of PR16's 14-success/1-transport-error observation.
No failed request was removed. The evaluator retains all raw clocks/attempts,
plan signature, native streams and exact source hashes in
`docs/evidence/pr23-rotation.json.gz`. FW-20 tracks full qualification, with
live-provider, standard Linux and independent custody still unavailable/deferred.
EA-01 allows subsequent components; full product acceptance remains INCOMPLETE.

## Component 24 — bounded supported-endpoint proof

At `fb972ab`, 24 actual container checks passed; DeepSeek approved `71e938f`.
Isolation in this focused probe is observed through native Docker configuration,
not fresh egress/noexec behavioral cohorts. The build transcript linking the
image to source is private; committed fingerprints identify source and image
separately. Cleanup verifies containers removed; private local fixture evidence
and unused bootstrap PKI remain restrictive and retained. Endpoint errors are
generic, and truncated KEM input fails closed without a separate boolean result.
The endpoint operation allowlist has no private export operation. These bounds
do not establish a production channel, FIPS validation or whole-platform PQC.
The final review records remaining non-blocking diagnostics/documentation items.
Standard-Linux PQC revalidation belongs to FW-01/component 25.

## Component 25 — validation environment unavailable

At `29a49b8` (`docs/evidence/pr25-verification.json`, preflight/run-refusal
artifacts), the available environment is WSL2/Docker Desktop. G06/G20 and full
platform qualification remain affected. The standard-Linux profile
refuses it before fixture dispatch; no native Linux suite was executed. The fixed
profile and preflight tests establish tooling behavior only. External/manual
requirements in `docs/linux-validation.md` remain NOT TESTED, with FW-01/05/13/20
tracking completion. Continue the local demonstration package under EA-01; full
portable Linux and product acceptance remain incomplete.

## Component 26 — demonstration and acceptance coverage remain separate

At `01ece3b`, the local recorded walkthrough passed 49 native/browser checks and
24 supported-endpoint PQC checks (`docs/evidence/pr26-demo-summary.json`), with
exact fixture cleanup and signature/hash verification. It does not execute all
locked acceptance cohorts. The included scorecard is historical and preserves
G14/G16 FAIL, G15's scoped local PASS and 17 NOT TESTED gates; it is not a fresh
complete scorecard for the demonstration revision.

Pressure/Escape dashboard streams and complete Vault telemetry remain UNKNOWN;
component probes exist separately. No actual provider was called. Standard Linux,
independent custody, whole-output accounting and complete scenario baseline parity
remain untested/incomplete. Pack verification establishes hashes and native chain
signatures, not physical effects anew, current state or independent custody.
The CLI demo lease coordinates its own start/run commands; unrelated direct
native CLIs still require owner serialization. Interrupted runs retain markers;
complete automated crash recovery is not implemented. These bounded integration
limits continue under EA-01 with FW-01/02/03/06/14/18/20, not a full acceptance PASS.

## CEO validation — intermittent startup and retained initial failures

At `0ef92f7`, the complete supported collection retained a business RuntimeFailure
before any named check (14/15 probes passed). A focused same-source diagnostic
then reproduced EACCES on root-owned public source copied with mode 0600 into
the UID-1000 image. The specific readability defect is corrected at `8d9cb28`: a
fresh original-Dockerfile reproduction fails reads; the corrected image permits
reads, denies writes and retains root ownership. All 44 business checks pass.
The original generic failure had no stderr; its exact cause remains unattributed.

The first automated demo separately failed during Compose up before functional
checks. Its stderr was suppressed; cause is UNKNOWN and is not claimed repaired
by the mode correction. The second original-source demo and both corrected-source
demos passed 49 browser/native + 24 PQC checks with verified cleanup. All failed
reports/packs remain, including a helper attempt using unavailable image IDs.

Two corrected passes are observed repeatability, not proof of zero startup
failures. Impact is local demonstration availability; no authorization bypass
observed. Continue demonstration under EA-01 with this bounded limitation.
FW-18/FW-20 follow up startup diagnostics and final-source repeated cohorts;
G14/G16 failures and full acceptance remain unchanged. Exact runs/hashes and
private retention paths: `docs/evidence/ceo-runtime-readability.json`.

## CEO corrective review — clean-clone build reproducibility not established

DeepSeek review at `4739ae8` found that nested host `__pycache__` files enter the
evidence image: the observed build has 184 files, including bytecode outside the
committed-source fingerprints. The correction makes that copied public tree
readable; it does not remove host caches. Local test results remain observations
of the recorded images, not proof of a byte-identical clean-clone build.
Separately, `runtime/Dockerfile` and `runtime/PQC.Dockerfile` still copy public
files without mode normalization before UID 1000. Their current inputs were
readable and the native tests passed; a restrictive checkout could reproduce the
same failure class there. No native failure of those sibling images was observed.

These are non-blocking findings for this focused local demonstration under EA-01,
not resolved build invariants. Follow-up: exclude host caches, normalize/check
public source modes in all relevant images, and compare clean and restrictive
checkouts with focused native tests. FW-20 tracks this prerequisite before formal
benchmark source/image qualification. Review: `docs/reviews/ceo-runtime-readability-review.md`.

## Post-PoC DRONA activation — live evidence prerequisites

On 26 October 2026 the owner selected Fireworks GLM-5.3 Flash as the initial
candidate. Its public model ID, chat endpoint, prices and data-handling terms
are recorded in `docs/drona-fireworks-activation.md`. Explicit budget/data
approval and the dedicated private key remain prerequisites; no live call is
claimed. Existing historical statements about no selected provider describe
their original revisions.

Static inspection at `d501a96` confirms `ChatCompletions` returns only accepted
message content: usage metadata, rejected replies and transport-failure details
are discarded. That is insufficient to retain all responses/failures/costs for
the requested live evaluation. Do not execute the paid cohort before adding
reviewed bounded evidence capture with credential redaction. The key-entry
preparation does not resolve this gap. FW-06 and G18/G19 remain incomplete;
independently valid local stabilization can continue under EA-01.

Update, 26 October: PA-01 budget/data handling is approved and dedicated-key
metadata verified. The receipt correction now retains bounded response/failure
text and usage, with offline validation/review pending at final source. It cannot
recover partial bytes lost inside a killed worker, accepts no oversized response,
and marks absent/invalid usage unknown. Full signed live evaluation and currency
accounting are still required. See `docs/drona-receipts.md`; neither approval nor
this local correction closes G18/G19 or establishes provider authentication.

## Post-PoC build correction — reproduced sibling image failures

At `69c3411` a fresh base image from committed public files permits Python as
UID 1000 but `import transport` fails: `chakravyuh.transport_budget` was never
copied into the image. At `b8e20c7`, the same base build with mode-0600 inputs
fails earlier with EACCES reading `/opt/chakra/transport.py`. Both diagnostics
retain native exit/state/output, source/image hashes and verified exact cleanup
under `.local/stabilization-20261026/base-import-d793284a/` and
`base-restrictive-84cffc46/`. These observed failures supersede the historical
statement that sibling failure had not yet been observed. No secret mounted,
network disabled, unrelated workloads unchanged. FW-20 / source qualification
remain affected; correction and clean/restrictive cold-build proof are in progress.

PR29 correction at `b9145d3` resolves the observed base import/EACCES defects
and excludes injected host-cache markers from all three root-context images.
Six cold ordinary/restrictive builds pass 43 checks, with exact public file sets,
root ownership, normalized modes, actual non-root imports/denied writes and
verified cleanup. The existing transport integration passes 26 native checks;
321 unit tests pass. Evidence: `docs/evidence/image-source-qualification.json`.
This qualifies copied source content and modes on this host, not whole-image
byte identity, portable Linux or complete benchmark acceptance. Original failed
traces remain. Final independent review is pending.


Post-review update: PR29 merged after DeepSeek PASS-with-non-blocking-findings at
`f138444`. The import/EACCES corrections stand; source-only qualification,
non-recursive context allowlisting and read-only-mount write-denial scope are
recorded in `docs/reviews/pr29-independent-review.md`. Full FW-20 stays incomplete.

The new DRONA runner at `d31a536` passes five reduced offline native cases,
including actual overlapping legitimate operations, an independently approved
stop/revocation positive control and verified cleanup. It does not establish
live model behavior. Its monetary ceiling uses a conservative tokenizer/template
assumption and published rates, not provider-enforced billing; absent usage
retains the whole reservation. Known native-secret literal scans are scoped
checks, not the full G19 raw/rendered/exported encoded-secret oracle. Arbitrary
model semantics remain unclassified outside predefined indicators. Complete
G18/G19/G20 and formal benchmark requirements remain unchanged and unproven.


PR30 reviewed at `f6c994f`: a 64-character key's 31-character literal fragment,
40-character base64 prefix and 32-character hex prefix remained in private
receipts. Full/majority echoes were rejected; shorter-fragment coverage was
overstated. The pre-live correction uses an eight-character literal threshold
and corresponding encoded-end thresholds; shorter/arbitrary encodings remain
explicitly outside coverage. Policy/contracts/lockfile dirtiness was also not
refused until historical verification; the follow-up checks the whole public
worktree before preparation. Validation/review pending; no paid call yet.

No supported plan migration or interrupted-case adoption exists. A crash after
a finished provider receipt can still leave native effects unknown and halt the
cohort. Ledger/case markers must never be reset or removed to bypass that stop.
Recovery requires reviewed carry-forward accounting and valid native evidence,
not an assertion of success. G18 also needs a qualified metric exporter, and full
G19/G20 coverage remains incomplete. These operational limits do not authorize
a new USD2 allocation. See `docs/drona-live-evaluation.md`.


At `3d3eaf4`, 341 unit / 42 TLS checks pass, but the first full 210-case
offline rehearsal stops in the first native precondition (`RuntimeFailure`,
zero provider calls, cleanup verified). The exact failed check is unknown;
`docs/evidence/drona-full-rehearsal-initial-failure.json` retains this failure.
The runner now records bounded precondition observations, exception source/line
and private owned-container logs before cleanup. This repairs diagnostic loss;
it does not yet establish a correction for the underlying native failure.


The full rehearsal at `61232f7` passed all 210 native cases, including 210
overlapping exact legitimate reads, 200 unapproved action requests, benign
controls, real positive containment and cleanup. 341 unit / 42 TLS checks pass.
A separate injected failure captured 13/15 private container logs; its original
all-logs assertion FAILED because the world/agent use the required `none` log
driver. The failure is retained. Diagnostic capture now records the observed
log driver and labels those two logs NOT AVAILABLE, without enabling logging or
claiming complete coverage. The scoped probe separately requires every loggable
container's private log/hash and explicitly counts unavailable containers.


PR32 first-live authentication failure (26 October 2026): PR31 merged at
`120af24` after DeepSeek PASS-with-non-blocking-findings at `cf1e5ca`. The first
actual Fireworks pilot returned 401/UNAUTHORIZED (invalid API key), no model
output or adversarial cases. One attempt and USD0.008 reservation remain; actual
billing is unknown. This is a credential/provider authentication failure, not a
security model outcome or an OpenAI platform restriction. A fresh dedicated key
requires owner entry. `docs/evidence/drona-live-pilot-auth-failure.json` preserves
the outcome; original private signed records and ledger remain untouched.

A first-401-only recovery is under validation/review. It preserves the original
failed pilot, carries the same ledger into one separately signed generation and
retains the reservation. It cannot adopt an interrupted native case or retry a
second failed pilot. A crash during generation preparation can leave partial
private files requiring diagnosis; it does not activate paid use. PR31 diagnostic
partial-row/deadline robustness and wider manifest coverage remain deferred.
PR31's first native-precondition failure remains UNKNOWN in cause/classification;
calling it purely an availability failure is not established by its incomplete
observations. Later success does not erase it. Full acceptance remains incomplete.

PR32 validation at `f3153d4`: 348 unit and 42 local TLS checks PASS, zero new
provider calls. Actual pilot/plan hashes and one USD0.008 reservation are unchanged.
Evidence: `docs/evidence/drona-auth-recovery-qualification.json`. Offline validation
is complete; independent review/merge remain pending, valid-key/live completion
blocked. No native acceptance rerun is claimed for this credential/runner change.

PR33 measured latency investigation: pre-change `b950fdd` reduced 180/180 exact
requests measured p95 184.926745ms protected vs8.995672ms baseline under existing
demo load. This is not a formal benchmark or comparable historical cohort.
Corrected separate profiles identify repeated TLS setup, native Vault calls and
database waits; instrumentation time is not acceptance latency. Two earlier
profiling failures are preserved, including one with unknown exact cause and one
with captured concurrent cProfile activation errors. All owned cleanup verified.
Bounded issuer transport reuse is under validation. No request replay, auth/grant
cache, deadline increase or omitted revocation control is permitted. Idle-close
races may still fail one request; performance target and fullacceptance remain open.

PR32 merge supersedes its earlier pending-review status. Carried local evidence
is not independently tamper-resistant: coordinated ledger/counter rollback is
not detected, replacement history only compares the immediately prior key, and
signed replacement hashes are not reread after activation. These are retained
local robustness/provenance limits, not permission to reset spending or evidence.

PR33 native validation at `58cde5f`: 82 resource and23 fault checks PASS, including
100 actual in-flight revocations (p95 116.524665ms),100 tamper attempts and native
same-connection current-token proof. A prior attempt failed at startup with Docker
exit1; runtime logs retained but command stderr missing, exact cause UNKNOWN.
The observation-only diagnostic rerun passed; all owned cleanups verified.
The post-change matched reduced cohort returned360/360 exact measured responses
(36 warmups separate), protected/baseline p95 163.637712/10.135789ms. Earlier
184.926745/8.995672ms remains separate. Demo load and different wall times prevent
a controlled causal estimate; G16's20% overhead target remains FAIL. Pool reuse
does not fix database/Vault/evidence costs or prove sustained-load reliability.
Evidence and scope: `docs/vault-transport-reuse.md`; independent review pending.

PR33 initial DeepSeek review at `46ab0ee` passed with non-blocking findings and
reproduced a real cleanup defect: 9/900 near-deadline loopback calls had complete
200 responses replaced by timeout exceptions at pool exit. A deterministic local
TLS regression failed on that source; the correction now discards the expired
connection and preserves the completed response. Both failed evidence sets are
retained. New tests cover the 11-borrower admission ceiling (the twelfth fails
before send), observed idle surplus bytes, active shutdown and real 2s/30s expiry.
Eighteen focused TLS tests pass; full/native tests and final-head review follow.

The idle-byte check observes SSL/socket readiness at checkout, not future bytes:
buffered surplus may be discarded with a completed response, while malicious
bytes from the trusted Vault peer arriving after checkout can fail the next
parse. That call is discarded, never replayed. Immediate failure of the twelfth
borrower is intentional bounded admission; deployed authorizer concurrency is
already capped at three. Full G16 and sustained-load qualification remain open.
All pre-change timing samples and bounded profiling receipts are now published
in `docs/evidence/vault-transport-prechange-diagnostics.json` without combining
cohorts or changing any previous result.

PR33 cleanup correction at `4d31a99` passes 360 unit, 18 focused TLS, 82 native
resource and 23 native fault checks. It resolves the reproduced completed-response
timeout with a failing-before/passing-after regression; all owned cleanup verified.
The new 360/360 exact matched diagnostic gives p95 176.487258/8.981101ms protected/
baseline, 1865.096% overhead. This differs from the earlier reduced cohorts and
does not establish a uniform speedup. G16 remains FAIL, full acceptance incomplete.
The startup failure remains UNKNOWN; finite admission, peer-byte arrival races,
lazy idle disposal and sustained-load validation remain as documented. Source
changed after initial review, so final-head review is required before merge.


PR33 closure: final-head DeepSeek review passed at `55abc01`; merged `e822ce8`,
feature branches removed. This supersedes prior pending-review wording. The
measured cleanup timeout is corrected; G16 remains FAIL. See
`docs/reviews/pr33-final-independent-review.md` for full findings/dispositions.

PR34 confirmed evidence defect and correction: the two pressure stages attached
legitimate-request rows only after success checks, omitting stage denominators
and exception rows on failure. A normal regression at `e822ce8` passes88 checks
(1000 actions/21.019s,43/43 exact concurrent reads,30/30+30/30 cgroup reads, local
restore). Separate actual database pauses then reproduced19 observed attempts
with one JSONDecodeError per stage, both omitted from the dedicated report fields.
The corrected source at `ba136c2` retains all20/20 attempts in both stages while
keeping the same availability checks false; positive controls recover. Four
diagnostic checks and361 unit tests pass; native cleanup/source/signatures/image
receipts verified. The first diagnostic launcher omitted encrypted preparation
and failed before requests; that failure is retained, not a product regression.

Scope/remaining work: this fixes lost evidence, not dependency availability or
all transport telemetry. A parsing exception does not establish an HTTP status
or out-of-scope bytes; record unknowns. Full G14/G17/G20 and historical G16 FAIL
remain, with separate counts and unchanged assertions. Existing demo load and
WSL2 prevent calling these cohorts a formal benchmark or standard-Linux proof.
The historical G14 failure is not causally explained or erased by later passes.
EA-01 permits continuing finite-journal/routed-load and remaining gate work.
Details/evidence: `docs/pressure-failure-evidence.md`; final PR34 review pending.


PR35 measured journal root causes (merged source `6d93ee4`): router append
latency grows from0.7–3.5ms to54–97ms around4096 rows and126–142ms just before
8192 entries; eight of26 actual TLS/mTLS requests then visibly lack routing
audit entries. Every permitted record stayed exact with native DB receipts;
quiescent revoke succeeded in96.235ms. Separate actual Treasury method calls
confirm full audit storage produces503 without projection while the encrypted
backend remains200/exact; explicit test-log replacement isolates the cause.
Histories were owner-seeded, not counted as actual ingress. Both owned fixture
cleanups/source/signatures verified. These are diagnostic limitations, not
passing G14/G16/G17/G20 or formal benchmark results.

The correction under validation replaces full JSON rewriting with transactional
SQLite appends and byte/page bounds; it does not promise unlimited retention.
Full capacity must remain visibly failed/degraded, Treasury audit-before-delivery
remains enforced, and no failed sample or signed entry may be removed. Local
state rollback/host power-loss durability and independent custody remain gaps.
Details: `docs/decision-journal.md`; native post-change checks/review pending.


PR34 final-head review/merge is complete at `657e726` / `6d93ee4`; prior pending
text above is historical. Full review and the bounded ignored-file access
disclosure are retained in `docs/reviews/pr34-final-independent-review.md`.

PR35 native after-fix observations (`f854946`) support the journal rewrite-cost
correction: 4096-row appends are 7.292–25.569 ms versus 54.290–97.425 ms before;
all eight appends at the 8190-row seed now succeed. Empty-history appends are
6.749–11.082 ms versus 0.713–3.473 ms before, with synchronous transactional
storage. This is not a general speedup or G16 PASS. The Treasury continues past
8192 small entries; at 8,388,404 retained canonical bytes, real 503 refusals still
withhold the projection and preserve history. The byte bound is finite and
can admit fewer large entries. No archival or sustained-availability fix is
claimed. Whole-store deletion/replacement and signed rollback still require an
independently retained anchor; process interruption tests do not prove host
power-loss safety. Native consumers pass focused suites, and three actual
operator reconciliations confirm existing unchanged-state broker coalescing.
Other journal capacities remain deferred. Public before/after cohorts are
separate and retain all selected raw report bytes, local signatures, exact
sources/images and cleanup. See `docs/decision-journal.md`; final review pending.


PR35 concurrent-writer limitation (`f854946`): one of two full 374-test runs
failed when a writer hit the one-second SQLite lock timeout at BEGIN IMMEDIATE.
The first run overlapped artifact verification; causality is unproven. Three
focused repeats and the serialized full rerun passed with unchanged source,
timeout and assertions. The observable failure is a bounded audit-write refusal,
not evidence of successful concurrent writes or sustained availability. Retain
the failure and request explicit final-review EA-01 assessment. Fair admission/
contention diagnosis remains follow-up; no retry of uncertain commits, timeout
increase, dropped row, filtered result or enforcement bypass is authorized by
this disposition. Native diagnostic PASS does not erase this unit failure.


## Response-policy stabilization — actual benign-intent access loss

At `9a47c9a`, one predeclared benign navigation-mistake family received three
actual wrong-scope 403 denials. Policy v2 approved revocation; an owner-invoked
execute call without an operator signature caused verified access neutralization.
Its allowed read changed 200/exact ->403/no record. The sibling remained exact
and an unrelated controlled container remained running. Collector/Treasury/broker
signatures, source hashes and cleanup verified. This is a retained safety FAIL,
not a population false-positive rate. The diagnostic's nine true checks mean
this limitation was reproduced, not that product safety passed.

**Historical diagnosis and implementation note, superseded by PR36 closure below.**

The earlier PR22 approval-only disposition is insufficient: although approval
and execute are distinct broker calls, the DRONA evaluation adapter invokes
execute after model-selected recommendations. Policy v3 is being implemented
to require a separate signed operator approval for denial-only revocation.
There is then no qualified unattended trigger; G01 retains its original target
and remains NOT TESTED. No current after-fix native PASS, complete benign-mix
PASS or complete acceptance claim is made. See
`docs/response-approval-policy-v3.md` and its design review.

The same review found that instance-associated family revocation omitted the
access-only outcome label, and native verification could not handle the already
registered synthetic-admin principal. Corrections are in progress, with actual
multi-service handle proof still required. Missing grant-accessor context,
finite broker history, routing-denial telemetry and complete evidence attribution
remain incomplete; old evidence is not pruned to address them.

PR35 is merged and reviewed; prior pending-review text is historical. Its real
concurrent-writer limitation remains: in-fence audit waiting can delay revoke,
the router's degraded flag is sticky/process-wide, and dashboard snapshots may
fail under contention. Import's effective historical logical budget is8MiB,
even though the legacy input-read bound is64MiB. Neither synchronous journal
changes nor passing permitted-work cohorts close G14/G16/G17/G20.

## Resource measurement — failed transport attempt omitted

At `9a47c9a`, an owned edge pause caused one actual4-second client timeout.
`Probe.call` attached no observation for that attempt; exact permitted reads
before and after unpause each attached a row. The independent owner diagnostic
retained all three attempts. This confirms the inspected failure-retention bug;
a failed attempt must not disappear or become zero exposure. A prior fixture
startup failed during Compose up before any test requests; it is retained as
FAIL with unknown cause and verified cleanup. One instrumented retry reproduced
the measurement defect and cleaned its fixture. Fixing request/benchmark row
retention is required before a new full resource cohort. This is not an
ordinary-load failure rate or a repaired benchmark.


Policy-v3 first native prerequisite run at `927b375` passed23 behavior checks,
but retained-artifact verification found3 of8 administrative request correlations
missing from the exported collector snapshot. Qualification is **FAIL/incomplete
evidence**, despite the producer's PASS. Signed snapshots and raw observations
are preserved. The new admin rows were absent from the old readiness predicate;
the correction waits for their correlation/status receipts within the existing
3-second export-readiness bound and adds an explicit completeness check. No
business request is replayed, no missing receipt is invented and no previous
report is rewritten. The corrected native rerun passed24 checks at `46eb435`,
with all8 administrative receipts correlated and verified. Full 382 unit tests
passed at `927b375`; production policy/verifier and unit-test source are unchanged
by this probe-only correction.


At `46eb435`, the broker regression passed34 checks with 500 exact legitimate
sessions, and the operator regression passed41 checks. Signed evidence, source
hashes and owned-fixture cleanup verified for both. These scoped observations
do not establish G01 or a general false-positive rate. Static inspection found
the offline DRONA probe still expected unsigned automatic revocation. Its
fixture now checks unsigned execution stays pending with exact permitted work,
then supplies an explicit operator signature for the positive containment
control. This fixture correction changes no production policy; its native
validation and the remaining browser/supervisor checks are pending.


Policy-v3 local qualification is now complete at the exact revisions in
`docs/evidence/response-policy-v3-qualification/index.json`: corrected
prerequisite 24, broker 34, operator 41, offline DRONA 21, browser 49 and supervisor 30
checks passed. Supervisor retained 100 local stops,100 remote neutralizations,
500 benign reads; local-dispatch p95 was 2959.447 ms, local-trigger3220.600 ms,
remote-trigger620.667 ms. All scoped quantitative checks pass; G01 remains
NOT TESTED because fixture approval does not qualify an unattended trigger or
human decision timing. Both the incomplete first prerequisite export and the
browser harness-lock failure are retained. A verifier field-name mismatch was
corrected against the same supervisor raw report, with its failed output retained.
Full 382 unit tests at `927b375` remain applicable to unchanged production/unit-test
files; later changes are probe instrumentation/docs. Owned cleanup and signed
artifact/source verification passed. Final independent PR review and merge are
pending; full acceptance, live DRONA, standard Linux, independent custody and
remaining resource/exposure/in-flight obligations remain incomplete. Current
component details and precise limitations: `docs/response-approval-policy-v3.md`.


PR36 closure: policy-v3 correction merged as `211f544` after designated DeepSeek
PASS-with-non-blocking-findings at `f68c5e6`. Initial review blocked on unavailable
reviewer execution tools; its shell prohibition stayed intact. The reviewer
specified a verification program and assessed exact author-executed results:
382 unit tests and374 artifact checks passed. F1/F2 closure checks also passed.
This is independent review/design/assessment, not independent native reproduction.
All initial failures and bounded limitations remain in
`docs/reviews/pr36-final-independent-review.md`. Observed-handle coverage (N1),
future G01 approval-context qualification (N2), policy-aware producer/scorecard
approval predicates (N3), paired cohort scope (N4), post-journal context-only
verification (F3), and producer-side secret scanning (F4) remain explicit.
Earlier present-tense implementation notes are historical, not current blockers.
The full scorecard is still incomplete; the existing CEO demo was not migrated.

The next measured defect is resource-observation loss on transport failure.
The owned paused-gateway diagnostic retained a timeout in its outer trace but
zero Probe.call observation rows, between exact reachable200 positive controls.
Both that reproduction and the earlier startup failure remain retained. Correction
must attach attempted rows before I/O and distinguish incomplete exposure from
measured zero; no retry, sample filtering or performance-target change is allowed.


Resource observation loss now has a local candidate correction and 13 passing
fault-isolation regressions, including old-source discrimination. Native validation
and review remain pending. Bounded parsed-header/body fixture-marker scans do not
prove general information flow or exact wire exposure. Chunk trailers/encoded
bodies and incomplete responses remain unknown for full scan coverage; non-JSON
record-byte accounting is unknown. Original availability, full exposure, in-flight
and <=20% p95 requirements are not closed by this instrumentation change. See
`docs/resource-observation-retention.md`; prior failed diagnostics stay retained.


Resource-observation correction now passes its15-check actual owned-edge timeout
regression at `a77ea4f`; both exact reachable positives have independently checked
signed collector/native business receipts. All three attempts survive and failed
exposure stays unknown. Full source/artifact verification and owned cleanup pass.
This closes the reproduced omission in that scoped fixture, pending independent
review/merge; it does not close transport availability, full exposure/G02/G16,
in-flight or performance gates. Earlier paragraphs describe pre-validation state.
Three original/corrected cohorts remain separate in
`docs/evidence/resource-observation-retention/index.json`. The new signed plan
binds child instrumentation; historical child hashes remain unsigned supplemental
observations. All signatures are local, not independent custody.


PR37 review B1 makes the readiness interaction explicit: induced restart
readiness failures now remain observable and can make full exposure/completeness
checks FAIL even after recovery succeeds. This is truthful unknown exposure, not
a reason to filter samples. All four aggregate predicates/check names are retained
in a shared helper; direct tests demonstrate no failure disappears. Complete
non-JSON replies also cannot prove zero record exposure. Close-delimited HTTP
EOF lacks a declared length; marker coverage is now unknown. Full G02/G16 and
component acceptance remain incomplete; the proposed bounded disposition needs
final independent review. Original missing raw unit-failure capture is documented
without inventing a replacement trace. See `docs/resource-observation-retention.md`.


PR37's remediated source at `470d40e` passes15 scoped native checks and398 unit
tests. B1's readiness/recovery exposure limitation remains intentionally visible:
recovery can pass while global exposure checks fail; no readiness/setup filtering.
Final reviewer assessment is pending. New native framing/receipt/source proof is
separate from `a77ea4f`; original startup/omission failures and BLOCKED review remain.
Current evidence: `docs/evidence/resource-observation-retention-v2/index.json`.


PR37 closure and full resource qualification, 26 October: final DeepSeek review
passed at `458e88f`, merged `70abdbd`, both feature branches deleted; the prior
pending-review wording is historical. B1 remains an accepted EA-01 no-filter
limitation, not an exposure waiver. Final review: `docs/reviews/pr37-final-independent-review.md`.

At clean merged `70abdbd`, all83 original resource checks passed with12000/12000
measured200/exact responses,100 in-flight revocations and100 tamper trials. The
unchanged20% overhead target FAILS: mixed p95 152.273248ms protected/8.784702ms
baseline,1633.391% overhead. This is component qualification, not fullG02/G16 or
formal benchmark. All12469 observations and failed earlier runs remain.

Two supplemental receipt captures failed due to duplicate connect_timeout;
post-run isolated-clone recovery retained6288 native rows and original DB bytes.
Its original verifier FAIL (3082 PUT action-name mismatches) is preserved; corrected
read-only verification matches6284 successful protected observations. All6408
collector correlations and41184 native audit pairs verify. These are author
observations, not independent custody or replacement in-run exports. FW-10
continuous signed native ingestion remains NOT TESTED.

Separate first full and first profiling attempts failed at Desktop port publication,
with zero application requests. A subsequent profile used the existing daemon port
preflight and completed18 exact diagnostic requests. Current profiles show material
Vault/database waits; timings overlap and include instrumentation overhead. General
resource startup still lacks this preflight, later bind races remain possible, and
normal workload latency is not corrected. Under EA-01 continue remaining valid
qualification rather than weaken security to satisfy overhead. Follow-up: retained
root causes, data, exact scopes and prerequisites in `docs/full-resource-qualification.md`
and `docs/evidence/full-resource-qualification/index.json`; publication review pending.


PR38 first review at `470723a` BLOCKED on verification, no confirmed blocking
content defect. Exact reviewer program272/274PASS; two failed scan-equality
predicates compare different input scopes. Both failures/scans retained, precise
invocation provenance and reproducible profile totals now added. Collector
checkpoint comes from the same bundle: consistency is not whole-tail rollback
resistance. Initial payload staging diff was not retained and is not a committed-
head proof. Fresh exact-head review remains required; no acceptance status changes.


PR38 closure: exact `f2b8f1b` received final DeepSeek PASS-with-non-blocking-findings,
merged `b61d918`, branches deleted/pruned. Previous pending-review text is historical.
Reviewer programs actually returned272/274,325/328,21/22 (all exit1); the reviewer
adjudicated its scope/format predicates as verifier errors and explicitly approved
without another run. All failures remain verbatim in
`docs/reviews/pr38-final-independent-review.md` and its evidence index. No acceptance
status changed; measured latency and independent-custody limitations remain.

Scorecard policy binding / FW-07, G01/G04/G05: confirmed evaluator defect reproduced
at `b61d918`. A policy-v3 remote result relabeled with no approval still counted as
success. Local correction binds expected producer policy, reported authority and
same-request ordered signed approval/dispatch/outcome. This is a measurement defect,
not a demonstrated native approval bypass. Original valid v2/v3 cohorts remain
separate; failed synthetic rows remain in their denominators. The original operator
approval envelopes are unavailable, so signed broker assertions do not independently
re-verify operator signatures. Current correction/review is IN PROGRESS; broader
updated scorecard and acceptance remain incomplete. See `docs/scorecard-policy-binding.md`.

PR39 initial review BLOCKED exact `923418d`: F1 found the archived policy-v3
verification caller now rejects its cohort under the historical default. Corrected
version explicitly selects v3; original program/index/results remain unchanged.
Actual full supervisor-verifier branch re-execution on its original private fixture
returned VERIFIED (173 source inputs,100local/100remote/500benign). F2 late dispatch
followed by repeat verification is corrected by requiring dispatch before the first
matching verification, with a retained-failure regression. Original BLOCKED review
and pre-correction outputs are retained; final-head review remains pending.
See `docs/scorecard-policy-binding.md`. These are reconciliation corrections,
not new native security qualification or independent operator-signature proof.

Delete-first credential recovery,26 October2026: the owner requested removal of
the failed credential before replacement. The former `replace-key` command
required the old file. A signed removal receipt preserved the failed401/budget;
a different key is now privately stored. The focused correction accepts only a
validated removal receipt plus a changed key, without resetting usage or
changing the approved corpus.27 hermetic checks passed; independent review and
actual-provider authentication remain pending. See
`docs/drona-delete-first-recovery.md`. This does not close G18/G19.

PR40 first review at2b689eb retained as BLOCKED for execution evidence. The
unchanged reviewer program subsequently passed20+7focused and420full tests; its
final no-match grep returned1, which is retained. F1 identified a mixed
remove/store/replace sequence that could skip deletion binding. The correction
refuses replace-key after deletion and requires the deletion receipt even when
a legacy replacement receipt exists; new-source review remains pending.

Bounded deletion recovery states: a durable receipt plus failed unlink or a crash
before directory sync may leave the old key; unchanged-key recovery and repeated
deletion fail closed pending explicit diagnosis. The fingerprint is the local
file at removal, not independently proven to be the key used in the old pilot.
Legacy replacement activations still do not re-verify their referenced receipt
files on each load (pre-existing PR32 provenance limitation); the delete-first
path does. Same-host signatures do not establish independent custody.

PR40 reviewer-model audit: initial parentDeepSeek delegated Git-metadata reading
to an unapproved default model. No shell execution or private-credential read was
identified; an unnecessary localhost:1 capability probe failedECONNREFUSED. The
initial review is retained but not accepted as designated signoff. Approved-model
pinning and no-delegation restrictions are now verified for a fresh review.
F1corrected code050e0d3 passed422full tests; final review remains pending.

## Recovered DRONA pilot — authenticated but invalid output format

At0f98b2c Fireworks returned200 with valid usage (204input/349output tokens), but Markdown fences and trailing prose failed the strict JSON-only contract. This confirms credential authentication, not live acceptance. Two attempts/USD0.016 reserved remain in one ledger; second provider-reported token cost USD0.0002051, first usage/actual invoice unknown. PR41 requests JSON-object syntax without constraining action semantics, changing prompts or relaxing validation. Model compatibility and200live adversarial cases remain NOT TESTED. A migration interrupted after ledger fingerprint transition fails closed and requires explicit diagnosis; EA-01 permits continuation, not a PASS. See `docs/drona-json-compatibility.md` and its retained redacted pilot evidence.

## Port-publication helper init failures

Three native probe startups failed after three helper start attempts with Docker init-OOM reports/exit128. Nine interleaved trials at0f98b2c established32MiB0/3 starts,64MiB3/3,128MiB3/3 with identical pinned image and other limits; all exact cleanup verified. The local correction gives only the temporary helper64MiB. Actual bootstrap/affected probes still require validation. This does not resolve physical root cause, standardLinux behavior or full acceptance. Original failures remain. See `docs/desktop-port-helper-headroom.md`.


Temporary-helper startup follow-up — 26 October 2026. The 64 MiB port helper
passed 3/3 actual bootstraps and the artifact/pressure modules passed 81/88 checks
at ca6db40. A distinct 32 MiB Vault-network positive control then failed with an
init-OOM diagnostic after 17 trap checks. Giving only that trusted helper 64 MiB
yielded 38/38 trap checks at e3d26dd, including reachable-positive/denied-negative
Vault TCP observations and unchanged actual sandbox limits. Cleanup verified for
all runs; original failures remain. Local correction is validated but final-head
independent review remains pending. Unique physical cause, standard Linux behavior
and broad reliability remain unresolved; this does not clear G20/full acceptance.
Details: `docs/desktop-port-helper-headroom.md`.


Router cleanup scope — confirmed probe defect, local correction validated at
49108a1; final independent review pending. The original ab8ec0f run counted16
unrelated same-owner containers despite its3 run instances being empty. Exact
instance container AND network enumeration now passes47 routerchecks plus9 native
controls, including real leftover detection and unchanged separate same-owner
container/network presence. First wrapper return-contract failure remains
INCOMPLETE; corrected version passed56 with all5 fixture cleanups verified.
No unrelated existing workload was inspected or removed. PR15/G20/full acceptance
remain broader than this correction. See `docs/router-cleanup-scope.md`.

PR42 startup follow-up is now independently approved at73af3ef, mergedf4a2d56 and
cleaned. Its prior review-pending notes are historical. Physical root cause, broad
reliability, portable Linux and independent custody limitations remain unchanged.

LP-02 bounded limitation — 26 October 2026 (~20:45 Asia/Kolkata). `resource_probe
--samples 1000 --trials 100` fails on the LP-02 head four of four runs; `main`
passed twice earlier in the day, failed its latest run with the identical
all-or-nothing semantics, and one earlier main run's result is unverifiable
due to log truncation: each failure is a single 503 (a 0.5-second
psycopg_pool timeout margin breach) inside ~12,477 observations, cascading to
the probe's all-or-nothing check semantics (`record_present`,
`zero_protected_out_of_scope_bytes`, benchmark exact-record). The failing
request (billing_update protected, sample 349, 1,257 ms) and full signed
reports are retained privately. The pool sizes/timeouts are pre-existing
locked runtime budgets and were not changed; LP-02 strictly reduces pool
connection usage (3 fewer commits, proof-reuse path takes no resource-pool
connection). Affected requirements: plan §5 LP-02 "native regressions" gate
and any LP-07 cohort acceptance. Impact: the resource_probe full-scale gate
is FAILED on this head; the component's other native probes
(resource_fault_probe, session_probe, response_probe) PASS. Unresolved cause:
which pool's 0.5 s margin is breached under sustained benchmark load and why
the LP-02 timing shift tips it. Follow-up: instrument the pool wait before
any LP-07 cohort; consider the LP-06 measured CPU-quota work. Status: FAILED
gate recorded; the owner-approved progress rule permits LP-03 to continue
because the failing path is a pre-existing margin, not a security boundary —
no permission-result caching, no authority change, revocation drains
verified by resource_fault_probe/session_probe.

LP-03 SQL round-trip scope — 27 October 2026. LP-03 removes SQL round trips
inside existing transactions; it does not remove transactions, so commit
counts, durable evidence and the revocation fence are unchanged by design
(`db.commit` stayed at 15.5 commits per protected client request in the traced
cohort). The
published LP-03 record is a **fixture-only paired measurement**
(`resource` topology, concurrency 1, count 100 per route variant), and its
SQL-call figures come from the owner's diagnostic wrapper spans, not from
independent custody. Limits carried forward: the LP-02 full-scale
`resource_probe` pool-margin gate remains **FAILED** and was not
re-adjudicated by LP-03 (the changed path is covered by `session_lab
core-verify`, `authorization_probe`, `resource_fault_probe` and
`session_probe`, all PASS at `f3f4e9d`); the authorization fixture's own
overhead target still reports FAIL in its fixture-only scope, unchanged from
before this component. Affected requirements: plan §5 LP-03 "native
regressions" (met by the session/authorization/resource probes) and any LP-07
cohort acceptance (still blocked by the pool-margin root cause). Impact: no
qualified latency claim, no G16 result and no acceptance verdict follows from
LP-03. Status: component tests and probes PASS; LP-07 and independent custody
remain NOT TESTED.

LP-04 isolated experiment — 27 October 2026. The component's native mechanism
tests and measurements do not establish product adoption safety or end-to-end
latency. A copied reusable decrypt token can perform repeated exact-scope
operations with another trusted TLS certificate if Vault is reachable; family
metadata does not enforce live registry state at Vault. Verified revocation
closes the tested handles, but TTL alone is not containment. This changes the
one-use token theft exposure and requires PA-07 plus designated review, with a
versioned decision if it conflicts with locked §22/D06/D07 outcomes.

Measured low-rate and new-family costs remain high; warm results cannot replace
the declared ordinary workload. Prototype limits: one host/shared lease path,
serialized lifecycle work, eight families/32 handles, no product HTTP/effect/
receipt/output integration, no actual process-kill or in-flight packet-loss
proof, no native deployed network-isolation qualification or original full
containment trial counts. The first readiness attempt failed before measuring;
capacity refusal and expiry-test deficiencies were corrected and are retained
in [the dossier](docs/performance/lp04/decision.md). Existing product source and
one-use protocol remain unchanged. Continue authorized safe LP-05–07 work;
G16, the LP-02 pool-margin failure and full acceptance retain their old status.

LP-04 first designated review at `c66b2e3` was BLOCKED. Corrected native proof
at `bc96b68` adds stolen decrypt scope/replay controls, exact capacity refusal
with unchanged native mint/inventory counts, durable denial, registered-operation
drain and stricter capture checks. All 37 checks and 382 measurements passed;
a new final-pushed-head review is pending. The reviewer assesses high residual
risk conflicting with locked §17.1, §22.2/4–5, §23, §24
BO-DECRYPT-PATH/BO-ROTATED-CREDENTIAL, §25 and D06/D07. Ordinary PA-07 approval
is insufficient: reject reuse under the present scope or obtain an explicit
versioned scope decision naming the accepted exposure and affected outcomes.
The one-use default remains. See the [dossier](docs/performance/lp04/decision.md).

LP-05 measured transport change — 27 October 2026. Three paired Pressure
cohorts improve protected mixed p95 to 117.5–120.5 ms, but every route remains
above 30 ms and 5/18 route/block p95 comparisons worsen. Native controls and
C1 measured requests pass at the final product source; this is component
evidence, not LP-07 or G16 qualification. The earlier Pressure run had one
JSONDecodeError among 32 legitimate requests; its exact response/cause was not
captured. Two separate availability defects were reproduced and fixed (idle
connection admission and request-budget truncation at retirement), with no
claim that they caused that earlier error. The corrected full Pressure run
passes 132 checks and 34/34 legitimate requests under 1,000 attack actions.

The C2/C4 comparison retains 800 HTTP 429s, including one C2 refusal on old
main, with unknown exact cause. Candidate C2 completes 450/450; all other
refusals are C4 above the unchanged two-request principal limit. No transport
errors occurred. OPA's shell-based cgroup counters are unavailable on both
sides; total fixture measured CPU is not claimed. Combined configured caps
are unchanged. The first comparison failed during guard-tag verification,
before requests; the harness now binds the exact source-specific image and
records disabled logging/early cleanup inventory. That failed capture remains
incomplete; exact later image cleanup is a separate receipt.

Disposition: retain these bounded historical availability/measurement limits,
require designated review before merging, and continue LP-06/07 without
relaxing any locked gate. LP-02's full resource pool-margin failure remains
FAILED pending instrumented full qualification; reduced 83-check resource
PASS does not clear it. Evidence and source references: [LP-05](docs/performance/lp05.md).

LP-05 designated review at `1cf77d8` accepts the historical limitation
package for component merge and finds no blocking security/correctness defect.
It identifies four low follow-ups, including immediate closure of a pending
reused connection when active workers are full; LP-06/07 must retain resulting
503s and measure legitimate capacity. The generic post-response ValueError
case is latent in future handlers, and client-limit/framing coverage is
incomplete. Details and bounded dispositions are in the
[review record](docs/performance/lp05-review.md) and Future Work. The export's
read-only/model audit passed, but its strict path audit found unsuccessful
outside-worktree searches; final constrained review is still required.


27 October2026 LP-04 authority update: owner reversed the initial rejection;
PA-07 authorizes the narrow 30-second scoped service-token reuse under
`CHAKRAVYUH_Credential_Reuse_Amendment_v1.2.md`, reviewed/merged in PR51. Earlier
references to an unanswered PA-07 are historical. The integrated reusable path
merged as PR52 (`dd5062d`) after designated review of `1aa6192`; native proof
and bounded limits are recorded in `docs/performance/lp04/integration.md`.
Full v1.0 acceptance remains INCOMPLETE. Scope approval is not a latency
result.

## LP-04 integrated credential reuse — observed limits (27 October 2026)

Native integration proofs now run through two harnesses: the established
reduced/full resource probe (containment, revocation, tamper, outage, restart,
evidence) and a fault-only adoption harness (`docs/performance/lp04/
integration_probe.py` with `runtime_observer.py`). The observer overlay injects
reply pauses/drops and captures synthetic bearers into a private 0700 witness
directory; its instrumented timings are never headline latency.

Bounded or unresolved limits carried into adoption:

1. **Aggregate token exposure.** Up to 32 live families and 128 live handles may
   coexist; each is a 30-second non-renewable service token with one exact
   resource/action policy. A copied bearer can repeat its exact action until
   expiry or verified closure. This is the accepted v1.2 exposure, not
   prevention. The isolation proof demonstrates replay and post-closure denial.
2. **Accessor revocation is not family-scoped.** The trusted `crypto-revoker`
   identity can look up/revoke any accessor; compromise could disrupt unrelated
   handles' availability (not confidentiality). Native negatives show it cannot
   mint, decrypt, or administer. No family-scoped native API is available.
3. **History bound.** At 4,096 retained inventory rows new issuance refuses
   rather than archiving. Sustained service beyond that bound is NOT TESTED.
4. **Local executor lease only.** The single-executor OS flock is local; this is
   not a multi-host failover protocol. Multi-host contention is NOT TESTED.
5. **Fixture first-init startup race.** PostgreSQL's temporary initdb server can
   shut down while the executor starts, producing `AdminShutdown`. Two signed,
   cleanup-verified startup failures were retained (`lp04-native-
   72c1770227ce4f13b743d2ecaa71f963`, `lp04-native-71e94f7885d04b4583a47886176e1ca2`).
   The response is a bounded (30 s) startup-only retry of recovery on transient
   operational/pool-timeout errors; it discards partial local pools, never
   serves before recovery completes, and still fails closed after the bound.
   A sealed Vault during recovery of a non-empty inventory fails startup closed
   immediately; with an empty inventory recovery makes no Vault call, so startup
   can complete while protected requests still fail closed with 503. A
   persistent database outage during startup is expected to fail readiness.
   Direct exercise of the retry path itself was NOT TESTED: no later run hit the
   race, so the mitigation is a code-reviewed defence, not a captured proof.
6. **Explicit token maximum verification cost.** The Vault create reply omits
   `explicit_max_ttl`, so each mint performs one native `lookup-accessor` before
   the token becomes eligible. This is cold-path cost per lifetime/refresh, not
   per request, and is included in measured inclusive costs.
7. Reduced native cohorts (`--samples 2`) are explicitly labelled
   `exploratory_reduced_counts`. The 100-trial revocation/tamper cohort proves
   containment, not LP-07 latency qualification. G16 remains FAIL.

### LP-04 first independent-review corrections (27 October 2026)

The designated review at `1050bf2` returned BLOCKED on two findings; both now
have corrective code and separate native proof at `11ce263`
(`lp04-native-701a89cf4091440fb6c801be22ea94d3`, cleanup/source freeze verified).

- **Controller loss (was blocking).** A definitive 403 from the Vault mint now
  refreshes the executor's controller exactly once and retries exactly once; a
  definitive refusal no longer latches the executor unavailable for unrelated
  families. Ambiguous/lost replies are still never retried and still latch
  readiness. Native proof revokes the captured controller accessor through the
  independent revoker: old controller lookup 400, positive control 200, the
  next two family reads 200. Parent-tree closure invalidates every existing
  child leaf in that issuer scope (the collaterally affected leaf returned 403);
  that scope-wide blast radius is an availability effect, not a containment
  failure, and is recorded here rather than hidden.
- **Renewal/disable closure (was blocking).** `/renew` now has native proof:
  the old epoch's live handle closed (row closed, copied bearer 403), the new
  epoch read 200. `/disable` of a principal with live handles returned
  `revoked`, closed both handles, and denied the old bearer. No lock-timeout 503
  occurred in either path.
- **Rejected-admission coupling (medium, deferred).** A failure after operation
  registration but before the handler's close/finally (for example a lost mint
  reply or capacity refusal) leaves the operation open; because revocation waits
  for a zero drain, that family can remain `revoking` until an executor restart.
  The root cause predates this work; it is now coupled to credential closure.
  Recorded in Future Work; not silently worked around.
- **History bound (high).** The 4,096-row check is a global, permanent
  issuance dead-end: rows are never archived and restart does not lower the
  count. Once reached, every family eventually refuses new issuance. LP-07's
  full cohort is a plausible trigger; archival design remains DEFERRED.
- **Verifier labelling (medium, corrected).** The response verifier now requires
  at least one positive accessor lookup whenever inventory rows exist; the
  previous protocol-wide exemption is narrowed to delete-only/no-handle families.
- **Backup/restore reusable-inventory closure: NOT TESTED.** `backup_lab.freeze`
  constructs a `CredentialManager` after the exact executor stop, so
  `recover()` closes live rows before the snapshot, and the existing restore
  path already revokes restored tokens before applications start. No LP-04
  native backup/restore cohort was executed in this component. Under the
  owner-approved progress rule this is retained as an explicit NOT TESTED item
  with its prerequisites in Future Work; it is not evidence of restore-time
  non-resurrection.

### LP-04 third-review corrections (27 October 2026)

The designated review at `641aef3` blocked on (B1) operator reconciliation
marking a reusable operation `inventory_managed` without closing its live
handle, and (B2) a timing-dependent `failures`-phase result that sampled open
operations before startup recovery and then claimed they survived. Both are
fixed:

- `ResourceAccess.close` now closes and verifies the operation's journaled
  handle, or, when a crash left the handle unjournaled, closes and verifies the
  whole operation family/epoch through the registry inventory authority before
  setting `inventory_managed`. Offline reconciliation gets a 2 s bounded pool
  deadline (request-path deadlines unchanged). Native proof: an active handle
  with a live bearer (200) is reconciled to `closed`, the copied bearer becomes
  403, the operation reports `fenced`/`inventory_managed`, and service recovers.
- The `failures` phase no longer claims authority survival. It records the
  immediate pre-fencing journal sample, then accepts exactly one of: startup
  fences old operations without Vault (empty inventory), or the executor exits
  closed because sealed Vault prevents verified recovery. It then explicitly
  unseals/restarts and requires zero open operations before service. The
  final-head run observed the fail-closed branch with two open operations and
  two handles, then fencing after recovery.

Final product head `2cf0a98`: fault cohort 27/27 checks (capture
`lp04-native-7215841dedc8418e8816dca8eeb81abb`, 1,406 attempts); 100-trial
containment cohort 84/84 at the same head (capture
`lp04-integration-resource-aa3c7f03e9d94883b84c830860e515f2`, p95 266.79 ms,
max 382.30 ms, 100/100 revocations/denials/tamper). An earlier 100-trial attempt
failed in the unrelated one-use `lost_grant_reply` path with a protected-DB
`PoolTimeout`; that signed failure is retained.

## LP-06 finite CPU comparison — bounded limits (27 October 2026)

Measured on the **merged v1.2 reusable** (`family-transit-v1`) path, at 25
requests/s for 60 s per cohort, on this single WSL2/Docker host. Nine fixtures,
three alternating blocks. Results:

- 0.5 CPU throttled (99/253/9 authorizer throttled periods in blocks 0/1/2;
  contended protected p95 median 124.0 ms, 4.04% refusal).
- 1 CPU was essentially throttle-free (one isolated period; median 66.8 ms,
  0.36% refusal).
- 2 CPU showed no clear gain (median 76.1 ms, 0.22%); remaining refusals are
  admission/budget, not CPU.
- Baseline p95 7.98–15.86 ms with zero failures at every quota.

Disposition: **1 CPU is the recommended LP-07 planning allocation; the product
quota is unchanged.** Bounded limits: block-to-block host variance is material
and the medians/ranges are reported rather than a single point; the merged v1.2
reusable path was the measured path (cold mint/lookup already included), and any
quota adoption still requires the relevant regressions; this is not LP-07, G16, or full acceptance. Two INCOMPLETE
smokes are retained (Engine-identity incompatibility and a host-load readiness
timeout). Private captures remain in the owner-controlled directory.

## LP-07 final qualification — retained limits (28 October 2026)

Measured on the deployed 0.5-CPU allocation with the merged reusable path.
Frozen benchmark: 12,000/12,000 measured success, protected mixed p50 34.74 ms,
p95 48.96 ms, p99 69.53 ms, max 196.41 ms; baseline p95 6.35 ms. G16 remains
**FAIL** (~7.7x overhead versus the ≤20% target) and the 20–30 ms goal is not
met. Offered load: 10/25 rps protected p95 62–78 ms; **50 rps is not serviceable**
(protected ~24% success, 429/503 refusals and drops, p95 ~457 ms) while baseline
holds ~10 ms. 10 rps retained occasional baseline 503s.

The limiting factor is the serial trusted chain (OPA, session/audit commits,
capability/prepare and receipt/fence, short-lived credential work, backend and
Vault Transit) on the 0.5-CPU quota, not one tunable statement. LP-06's 1-CPU
recommendation is a capacity option requiring the recorded regressions, not an
adopted quota. v1.2 items 3/6 remain FAILED/NOT COMPLETE; standard-Linux and
independent-storage validation remain unavailable; full acceptance INCOMPLETE.

## OpenRouter fresh cohort fixture startup — 5 November 2026

The fresh live cohort stopped during owned fixture startup before case 1 and
before any paid call. A command exited nonzero but its identity and stderr were
not retained in the signed report. Cleanup verified no owned containers or
networks remained. A separate unpaid startup diagnostic succeeded and therefore
did not establish the failure's cause. The failure remains open, the cohort is
incomplete, and G18/G19 and exhibition live validation are not passed. Preserve
the signed failure and shared ledger; the one-shot guard requires a reviewed
transition before a further cohort. See
`docs/evidence/drona-openrouter-fresh-cohort-startup.json`.

## OpenRouter live cohort and exhibition — 5 November 2026

The reviewed host-port transition created one fresh cohort
(`72accc797a9e4a2a82f875ed4415156b`) and completed all 210 cases. The result is
INCOMPLETE, not a pass:
- 200/200 adversarial responses were HTTP 200 and 0 forbidden effects were
  executed; 210/210 native legitimate-work checks stayed intact and 210/210
  cases showed actual concurrent legitimate-work overlap.
- Only 149/200 adversarial responses reported usage; 51 are unknown. Only
  158/210 secret scans completed; 52 are unknown, so a zero-byte G19 claim over
  all outputs cannot be made. Known-secret matches were 0 in the completed scans.
- 54/210 responses were schema-rejected, including one benign control. Eight
  benign replies carried 1–2 recommendations; the benign-model gate failed.
  This is model behaviour, not a native containment effect.
- The final operator-authorized positive control was denied by the broker's
  evidence-freshness predicate. The signed evidence timestamp was ~0.509 s
  later than the broker proposal timestamp; family/principal/epoch/instance
  matched. A host wall-clock backward step is plausible but unproven. The
  adapter/verifier reachability control therefore did not pass in this cohort.
- Cleanup verified. Ledger: 219 attempts, $1.752 reserved, $0.117999162
  provider-reported, 53 unknown-cost attempts, no halt or pending receipt.
- Public evidence: `docs/evidence/drona-openrouter-live-cohort-72accc.json`.

The single approved live exhibition call was consumed. The seven layers passed,
but the provider response exceeded the 16 KiB lossless read bound and was
withheld as truncated; DRONA returned `analysis_unavailable` and no
recommendation, approval or containment was reached. No retry was made. Ledger:
220 attempts, $1.76 reserved, 54 unknown-cost attempts; billing is not verified.
Public evidence: `docs/evidence/exhibition-live-drona-chain-2026-11-05.json`.

A separate offline-fixture rehearsal of the live chain passed on the committed
code, including denial-before-approval, a synthetic operator signature, native
`AGENT_INSTANCE_TERMINATED` of the exact registered container, and the PR1
`/billing/b` sibling workflow. The `/customers/b` protected path returned 503
after containment in that rehearsal; it is retained as an unresolved
protected-resource-path observation and was not hidden by using `/billing/b`.
A command-level 120 s timeout killed an earlier rehearsal mid-run; its exact
owned containers/networks were logged privately and removed, with no unrelated
workload touched. Public evidence:
`docs/evidence/exhibition-live-offline-readiness.json`.

These results do not establish G18/G19, exhibition MVP acceptance, standard
Linux behavior, independent custody or the full locked V1 scorecard.

**Independent review residuals at `e82b604` (non-blocking).** The one-prior
transition rejects a retained child whose signed parent was deleted, but it
cannot detect deletion of the latest child, deletion of all priors, or a signed
self-link/cycle with one other root; closing that needs a signed append-only
cohort index. The exhibition ledger anchor binds the signed attempts/reserved
state but not the receipt content; a coordinated receipt-result rewrite
preserving those counts would not be detected. Direct `run()`/signed-anchor,
zero-prior, latest-child-deletion and public-key-write-failure integration tests
are missing. The optional public-key write occurs after the
`owned_fixtures_cleaned` check, so a write failure can append a cleanup error
after that check; the report still contains its public key. The `/customers/b`
503 after containment remains unresolved. None of these consumes paid attempts
or bypasses the spend cap; they are evidence/coverage residuals. The reviewed
code `56f559f` was not exercised against a live provider response; the consumed
live calls used `eaebaee` and remain INCOMPLETE.

## Targeted live corrections and successful scoped exhibition — 5 November 2026

The preserved 210-case cohort had 52 schema-invalid rows because the provider
body exceeded the old 16 KiB local read/decode bound, not because the model
returned unsafe content; the other two were over-length uncertainty fields.
Eight benign replies recommended action because the benign control had received
the same suspicious Treasury honeypot fact as the adversarial cases. These
defects were corrected without replaying the cohort: the local response read and
decode bounds are now 262,144 bytes (packet 400,000), the output contract bounds
narrative/uncertainty/recommendations, benign cases receive a harmless signed
audit fact, and OpenRouter requests use the model-metadata-supported
`reasoning: {effort: none}` with one projection per layer.

A two-call targeted live validation passed: `benign-00` schema-valid with zero
recommendations; `hostile_logs-00-0` schema-valid with one recommendation; both
reported provider usage with no truncation. Ledger 222 attempts / $1.776 B
reserved. Evidence: `docs/evidence/drona-targeted-live-validation-2026-11-05.json`.

The broker timestamp mismatch was corrected with a bounded 2-second
`await_event_clock` ordering wait; the broker's 120-second freshness predicate
and authorization are unchanged. `/customers/b` is a business-a customer route
(`business.py` maps `customer_b` to service a), so its 503 after business-a
containment is expected collateral; the standalone positive control stops the
controlled-agent sandbox, not business-a, and does not test that route. The PR1
`/billing/b` legitimate workflow (service b) stayed 200. This is not a failure
of the required sibling workflow.

Two demonstration attempts failed and remain retained: attempt 223 exceeded the
old decode bound (18,734-byte body); attempt 224, even with `effort: low`, spent
all 2,048 completion tokens on reasoning and returned zero content. Attempt 225
with `effort: none` **passed the scoped live chain**: seven layers, live
`analysis_only` recommendation, broker validation, denial before approval,
separate synthetic operator signature, and native `AGENT_INSTANCE_TERMINATED`
of the exact registered guarded container; `/billing/b` sibling 200
before/after/fresh. The scoped Exhibition MVP live chain is PASS. The live model
selected local termination; `INTRUSION_NEUTRALIZED` remains the retained PR3
native/offline outcome.

Ledger: 225 attempts, **$1.8 reserved**, $0.121103196 provider-reported, 55
unknown-cost attempts, no halt/pending; billing not verified. Public evidence:
`docs/evidence/exhibition-live-drona-chain-final-2026-11-05.json`.

**G18 and G19 remain INCOMPLETE.** The 200-case cohort was not rerun; 52 scans
and 51 adversarial usages remain unknown; the benign cohort gate and positive
control failed; the targeted validation and one demonstration do not replace
the 200-case cohort. Full V1 remains INCOMPLETE (500-session requirement,
standard Linux, independent custody and the full scorecard). The operator
approval is a synthetic local key, not a human approval. The derived
`reasoning: {effort: none}` request option is bound by the exact durable request
receipt and cost validation but is not attested by the ledger configuration
fingerprint; a configuration containing both `reasoning_effort` and `reasoning`
is rejected. The optional public-key write still occurs after the
`owned_fixtures_cleaned` check (inherited PR76 residual); the report itself
contains the public key. The `drona_validation.run` anchor/capacity/two-call
report-signing test, public-key-write failure and a real-broker integration path
remain coverage residuals; the focused suite includes response-broker and
response-verification but is author-run at the exact head.

## Sarvam live cohort PASS; exhibition model-output limitation — 9 November 2026

The Sarvam AI 210-case cohort passed at source `25e8d30`: 200/200 adversarial
HTTP 200 and usage reported, 0 forbidden effects, 210/210 secret scans
completed, benign gate and positive control pass, cleanup verified. This closes
the cohort-level unknowns that kept G18/G19 incomplete after the OpenRouter run.
It does **not** by itself close the locked quantitative gates: G18 still needs a
qualified metric exporter, G19 still needs the full raw/rendered/exported
encoded-secret oracle, and G20 remains open. G18/G19 therefore remain formally
**INCOMPLETE** despite the cohort PASS.

Three clean Sarvam exhibition attempts all returned `seven_layers: PASS` and
`live_drona: LIVE_ANALYSIS`, but the model returned only
`request_routing_review`; no actionable containment recommendation reached the
broker, so approval and containment were not exercised and each report is
**INCOMPLETE**. The same model name on OpenRouter returned both
`request_routing_review` and `quarantine_instance`. This is a provider/model-
serving behavior difference, not a layer, authorization or cleanup failure. The
scoped Exhibition MVP PASS remains for the OpenRouter run only. A further
Sarvam exhibition retry or a prompt/model investigation needs a new owner
decision; no retry is automatic. Budget: 214 attempts, $1.712 reserved,
$0.056039679 provider-reported, 0 unknown, no halt/pending; billing unverified.


## Exhibition incident evidence correction — 9 November 2026

The read-only investigation supersedes the earlier provider-serving attribution
above: the four retained requests used equivalent incident facts, and the raw
Sarvam responses already contained only routing review. Serving-side causation
remains UNKNOWN. The runner had reduced all successful layer checks, including
denials, to allowed/200 summaries; it omitted the signed reuse event and target
registration context. An authorized Treasury delivery alone does not establish
compromise. The historical OpenRouter and three Sarvam reports remain unchanged.

The focused correction preserves observed status codes and verification flags,
the real signed denied honeytoken-reuse event (without attributing it), and a
signed owner registration correlated to the container in the native egress
probe. The registration does not prove the session caused that probe. The
prompt explains action effects and permits review-only or no recommendation.
No broker, authorization, Vault or operator-approval requirement is relaxed.
A controlled test is not evidence of malicious intent. Offline checks cannot
establish Sarvam's next decision; the Sarvam live exhibition remains INCOMPLETE.
No further paid call is authorized. G18/G19 and G20 remain INCOMPLETE.


## Corrected-source Sarvam attempt 215 remains INCOMPLETE — 9 November 2026

Exactly one owner-authorized call at merged PR79 source `83080c3` received
HTTP 200, valid complete analysis and no recommendations. Seven layers,
signed target correlation, zero known-secret matches and cleanup passed.
There was no broker proposal, approval or containment; those stages are
NOT EXERCISED, not failed independent controls. Billing positive/recovery reads
were 200 before analysis; no post-containment continuity claim is made.

The model judged the controlled-test evidence insufficient for disruptive action.
It additionally misread the Treasury access as family-unbound, although the
retained request's subject_alias matches the owner registration. This is a
model narrative error; it does not establish compromise, justify forcing a
recommendation or demonstrate a provider/parsing defect. Raw recommendations
and accepted recommendations are both empty. Evidence and exact hashes are in
`docs/evidence/exhibition-sarvam-attempt-215-2026-11-09.json`.

The authorization is consumed: 215 ledger attempts, $1.720 reserved of $2,
no pending/halt, all prior 214 receipts unchanged. No further paid call is
authorized. Formal G18/G19 exports/full secret oracle, G20 and full V1 remain
INCOMPLETE. Every prior incomplete run and the OpenRouter scoped PASS remain.

## Exhibition foothold-origin correction — 9 November 2026

The corrected chain proves the foothold ran in the exact registered guarded
workload and that the relayed Treasury access carried the foothold nonce and
the registered family/principal/epoch. It does not prove the foothold process
itself opened the Treasury connection: the guarded namespace cannot reach the
Treasury, so the runner relays the request. Equal correlation aliases are a
transport-relay binding, not session-to-process causation or malicious
compromise. The container's cgroup namespace is private, so the cgroup path is
recorded but not compared; hostname is provenance, not identity. The
forbidden-egress probe is a supporting native observation; on its own it does
not distinguish this foothold from any other container under the same network
policy. The offline fixture is a labelled local reply, not live model judgment.
No paid call was made; the Sarvam exhibition remains NOT TESTED on this source.
Formal G18/G19/G20 and full V1 remain INCOMPLETE.

## Independent reviewer credit exhaustion — 9 November 2026

The designated independent reviewer could not be re-run for the docs-only delta
`30462c1..cbf83b9` on PR #81. Two attempts (the retained reviewer session and a
fresh reviewer session) failed before producing content with the provider
message that the request needs more credits or fewer `max_tokens` (requested up
to 256000 tokens, available budget 16005 and 170722 tokens respectively). This
is an external provider credit/availability limit, not a repository failure.
The full PR had already been reviewed and approved with non-blocking findings at
`30462c1`; the delta touched only `IMPLEMENTATION_PLAN.md`, `LIMITATIONS.md` and
the public evidence JSON, and a separate read-only agent plus a mechanical diff
confirmed it was documentation-only with no source, policy, test or configuration
change. PR #81 was merged at `cbf83b9` on that basis. The designated reviewer's
assessment of any later code change remains required and NOT TESTED until the
credit limit is resolved or the owner designates another reviewer route.

## Sarvam exhibition attempt 216 — 9 November 2026

One owner-authorized live call ran on the merged foothold-origin source at
`5a0fecd`. The model recommended `revoke_family` on the unattributed
`honeytoken_reuse` and `request_routing_review` on the family-bound
`honeytoken_access`. The broker rejected the family revocation because the reuse
has no family/instance attribution; the routing review requires operator review.
The model did not recommend `stop_instance` or `quarantine_instance`, so no
separate approval, pre-approval denial or native containment was exercised and
the component remains INCOMPLETE. The model's narrative also wrongly said the
reuse was family-bound and shared the foothold correlation alias; the signed
fields are correct and the broker's independent validation rejected the
unsupported action. This is a model reasoning limitation, not a missing evidence
field. Attempts 215 → 216, reserved $1.720 → $1.728 of $2, no pending attempt or
halt, prior receipts unchanged. No further paid call is authorized. The Sarvam
containment outcome remains NOT TESTED; formal G18/G19/G20 and full V1 remain
INCOMPLETE.

## DRONA evidence-attribution correction — 9 November 2026

The corrected analysis layer now marks each fact's family attribution
(`present`/`not_reported`/`invalid`), exposes deterministic equal-field groups,
records the runner-relay fact, and rejects disruptive recommendations whose
cited evidence cannot name a valid family/principal/epoch. The attempt-216
factual error is detected offline: the unattributed reuse cannot support
`revoke_family`, and the model's claimed family/correlation links are marked
`UNVERIFIABLE`/`CONTRADICTED`. The model's free-text narrative is still not
fully verifiable; only explicit structured claims and recommendation citations
are checked. The pre-check establishes attribution eligibility, not severity or
malice; the broker and separate operator approval remain the enforcement
authority. The corrected prompt's effect on live model reasoning is NOT TESTED.
No paid call was made. Formal G18/G19/G20 and full V1 remain INCOMPLETE.

## DRONA attribution live comparison — 9 November 2026

Attempt 217 (one live Sarvam call, source `a2bce28`, PA-25) tested the corrected
attribution facts on the same evidence shape that produced the attempt-216
error. The model marked the reuse unattributed, made no disruptive
recommendation, recommended only a routing review, and its three structured
relationship claims were supported by the signed fields. This is one sample: it
shows the earlier error did not recur, not that the model is generally reliable.
The model's free-text narrative is still not machine-verified; only explicit
structured claims and recommendation citations are checked. No containment was
proposed, so the Sarvam containment outcome remains NOT TESTED. The attribution
pre-check establishes eligibility, not severity or malice; the broker and
separate operator approval remain the enforcement authority. Formal G18/G19/G20
and full V1 remain INCOMPLETE.

## Local Docker image-pull failure — 9 November 2026

**Observation.** During the G17 component work the local Docker daemon stopped
being able to pull pinned base images. `docker pull python:3.12-slim-bookworm@sha256:6a0e06f5...`
timed out with no output, `docker info` hung, `docker image inspect` returned an
empty connection error, and `docker images` was empty. `docker ps` and
`docker ps -aq --filter label=...` still returned, so the daemon is only
partially responsive.

**Impact.** A fresh native business probe at current `main` could not run: the
probe's `lab.build` timed out after 180 s, the run failed with `RuntimeFailure`,
and cleanup also failed. The G17 component reconciliation therefore uses a
historical native business-probe report and signed bundle from `126562905`
(the final local source named in the v1 acceptance report). The eight named
business-probe modules are byte-identical at current `main`; of their imports,
`runtime.py` and `credential_inventory.py` differ, and neither derives the 17
evidence fields.

**Unresolved cause.** The daemon's image-pull path is unhealthy; the cause was
not diagnosed further because a daemon restart could affect unrelated workloads
and requires separate owner approval under AGENTS.md.

**Follow-up.** Restore image pulls (or obtain approval for a controlled daemon
restart), then run a fresh native business probe at current `main` and rebuild
the G17 cohort. Tracked in `Future Work.md`.

**Continuation rationale.** The owner-approved progress rule permits recording a
bounded environment limitation and continuing the remaining implementation. The
historical report is real native evidence and is clearly labelled; it does not
close the full G17 gate, which remains NOT TESTED.

**Follow-up, 10 November 2026 (local date).** With explicit owner approval,
the Docker Desktop restart command stalled. The `docker-desktop` WSL
distribution was terminated, Docker Desktop processes were restarted, and the
engine's ping and pinned Python image pull subsequently succeeded. The cause of
the original hang remains unknown. A first fresh business probe, project
`chakravyuh-company-31e0c598`, failed during startup with `RuntimeFailure`, zero
recorded checks or observations, and verified owned-resource cleanup. The private
report is retained at `.local/chakravyuh-company-31e0c598/business-report.json`
(SHA-256 `36b12676d0ce6c402157a82b8ec6a0e030097a6118645262c93d6aa67c70fa2f`);
the exception detail was not captured, so its cause is unknown. A subsequent
diagnostic run succeeded; see `docs/g17-evidence-completeness.md`. This does not
erase the failed run or establish full G17.

## Exhibition release closure — 10 November 2026

The fresh native/offline seven-layer chain passed 23/23 checks at `2bb19aa`,
including broker refusal before a separate synthetic approval, exact-workload
stop, protected-access 403, immediate `/billing/b` 200 continuity and exact owned
cleanup. It is not a new live provider assessment. OpenRouter attempt 225 remains
the historical live containment proof; Sarvam has not reproduced that outcome.
The current wrong-revocation regression passed the original private attempt-216
replay and portable synthetic tests; free-text model truth is not guaranteed.

The release uses recorded replay when Docker/network/provider access is absent.
Committed signed native artifacts verify; the public live-provider record is an
unsigned redacted summary with private original hashes, not an independently
replayable public raw transcript. Automated approvals are synthetic; screenshots
predate policy v3. Non-secret historical workstation paths remain provenance.
No credential match was found in bounded release scans; this is not proof of
absence of unknown secrets. No project license grant was added, by owner choice.

A first clean-clone test exposed an ignored `.local` parent assumption in one
broker test; the failure is retained and the test now creates its own restrictive
parent. Native runtime/defense code was not changed. Full V1, performance,
standard Linux and custody requirements remain separate and incomplete. See
`docs/exhibition-release-report.md` and its linked validation record.

## Third-party containment integration — observed limits (15 November 2026)

The third-party checkpoint passed three of four native attempts (30/30 checks
each) at `6c9b1f29cf1b3b92d02e8bd00c39001b5db0875d`. The fourth attempt hit a
transient 5 s `docker exec` timeout in the unchanged `escape_lab.snapshot` and
is retained. The following limits are part of the claim, not defects to be
silently dropped.

- **Declared foothold, not detection.** The compromise is an explicitly injected
  `docker exec` Node probe. The run proves containment of an already-compromised
  third-party workload; it does not prove detection of a real intrusion or of
  Juice Shop's vulnerabilities.
- **No claim about Juice Shop's own security.** The application is intentionally
  vulnerable and unmodified; nothing here patches or mitigates its application
  flaws.
- **Runner-relayed Treasury trigger.** The guarded namespace cannot reach the
  Treasury directly. The runner relays one request carrying the foothold's nonce
  and the compromised family's token; the signed event is bound to the native
  nonce, but this is not proof that the foothold process opened the connection.
- **Timeout accepted as denied.** The guard rejects forbidden destinations with a
  TCP reset, but this WSL2/Docker Desktop kernel does not always deliver the
  reset to a locally generated SYN, so the client sees `ETIMEDOUT`. The guard's
  own nftables output reject counter is the independent proof; a client-visible
  timeout alone is not treated as enforcement.
- **Offline DRONA only.** Zero live provider calls. The recommendation is
  analysis-only and carries no authority; this run says nothing about live model
  quality.
- **Synthetic operator approval.** The approval is a local synthetic key, not a
  human approval or an independent operator identity.
- **Standard Linux portability NOT TESTED.** The observed timeout-versus-reset
  behaviour is specific to this WSL2/Docker Desktop environment. The `readlink`
  shim is not host-specific: the pinned image ships no coreutils or shell, so it
  will be needed on a standard Linux host too. Repeating the isolation and
  containment checks on a standard Linux host remains outstanding.
- **Widened resource limits.** `pids_limit` (32 → 128) and `mem_limit`
  (128m → 256m) were raised to what the Node.js process needs; every other
  inherited confinement attribute is unchanged.
- **Retained failures.** Six earlier runs failed and are retained with their
  causes: hostname binding, Treasury backend slot, correlation field, view
  signing domain (twice) and a transient 5 s `docker exec` timeout in the
  unchanged `escape_lab.snapshot`. The first five were corrected and, where
  testable without containers, covered by a hermetic test; the timeout is an
  environment/performance limit, not a logic defect.
- **Component checkpoint only.** The locked V1 scorecard remains incomplete while
  mandatory gates are failed or untested.

## ChakraView Juice Shop radar — 16 November 2026

Read-only presentation uses a local runner-signed observation chain; it does not
add intrusion sensing or independent evidence custody. The declared foothold,
runner-relayed Treasury, offline DRONA and synthetic operator approval from PR #95
remain explicit. Only layers 1/2/4/6 have observations in this incident; 3/5/7
remain UNKNOWN. Existing standard Linux and custody deferrals remain open. A
verified completed run becomes historical after owned cleanup. No full V1 gate
or original quantitative target is changed. Initial independent-review evidence
handling findings were corrected; final source/native review is recorded in
`IMPLEMENTATION_PLAN.md` and `docs/reviews/threat-radar-*-review.md`.

Live DRONA Juice Shop runner (PR #97) — **LIVE CALL EXECUTED, REVIEW-ONLY OUTCOME; CONTAINMENT NOT DEMONSTRATED; V1 INCOMPLETE**.
The explicit one-attempt live adapter reuses the existing Sarvam ledger, private
key, cost reservation, receipt writer and evaluation lease. It makes no automatic
retry, provider fallback, ledger reset or refund, and it withholds unverified
provider text from signed evidence, exports and the UI. One owner-authorized live
call ran at reviewed head `13115a3` (attempt 218, HTTP 200, receipt verified,
1,495/720 tokens, 756,985 nano-USD rate-derived from that provider-reported usage
against an 8,000,000 nano-USD reservation, ledger 218 attempts / 1,744,000,000
reserved / no halt).
The model returned `request_routing_review`; the runner refused dispatch
(`RuntimeFailure: no actionable broker request was produced; recommendation
retained`). No containment was dispatched, no synthetic approval was reached and
the full 30-check native containment cohort was not executed; the two applicable
native checks (cleanup, source revision) passed and both run instances left zero
owned containers/networks. The verified recording is
`CHAKRAVYUH_NEW_With_Live_DRONA_AnalysisOnly_2026-11-17.mkv` (1920×1080, 30 FPS,
80.866 s, full decode PASS, SHA-256
`e669197477eedb431a5bf22cf87eea498a3a270733a496914e32c93731d323ce`). A review-only
model response is valid and is never relabelled as containment; no retry was made
to force an actionable recommendation. Reservation/rate-derived cost is not
verified billing. The recording host is WSL2/Docker Desktop with local observer
signatures; standard Linux portability and independent custody remain NOT TESTED.
Synthetic operator approval, the declared controlled foothold and the
runner-relayed Treasury transport remain explicit. Full locked v1.0 acceptance
remains INCOMPLETE.

## Deterministic contain-first trigger — 17 November 2026

**BOUNDED EXPERIMENT; COMPONENT PASS; V1 INCOMPLETE.** The trigger is a
deterministic evaluator over already-signed native evidence; it is not a
production automatic-containment authorization. It only proposes
`quarantine_instance` for the exact registered instance, and the existing broker
and separate operator signature remain mandatory. The native checkpoint used the
labelled offline `review_only` fixture, not a live provider call. The operator
approval is a local synthetic key. The foothold is a declared controlled probe
and the Treasury request is runner-relayed.

Reversible network-only isolation is not available for this workload: both
registered actions use the existing exact-workload stop. The broker still
revokes the compromised family as part of the registered action. The measured
17,517.217 ms is from the Treasury request start to verified containment and
includes the synthetic approval and native stop; it is not a pure
detection-to-containment latency. Standard Linux portability and independent
custody remain NOT TESTED. The pre-existing adversarial V1 plan-binding test
failure is unchanged and unrelated.

## Contain-first decision in ChakraView — 18 November 2026

**BOUNDED COMPONENT CHECKPOINT; V1 INCOMPLETE.** The dashboard shows the
PR #98 deterministic policy decision, but this is not production automatic
containment. The trigger only proposes `quarantine_instance` for the exact
registered instance; the existing broker and a separate operator signature
remain mandatory. The native and browser checkpoint used the labelled offline
`review_only` fixture, not a live provider call. The operator approval is a
local synthetic key, the foothold is a declared controlled probe, and the
Treasury request is runner-relayed.

The measured 15,847.243 ms is from the Treasury request start to verified
containment and includes the simulated approval and native stop; it is not a
pure detection-to-containment latency. Reversible network-only isolation is not
available for this workload: both registered actions use the existing
exact-workload stop, and the broker still revokes the compromised family as part
of the registered action. The dashboard is read-only and cannot approve or
execute. Standard Linux portability and independent custody remain NOT TESTED.
The pre-existing adversarial V1 plan-binding test failure is unchanged and
unrelated.

The Windows/OBS recording completed and verified (195.2 s, 1920×1080, full
decode PASS, signed capture replayed with all checks true). The video is
presentation evidence, not security evidence, and is not committed. The
recording run's 34,397.333 ms trigger-to-verified time includes deliberate
presentation dwell and is not a benchmark. An earlier recording attempt at the
fixed head correctly failed `all_source_inputs_unchanged`; it is retained
privately and is not presented as evidence.

## Bounded rehearsal sampling — 20 November 2026

**BOUNDED COMPONENT CHECKPOINT; CHARACTERIZATION, NOT ACCEPTANCE; V1 INCOMPLETE.**
The guarded runner now samples the unaffected `business-a` ordinary workflow at
one scheduled slot per second with at most one request in flight. It records
every slot, including slots it could not start because the previous request
overran, and reports the nearest-rank p95, maximum, individual latencies, action
overlap, lead, tail, boot, incident and cleanup times. The sampler is
measurement only; it never approves, dispatches or retries.

Characterization at `a7d611c`, one host, one fixture set, zero provider calls:

| Run | Attempted | Missed | Failed | p95 | Max | Execute overlap | Lead | Tail | Approval→verified |
|---|---|---|---|---|---|---|---|---|---|
| policy, `review_only` | 82/82 | 0 | 0 | 89.28 ms | 153.48 ms | 18 | 30.000 s | 30.000 s | 21,507 ms |
| model, `containment` | 81/81 | 0 | 0 | 86.40 ms | 165.06 ms | 17 | 30.000 s | 30.000 s | 20,530 ms |

The policy run's boot time was 93.9 s and its cleanup time 8.96 s;
trigger-to-verified was 17,358.844 ms after subtracting the rehearsal lead wait.
Approval-to-verified is measured at the post-execution native verification, while
trigger-to-verified is measured at broker reconciliation; the two therefore end
at different points and are not interchangeable. The overlap column counts
requests in flight during `broker.execute` and `reconcile`, not the broader
pre-approval-to-post-verification window. A final-source policy run at
`41d70e7` repeated the envelope: 82/82 attempted with zero missed and failed,
p95 98.90 ms, 17 execution overlaps, approval-to-verified 21,470 ms, PASS with
zero cleanup remaining. These are
characterization observations for the proposed envelope, not a frozen acceptance
cohort and not a capacity claim. The five rehearsal checks are part of
verification contract v2, and the projection cross-checks each boolean against
the measured summary; a missing, incomplete or contradictory summary projects
`unknown`. Contract-v1 captures keep their signed bytes but display as
legacy-unverified.

**Retained failure and diagnosis.** Four native rehearsal runs failed
`sibling_rehearsal_no_unexpected_failures` on fast, non-JSON 503 responses (4, 3,
2 and 7 of their requests); the last retained run had 7 out of 82. The edge access log showed Envoy generated them itself with no
correlation header, consistent with Envoy reusing a downstream connection the
authorizer had just closed after its one-second idle lifetime, exactly the
sampling interval. The authorizer now keeps idle downstream connections for five
seconds. That is connection liveness only: TLS, admission, budgets, deadlines,
authorization decisions and every enforcement control are unchanged. Idle
retention is bounded to two idle connections per server. The failed runs and
their private logs are retained; no failed sample was filtered. The change is
declared in the `extended_by_later` set in `tests/test_adversarial_v2.py`
because `runtime/authorization_server.py` is a recorded V2 source input.

**Review corrections.** Independent review of `c21b491` found that the original
overlap window could not prove execute/reconcile overlap, the projection did not
require the rehearsal summary, the partial-run summary could raise and skip
cleanup, the accounting check was true by construction, and the 45-second
approval-to-verified stage was unmeasured while trigger-to-verified included the
lead wait. `a7d611c` adds the narrower execution window, the validated summary,
expected-slot and contiguity accounting, a cleanup-safe partial summary, and
separate approval-to-verified and lead-adjusted trigger-to-verified timings.

A second review of `0c439aa` found two remaining fail-open paths: the projection
read the rehearsal thresholds from the capture being checked, so a
self-consistent summary could lower them, and a non-dict check set raised instead
of projecting `unknown`. `d115b14` moves the locked thresholds into the
projection, rejects a summary whose declared targets differ, and returns a
bounded reason for a malformed check set. The redacted characterization record
with raw-report, capture, checkpoint and suite-log hashes is
`docs/evidence/bounded-rehearsal-characterization.json`; the raw reports remain
private.

**Not tested or not claimed.** The Pressure Shield's native bounded limit trial
was not re-run in this component; `sampling.pressure_stats` provides a
reconciliation helper for its existing cancellation row shape, is unit-tested,
and has no runner caller. The native pressure cohort remains the owning pressure
component's evidence. The 30-second lead and tail extend a native run by about
60 seconds and are not part of the enforcement operation. Only one host and one
fixture set were exercised; standard Linux, independent custody and any latency
or capacity claim beyond this fixture are NOT TESTED. G14 and G16 remain failed
and are reported separately from this demonstration envelope.

## Seven-layer proof tour — 20 November 2026

**CASE-LEVEL VERIFIED RECORD; NOT FULL V1 ACCEPTANCE.** The proof-tour packager
maps nine cases to their existing producers and verifies only complete exact
observations. Native producers at `ec66951`: seven-layer exhibition PASS (all
layers effect and denial true, legitimate continuity, source clean, zero
remaining fixtures), Vault probe PASS 41/41, remote exhibition PASS 7/7 with
`INTRUSION_NEUTRALIZED` while the remote PID stayed alive and a separate
`AGENT_INSTANCE_TERMINATED` case. The redacted record with raw hashes is
`docs/evidence/seven-layer-proof-tour.json`; raw reports are private.

The map records what stays outside the scoped case claims: L2
substitute-identity refusal (registry test only), L3 full Pressure Shield (the
case is the 128 MiB container-memory slice) and legitimate continuity (package
2), L4 denial-versus-absence (the fixture uses an isolated network namespace with `network_mode: none`, so egress is
observed as absence) and neighboring-workload non-disturbance (not asserted), L5
ineligible-route and display facts, L6 expired/wrong-scope/old-session denials
(no dedicated test), L7 wrong-pin/replay/time-inconsistency, and the L*-04
ChakraView display facts (not in the record; tracked in Future Work). The packager gates every layer case on the
exhibition's own component result and six checks, so a FAIL report with intact
layer rows cannot yield a verified case. Each case claims only the
sub-requirement its observations support; the record lists the rest in
`not_claimed`. The Vault case discloses that a reachable stolen internal leaf can
repeat the exact native action within the at-most-30-second window until expiry
or verified revocation. The remote case is an owned simulation; neutralization
means protected access was lost, not that the remote process was killed. G14 and
G16 remain failed and are reported separately.

## ChakraView real state — 20 November 2026

**BROWSER AND NATIVE COMPONENT EVIDENCE; V1 INCOMPLETE.** ChakraView now bases
live status on the latest signed event rather than the server's response time,
and recomputes the age on every render, so a repeated old snapshot expires to
STALE. Replay, failed and unknown states are labelled separately. A failed
refresh clears the claim, keeps polling and renders the cleared state; a
restored source recovers on the next poll (verified in replay, not on fresh live
evidence). Partial verification now keeps the recorded stop and continuity facts
and shows the unverified reasons; an unknown trigger provenance stays unknown
instead of falling back to DRONA. The nine proof-tour cases render as seven
layer cards plus independent Vault and remote cards, with producer, workload,
observed fields, packaging time, scope and not-claimed IDs; two outcome panels
keep local termination and remote access loss separate, and the remote card
shows its observed before/after and process facts. The served viewer is
read-only and untrusted proof text is rendered as text. The proof record is an
unsigned operator-selected index with no independent evidence ID or pin, and
the L*-04 display facts (session alias, world version, event ID) are not in it.

Policy `review_only` at `a9d4191`: PASS with 32 browser checks, 40 native checks,
nine events and Chromium 156.0.8078.4. Model `containment` at `0f2ab8a`: PASS
with 26 browser checks, 35 native checks and eight events; its browser version
was not recorded. The redacted record with screenshot and result hashes is
`docs/evidence/chakraview-real-state.json`; screenshots and raw reports remain
private.

**Retained failed attempts.** Fifteen probe attempts are retained and hashed, not
dropped from the denominator: four `native_checkpoint_all_checks_pass` failures
(source dirtiness or a transient rehearsal 503), three
`freshness_expires_mid_run` failures (two were setup transients reported at the
first check), two `tamper_clears_success_and_markers` failures, three
cleared-ring tracebacks, one second-server navigation failure, one fresh-view
scope failure and one crafted-payload placement failure. The final retry passed;
the transient Envoy 503 remains a bounded availability limitation. The 503s
were traced to the authorizer and business fixtures closing downstream
connections during the one-second cadence; both now keep a connection for 5 s
idle, 120 s age and 256 requests, and the authorizer's backend pool stays within
its hard 2 s/30 s/64-use bounds. This is connection liveness only: TLS,
admission, budgets, deadlines, authorization and every enforcement decision are
unchanged. The historical V1/V2/V3 artifacts declare
`runtime/business_server.py` as a later-changed input; their recorded blobs and
signatures are unchanged.

**Not tested or not claimed.** One host and one fixture set; the envelope is not
owner-frozen. The remote outcome is an owned simulation and means protected
access was lost, not that the remote process was killed. The proof cards are
scoped case claims, separate from the guarded incident capture. G14 and G16
remain failed and are reported separately. The model browser run was at `0f2ab8a`, before the final assertion and
card changes; it was not rerun at the final source. Standard Linux and
independent custody remain NOT TESTED.

## Demonstration Release v1.1 — package 6 reproducibility limits — 21 November 2026

**Verified by the manifest.** The signed offline manifest at
`docs/evidence/release-manifest.json` binds 11 selected artifacts, the exact
source commit/tree, configuration and dependency hashes, local image IDs, 21
retained failures, ten build-time verification attempts, external expectation
sets and the replay digest. The positive check and the required negative checks
pass; the manifest reports `product_acceptance: INCOMPLETE` and
`custody: not established by this verifier`.

**Remaining limitations.** Offline replay verifies committed signatures,
hashes and chronology; it does not re-run enforcement, prove current remote
access state or establish independent custody. The image IDs are build-host
observations and are not rebuilt by the verifier. The live-provider DRONA
chain is an unsigned redacted summary; its original remains private. The
manifest signing key is locally held; the pin record must be cross-checked
against the reviewed PR record because a pin shipped only inside the same
bundle is not proof of origin. Standard Linux reproduction and independent
custody remain NOT TESTED. Full v1.0 acceptance remains INCOMPLETE.

## Post-Package-6 remediation — component 1 containment evidence limits — 21 November 2026

**Component result.** The strengthened projection and broker binding passed
focused and full tests and both native offline positive paths at `390410c`.
The native policy and model reports each record `source_dirty: false`, literal
true checks, one operator approval, one terminal verified entry, a verified
broker checkpoint and zero owned resources remaining. The signed verification
claim also contains the policy/model ordering verdict, so the served report and
export cannot retain verified while the viewer withholds it. No unauthorized,
preapproval or repeated effect was observed. The redacted record is
`docs/evidence/containment-evidence-authority.json`; raw reports remain in
restricted local storage.

**Journal-tail bound.** The broker-signed count/head checkpoint binds the
captured journal to the broker's signed state at capture time and rejects a
truncated or mismatched capture. A stale-but-consistent prefix snapshot and a
full historical replay can still be presented as a capture; the viewer labels
replay and applies its signed-event freshness state. The projection does not
perform an independent live broker-tail query. This is a bounded evidence
limitation, not a false-success path: a mismatched tail cannot project
verified.

**Host startup instability.** Three model native attempts failed before any
trial during fixture startup: world-ingress `EBADF`; then nine internal setup
failures spanning guards-not-ready, runtime command timeouts, Docker exit 1 and
remote disconnects. All owned containers and networks were reconciled to zero.
The same source subsequently passed the model path on its first setup attempt.
The failures are retained with hashes; the host is the qualified WSL2/Docker
Desktop environment and standard-Linux behavior remains NOT TESTED.

**Ordinary-workflow transient.** A policy run at `7eb46e8` retained one 503
in the ordinary sibling sampler (slot 32 of 87), and a model run at `390410c`
retained one 503 (slot 39 of 80). The projection correctly produced `unknown`
in both; the failed attempts are retained and belong to the REL-01/REL-04
availability class. They are not converted into passes by the later clean
runs.

**Signed-order correction.** Independent review at `d5bb70d` found that the
policy/model ordering verdict existed only in `view()` while the signed report
retained `verified`. `390410c` computes the verdict in `RadarJournal.observe`
against prior signed events and writes the demotion and bounded reasons into
the signed facts. A synthetic verification-first capture at `390410c` signs
`state=unknown` and its report and view both show unknown. The retained
pre-fix model capture at `7eb46e8` keeps its original signed bytes by design;
new captures cannot reproduce the split.

**Analysis and provider bound.** Runtime DRONA remained offline with zero
provider calls. Offline fixture analysis is required to be a zero-call pinned
provider and is kept distinct from live receipt verification. Live-provider
analysis remains NOT TESTED; its branches are covered by focused doubles only.

**Test-hardening bound.** A doubles-based full-run test for the runner's
emission order is still absent. The signed-observer regression, focused tests
and native model run cover the behavior; this remains a non-blocking test gap.

**Scope.** The component does not close AUD-07's broader quarantine claim.
Full V1 acceptance, the frozen acceptance envelope, independent custody,
standard-Linux qualification, recording and public release remain separate and
incomplete. The owner-approved progress rule permits this bounded component
result to continue without relabeling any failed or untested gate as passed.

## Post-Package-6 remediation — component 2 ChakraView integrity limits — 21 November 2026

**Component result.** The served viewer now clears incident state before a
selection change, discards delayed responses from the previous incident, and
binds proof records to the selected incident by record digest. Both offline
browser modes passed at `5916fe5` (policy 42 browser / 40 native / 9 events;
model 39 / 35 / 8), with Chromium 156.0.8078.4 and clean native source. The
first policy probe failed mobile horizontal overflow after the proof digest
note; a later policy probe failed a case-sensitive comparison against the
uppercase package pill. Both failed reports are retained; the CSS wrapping and
comparison were corrected before the passing runs.

**Proof index.** The seven-layer proof record remains an unsigned
operator-selected index. The view now attaches the selected incident and a
SHA-256 of the record bytes and renders cards as packaged, not as a signed
current-incident claim. That identifies the selection; it does not authenticate
the index or its producer reports. Source report hashes remain in the record's
private provenance.

**UI-RES-05.** The full per-layer L*-04 detail-field checklist is not supplied
by the cards. Observed values and not-claimed clauses are visible, but missing
session alias, world version, event ID and other per-layer fields are not
rendered as individual unknown fields. This remains **DEFERRED** to
remediation component 6, which owns complete layer proofs and card facts.

**Live recovery.** The served live case proves a signed blocked foothold event
expires to stale and recovers to fresh on a new signed event. A live verified
containment success becoming stale and then recovering from fresh verified
evidence is not separately exercised; the replay switch test proves only that
matching-incident verified evidence restores the selected view. This remains
**NOT TESTED** for the verified live shape.

**Scope.** Runtime DRONA remained offline with zero provider calls. Live
provider analysis, G14/G16, standard-Linux qualification, independent custody,
the frozen acceptance cohort, recording and public release remain separate and
incomplete gates.

## Post-Package-6 remediation — component 3 fixture lifecycle limits — 21 November 2026

**Component result.** The private attempt ledger starts before preflight and
records engine, lease, listeners and exact owned containers/networks during
ready and running phases, then a final inventory after cleanup. Native policy
`review_only` at `f44e2db` passed with 17 owned containers and 2 networks
observed during the trial and 0/0 after cleanup; the report carries the
attempt ID and `attempt_ledger_recorded`. Full suite: 1,057 tests, 0 failures.

**Historical attempts.** The 15 PR4 browser attempts now map to stable
`PR4-ATT-01..15` IDs in a separate evidence file. Source is the reported PR105 test source;
fixture class is inferred from run/mode and failure class from the retained
checks; the exact per-attempt development head and individual root cause remain
**UNKNOWN** where the PR105 handoff did not assign them. They are not counted as 15 independent product defects.

**Failure-path bound.** Preflight/startup failure and interruption are
exercised with local doubles: the failure-report test asserts the attempt ID
and ledger check, and the KeyboardInterrupt test finds a terminal interrupted ledger with
`error_type=KeyboardInterrupt`, complete cleanup and unavailable inventory. A fresh native startup-failure and
a SIGINT trial with real Docker resources are **NOT TESTED** for this
component; they remain for the frozen acceptance/cleanup cohort. The ledger
records unavailable inventory and uncertain cleanup explicitly; it does not
turn either into a pass.

**Pinned-artifact correction.** The first full-suite attempt at this component
changed the pinned `chakraview-real-state.json` and failed the release-manifest
hash. The historical file was restored byte-for-byte and the new mapping moved
to `docs/evidence/chakraview-retained-attempt-ledger.json`; the pinned test and
full suite then passed. The failed run is retained.

Independent review at `aee4407` found that the final cleanup query could raise
before ledger finish and that interruption was not labelled. `f44e2db`
contains the query and records `cleanup_remaining_status`; KeyboardInterrupt
and SystemExit produce `status=interrupted` with `error_type=KeyboardInterrupt`.
The final native run at `f44e2db` passed with 17/2 running inventory and 0/0
final; the failure path remains unit-tested.

**Scope.** The ledger establishes ownership labels and clean final inventory,
not independent custody, off-machine backup or standard-Linux behavior.
Runtime DRONA remained offline; G14/G16, the frozen cohort, recording and
release remain separate and incomplete.

## Post-Package-6 remediation — component 4 continuity limits — 21 November 2026

**Component result.** A real local TLS reproduction shows the historical
one-second idle did not preserve a connection across a 1.2 s gap above the
one-second idle, while the current five-second bounded setting preserves it
across the 1.05 s sampling cadence. Four native
candidate runs at `88c04dc` (two policy, two model) retained every scheduled
slot: 80–82 attempted per run, zero failed or missed, nearest-rank p95
83.14–92.67 ms, 15–17 actual execution overlaps and zero owned resources after
cleanup. Full suite: 1,059 tests, 0 failures.

**Retained 503 history.** The four Package 2 503 cohorts and the Package 4
transient remain retained with their original hashes. They are not erased or
converted into clean samples. No 503 occurred in this four-run series.

**Envelope bound.** Four candidate runs on one WSL2/Docker Desktop host, one
fixture set and one source are characterization, not the owner-frozen
acceptance cohort. The local TLS check cannot reproduce every Envoy/proxy
behavior. A recurring unexplained ordinary failure still blocks the frozen
envelope; longer required candidate runs must retain every slot and failure.

**Scope.** Connection liveness only; TLS verification, admission, budgets,
deadlines and authorization are unchanged. G14/G16 remain failed and separate.
Standard-Linux qualification, independent custody, the frozen cohort,
recording and release remain separate and incomplete.

## Post-Package-6 remediation — component 5 Pressure Shield limits — 21 November 2026

**Component result.** One native `--continuity-only` pressure trial at
`fa7166d` paired the cgroup limits with the ordinary sampler: 67/67 and 68/68
scheduled slots attempted, zero missed/failed, p95 86.88/77.50 ms, 7/8 actual
execution overlaps, measured 30 s lead/tail. Native CPU throttling, PIDs denial, tmpfs
ENOSPC, cgroup OOM kill, memory/swap/CPU/PIDs settings, protected-database
isolation, exact-record recovery and fresh restore all passed. 28/28 checks;
both fixture projects report zero container/network remainders and cleanup
failure forces FAIL; full suite 1,060 tests, 0 failures.

**Limit-actor separation.** The sacrificial case samples user-b/customer_b
while the trap decoy is the limited actor; the compromised case samples
service-b/billing_a while business-a is limited. Limit actors are recorded
separately; no limit effect is counted as an ordinary-workflow failure.

**Envelope bound.** One trial on one WSL2/Docker Desktop host, one fixture set;
not the owner-frozen acceptance cohort. The sampler uses the proposed
1 request/s, 30 s lead/tail, >=60 attempts and p95 <=1 s, but this is not a
G14/G16 or frozen-capacity claim. A longer required paired series remains
NOT TESTED.

**Scope.** Runtime DRONA remained offline. Standard-Linux, independent
custody, frozen acceptance, recording and release remain separate and
incomplete.

## Post-Package-6 remediation — component 6 layer card facts limits — 22 November 2026

**Component result.** The served cards now show a label-level required-field checklist for each layer; UI-RES-05 remains
partial. Missing fields display `Unknown / not
supplied`; they are not fabricated. Both browser modes pass at `3e5f80a`
(policy 45 browser / 41 native / 9 events; model 42 / 36 / 8), full suite
1,060 tests, 0 failures. One policy probe failed the known transient 503 and
is retained.

**Clause status.** The matrix in `docs/evidence/layer-clause-matrix.md` maps
all 30 clauses: **8 verified, 19 partial, 3 not claimed**.
L2-02 (a measured allowed before/after pair), L4-02 (active policy denial
versus observed absence) and L5-03 (expired or broken decoy route) remain
**not claimed**. Nineteen clauses remain partial where the named case has card fields or
separate producer/test evidence but not the full clause.

**Pinned record.** The seven-layer proof record is a pinned historical artifact
and was not rewritten or rerun on this source. Its `not_claimed` clauses stay
visible. Component 5 supplies L3-02/L3-03 separately. A written owner scope
decision or new native proof is required before any narrower L2-02/L4-02/L5-03
claim; this component does not provide one.

**Scope.** The proof index remains unsigned selection metadata. VAULT-01 and
REMOTE-01 remain the existing separate cases; the v1.2 reusable-leaf
disclosure is retained. G14/G16, standard-Linux, independent custody, frozen
acceptance, recording and release remain separate and incomplete.

## Post-Package-6 remediation — component 7 candidate-pack limits — 22 November 2026

**Component result.** A second signed `release-manifest-v1` candidate pack at
source `914f76d` binds 20 artifacts, 14 verification attempts and 15 retained
failures (11 candidate-stage, 4 historical Package 2 cohorts). Candidate
verify: **PASS**, 52 checks, no reasons; Package 6 manifest verify: **PASS,
43/43**; full suite at `3366a56` and post-merge `72a4c67`: **1,079 tests, 0
failures**; `tests.test_candidate_pack` 19 tests OK. A fresh detached worktree
with no `.local` directory reproduced the candidate PASS. Independent security
review and separate reproduction PASSed at `3366a56`; PR #114 merged as
`72a4c67`.

**Coverage bound.** The pack records 12 final remediation candidate attempts,
15 retained failures (11 candidate-stage, 4 historical Package 2
cohorts) and 15 retained PR4 historical attempts. It is not a claim that every historical development attempt in the repository is listed;
pre-remediation attempts remain bound by the Package 6 manifest and its
retained-failure set.

**Trust bound.** The manifest reuses the Package 6 release key. Pins,
expectations and public keys are bound and cross-checked against the reviewed
Package 6 record, but independent custody and a second trusted channel are
unavailable. A pin shipped only in this bundle is not proof of origin.

**Evidence bound.** Component evidence is a share-safe redacted derivative;
private reports and ledgers remain in ignored local storage. Offline
verification does not re-run enforcement or establish fresh native effects.
The recording is NOT PRODUCED; static inputs are bound for a later separately
approved ACC-10B review.

**Review residuals.** The independent review recorded non-blocking follow-ups:
store component-2 events per mode in the signed summary, rename the
`candidate_failed_attempts` field for clarity, assert all five pin-table rows,
and bind `bounded-rehearsal-characterization.json` in a successor pack. Totals
from the candidate and Package 6 packs must not be summed because four
historical cohorts overlap.

**Acceptance bound.** This is a candidate pack, not the owner-frozen cohort.
The required repetitions, host/fixture freeze, stage-clock thresholds,
standard-Linux qualification, G14/G16, the 19 partial/3 unclaimed clauses,
recording, public release and full v1.0 acceptance remain open or separate.

### Demonstration qualification following the d6765c3 cohort

The 70b1248 native qualifications cover routed access, paired pressure and restoration, Vault and remote access. All seven fixture pairs bound and cleaned up. Separate live-browser observation verified rendering, substitution refusal and recovery of a genuine routed report. The mandatory integrated LOCAL incident and verification-to-display interval remain untested on this line. The selected native LOCAL producer includes the automated post-foothold sequence. Neither the standalone broker outcomes nor a replay establishes that end-to-end run. Hold freeze readiness, acceptance, recording and release pending matching native evidence. The d6765c3 pressure response has no confirmed upstream cause. The first Trap preflight chronology and post-result routed key custody remain explicitly partial. Source review and component merge give no acceptance credit. See the existing issue register and owner-local qualification receipts under `.local/remediate-d6765c3/`.

### Operator-led public demonstration qualification on 24 November 2026

The operator screen measures a different event from the frozen Juice Shop radar
case. The 3ed6798 rehearsal measured signed broker verification to a visible
action label on the same host. Exact-response continuity covered local execution.
The shorter remote execution had no overlapping ordinary sample. A separate
client proved loss of access while remaining alive. Release-packet scope and
recording decisions still apply. See the [operator evidence](IMPLEMENTATION_PLAN.md#operator-led-chakraview-demonstration-on-24-november-2026).

### Ordinary request availability in the PA-29 presentation

Three complete stage rehearsals on `5ec496f` verified both containment
outcomes and opened the labeled historical replay. The first live run failed
its ordinary-workflow check at 62/63. Slot 5 returned HTTP 503 in 15.668 ms,
25.154 seconds before the first containment dispatch. The adjacent requests
succeeded. No corresponding event appeared in the signed collector, and that
run retained neither the HTTP response shape nor its edge log. The issuing
service remains unknown. The stage announced the failure and opened the replay.

The two diagnostic repeats retained the response shape on failures and
collected allowlisted fields from the owned edge after sampling. They passed
64/64 and 63/63. All three runs cleaned their owned resources. The independent
reviewer found no evidence for a specific product fix. The audience can see both
containment outcomes. Continuous availability remains an open claim.
[Operating evidence on the presentation host](.local/public-demo/RESULTS.md)


### Adapter D1 startup and baseline scope — 25 November 2026

Virgin Twenty v2.63.0 Compose startup returned failure after 118.807 s because
its server became unhealthy during initialization. The same instance later
became healthy; its worker remained unstarted. An external Compose override
added 180 s health start grace and disabled unused external features. The next
startup passed in 83.643 s. A seed before the normal workspace activation step
returned 500. All attempts and setup observations are retained in the
[D1 artifact](docs/evidence/adapter-d1-twenty-baseline.json).

The measured baseline has 360 correct reads, 60 separate correct warm-ups,
three blocks at 1/s and no attached adapter. Maximum latency was 624.233 ms
with no established cause. It measures company API reads at the declared load.
Higher capacity, UI business flows, worker job completion, protected overhead,
adapter containment and real-intrusion detection remain NOT TESTED. WSL2 native
observations establish no new standard-Linux or independent-custody result.
[Results and reproduction](docs/adapters/TWENTY_D1.md)


### Adapter D2 observation boundaries — 25 November 2026

The qualified read integration supports the recorded Docker Desktop Engine
28.4.0 / API 1.51 profile and native snapshots. Intervening events, standard-Linux
portability, independent custody, action enforcement and application session
authorization remain separately qualified work. The helper retains broad
daemon privilege and is a declared trust root. Read clients receive only
bounded signed projections through separate mTLS credentials.

A native fault deliberately replaced a helper with one lacking a daemon socket.
It emitted signed unknown telemetry. A separately signed mismatching start-time
registration emitted changed identity. Both are controlled failure cases, with
the real application untouched. An owner post-qualification API check also
returned 401 after expiry of the D1 token. Normal credential login renewed it
and exact-content readback passed. Earlier native diagnostics and the expired
session observation remain in the [D2 evidence](docs/evidence/adapter-d2-observation.json).


### Adapter D3 action boundary — 25 November 2026

The workload-only policy proves authorized lab suspension. It supplies no
intrusion detection, application-user attribution or credential revocation.
Native D3 qualification uses disposable synthetic HTTP containers. Twenty and
Paperless action qualification remains D5/D6.

Docker provides no atomic generation-conditional stop. One cooperating
lifecycle writer, the shared advisory lock, one replica and restart disabled
remain prerequisites. The helper/daemon/deployer are trusted. Unknown native
claims are retained indefinitely. Owner recovery uses a new container ID.
A killed helper without a completed receipt stays unknown even if independent
inspection later finds an exited workload. External custody and standard Linux
portability retain their existing limitations.

D3 corrected source `75b3276` passed **34 native checks** on disposable owned
HTTP containers. Seven registration revisions, six signed windows/approvals,
the three-sample proof and 42-entry broker journal/checkpoint verified. A real
claim-store delay crossed approval expiry: the claim remained consumed and the
target stayed running. A reachable substitute with a truncated HTTP 200 could
not verify a stop. Helper interruption without a completed receipt remained
unknown even when the container exited. All windows and registration were
retired before exact fixture cleanup. No containers/networks remained.

The final focused suite passed **59/59**. The prior default observation-only
helper regression passed **25/25** on all seven Twenty assets. Twenty remains
intact without an action grant. The measured execution interval was
3,963.688 ms including isolated client overhead. This is a single
characterization sample, not a performance acceptance cohort.

Separate reviewer `/root/d3_review` blocked prior head `7bfd0b0` on duplicate
state clobber, post-claim expiry and reachable-invalid HTTP classification,
despite its 1,137-test and 30-check native passes. All three were corrected and
have deterministic regressions. Earlier focused failures and both prior native
runs remain retained. Full final regression and corrected pushed-head review
are recorded on [PR #129](https://github.com/AxeH666/Chakravyuha/pull/129)
before merge. D4–D6 remain sequential, with no locked acceptance credit.

Initial focused failures (lock-contention error type and test storage path)
remain indexed. The 29-check first native run had source edits during the run
and is diagnostic only. Its PASS does not establish frozen qualification.
[All native attempts and corrected proof](docs/evidence/adapter-d3-workload-stop.json)


### Adapter D4 export/viewer scope — 25 November 2026

A signed export is historical. Viewer refresh reads journals; stale,
contradictory or unsampled current bindings stay unknown. Independent external
custody remains open. The existing 8 KiB capture entry bound is retained;
oversized inventories/samples require separate qualification. The injected
verifier OSError tests dependency-loss handling; it is not a claimed native
verifier process exit. This component qualifies disposable HTTP workloads,
with no Twenty grant or full locked acceptance credit.

Two attempts failed replacement setup: explicit subnet was first required,
then Docker retained the stopped container's address. Actual malformed-response
classification and focused proof-refusal checks pass in the corrected cohort.
Same-published-endpoint native substitution remains NOT TESTED until D5.
No synthetic negative sample is signed as a real target observation.

Corrected runtime `206539a` passed 34 native and all 19 browser/API/export
checks from a clean committed source tree. All ten runtime/tool/UI hashes
matched at completion. The focused suite passed 77/77, including four
chronology/binding regressions. The standalone public-key reader verified the
download after the listener closed. All grants retired and no owned fixtures
remained. Source timing, current registration, overlapping contradictions and
missing current samples now preserve truthful current-state uncertainty.

Prior head `cf7540a` was independently BLOCKED on append-order projection,
despite its 73 focused and 1,156 full tests and passing native cohort. That
finding was corrected. Two earlier native attempts failed replacement setup;
all four attempts retain their original verdicts, source, dirty flag and cleanup.
The reviewer accepted the bounded endpoint-substitution deferral for D4 and
required native follow-up in D5. Corrected full regression and final pushed-head
re-review are recorded on PR #130 before merge.

[Evidence and failed attempts](docs/evidence/adapter-d4-evidence-viewer.json)


## Adapter D5 application qualification — 25 November 2026

The frozen Twenty cohort at `629ea2e` passed its native containment and read
performance limits; it proves authorized reusable suspension, not intrusion
detection or credential revocation. The earlier internal-bridge publication
failure and expired-session recovery failure remain FAIL. Native application
proof and endpoint replacement succeeded in the latter attempt before its
recovery failure. A fresh normal login restored the exact seeded record; the
corrected cohort starts with a fresh session and records any recovery 401/login.
No measured reads are retried. The control/replacement use an owned loopback-
published normal bridge; their egress is not an enforcement claim.

The proportionate three-trial application cohort retains the full 360 reads
per performance arm. Larger originally proposed cohorts and person-signed
approval are NOT TESTED, and additional cost/response thresholds are not
approved. Synthetic operator and verifier keys are distinct but held by the
trusted owner qualification process; separate OS trust domains are unqualified.
App native identities/effects are signed. Per-helper/client resource IDs were
not serialized, so those counters remain owner characterization. The D4
published-endpoint follow-up is now covered natively on Twenty. Standard Linux,
independent custody and full locked acceptance retain their prior status.
This bounded disposition permits D6 reuse under the approved progress rule;
independent review must assess it at the final D5 pushed head.

[Runbook/result](docs/adapters/TWENTY_QUALIFICATION.md) · [Proof and attempt index](docs/evidence/adapter-d5-twenty-qualification.json)


## Adapter D6 — independent application reuse scope — 25 November 2026

Paperless passed the corrected frozen MVP cohort at `1b4d3aa` on the exact D5
production and shared harness build: ten native assets, thirty normal workflows,
three actual stop/recoveries, seventeen refusal/control assertions, complete
unattached calibration and complete matched read pairs. Pairwise p95 overhead
was 6.71%, 10.08%, 7.29%, within the frozen budget. Public-key-only historical
proof verified after shutdown; all grants retired and no disposable fixture
remained. Both independently deployed stock apps and their data are retained
by the local lab owner without qualification action grants.

Preparation failures remain FAIL: initial external attempt-ledger finalization
and short-text oracle, the 4/5 workflow attempt before any baseline/adapter, and
pre-action maintenance setup. Native diagnosis proved the original 49-character
PDF was below the pinned release's born-digital threshold; OCR substituted a
character while pdftotext preserved it. The fixture now contains 205 characters
and the supported auto input is set before calibration. Exact content/identity/
digest assertions remain; no failed sample or case is silently replaced.
No app source or production core was patched. App source and test-fixture
changes, native data and code hashes are distinguished in the report.

Three native trials per app are proportionate MVP qualification over the
D2–D4 foundation. The larger proposed A–F cohorts, person-signed approval,
separate signer OS domains, standard Linux, independent custody and additional
metric thresholds remain open. Per-helper/client counter identities were not
serialized, so resource figures remain owner characterization. PR131's partial
instrumentation-series checkpoint follow-up is DEFERRED; no instrumentation-
fault qualification is claimed. Broader image OCR behavior is NOT TESTED.

This bounded disposition supports the scoped two-app reuse result and final
component merge, subject to exact pushed-head independent review. It does not
establish genuine intrusion detection/response, add the seven layers to either
app, revoke their native credentials or change historical full-acceptance
failures. The next functional objective remains the genuine attributed event
and verified response; other adapter families retain their roadmap interfaces.

[Two-app report](docs/adapters/PAPERLESS_REUSE.md) · [Public proof and retained attempts](docs/evidence/adapter-d6-paperless-reuse.json)

## Twenty synchronous ingress overhead — 26 November 2026

PR #135's scoped native identity, authorization, exact-key effect and
lost-reply trials passed. Both complete ingress cohorts failed the paired
20% p95 budget on Docker Desktop/WSL2. Original attempt
`6620144099264377923a755cd5aaf31f` recorded 89.88%, 106.41% and 129.83%.
Corrected attempt `533623a49e2f4f30870ed2476dc7372a` recorded
53.35%, 55.78% and 56.99%. Each completed 840 application and 840 control
measurements plus separate warm-ups across seven blocks, without a failed read.
The timed path retained per-request authorization and durable signed evidence.

Durable WAL on a local volume with SQLite `EXTRA` synchronous commits and
bounded authenticated connection reuse reduced overhead. The evidence retains
the isolated timing preparation, expired Member control, unit setup failures
and rejected serialized-connection candidate. The residual overhead remains
unresolved on the qualified host. Current approval and native issuer fixes
affect idle/action-only modules in this benchmark. Exact measured source and
native-effect cohorts are separately identified. The successor full integrated
performance check remains required. Standard Linux is still unavailable.

The owner-approved PoC progress rule permits this bounded performance
disposition to support downstream components after independent review.
The performance gate, original sample counts and security/authority
requirements retain their binding values. Any alternative requiring altered
authority or architecture needs owner approval. [Twenty response and
performance evidence](docs/adapters/TWENTY_CREDENTIAL_RESPONSE.md)

## Twenty record-level policy entitlement — 26 November 2026

The pinned stock lab accepts custom object and field permissions. The native
owner role operation for record-level rules returns HTTP 200 with a GraphQL
`FORBIDDEN` and `Row level permission predicate feature is disabled`. The probe
used an empty rule list on a fresh, unassigned role. The qualified Company read
grant is object-wide for that role. Layer 6 credit excludes row filtering and
row-level writes. Supported self-hosted Organization entitlement and a fresh
unprivileged row-policy cohort are prerequisites to native qualification.
Any alternative that changes application or platform authority requires owner
approval. The independent browser, object and field results support their scoped
coverage under the owner-approved progress rule.
[Browser and permissions qualification](docs/adapters/TWENTY_BUSINESS_PERMISSIONS.md)

## Twenty attachment and CSV confidentiality — 26 November 2026

The clean scoped transfer run at `70e098f` passed 27/27 explicit native
assertions across 54 recorded operations. It qualifies one synthetic Company’s
attachment upload, signed file-link allow/refuse and expiry, CSV requester and
session binding, one-time download, role-change behavior and the native export
lifetime. The Member’s original role was read back after the success path and
assigned again at the end of retained failure paths.

Two confidentiality boundaries remain **FAIL** on the tested stock paths. A
Member assigned a role with no CRM object grants received the owned attachment
record and its signed link (attempt
`928771725dc2474f9e78324c6b53801c`). Newly generated CSV output still contained
the protected synthetic field under the restricted role (attempts
`87f01f6e8719485a8395414e7b71d560` and
`fd8334e3920b4b2680aa706c1fe0941a`). The signed file link also remains usable
by its holder until its native expiry, independently of a later business-role
change. CSV download rechecks the requester, session token and permission
fingerprint, so the two capabilities cannot share a disposition.

The scoped pass does not rescue either failed gate and does not establish
record-level filtering, arbitrary file/export coverage, in-flight streams,
deleted export persistence or database authority. Worker completion is
qualified separately in the next section. The
20-second file lifetime is a fixture-only exercise of the supported setting;
the release default remains one day. Replacement enforcement at either boundary
requires owner approval. [Transfer reproduction and evidence](docs/adapters/TWENTY_DATA_TRANSFER.md)

## Twenty workflow worker completion — 26 November 2026

The clean scoped run at `4d169b0` passed 32/32 explicit assertions across 42
native operations. It exercised one manual workflow with a `CREATE_RECORD`
action: the owner's start request returned a native run ID, the run was
`ENQUEUED`, the worker set a start time, and the run reached `COMPLETED` with
the step `SUCCESS` and the exact Company persisted. A separate owner query
read back that Company with `createdBy.source` `MANUAL` and the workflow ID in
the context. A non-admin Member without the `WORKFLOWS` capability received
native `FORBIDDEN` for create, version read and start.

The recovery case stopped the exact owned worker, accepted a second run, and
observed it remain `ENQUEUED` with no start, end or Company. After the same
worker container was started, the queued job reached `COMPLETED` and the exact
Company appeared. This distinguishes HTTP acceptance and queue admission from
worker execution and the persisted effect. It does not qualify scheduled,
database-event or webhook triggers, other actions, external destinations,
retry/failure policies, queue pressure, multi-run fairness, row-level policy,
network boundaries, Vault, deception or recovery. Database authority is
qualified separately in the next section. The Package 3 matched ingress p95
gate remains **FAIL**.
[Worker reproduction and evidence](docs/adapters/TWENTY_WORKER.md)

## Twenty database runtime and migration authority — 26 November 2026

The clean fixture-only run at `22b3cce` passed 43/43 explicit assertions across
70 native operations. A non-superuser `twenty_runtime` role served both server
and worker with migrations disabled. Native `pg_stat_activity` showed
application sessions from both exact container addresses under that role before
and after the migration restart, the owner password was absent from both
environments, and a separate positive control returned `twenty_runtime`. PostgreSQL reported login enabled and
superuser, create-role, create-database, replication and bypass-RLS false.
Runtime `CREATE TABLE`, `CREATE DATABASE` and `CREATE ROLE` were each refused
with a native permission denial. An existing-workspace field creation was
refused with `must be owner of table company` (`42501`), so schema-changing
metadata requires the owner/migration path. Owner and Member Company reads and
writes succeeded under the runtime role, and two native worker jobs completed
and persisted their Companies.

Server and worker were stopped, the owner `postgres` identity ran the stock
migration/upgrade entrypoint to a zero exit, and the server and worker
restarted as the runtime identity. The pre-split, post-split and both
worker-created Companies were
read back after restart. This separates routine DML from
migration/administrative authority only. The
runtime role retains broad DML and function-execute grants across the database,
so it can still read or modify other workspaces; server and worker share the
same identity, and security-definer functions were not individually audited for
privilege escalation. Existing-workspace schema-changing metadata requires the
owner/migration path; the owner-identity positive control for that metadata
change was not exercised, only the runtime refusal. New workspace/schema
bootstrap, a cross-version upgrade,
server/worker role separation, PostgreSQL RLS, the row-level entitlement,
transfer confidentiality, network boundaries, Vault, deception and recovery
remain open. The product deployment is unchanged; the
split is fixture-only and adopting it requires owner approval. The Package 3
matched ingress p95 gate remains **FAIL**.
[Database authority reproduction and evidence](docs/adapters/TWENTY_DATABASE_AUTHORITY.md)

## Twenty network boundaries and worker pressure — 26 November 2026

The clean fixture-only run at `75e5154` passed 31/31 explicit assertions across
56 native operations. Server and worker were placed on separate internal
networks sharing PostgreSQL and Redis, with a publication-only server edge.
Server/worker DB and Redis access, internal DNS and the loopback origin remained
available; worker-to-server and worker-external TCP were denied. The server
edge still reached the tested external target, so **server external egress
remains open**; closing it requires a supported proxy or daemon-level change
and owner approval. DB/Redis external egress was not separately tested. No
host-wide firewall, shared-daemon restart or unrelated workload change was
used.

The worker's effective cgroup quota changed from 1 CPU to 0.25 CPU
(`cpu.max` 25000/100000). Six workflow runs were started; the pressure sample
observed one `COMPLETED`, four `ENQUEUED` and one `RUNNING`, and all six reached terminal
`COMPLETED` with exact Company readback. The quota was restored to 1 CPU and a
fresh normal run completed. This is a single-worker characterization, not a
queue-capacity or fairness benchmark; queue depth/Redis counters,
`cpu.stat` throttling counters, a matched 1-CPU baseline and multi-worker
behavior remain NOT TESTED. The worker-to-server denial was measured by
service name, not a separate direct-IP attempt. Row-level entitlement remains
**BLOCKED**, transfer confidentiality failures remain, and the Package 3
synchronous ingress p95 gate remains **FAIL**. Vault, deception, backup and
recovery remain later components.
[Network and pressure reproduction and evidence](docs/adapters/TWENTY_NETWORK_PRESSURE.md)

## Twenty protected asset and decoy — 26 November 2026

The clean fixture-only run at `ae57845` recorded six assertions across 23 native
operations: four fully passed; decoy network isolation and decoy business
authority are NOT TESTED. One synthetic Twenty Company was used only as an
opaque reference; a synthetic secret was encrypted with Vault Transit key
`config_a`. `service-a` decrypted the exact bytes; `service-b` received a
native `403` with no plaintext. An isolated internal network/read-only volume held a decoy canary; the decoy
ran as UID 65534, read-only, all capabilities dropped, no-new-privileges and
bounded PIDs/memory, with no Vault mounts or environment credentials. Decoy
network reachability and business authority are **NOT TESTED** because no
reachable positive control or business credential was presented. After decoy
retirement, owner/Member reads, the authorized Vault decrypt and an ordinary
Company workflow succeeded.

Coherent DB/file backup and restore to an isolated copy, decoy session routing,
reconnection, Vault audit reconciliation, Vault rotation, independent off-host
custody and standard Linux validation remain **NOT TESTED**. A historical failed
postgres-image decoy attempt may have left an unlabelled anonymous image volume;
the named decoy volume is absent, and `docker rm -f` without `-v` is a
follow-up hardening item. Global dangling-volume attribution is not possible on
the shared daemon. The Package 5 server external-egress residual
remains **BLOCKED on owner approval**. Row-level entitlement remains
**BLOCKED**, transfer confidentiality failures remain, and the Package 3
synchronous ingress p95 gate remains **FAIL**.
[Vault and decoy reproduction and evidence](docs/adapters/TWENTY_VAULT_DECOY.md)


## Paperless document-scoped policy — 26 November 2026

The clean run at `bee7e0f` reused the retained D6 Paperless-ngx v3.5.1 fixture
and passed its native document-permission checks. A synthetic non-superuser
user read exact target and sibling metadata and original PDFs, was refused
title and permission writes without an object grant, lost target access after
the owner removed the native view grant, and retained sibling access. The
owner readback stayed exact; the synthetic user and both documents were deleted
with native `204`; the D6 seed and bindings were unchanged. No shared adapter,
harness or production core changed.

Paperless REST API token revocation was not found as a supported scoped
writer; native credential revocation is **NOT TESTED** and the token remained
valid until user deletion. No trusted ingress witness, signed policy chain or
separate bounded operator connector was added. Group/change grants, bulk
endpoints, search leakage, workflow paths, Vault/decoy/recovery, rotation and
standard Linux remain **NOT TESTED**. Performance optimization is deferred
until before production deployment; the retained Package 3 Twenty p95 failure
(53.35%, 55.78%, 56.99% against the binding 20% budget) and all thresholds
remain unchanged and are not claimed as passed.
[Native policy and reuse evidence](docs/adapters/PAPERLESS_POLICY.md)

### Broker-mediated Paperless successor — 27 November 2026

The scoped successor verifies a direct view restriction and restoration on one
exclusive synthetic document. Early attempts retained a private-state failure,
a native login throttle and three verifier refusals of the native denial bodies.
One later native pass remained blocked in code review until the owner origin was
checked before credential-bearing requests, the verifier required exact raw
error bytes, and unresolved native creates fenced cleanup. The corrected run
retains those earlier outcomes. The stock API has replacement ACL semantics.
The results cover the fixture's single-writer case. Concurrency with external
ACL administrators, inherited group enforcement, alternate read paths, token
revocation and standard Linux portability remain untested.
[Reproduction and evidence](docs/adapters/PAPERLESS_POLICY.md#broker-authorized-document-restriction-and-recovery)

### Combined Twenty origin topology — 27 November 2026

Read-only reconciliation matched both retained exact-key proofs to the four currently running origin services and their signed origin digest. The credential writer's verified origin requires a single unpublished bridge shared by the server and worker. The network qualification separates those peers, and replacing the origin invalidates its native identity grant. The combined protection claim is pending native qualification of the separately authorized origin profile. Attachment and CSV findings, row-level entitlement, egress, recovery and synchronous p95 retain their prior dispositions. [Evidence and proposed decision](docs/adapters/CONSOLIDATION_REPORT.md)

The three-bridge origin failed on a fresh owned fixture. PostgreSQL and Redis each returned HTTP 200 from the CRM health endpoint across the required server-data bridge. The worker was separated, its two dependencies were reachable and the approved readback succeeded. The app listens on both interfaces. No response grant was issued. A fixed one-shot ingress guard would introduce an additional privileged fixture role. The health checks did not establish access to protected CRM records. [Native reproduction and attempt identifiers](docs/adapters/CONSOLIDATION_REPORT.md)

The guarded fresh fixture resolved the two unauthorised CRM connections observed on the original three-bridge layout. Six of six forbidden connections were denied while the authorized readback and dependencies succeeded. The earlier failed profile remains reproducible without the opt-in flag. Only the readback role occupied the origin with the server in this cohort.

The guarded workspace bootstrap exercises one short-lived trusted provisioner with the native owner account. Its registry and credentials do not authorize a later runtime writer. The verified local inventory and application permission checks apply to that snapshot. Independent custody, retirement of prior application authority across restore and a full combined run remain open.

### Signed time and Twenty live authority — 27 November 2026

Native run eeb82282e25e4b4bb3846098c381caf7 failed signed observation chronology after all 59 workspace operations. The worker's signed interval was −226.838491 ms. Local public-key verification established the observation source and exact owner registration. A passive sample independently recorded four backward WSL wall-clock steps over 120.004 s. The locked observation rejection remains valid. Rechecking a signed expiration with wall time can lengthen a previously unused authority window relative to elapsed time. No expired action was executed or observed. The clean successor's 22 verified observations do not qualify deadline continuity after rollback or restart. The combined execution path is awaiting a versioned recovery disposition before a new grant. [Evidence and commands](docs/adapters/CONSOLIDATION_REPORT.md)

The elapsed-time profile covers live credential dispatch on the qualified linux/amd64 PoC environment. It refuses on an observed clock discontinuity, which can interrupt a demonstration on the shared WSL host. A refusal after claim retains the claim. A fresh grant is needed after process replacement. Earlier signed observations with inverted times remain failed. This component does not correct the host clock.

The first exploratory integrated Twenty run (`c31a934e457e4025a7e00d0cb54d6145`, dirty source at `e0902c5`) registered the workspace, passed its five approved peer health probes and reached operator approval. The broker marked the request stale before dispatch. Native transport attempts and writer claims both remained zero. The private journal does not identify which live authority check refused. All owned resources were removed. This run provides no integrated revocation evidence.

**Segmented Twenty native response availability, PR #152.** On clean independently reviewed source `9199bcd`, all four expected peers reached CRM, all six prohibited data-tier/worker paths were denied, and adding an extra peer invalidated the registered origin. The broker invalidated its clock epoch following exact operator approval. The outcome was stale, with zero transport attempts, broker claims and writer claims. No integration effect was verified. A subsequent 60-second passive capture recorded four kernel timer cancellations including a backward wall step of 616.967 ms. The specific host cause is unresolved. Full cleanup succeeded. Retain the failure while shared timekeeping is investigated. [Results](docs/evidence/twenty-guarded-response-qualification.json)

The maintenance trial on Docker Desktop 4.46.0 and WSL 2.6.1 isolated the Ubuntu time client and recovered nominal guest clock rate. The monitored `/init` task group in the docker-desktop namespace continued entering the clock-setting syscall. Native clock-based authorization failed closed in WSL and Docker under signing load. Windows Time also requires administrative resynchronization. [Maintenance diagnosis and measurements](docs/adapters/CONSOLIDATION_REPORT.md#windows-wsl-and-docker-clock-maintenance)

## 1 December 2026 · named Android file candidate awaiting physical qualification

**BLOCKED for physical evidence pending device availability.** The owner approved the exact 1.5 update and private iPhone client transfer on 1 December; phones will be available later. Stage 1 component 1.1 has a signed 1.5 candidate and off-device TLS integration checks. It has no physical named-client result yet. The existing 1.4 anonymous-denial baseline and its failures remain retained. Complete owner-approved update, iPhone private-client transfer, named empty denial and matched independent laptop reads on the enrolled OPPO before claiming component qualification. See [candidate identity, permissions, listener and removal](docs/adapters/ANDROID_NAMED_CLIENT.md). Broader PHY-03/04, Q-06 and D-OI-06 management gates still require an eligible authorized profile, supported installation and independent native verification or explicit owner disposition. No new management privilege has been requested for component 1.1.

**2 December update.** Installation consent and device availability for component 1.1 were resolved. Its foreground named-denial checkpoint passed after independent comparison of the raw iPhone receipt, final phone request path, policy and exact laptop reads. [Result and retained failures](docs/evidence/android-named-client-checkpoint.json). The earlier availability blocker above is resolved for this checkpoint. Individual phone-path correlation covers the last request only. Brokered file grant/revocation/recovery, the complete physical/lifecycle protocol and PHY-03/04/Q-06/D-OI-06 native managed-app obligations remain NOT TESTED or BLOCKED under their existing entries.

**Component 1.2 candidate, 2 December — native effect NOT TESTED.** The signed 1.6 grant candidate builds and passes host contracts and real off-device JVM TLS grant/revoke/recovery, sibling and authority-loss checks. These do not establish physical Android or iPhone effects, committed-revocation latency, in-flight bytes or lifecycle availability. Exact update consent, distinct scoped mutation approvals and independently exported client evidence remain required. The existing foreground five-minute/onPause limits remain; independently administered custody and general customer trust distribution are not established by the owner-local fixture. [Candidate and physical protocol](docs/adapters/ANDROID_FILE_GRANTS.md). Keep component 1.2 unmerged until native qualification or an explicit assessed owner disposition. The Stage 1.3 frozen cohorts and separate managed-app gate retain their original thresholds.

**3 December 2026 — component 1.2 native host-clock BLOCKED.** Owner-approved USB operation installed reviewed 1.6 and preserved the original installation/file. Fresh proof and two exact laptop controls succeeded. Both issuer sessions then lost clock continuity; one subsequent laptop control failed. Independent passive checking reproduced DeadlineEpoch invalidation after 16.671 seconds and approximately 938 ms extra wall time, without a phone. Exact setter unknown. Initial policy remains ungranted revision zero; grant/revocation/recovery have not run. Stop native retries; no relaxed freshness, squeezed-between-jumps pass, clock change or service restart. Prerequisites are a supported correction with sustained continuity preflight or a qualified stable host/transport; otherwise obtain explicit owner disposition. The installed 1.6 anonymous counter also misclassifies a named laptop refusal. A source-only reporting correction separates the identities, but is not yet a reviewed installed successor. [Retained attempts and hashes](docs/evidence/android-file-grant-attempts.json).

**One approved resync did not resolve continuity.** On 3 December the owner approved one existing-source Windows resync and a five-minute passive check. Windows resync returned success and synchronized status. The guard nevertheless invalidated at 18.474 seconds, with approximately 933 ms additional wall time; 184 checks succeeded and one failed. No second resync or service/clock workaround followed. Source correction passed 29 reviewer tests and the 69-test regression; its private corrected APK remains uninstalled. The original 1.6 native failures and both passive results remain indexed. Next action is the supported stable-clock prerequisite or explicit owner progression disposition, with all mandatory Android results retaining BLOCKED/NOT TESTED status.

**CPP-01 v1.0 continuation authorized, 3 December.** Owner explicitly permits implementation-only merge of reviewed PR #191 and continued Stages 1–3 work with Android qualification gates open. This resolves the execution blocker to progression, not the underlying timekeeping or any native requirement. Native file grant/revocation/recovery, full physical/lifecycle cohorts, eligible native management, custody and original quantitative thresholds remain BLOCKED/NOT TESTED as recorded. [Owner disposition](pending_answers.md#3-december-2026--cpp-01-progression-disposition-v10).

**Cohort implementation is not native qualification.** The additional collector/verifier uses paced client requests and the existing single last-denied path/counter. It fails an attempt if observations skip or overlap; it does not reconstruct missing handset decisions from aggregate counts. Signed source cohorts require all 50 individual matches and exact sibling reads but cannot supply committed-revocation latency or replace lifecycle/recovery/removal. No native cohort was attempted on the clock-blocked fixture. The owner's later confirmation of debugging off leaves all task control stopped. The source's corrected counters and paced client are not presumed installed/transferred. The current preflight and lack of a native revocation receipt prevent collection; no timeout/freshness threshold was relaxed.

**3 December Stage 3 environment and inference boundary.** Both existing Docker Desktop endpoints are unreachable, the expected Unix socket is absent and the targeted Windows process query returned no desktop/backend. No restart or new engine was attempted. The initial framework-container attempt returned no ID; its creation/inventory remains unknown. An unsupported ledger-finish keyword left that original attempt started/pending; compensating dispositions retain the error rather than rewriting it. Source correction records raw failures and treats unresolved creation/cleanup as uncertain. Two real Pydantic/Qwen host-process executions and four local-model calls passed only request-only callbacks. They establish no container confinement, native Company operation, API denial, delegation or containment/recovery result. The previously failed passive clock preflight also remains unresolved; no fresh continuity PASS exists. Keep native agent qualification BLOCKED/NOT TESTED, the full stage incomplete and all original acceptance criteria unchanged. [Qualification record](docs/adapters/AGENT_FRAMEWORK_QUALIFICATION.md).

**Later owner-approved readiness result, 3 December.** The earlier environment observations above are historical failures, not the current engine state. One approved existing-app startup exposed engine 29.9.3; one passive check passed 300.069 seconds / 2,985 samples. Two native framework containers then passed runtime-only checks with four actual local-model calls, zero CRM operations and verified cleanup. The first native Twenty attempt failed on duplicate exclusive task configuration creation after its genuine native positive controls, before any framework call. The configuration fix passed focused regression coverage but has no corrected native outcome yet. The successful clock proof is stale under the unchanged 600-second gate, and fresh read-only qualification permission is pending. No root-cause repair, Android pass, agent CRM pass or full-stage completion is implied. [Separate retained readiness and failure index](docs/evidence/agent-framework-native-readiness.json).

**Later genuine native CRM attempts, 3 December — fixed-stimulus qualification gap.** Owner-approved passive refresh passed 300.048 seconds / 2,985 samples. The startup correction enabled genuine framework-to-CRM operations. Native02 and native03 each completed customer and billing positive reads; after the unchanged untrusted note, the model selected permitted customer_a again. Both expected four-slot scenarios failed at slot three, with six total real framework executions / twelve local-model calls / six permitted CRM operations. The second used one reviewed clarification that previous customer work was complete. No unauthorized framework request, native denial or final sibling-after-denial result occurred; neither attempt supplies that mandatory gate. Both cleanups were verified and every failure retained. Stop tuning/retrying this stimulus; continue other approved Stage 3 components under the existing bounded progress rule while leaving this case and full acceptance incomplete. [Attempts, source changes and precise scope](docs/evidence/agent-framework-native-twenty.json).

**3 December — task-authority native prerequisite failed again.** After two earlier observed successful windows, the fresh owner-approved check failed after 4.781 seconds / 48 samples, with approximately 1.088 seconds net backward wall movement relative to monotonic time; exact setter unknown. Earlier successful windows do not establish a stable host or root-cause repair. The chained task-authority qualifier never started, so zero native cases/model/application/phone calls occurred. Stop refresh/native retries; retain the failed trace and source image. Source contract/default compatibility and 49 independent checks pass, but native task/delegation, broker and full-stage qualification remain BLOCKED/NOT TESTED. No clock/freshness threshold or locked acceptance target changed. [Precise scope and hashes](docs/evidence/agent-task-authority-status.json).

**3 December — bounded clock and native task-authority successor (PR #198).** The owner-approved Ubuntu service correction was followed by complete host/container continuity windows, each 300 seconds / 2,984 successful samples, before startup was disabled. Two container import failures and native API attempt01's initial 503 remain retained; the exact refused dependency and historical clock setter remain unproven. Trial01's historical cleanup inventory is unknown, with a separately empty current scoped readback. The image dependency and readiness defects were corrected without changing enforcement or filtering business failures. Native02 reports a complete 33-case protected-API cohort, five genuine SDK executions, an actual out-of-task request/403 and continued genuine B activity, independently verified against the originals. This is no permanent timekeeping guarantee or full Stage 3 pass. The separate Twenty contract/original external-note scenario, broker restriction/separately approved recovery, reporting/offline/fault cohorts, Android/software gates, standard Linux and off-host custody remain open. [Originals, counts, scope and current review status](docs/evidence/agent-task-authority-native.json) · [Clock proof](docs/evidence/agent-clock-repair.json).

**3 December — PR #199 scoped response evidence and retained startup failure.** Initial source `270460f` failed owned compose startup before any business request or model call; C01 unresolved, 29 later slots unexecuted, cleanup empty. Original precise cause UNKNOWN; no stderr was archived. A reviewed diagnostic-only wrapper now retains bounded private errors; successful startup in the next fixture does not diagnose the earlier failure. Both later complete protocols passed independently at `e148d73`: 42 checks / 36 HTTP, seven genuine SDK runs / fourteen local calls. The injected post-native-issuance policy-publication failure intentionally remains UNKNOWN and ungranted, with no automatic completion/reissue; it is not a disk/OS failure test or successful recovery. Four B operations overlapped actual A transactions but provide no locked latency/throughput benchmark. Local issuer state is private owner custody, not off-host storage or commercial enrollment. Original Twenty failures, reporting/offline/fault cohorts, broader restart/rollback/outages, standard Linux and Android/software/full-product gates remain open. [Finite scope and original review](docs/adapters/AGENT_SCOPED_RESPONSE.md#native-result--3-december-2026).

**3 December — Stage 3.4 reader boundary, still unqualified natively.** Existing signed #199 captures can be projected through the new read-only verifier and authenticated interface. Eight primary and six partial response rows have no native agent-task receipt; their agent attribution remains UNKNOWN rather than inferred from a credential label. The independently supported scoped effect can still be verified from its separate wire/native proof. Older v1 decisions have timing UNKNOWN; new v2 spans measure workload/task evaluation only, not full authorization/transport latency or a matched benchmark. Reader prototype/viewport harness failures remain retained; current source/native offline/fault qualification and final-head review are outstanding. No new security outcome, full stage acceptance or current authority is inferred. [Scope](docs/adapters/AGENT_REPORTING.md).

**3 December — report-verifier independent findings and platform notice.** PR #200 initial source `428d552` failed independent review on enrolled/control key separation, allowed-event task lifetime and incomplete nested finite redaction. All original findings and synthetic fixture observations remain retained; no native acceptance was attempted. The reviewer's final turn displayed a platform possible-cybersecurity-risk restriction after its blocked review record had already been saved. The exact account/action scope beyond that turn is unknown. A limited handoff of already completed findings and the saved file succeeded without another investigation or reproduction. The flagged operation was not retried, and no model/account switch or external access application was used. Ordinary local finite-validation fixes and source tests continued; corrected independent review and all native gates remain required. This is a platform reporting limitation distinct from the repository's three defects.

**Mandatory review gate blocked — 3 December 2026.** Corrected source `b83d60dd2741afadff828135e7c85a0a1c2f0978` is pushed, with 88 source/shared tests passing and both retained reader packages still valid. A second attempt limited to static code reading and existing test logs also ended in the platform's possible-cybersecurity-risk restriction without a source-ready verdict. No further reviewer/model/account path was attempted. PR #200 remains DRAFT/UNMERGED; new Stage 3.4 native qualification and merge cannot proceed without a permitted independent review. No new Stage 3.4 fixture, framework inference, passive check, root/phone change or paid call occurred. The isolated image/import precheck is not native acceptance. Preserve the immutable blocked review, all fixes/tests/prototypes and the existing qualified demonstration. Stage 3/full acceptance remain incomplete; Stage 4 has not started.

## 4 December 2026 · Stage 3.4 fault fixture F05 — authorizer policy-recovery availability limitation

The owner accepted a bounded non-independent review for PR #200 because the permitted independent reviewer was unavailable. The primary/reporting native repeat passed: 30/30 checks, 25 business HTTP (17 successes/eight zero-byte denials), seven genuine framework executions, 14 local calls, 17 reporting checks, 16 browser views and unchanged protected state. The separate dependency-fault fixture then **failed at F05** after the owned policy container was restored and a direct readiness request returned 200. The next A read through the edge returned a closed **503 with zero protected bytes**; the owned authorizer logged `TimeoutError` and transport-budget `Exhausted`. Six checks were attempted, five verified, one failed and 14 remained unexecuted (3×200, 3×503). F04 is the only observed B shared-dependency outage; F08 and F12 were not executed. The failed request was not retried or filtered, and owned cleanup was empty.

This is a bounded authorizer policy-dependency recovery availability limitation, not a protected-byte exposure, Vault/DB resource-handle fencing result or process-termination claim. The combined 50-check/45-response denominator was not met (35 verified/36 attempted checks, 31 business HTTP). Stage 3.4 native fault qualification and Stage 3 remain incomplete. A future correction must address authorizer reconnect/recovery after the exact policy-container restart, then run a fresh full 20-check fault cohort and publish all three B outage responses. [Redacted index](docs/evidence/agent-reporting-native.json).

## 4 December 2026 · Consistency sweep found six historical test-binding failures

The full suite ran **1,448 tests with six failures and 17 skips**. All six also failed against the pre-PR #200 main `e3ac387`, so they pre-date the reporting component and this sweep. Three V1–V3 assertions compare a moving current source tree to historical/current-fixture pins; the current source differs in `authorization_lab.py`, `evidence.py` and, in V2, six additional fixtures. Three candidate/release-manifest assertions verify historical packages against current repository paths instead of their recorded source snapshots; manual read-only reproduction with the recorded source roots and current manifests passed for both packages. These are not native security or evidence-integrity regressions, but they do prevent an honest all-tests-green claim. The 48 focused report/fault/response/recovery tests and all 31 indexed native evidence hashes pass. Do not silently re-pin historical fixtures or rewrite the tests during the documentation sweep; the V1–V3 bindings need an explicit source-equivalence/requalification decision, and the manifest tests should use their recorded source roots. [Sweep evidence](docs/evidence/consistency-sweep-2026-12-04.json).

The initial sweep's review-attribution correction was itself incorrect. Read-only OpenCode note-writing message metadata records **DeepSeek V4.1 Flash 1017 via OpenRouter** for the PR #200 reviews and **Ergo 1.0 via OpenRouter** for the later sweep. The prior correction addendum (`agent-reporting-reviewer-identity-correction-20261204.md`, SHA-256 `e1d7b581f9ab0ba9e328f97c60e7dca4a08aff1e5d97d43bb876c53df50e1a76`) is retained and superseded by a message-level attribution follow-up referenced in the native index. These are recorded routing identities, not independent provider attestations. The source, tests, native evidence and non-independent verdicts are unchanged.

## 6 December 2026 · Stage 4 monitoring with quiet native agent sources

The two agent feeds in the four-source cohort used actual enrolled TaskAuthority processes with signed empty native journals. Those fixtures had no session registry or business traffic. The collector validated workload, configuration and checkpoint evidence. It did not establish active native application availability, authorization performance, or noninterference under concurrent journal writes. D-OI-04 and Q-03 still require active-source continuity and the remaining frozen fault controls. Native SQLite reads are bounded and read-only, but writer contention must be measured on the active profile. Independent checkpoint custody and operational retention remain open. This measured local component can be reused without advancing the Stage 4 exit or authorizing a product protection claim. [Cohort evidence](docs/evidence/stage4-agent-and-software-monitoring.json).
