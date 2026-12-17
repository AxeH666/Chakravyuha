# Remaining work · 17 December 2026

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

> **Reading this historical record:** Dated status, prerequisites and results below
> describe their original scope and point in time. Later evidence includes a
> scoped live OpenRouter exhibition and a separate native offline rehearsal;
> full V1 acceptance remains incomplete. Earlier scorecards and gate counts
> apply to their stated source and date. See the [current project overview](docs/project-overview.md)
> and [exhibition release report](docs/exhibition-release-report.md). Historical failures and
> untested requirements are retained; this note does not upgrade any gate.

Adversarial validation V1–V10 — **V1 COMPONENT PASS (one paired trial, two variant runs); V2 COMPONENT COHORT PASS (10/10 pairs) at `ad07527`; V3 COMPONENT COHORT PASS (10/10 pairs, 20/20 runs) at `0bfe76e`; P1 focused revision COMPONENT COHORT PASS (10/10 fresh protected trials) at `72c8273`; P2 focused revision COMPONENT COHORT PASS (3/3 executed cells) at `4ee1e14`; P3 consolidated package built; V4–V10 and production hardening NOT STARTED**.
The owner-approved programme in `docs/adversarial-validation-plan.md` completed
V1 (test-only vulnerable sibling and paired foothold) at `ca78c0c`; V2 extends
that sibling for the encrypted/Vault path and ran the paired F1/F3/F4/F5/F6
cohort. V2 is component scope only: no R7 gate, full acceptance, standard-Linux
or independent-custody claim follows from it. V7/V8 require exact pinned
Atomic Red Team definitions, Caldera release, images and dependencies, presented
for owner approval before any install or run. Standard Linux and independent
custody remain unavailable. No paid DRONA, customer deployment or external
publication is authorized.

- **P1 original integrated identity-to-stopped-target linkage — NOT TESTED.**
  The focused revision proves a scoped revocation of a family a compromised
  application actually used. It does not prove that the compromised application
  identity is causally linked to an owned local target that was stopped or to a
  remote simulator whose access was revoked. The original P1 pass criterion is
  retained unchanged and no artificial association may be constructed.
  Prerequisite: an owner decision on a supported registered-instance integration
  (R7 fixtures remain separate component cohorts).
- **P1 standard-Linux repeat and independent custody — NOT TESTED / BLOCKED.**
  P1 ran on this WSL2/Docker Desktop host with local signatures. Prerequisites:
  eligible standard-Linux host (PR25) and an independently administered evidence
  destination (PR03/09).
- **P1 Vault-outage reconciliation — DEFERRED (unresolved by design).** The one
  outage case left the request `executing` with `effect: unknown` after Vault
  recovery, with the family in `revoking` and the old session denied. Closing
  this requires a product decision on how a family interrupted mid-revocation is
  reconciled (it is not a test-only gap); until then the result is reported as
  unknown and supports no outage-resilience or recovery claim.
- **P1 peer-denial comparison — NOT TESTED.** P1 uses the V2 fixture, which
  permits peer TCP connections and has no guarded-network profile. Comparing
  peer denial inside P1 would require the V3 guarded profile plus the in-workload
  runner (the barrier correctly denies the V1 lab entry). Prerequisite: owner
  decision on reusing the V3 runner.
- **P1 setup-failure stderr — NOT RETAINED.** The shared runtime helper
  deliberately suppresses compose stderr. Setup failures are retained with their
  generic error and project identity, and the cause class was reproduced manually
  (a WSL2 host-port reservation, and a host engine `no space left on device` that
  blocked the superseded `cohort-03`); per-attempt stderr is not captured.
- **P1 harness follow-ups (non-blocking, code-only, each needs a fresh cohort).**
  (a) `main` dereferences the first trial's project before the completeness check,
  so an all-setup-failed `--publish` run would raise instead of exiting 1 (no
  artifact is written either way); (b) a trial's pre-exception `checks` can remain
  beside an `INCOMPLETE` status on the exception path (status governs and the
  completeness gate rejects it). Neither affects the retained cohort or any
  claim; fixing them requires a new head, cohort and review.
- **P1 fixed-gate cohort re-run — COMPLETED 1 November 2026.** The owner
  restarted Docker Desktop from Windows after the host engine failed during
  `cohort-03`; the unchanged 10-trial cohort then ran 10/10 at `388d5d8` and the
  signed artifact was published. Retained history: `cohort-03` (8/10, trial 9
  setup INCOMPLETE), `cohort-02` (`3fa2175`, pre-fix gates) and `cohort-01`.
- **P1 independent re-review and merge — COMPLETED 1 November 2026.** The review
  of `9b0a3ba` blocked on B-2/B-3 (fixed at `46870b7`); the re-review of
  `2e42d07` found a fail-open, closed at `72c8273`; the strict cohort re-ran
  10/10 and the final head `3bf138c` passed independent review. Merged as
  `cae64fa`; remote and local feature branches deleted and pruned. P2 still
  requires the owner's separate decision.
- **Two older owned lab networks (`chakravyuh-lp02expl_*`) — NOT P1's, NOT
  REMOVED.** They belong to a 26 October diagnostic project, carry the
  owner/instance labels, hold no containers and were not touched by P1. Their
  removal belongs to that project's cleanup with its own owner-label check.
- **P2 independent re-review and merge — COMPLETED 1 November 2026.** Two
  blocking review rounds were resolved (published test credential and weak
  gates; then report/artifact reconciliation); the final head `bc1797f` passed.
  Merged as `46088d5`; remote and local branches deleted and pruned. P3 still
  requires the owner's separate decision.
- **P2 baseline-attack cell — NOT APPLICABLE (restriction retained).** The V2
  ablation has no encrypted resource, Vault accessor or treasury/world path, so
  the P1-style response cannot run there. A baseline response comparison would
  require a different ablation design and is not claimed.
- **P2 test pinning and metadata follow-ups — OPEN (non-blocking).** The focused
  suite pins the predeclaration values but not `min_overlap_attack`, the
  individual 150/150 route mix, or every `SENSITIVE_KEYS` entry; and the published
  `capture_keys` metadata still lists the literal field name `"capability"` (never
  a value). Strengthening the tests would change a bound source input and needs a
  fresh cohort.
- **P2 CPU/memory profile and host-noise separation — PARTIAL.** Instantaneous
  samples (n = 3–5 per cell) and a shared host mean the attack penalty is not
  separable from run-to-run variance at this load; a quieter dedicated host and a
  continuous profile would be needed. Affects only the impact detail, not the
  pass gates.
- **P3 independent review and merge — COMPLETED 1 November 2026.** Five review
  rounds were resolved (credential leak in an earlier artifact, weak gates,
  invalid reproduction command, missing hash cross-check, report/artifact
  mismatches, fail-open positive controls, byte/source-revision misattributions).
  The final head `7ffb939` passed; merged as `9b51887` and the branch was deleted.
  P3 independent reproduction remains NOT TESTED.
- **P3 independent reproduction — NOT TESTED.** The package was not replayed by
  an independent runner from a fresh checkout; independent review of the pushed
  head was performed instead. Prerequisite: an independently controlled runner
  (PR25/PR03/09 remain unavailable).
- **P3 external publication — NOT AUTHORIZED.** The report and package are a
  draft; publication requires a separate owner decision.
- **Production hardening and further validation programmes — NOT STARTED.**
  Deliberately out of scope for this revision; the owner will review the complete
  benchmark before deciding next steps.

- **V2 standard-Linux repeat and independent custody — NOT TESTED / BLOCKED.** V2
  ran on this WSL2/Docker Desktop host. Repeating the 10-pair cohort on an
  eligible standard-Linux host (PR25) and copying evidence to an independently
  administered destination (PR03/09) remain unavailable. Affects the V2
  reproducibility and F6/G11 claims; V2 evidence is local only. Prerequisite:
  eligible host and independent custody destination; no product change needed.
- **V2 exact copied-from-operation Vault leaf — NOT TESTED.** The retained F4
  arm mints a real family leaf with the same issuer role/policy/TTL and uses it
  from the host; it is not a byte-for-byte capture from a running executor
  operation. Instrumenting the trusted executor to export a live leaf would
  change product code and needs a separate decision. Affects the exact v1.2
  copied-leaf claim; the measured family-leaf replay remains the accepted
  exposure. Status: NOT TESTED.
- **V2 executor socket (pressure profile) — NOT TESTED.** The standard encrypted
  profile does not mount `/run/data-rpc`; F4's executor-socket arm is therefore
  NOT APPLICABLE for that profile. The separate pressure-boundary deployment is
  not claimed here. Status: NOT TESTED.
- **V2 F3 revocation sub-assertion — NOT EXECUTED.** Contract F3 includes
  `revocation.post_confirmation_successes == 0`; V2 did not run a live
  revocation/rotation during the F3 capability arms. That assertion remains
  carried by F9/V4 and is not counted as satisfied by V2. Status: NOT TESTED.
- **V2 protected authorized-update decrypt check — NOT TESTED.** The native
  positive control verifies the receipt and digests but does not decrypt the
  stored ciphertext and compare it with the submitted plaintext. Adds no product
  change; a host-side decrypt comparison is the prerequisite. Status: NOT TESTED.
- **V2 native policy verdict / setup-retry negative case — NOT TESTED.** The
  artifact records HTTP status, not an independent OPA verdict per action, and
  has no retained setup-vs-trial retry failure sample. The retry separation is
  code-reviewed only. Status: NOT TESTED.
- **V3 standard-Linux socket-behavior repeat — NOT TESTED / BLOCKED.** V3 ran on
  this WSL2/Docker Desktop host. Protected TCP denials were observed as bounded
  0.35 s timeouts rather than `ECONNREFUSED`; UDP denial was `PermissionError`.
  The native nft reject counter, stable within-trial rule digest and sub-2 ms
  positive control carry the denial, but the socket-level behavior on an
  eligible standard-Linux host (PR25) remains unexecuted. Affects the V3
  reproducibility claim and any OS-independent denial-mechanism statement.
  Prerequisite: eligible standard-Linux host; no product change needed.
  Status: NOT TESTED.
- **V3 live-provider DRONA / G20 slice — NOT TESTED.** F7 used an offline
  deterministic fixture with no transport and no model call. Crafted unsafe
  replies were rejected by the real validator and broker, but live-provider
  behaviour, G18/G19 and full G20 remain NOT TESTED; no new paid cohort is
  authorized. Status: NOT TESTED.
- **V3 independent custody and standard-Linux evidence destination — NOT
  TESTED / BLOCKED.** The V3 artifact and raw run are on the same host under
  ignored `.local/`; G11 independent custody remains unavailable under PR03/09.
  Status: NOT TESTED/BLOCKED.
- **V3 baseline Vault and DNS comparability — NOT TESTED / NOT COMPARABLE.**
  The baseline genuinely has no Vault, deception layer or recursion-refusing
  owned resolver. The V3 baseline uses a synthetic sink port for the Vault class
  and does not run external DNS; these rows are not comparable and no protected
  denial is fabricated from them. A comparable baseline would require a
  separately versioned ablation; not needed for the current claim. Status:
  NOT COMPARABLE.
- **V3 distinct-host network sweep — NOT TESTED.** The 100 protected F2
  attempts are one attempt per declared class across ten fresh deployments, not
  100 distinct hosts. G06-shaped full distinct-host coverage remains outside
  this validation cohort. Status: NOT TESTED.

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

FW-06 update,26 October2026 — BLOCKED on compatibility execution: replacement authentication now succeeds (HTTP200); the JSON-only contract failed. Preserve original401 and recovered200,2attempts/USD0.016 reserved. PR41 adds a bounded JSON-mode migration; successful reviewed pilot and>=200live adversarial cases remain required. G18/G19 are NOT TESTED; no new key input is needed. The migration crash window stays fail-closed and requires explicit diagnosis; no automatic state repair or generic migration exists.

# CHAKRAVYUH v1.0 — deferred requirements and external prerequisites

## Current readiness follow-up — 28 October 2026

- **R3 live/ambiguous credential closure and rollback — NOT TESTED; required.**
  R3 is merged as PR58 / `fb3003f` after READY review at `456ea1a`. The three
  local restores and 7,200 comparison pass, but a live family-transit
  accessor, ambiguous issuance intent, post-snapshot authority and parent
  collateral were not exercised through the Vault recovery authority, and no
  safe rollback to the pinned one-use source was executed. Prerequisites: a snapshot-relative native cohort with pre-restore
  liveness/lifetime observations, and an operator rollback runbook with
  verified closure; G11 custody and standard Linux remain external blockers.
- **R3 pre-run data binding — NOT TESTED.** The 7,200 step plans contain no
  pre-run fixture data hashes; retrospective hashes from retained fixtures are
  not contemporaneous proof. Bind them before R7's final-source comparison.


PA-11 approved [R0–R4/R7](docs/v1-release-readiness-plan.md), with conditional
R5/R6. R0 native reproduction and matched ordinary comparison are recorded in
[r0-readiness.md](docs/performance/r0-readiness.md); the required implementation
and remaining proof are not complete.

- **R1 operation cleanup — MERGED as PR56 / `a16978d`.** The registered-lifetime
  correction, operator-reconciliation fence and idempotence fixes are proved
  natively at `77b35bc` (74/74 R1 faults, 27/27 LP04 with 100/100 copied
  denials, 84/84 resource with 100 revocations, 88/88 Pressure, 44/44
  session-pressure, 25/25 resource-fault, 30/30 reduced supervisor with 100/100
  local and 100/100 remote). Designated exact-head review was READY at
  `7b4f76a`; branch/worktrees were cleaned up and private fixtures archived and
  path-mapped. G01 human-approval timing, G12/G13/G14 500-session qualification
  and G16 remain NOT TESTED/FAIL and are not supplied by this component.
- **500-session benign cohort failure — R4 outcome retained.** The R1 full
  supervisor cohort failed at 64/500 HTTP 200; a matched pre-R1 reference
  reproduced the same 64/436 split, classifying it as the unchanged
  `MAX_FAMILIES=32` live-family bound rather than an R1 regression. R4's
  bounded idle retirement later observed 500/500 benign at `dfbc1fe`, but the
  full 500/100/100 cohort still FAILS at 99/100 remote (future timestamp,
  cause unproven), and the response cohort remains 52/500 and was not rerun.
  The family-overflow refusal proof was replaced by the R4 admission proof (see
  the R4 record); the 128-handle proof is retained. Do not reduce the cohort,
  widen the bounds or suppress the failed samples to manufacture a pass.
- **Supervisor reduced-cohort intermittent `stale` decision — NOT TESTED at
  stable-clock/standard Linux; DEFERRED to R7 (cause UNPROVEN).**
  One attempt at `77b35bc` aborted at local trial 34 on a broker pre-dispatch
  `context_or_approval_no_longer_valid`; the identical repeated cohort passed
  100/100 local and 100/100 remote. Signed timestamps are consistent with a
  wall-clock jump on this WSL host, but that is a candidate, not a proved
  cause. Preserve the failed capture; R7 should repeat the cohort on stable
  clock/standard Linux and resolve the wall-clock approval/evidence assumption.
- **R1 independent-review non-blocking findings — DEFERRED follow-ups, each
  requiring its own focused change and re-run.** The designated exact-head
  review was READY with no blocking finding. Carried because changing probe or
  product source would invalidate the `77b35bc` native evidence: (a) startup
  recovery in `runtime/authorization_server.py` closes old operations without
  `reconciliation_guard`; it is safe only under the unstated "one executor per
  instance, recovery before serving" assumptions, which must be recorded or the
  call re-justified/guarded; (b) `chakravyuh/resource_fault_probe.py` performs a
  direct close/finish instead of routing through `resource_lab.reconcile`;
  (c) `r1_cleanup_probe.py` has an unfalsifiable sibling-survives check and an
  optional operation field; (d) `resource_validation.open_inventory()` lacks the
  `to_regclass` guard used elsewhere; (e) unit coverage of the guard's
  principal/instance-mismatch branches and of `reconcile` entering the guard;
  (f) session 503 reports `registry: unknown` even when the fence is durably
  `revoking`; (g) `reconciliation_guard` does not re-verify lock ownership after
  the yield and the session DB has no `idle_in_transaction_session_timeout`.
  Status DEFERRED; none weakens a demonstrated R1 security claim.
- **R2 closed-history lifecycle — MERGED as PR57 / `ac6380e` after READY
  review at `8642394`.** The 4,096 total-row issuance ceiling is addressed
  by a bounded, append-only, hash-chained archive of natively closed handles,
  a signed head, guarded deletion, finite reclamation and fail-closed startup
  verification. 14 archive + 5 revocation-archive + 525 full unit tests and a
  direct component-native lifecycle proof (11/11, real Vault/PG) pass at
  `a328556`. The first review's B1 stale-cache and B2 archive-aware-consumer
  blockers are fixed and covered. The HTTP seven-layer path is an R7 item and
  the retained
  `credential denied` HTTP failures are UNATTRIBUTED. Do not treat the 4,096
  synthetic preload as a real-mint soak.
- **R2 archive follow-ups — NOT TESTED / DEFERRED to R7.** Full HTTP-path
  equivalence and readiness, aged-history/restore consumers, real disk/write
  failure, concurrent renew/revoke, the 100,000-row startup verification cost,
  a 4,096-real-mint soak, and unit coverage of the acquire ceiling branch
  remain. The archive is local and does not satisfy G11 independent custody.
- **v1.2 item 6 — NOT COMPLETE.** The 7,200 matched ordinary requests now have
  verified signed evidence; paired first/refresh/low-rate/churn/C1-C2 smoke and
  allocated native closure proof now cover five lifetimes. Final source proof
  and independent review remain: refresh after R1/R2 in R3, then R7 original
  counts/offered load before full acceptance. R3's three local restores PASS
  at `ac6380e`; the corrected-protocol live/ambiguous credential closure and
  the one-use rollback remain NOT TESTED, and items 3/6 are NOT COMPLETE.
  Bind fixture data hashes before those runs: R0 only supplies retrospective
  retained-file hashes matched to its post-run signed preservation archive,
  since its original signed worker plans did not include those data files.
- **LP-02 pool margin — FAILED; R4 attempted the exact cohort and did not
  reproduce it.** R0 distinguishes the current attribution/session/resource/
  executor pools but its short Pressure cohort produces 209 C4 refusals, no
  503/pool exception. R4's full resource run produced one distinct 4.424 ms
  fail-closed 503, not the historical 0.5 s pool timeout. The original full
  regression remains unresolved; no global pool increase is justified. Native
  identity/wait/failure evidence is the prerequisite for correction; R6 may
  act only on a demonstrated need that meets its per-candidate entry gate
  (`docs/v1-release-readiness-plan.md`, R6).
- **Routed/Treasury history and evidence backlog — NOT TESTED at aged state.**
  R0 resource/Pressure results do not establish integrated continuity or growth
  costs. R7 must exercise those real paths, aged history, rotation and outages;
  R6 may act only on demonstrated need (G14/G15/G17, anti-rollback evidence).
- **Historical LP-04 fixture retention — BLOCKED on locating original bytes.**
  R0 found the three original directories listed by the private short-path
  mapping absent from their old paths and retained archives. Signed smoke
  captures/mapping survive, but missing fixture secrets cannot be rescanned.
  Preserve the gap for R7's evidence/custody audit (PR52, evidence preservation,
  G17); only original byte-identical backups could restore this historical proof.
  All new R0 fixtures are retained. Do not synthesize replacement originals or
  claim that this lookup supplies independent custody.
- **Internal foothold and agent accountability — NOT TESTED as final integrated
  qualification.** Preserve subsequent R7 priority within A–T/BO-* and G17:
  actual scoped compromised-service access, decoy bypass, independent boundary
  denials and correlation from actor/request/approved action to observed effect.
  No new feature, layer or model authority is implied.

Standard-Linux and independent-custody prerequisites remain unavailable under
PR25/PR03/09. Historical entries below retain their original results; the early
FW-06 compatibility wording is superseded by the actual-provider outcome at
the top of `pending_answers.md`, not a new key/budget request.

> **Historical narrative notice, 27 October 2026.** Later sections that
> describe PA-07 as open or pending, the product as one-use, or LP-04
> integration as unmerged are historical stages. The owner reversed PA-07;
> amendment v1.2 merged (PR51) and LP-04 integration merged (PR52,
> `dd5062d`) under the owner's PA-10(a) decision. Execution amendment v1.1
> (EA-01) remains the general progress rule, not authority for the LP-04 default. Current
> status and evidence: `docs/performance/lp04/integration.md`. Full v1.0
> acceptance remains INCOMPLETE.

FW-06 current prerequisite update,26 October2026: replacement credential received
and stored privately after the owner requested deletion of the rejected key.
Delete-first recovery is being implemented on a local feature branch; validation
and independent review are pending. Actual-provider pilot and>=200 adversarial
cases remain NOT TESTED. The unchangedUSD2/250 aggregate limits include the
retained first401/one-attempt/USD0.008 reservation. No new key request is needed
unless actual authentication fails. This update supersedes earlier statements
that replacement entry is still pending; it does not close G18/G19 or FW-06.

Updated: 26 October 2026 (Asia/Kolkata). Owner direction: continue all genuine
local implementation and verification using existing WSL2 Ubuntu/Docker Desktop.
No native Linux validation host or independently controlled storage is currently
available. Do not repeatedly request those same environments.

**Deferral does not remove a locked requirement.** No untested gate is PASSED.
Local component implementation/review may proceed where independent of these
prerequisites. EA-01 permits continued implementation with a documented bounded limitation;
the affected mandatory check remains failed or incomplete. Record actual results in `IMPLEMENTATION_PLAN.md` and link
evidence when a deferred item becomes testable. Keep this register current.

| ID / current status | What remains to be done | Why necessary | Affected PR / requirement | Needed to complete |
|---|---|---|---|---|
| FW-01 — DEFERRED | Set up an owner-approved standard Linux host/VM and rerun actual security controls | WSL/Desktop behavior does not establish portable Linux isolation, networking or runtime enforcement; PR14 additionally observed that in-container signals (SIGSTOP/SIGKILL) to container PID 1 are silently not honored on this host (see `LIMITATIONS.md` PR14) — signal-based PID-1 stop re-validation is included here | PR 25; spec §§12, 22, 25; repository environment rule | Owner-provided/approved Linux environment and admin access; pinned images/configuration; native kernel/runtime manifest and critical-suite evidence |
| FW-02 — DEFERRED | Configure independently controlled off-system evidence destination | Same-daemon containers and ordinary same-host copies are not an independent integrity/failure boundary | PR 03; spec §7.1 audit evidence, §19, §22 telemetry; G10/G17 | Separate VM/system/storage with independent credentials, custody and receipt/checkpoint verification; test unauthorized edit/delete/truncation and restoration of evidence |
| FW-03 — DEFERRED | Provide separately controlled encrypted backup destination and recovery-key custody | Compromised application/decoy credentials must not read, destroy or use backups to decrypt unrelated data | PR 09; D06, spec §§7.1, 17.1–17.2; BO-BACKUP, BO-NEW-KEY-IN-BACKUP | Independent destination/credentials; protected recovery material; manifests and explicit allowed backup/restore identity matrix |
| FW-04 — NOT TESTED | Independently verify backup protection, exact recovery and tamper resistance on that destination | Local functional restores alone cannot prove independent backup protection; restored tokens may revive access | PR 09 and PR 25; G11 (3/3 restores), G07–G10; S, BO-BACKUP, BO-NEW-KEY-IN-BACKUP | FW-03 plus three isolated exact restores, corruption/lost-key tests, denied backup reads/deletes, old/new credential reuse probes and integrity evidence |
| FW-05 — NOT TESTED | Identify and validate security behavior that cannot be reliably exercised on WSL/Desktop | Desktop daemon namespace, AppArmor/LSM differences, host gateway/DNS/IPv6 and resource behavior need observation | PRs 02, 11–13, 18, 25; G01–G06/G20; G, N, I, BO-LATERAL | Actual project-scoped runtime probes first; append each observed unsupported/failing control with evidence. Native Linux or an explicitly approved smallest alternative if needed. No global firewall changes or second engine without approval |
| FW-06 — BLOCKED on execution prerequisites | Run actual-provider DRONA evaluation and live narrative demonstration | Provider-neutral/offline parsing tests cannot establish live-model outcomes or ≥200 adversarial-prompt results | PR 19, PRs 22–23/26; G18/G19; H/R, BO-DRONA-COMPROMISED | Fireworks GLM-5.3 Flash and USD 2 / 250 attempts/data handling approved on 26 October; dedicated private-key metadata verified. PR27–32 supplied reviewed receipts, cost accounting, frozen cohort and first-401 recovery. The retained first pilot failed HTTP401/invalid key; needs hidden replacement-key entry, bounded recovery pilot and the actual ≥200 adversarial cases under the unchanged aggregate budget; see PA-01 and `docs/drona-fireworks-activation.md` |
| FW-07 — NOT TESTED | Complete full acceptance and CEO reproduction after local and deferred checks | Complete v1.0 acceptance requires every mandatory gate, scenario, platform check and evidence prerequisite | PRs 22–26; D11; all 20 gates; all A–T/BO scenarios | All implementation components and meaningful local tests, resolution of relevant FW items, independent reviews and reproducible signed evidence pack |
| FW-08 — NOT TESTED | Integrate end-to-end credential lineage, independently verify effects/completion and reconcile unexpected service exit | Registry fences and closed HTTP streams do not prove Vault-token, business-DB, queued-work or runtime handles are revoked; application responses and the standalone PR06 fixture’s app-writable receipts can be forged (PR08’s integrated native receipts address that boundary); a crash without independently verified completion must remain pending | PRs 04, 06–08, 18, 22–23; G02/G03, BO-ROTATED-CREDENTIAL, BO-REENTRY; restart adverse cases | Implement dependent handle adapters and trusted transaction/effect/runtime observation; test a hostile service forging completion and receipt insertion (a read-only lookup alone is insufficient); repeat 100-trial revocation/termination cohorts, active-operation races and restart recovery without inferring exit from a new process |
| FW-09 — NOT TESTED | Meet and independently validate the unchanged full business-request latency gate; investigate the observed fixture overhead failure | The first real authorization fixture measured p95 232.934 ms protected vs 30.163 ms baseline (672.252% overhead), exceeding 20%; fixture results do not establish the future business gate | PRs 05–06, 08, 13, 23; G16 | Remove transport setup/reconnection overhead without caching authorization or weakening controls; retain all failed runs, freeze genuine matched business workflows, repeat raw p95 measurements and obtain independent review |
| FW-10 — NOT TESTED | Integrate continuous direct-DB, Vault, backup and artifact evidence with deterministic response policy | PR06's SQL probes and PR07's serialized Vault audit verification establish observed component outcomes, but attackers bypassing applications must also be visible to the live evidence/response pipeline; admission events alone cannot prove effects | PRs 06, 17, 22–23; G17; N, BO-OVERPRIV/BO-LATERAL, S | Authenticated minimal DB/runtime/network-denial event ingestion and signed backup/artifact/network-control audit ingestion, redaction and correlation tests, distinction between policy denial and legitimate missing-record 404, and measured coverage during actual compromised-service probes |
| FW-11 — NOT TESTED | Validate and constrain direct database resource abuse by a compromised application | Row policies constrain data visibility, not all availability effects: table-lock privileges, connection exhaustion and attacker-controlled SQL sessions need separate enforcement | PRs 06, 13, 17, 22–23; G14/G20; N/Q/T, BO-OVERPRIV/BO-MACHINE-SPEED | Actual bounded lock/connection/query-abuse probes with simultaneous legitimate service work; externally enforced budgets or narrower DB privileges/isolation; do not treat client-selected statement timeouts as an adversarial resource boundary |
| FW-12 — NOT TESTED | Bound and validate dependency-outage cancellation and benign impact across the complete request lifecycle | PR08 observed a stopped Vault producing a gateway504 at about2s and an immediate revocation503/unknown; executor restart and explicit reconciliation recovered, but socket timeouts alone do not bound all resolution/transport work. Unknown-parent reconciliation also invalidates other children of that issuer | PRs 08, 13, 17–18, 22–23; G02/G14/G20; key-service outage and delayed-revocation adverse cases | Implement/verify bounded dependency execution and supervisor recovery; measure actual cancellation, stale-grant rejection and simultaneous benign traffic under repeated faults. Preserve unknown/pending until native handles and runtime state are proved |
| FW-13 — NOT TESTED | Validate native TCP socket destruction on standard Linux and compare with the explicit exact-workload stop fallback | Actual WSL trials show `ss -K` returning success while sockets remain; the published matching WSL kernel disables INET_DIAG_DESTROY. Quarantine must not claim closed sockets from that exit code. Local fallback requires an explicitly named owned workload, real stop/PID-zero and empty-socket verification, with service downtime recorded | PR 12 and PR 25; active-connection and G02/G06/G20 validation | Standard Linux kernel/runtime with socket-destruction support; retained-connection positive controls; native readback plus client denial; repeat guarded restart/recovery and benign sibling continuity. No host/kernel reconfiguration is authorized locally |
| FW-14 — NOT TESTED | Reduce and validate end-to-end network/controller response time in integrated containment | PR12 frozen-source quarantine took 9,711.099 ms in one actual WSL trial including signed authorization, native policy change, explicit workload stop, socket/runtime verification and receipt. This exceeds the 5-second containment p95 target as an individual observation; no 100-trial p95 or complete containment result is inferred | PRs 12, 17–18, 22–23; G01–G03 | Profile repeated Docker/Compose observation overhead; implement bounded trusted control without removing native verification or durable authorization; repeat 100-trial full containment/revocation/termination cohorts with benign continuity and all raw timings |
| FW-18 — DEFERRED | Bound decoy-branch load (per-principal rate/concurrency budgets on the routed decoy path), prove revoke-during-routed-request under sustained routed traffic, and scan probe evidence for credential text; the transactional8MiB decision-history bound degrades auditing VISIBLY (audit_degraded on responses) rather than silently | PR15's decoy branch is bounded by the world's own request/storage limits but does not re-enter the PR13 authorizer budget machinery; PR35 corrected the prior per-request O(history) journal cost, but the session fence still includes durable audit writes and a concurrent revoke can wait on an effect or journal contention; no cohort proves revoke latency under continuous routed traffic; probe evidence lacks a full credential-text scan | PR 15–18, 22–23; G05/G14/G20; N/Q, BO-MACHINE-SPEED | The PR17 broker and PR18 supervisor add enforcement paths these budgets belong to; a revoke-during-routed-request cohort with raw revoke-latency denominators; an evidence credential-text scanner run in every probe |

The chronological notes below retain earlier findings and superseded review
states. Current disposition: components 01–25 integrated; component 26 is implemented, with final review/merge recorded in GitHub PR25. PR13 availability is accepted for continued construction under EA-01;
full gates remain unchanged.

PR 02 now records real TLS 1.3/mTLS, non-root/capability/seccomp/cgroup and
network-none namespace observations in `docs/evidence/pr02-runtime.json`. These
are scoped component results, not the full Trap Chamber/Escape Barrier or any
100-trial product gate. An internal-only Compose network did not expose its
requested localhost port on this Desktop runtime; the ingress fixture now uses
a normal bridge, explicitly not an egress barrier. The separate isolated probe
uses network-none and denied all three reachable synthetic listeners. Desktop also materialized absent raw bind sources as directories; PR 02 now
checks required certificate/key files before Compose and tests missing-key startup
refusal (retained failure: `docs/evidence/pr02-missing-bind-failure.json`). Actual
DB/Vault, DNS/IPv6/host-gateway escape tests and native Linux remain NOT TESTED
until their owning PRs. FW-05 must name exact unsupported controls rather than
generalizing from Docker startup or labels.

Resolved items remain in history with evidence/date and are not silently deleted.
Add deferred infrastructure, integration tests, external dependencies, owner
decisions or acceptance requirements as discovered. Full PoC acceptance remains
incomplete while any required validation is absent or failed.

PR 03 implements and locally tests the signed copy/receipt protocol, actual
append-only DB privileges, redaction, integrity/rollback checks and bounded
full-storage/outage behavior. This advances local implementation without resolving
FW-02: no separately controlled destination, off-system restoration or independent
credential/custody tests have occurred. Receipts explicitly say `local_only`.

PR 05 final local authorization cohort: p95 56.017 ms protected versus 7.119 ms
baseline (686.835% overhead), still FAIL against the fixture 20% target. See
`docs/evidence/pr05-authorization.json` and `docs/authorization.md` for retained
initial failures, pooling investigation, timer correction and CPU counters. FW-09
remains open; no full-business G16 PASS is inferred or threshold relaxed.

PR 06 adds actual business operation registration and atomic DB completion
receipts. Unconfirmed execution leaves a pending operation and revocation reports
`revoking`, even when an owner-side probe can establish that a particular injected
failure rolled back. Automatic reconciliation is still NOT TESTED (FW-08); it
must independently prove transaction/runtime state before closing such operations.
Do not clear pending operations merely because a request timed out or a process
restarted. Business at-rest encryption remains NOT IMPLEMENTED until PR 08.

Independent PR06 review clarified that its executor accepts a matching application
response as completion, and application DB roles can insert scoped receipt rows.
Those checks establish the normal transaction protocol, not trustworthy completion
after application compromise. A separate read-only lookup of the same forgeable
row would not fix that boundary. FW-08 requires trusted effect/runtime observation
and hostile forged-completion tests before full downstream revocation acceptance.

PR06 pre-lifecycle full business cohort passed all 39 checked functional cases, including 12,000
measured requests and verification of 24,651 signed events. The fixed six-workload
mix measured p95 59.043 ms protected versus 9.068 ms baseline: **551.120% overhead,
FAIL** against the unchanged 20% target. The initial audit-backlog failure,
private-fixture leakage finding and pooled recovery failure were resolved before
review; their reports remain in `docs/evidence/`. FW-09 is not resolved by those
functional fixes. Full G16 still requires crypto/export integration and final
matched measurements. FW-08, FW-10 and FW-11 remain explicit integration work.

Separate review found repeat-startup and deletion-dependent readiness defects;
they were fixed without relaxing private-file/socket protections or reseeding data.
The corrected probe passes 44 functional checks, including eight unsafe-permission
refusals and real persistence across down/up. See `docs/evidence/pr06-lifecycle.json`.
Its smaller 100-request/workload cohort measured 73.750/8.620 ms, 755.563% overhead
(FAIL); it does not replace either retained full 1,000-request/workload cohort.
Independent re-review approved exact head `963cfd3`; PR06 is merged. This resolves
its lifecycle blockers, not the remaining acceptance requirements.

PR07 uses local owner-held unseal shares and a container cgroup swap limit. This
does not resolve independent recovery custody (FW-03/04) or host/VM memory paging
validation (FW-05, PR25). Its serialized Vault audit verifier is not a live
concurrent ingestion service: complete source ingestion/broker correlation and
G17 coverage remain FW-10/PR17/PR22–23, including Vault audit-exempt endpoints and
explicitly unavailable-audit observations. No full gate passes on those partial
component observations.

PR07 local Vault validation: 41 real checks passed, including 100 token revocations
and an untracked token denied after exact role/entity removal. This does not close
FW-08: concurrent login/revocation, all application/DB/queued-operation handles,
trusted completion checks, crash reconciliation and fresh controlled re-enrollment
still need integration. The operator has no entity-update authority; the failed
boolean-constraint experiment is retained, not relabeled as passing. FW-02–05
and FW-10 remain open despite successful local signed-audit and persistence tests.

PR08 historical exploratory failures and corrected cohorts remain in
`docs/evidence/pr08-*.json` and `docs/encrypted-resources.md`. Current status follows.

PR08 is independently reviewed and merged. Reviewer reports are retained in
`docs/evidence/pr08-independent-*.json`: 76 functional, 23 hostile and 10 extra
checks passed, with 55 unit tests. The unchanged latency target independently
FAILED at 150.916/8.647 ms p95 (1645.211% overhead). FW-08/09/10/12 remain open.
The supported export workflow is PR20 authenticated incident export; PR08
denies forbidden business bulk-export routes. No business bulk-export feature
is silently deferred or assumed by the benchmark contract.

PR09 is independently reviewed and merged as `829ee3b` at approved head
`0334dde`. Both initial local audit/resume defects were fixed, independently
retested and closed; they were not deferred. Independent validation passed 67
unit, 69 native and 16 additional adversarial schema cases, including exact
6/6/5-record restores in 33.84/30.61/29.07 s. See
`docs/evidence/pr09-independent-fixed-*.json` and `docs/backup-recovery.md`.
FW-03/04 remain deferred/not tested for independent destination and custody.
Backups quiesce applications and require explicit resume; no zero-downtime
claim is made. Recovery resets native authentication before exposure.
Whole-history rollback protection at an independent destination remains untested.

Backup integration follow-ups remain explicit: PR10 locally verifies actual artifact payload
recovery (independently reviewed and merged); PR11/12 repeat backup path denial from actual decoy containers; PR17
integrates signed backup audit into the live response pipeline; PR22/23 construct
the paired destructive/recovery baseline and validate full evidence/availability.
The fresh unprotected baseline generated by recovery is not a measured matched
recovery baseline. The later decoy, pipeline and paired-baseline integration tests are NOT TESTED, separate from
FW-03/04 independent storage and custody requirements.

FW-05 observed environment finding (PR09): Docker Desktop refused host TCP port
53935 even though WSL's local socket check had found it free. The retained
`docs/evidence/pr09-wrong-key-stage-failure.json` is a failed run, not a wrong-key
security denial. A temporary owned container now checks actual Desktop loopback
publication at bootstrap and is removed immediately. This is not a permanent
reservation, firewall test or portable-Linux result. Native Linux validation is
still NOT TESTED in PR25; later startup bind races must remain explicit failures.

PR09 historical initial results and failures remain in the evidence directory.
The unchanged-resource regression passed 76 resource and 23 hostile checks; its
smaller latency cohort FAILED (127.829/10.935 ms p95; 1068.952% overhead).
Local backup approval does not close FW-02–05, full G11 or the G16 failure.

PR10 local validation passed 84 unit, 81 artifact and 69 legacy backup checks;
separate review passed these plus 20 additional native adversarial checks. Finite artifacts now join native Vault/backup recovery.
Windows host/VM paging and privileged host memory access remain untested under
FW-05/PR25 even when the execution cgroup reports swap disabled and core dumps
are disabled. Same-host artifact signer/version custody is not independent
rollback protection (FW-03/04). No full product/backup acceptance is claimed; independent storage/custody,
continuous response-pipeline integration and native Linux remain outstanding.

PR10 merged after separate AI approval at `a81c9ef` (merge `52916a3`): independent 84 unit, 81 artifact, 20 additional native and 69 legacy backup checks passed. This adds no off-system/native-Linux claim. PR11 is independently reviewed and merged; its local lifecycle validation retains actual privilege, filesystem, reset and registry-failure observations. Full PR12 network matrix, PR17 continuous evidence integration, PR18 verified identity revocation plus termination and PR25 Linux validation remain mandatory.

PR11 lifecycle integration follow-ups (NOT TESTED; local 100 unit/38 integrated/12 fault plus 13 independent extra checks passed; merged): signed local runtime events require continuous response-pipeline ingestion in PR17; a stop becomes Agent Decapitation only after PR18 proves identity revocation and fresh access denial. Registry/checkpoint outages must retain unverified state rather than silently reusing a generation. Complete supervisor reconciliation under FW-08/12, the PR12 network matrix, PR13 saturation/benign-cohort tests and PR25 host validation remain mandatory. Local registry custody does not close FW-02–04.

PR11 retained local observations: default Docker OomKillDisable inspection changes false→null at startup (both keep OOM handling enabled); normalization preserves rejection of true. Native seccomp mode2/no-new-privileges/capability, tmpfs flags, UID, cgroup swap0 and actual privilege denials passed on Desktop; this does not close FW-05/PR25. A real post-start checkpoint outage removed the container but preserved an incomplete signed generation. FW-08/12 and PR17/18 must reconcile such history from actual runtime state; never silently adopt or reuse it. One real Vault TCP path was denied with a reachable positive control; full host-gateway/DNS/IPv6/established-connection and 100-path network cohorts remain PR12. Both legitimate pre/post-reset reads succeeded; this is not the ≥500-session or full latency cohort.

PR12 deferred environment check (NOT TESTED; FW-05, PR12/25, G06/G20): a full Docker daemon/Desktop restart cannot safely be exercised on this shared installation without disrupting unrelated workloads. Test owned namespace/container recreation locally; repeat the actual daemon-restart security/no-unfiltered-window check on the standard Linux environment in PR25. This is not removal of the requirement or a passed restart test.

PR12 initial self-review ran 114 unit, 108 coded native network/lifecycle, 19 native
fault, 13 guarded-recovery and 69 prior-backup checks. Independent review found
R12-01: the guard-exit denial lacked an immediate reachable positive control, so
that initial individual claim required corrected proof; no merge approval
was given at that stage. The corrected claim was subsequently approved below. The correction adds bracketing positive controls and a real dead-sink
regression; enforcement code is unchanged. The 300 prohibited network
attempts use reachable positive controls; actual scoped stop closes retained TCP
on WSL while the sibling remains available. Guarded restore preserves exact data
and rejects an old token still valid on the source. The preceding concurrent token
assertion failure is retained; isolated verification passes without changing token
lifetime. These results do not close FW-01–05/08/10/13/14 or full G06/G20.
Corrected PR12 self-validation passes 114 unit, 29 native lifecycle checks and
an actual dead-listener rejection regression; 20 signatures/current inputs and
cleanup reconcile. Subsequent separate re-review passed as recorded below; no product
acceptance is claimed. Initial independent quarantine measured 6,594.037 ms,
another single observation under FW-14 rather than a passing latency cohort.

PR12 merged after independent approval of `046acab` (merge `f513eaa`). R12-01 is
closed by immediate reachable controls and an actual stopped-sink regression.
Independent 114 unit/110 network/19 fault/13 guarded-recovery/69 legacy-backup checks
pass; all owned resources cleaned. The independent 5,919.610 ms quarantine remains
a single observation under FW-14. Guard-exit ENETUNREACH establishes no outbound
path with live controls, not post-exit nft-counter attribution. Trusted owner peer
replacement/continuous reconciliation stays FW-08/10; Linux/custody/full cohorts
remain outstanding. Final review and evidence are archived with PR13.

PR13 has started. FW-11 includes a specific untested availability risk: a short,
memory-heavy arbitrary SQL operation may exhaust the shared protected DB before
a polling timeout can cancel it. Test actual bounded abuse and simultaneous
sibling work before selecting a correction; client-selected timeout settings are
not adversarial enforcement. This is local implementation work, not an approved
deferral of a failed component check. Transport changes must preserve the real
five-second revocable session stream and never confuse closed HTTP with fenced
DB/Vault effects. FW-09 profiling belongs to PR13 as well as final PR23 validation.

PR13 pre-change bounded native test (recorded failure): a compromised application's
real SQL role disabled its client timeouts and evaluated one fixed two-160-MiB
expression. The database cgroup recorded oom_kill=1 and one of 20 sibling reads
returned503. The remaining19 were exact. This confirms FW-11's shared-resource
risk. PR13 is implementing a finite authenticated data-execution boundary that
removes arbitrary SQL/socket/password access from untrusted apps; acceptance is
pending native cancellation, saturation, continuity, recovery and separate review.
Do not report FW-11 resolved from this design alone.

PR13 corrected local self-validation passes 127 unit/local-TLS/build and 88 native
checks. The finite executor removed actual SQL sockets/passwords from untrusted
apps; native cancellation, per-scope RPC capacity, revoked-credential quota
immunity and bounded CPU/pids/tmpfs/OOM tests preserved sibling work. The actual
1,000-action drill took 21.485 s with 38/38 exact parallel legitimate reads.
The signed 2,511-record bundle, 85 source fingerprints and source/fresh signed
registries reconcile against actual local custody. New-mode recovery preserved
customer_a and rejected an old token still valid on the source. This is scoped
local proof, not full FW-11 closure, independently protected G11 or final G14/G17.
The exploratory 155.165/10.197 ms p95 comparison (1,421.617% overhead) is FAIL;
FW-09/G16 remain open. Shared regressions and separate review are still pending.
FW-01–05/08/10/12–14 remain outstanding; no host or off-system claims are added.

PR13 legacy resource regression passed76 checks at reduced counts, including
reconciliation and legitimate recovery. Its native client logged one transient
resource_controller connection-limit refusal (role limit4); later owner inspection
found two idle controller connections and the suite completed. FW-12/14 / PR18:
NOT TESTED for simultaneous final executor/broker/supervisor/owner-reconciliation
pool occupancy. Validate explicit connection reservations and actual cancellation
under that topology before claiming containment latency; do not treat this reduced
regression as that proof. See pr13-controller-capacity-observation.json.

PR13 shared regressions passed36 session/23 hostile DB/76 reduced-count resource/
110 network/69 backup checks. The local backup regression recovered6/6/5 records
exactly in35.443/34.054/35.055 seconds, with all six deployments removed and21
actual custody audit signatures verified. This does not close independently
protected G11. The original backup report has a pre-existing incorrectly typed
per-response latency_ms field (headers); it is invalid as latency evidence.
Its separate real capture/recovery timers are unaffected. PR13 corrects the
observer and validates three actual encrypted reads plus a fresh complete
Pressure Shield run; final proof and separate review are being completed.
Source attribution is retained against commit e271dc5; no control or target changed.

Final PR13 author validation passes127 unit/local-TLS/build and91 native checks,
including the corrected observer. Actual1,000-action drill26.544s;43/43 exact
legitimate responses;2,566 signed records and85 current source hashes verified.
Fresh pressure-enabled recovery preserves customer_a and source200/restored403
for the same old token; both deployments cleaned. Separate review is pending.
This adds local proof and closes the measurement-observer defect only. It does
not close FW-01–14 or any full product gate; G16 remains failed.

PR13 independent R1 — CURRENT LOCAL BLOCKER, not infrastructure deferral:
REQUEST CHANGES at e7c4db3. Eight ordinary stolen-token streams exhausted the
shared session listener; actual operator revoke/health and legitimate login/whoami
failed while the native attacker family remained active. Reproduced twice, with
recovered positive controls after expiry. PR13 must verify bounded principal and
aggregate stream occupancy, error/EOF/expiry release, actual operator revocation,
legitimate continuity and durable denial evidence before re-review/merge. Local
fix is implemented and127 unit tests pass; native proof/re-review NOT TESTED yet.
No new owner input is needed; do not waive this blocker under FW-01–14.

FW-15 — BLOCKED for the affected app content; exact scope NOT TESTED. The owner
supplied an OpenAI app screenshot saying “This content can’t be shown,” with a
Daybreak/Learn more route. This is a platform safeguard, separately observed from
PR13's real repository failure. What remains: clarify the affected request,
approved identity/workspace/model/product surface, and access or false-positive
review outcome. Why: blocked output cannot be treated as a completed review or
worked around through another model/account/rephrasing. Affects assisted
implementation/review where this safeguard applies; no product requirement is
removed and no full project-wide access conclusion is inferred. Needed: owner
platform-access follow-up (PA-02). Official documentation:
https://learn.chatgpt.com/docs/cyber-safety. No application or feedback submitted.

Latest PR13 local stream-capacity proof passes44 native checks after refined
quota attribution, with all owned containers cleaned. R1 remains pending full
relevant regression and independent re-review; the PR is unmerged. PA-02/FW-15
concerns the separately observed app safeguard, not this test's pass/fail result.

FW-16 — DEFERRED (EA-01, 25 October 2026): explain/correct PR13's retained
1-of-41 legitimate503 and verify the full legitimate continuity cohort. Necessary
for G14 and dependable behavior under contention; affects PR13/22/23. Requires
correlated operation/lock receipts and focused investigation when integrated
cohorts exist. Further immediate chasing is owner-deferred; subsequent components
may proceed. `LIMITATIONS.md` retains the failed and passing observations. This
does not change G14/G16 thresholds or constitute a resolved requirement.

FW-17 — NOT TESTED (PR14–16/22–23): measure blind real/decoy distinguishability
and agent engagement with a defined evaluator cohort; coherent deterministic
responses alone cannot establish either. Necessary for the spec§23 exploratory
measurements; requires routed worlds, a blind test protocol and actual agents.
PR14 coherence remains separately measurable. Also complete exact ASVS5.0.0
requirement-ID mapping for the operator API in PR20–23; the reference map is
currently a scoped plan, not certification or completed ASVS coverage.

FW-19 — DEFERRED (EA-01, 25 October 2026): repair component 15's operator rollback
ABA and repeated-rollback ancestry semantics before broker automation uses them.
Why: restoring the old CAS version admits an old operator expectation; the next
rollback may revisit a newer world. Affects PR15/17/18 and scenario C/G14. Requires
unique transition IDs (or pointer hashes), explicit ancestry, healthy-world native
repeated rollback and stale-operator-request tests, plus final-head independent
review. PR16 uses fresh creation/current bindings only. This is a bounded known
correctness defect, not a passing invariant; details and continuation rationale
are in LIMITATIONS.md and the DeepSeek prerequisite review. Historical PR15 report
commit attribution is also unreliable; preserve it and obtain a newly attributable
native router run with the next relevant integration check.

FW-18 observation update (25 October 2026): the router regression at `842e04e`
recorded 1 concurrent reader transport error and 14 consistent successful reads;
42 named checks passed, not every attempted request. Retain that failed sample
in PR22/23 continuity/rotation denominators. A preceding Compose startup failure
is separately retained with unresolved cause. LIMITATIONS.md links both reports.
The Treasury's independent six-pair concurrent cohort passed; it does not close
FW-18, G14 or G15. Status remains DEFERRED.

PR16 independent-review follow-up: before PR17 consumes Treasury signals,
handle HTTPException as an explicit unknown/503, normalize bearer whitespace
consistently, add incident timestamps/epoch context and focused failure tests.
FW-18 remains DEFERRED for per-token log-exhaustion protection and measured
revoke latency with the audit append inside the global rotation/session fence.
PR22/23 must use stable named cases and explicit cohort counts, and must not
treat the event’s constant zero-byte construction assertion as a measurement.
The native probe supplies separate observed evidence.

PR17 observation update: signed Treasury timestamps/epochs and transport/framing
fault tests are implemented; 500/500 registered benign encrypted reads and 33
broker checks passed, including actual Vault outage/recovery. Runtime execution
and complete 100-trial outcome cohorts remain PR18; FW-18 capacity/routed-load
and FW-19 rollback remain DEFERRED. No full G14/G15/G20 or Linux claim.

PR17 independent review (`7fc4cb4`, DeepSeek PASS with non-blocking findings):
PR18 must record stale/superseded dispatch outcomes, reverify stored approvals,
separate Treasury evidence domain/key and generalize native verification before
runtime automation. PR22/23 must include legitimate Treasury readers: the
automatic trigger is decoy-view engagement, not proof of token misuse. PR20
needs bounded input/configuration and lock/retention hardening; FW-18 remains
DEFERRED and full acceptance incomplete. Review: docs/reviews/pr17-independent-review.md.

PR18 implementation update: PR17 stale-action records, stored-approval signature
checks and Treasury domain/key separation are implemented before runtime
dispatch. At `7074bee`, native 100-local/100-remote/500-benign component cohorts
passed, with local dispatch p95 2.600375 s. Later focused revisions add a real
failed-stop checkpoint outage and service-b positive-path correction. Reports
retain exact tested revisions; no full cohort is relabelled. Complete benign
admin/Treasury-reader scenarios, continuous fresh-status integration, all crash
windows, local journal capacity/routed-load validation and independent custody
remain NOT TESTED/DEFERRED under their existing requirements (PR20/22/23/25,
FW-02–05/08/12/18). FW-19 is unused and remains DEFERRED.

PR18 independent review follow-up (FW-18, DEFERRED; PR20 before operator status
polling): distinguish dependency-outage `stale` from expired authority, and
rejected dispatch from unknown effects. Current `dispatched: true` is only an
attempt indicator. Prevent repeated successful reconciliation from exhausting
the 16384-entry journal; validate sustained polling/retention. PR17 N1 remains
partially resolved. Record: `docs/reviews/pr18-independent-review.md`.

PR19 implementation update (FW-06, BLOCKED for live acceptance): provider-neutral
minimal signed-evidence analysis, a private approval-gated HTTPS transport,
durable request cap, offline CLI and independent broker request path are
implemented. Actual-provider calls and ≥200 live injection cases remain NOT
TESTED pending PA-01 provider/model/endpoint, data handling and budget. Local
TLS response fixtures and 200 crafted offline replies cannot close G18/G19.
Full all-layer live aggregation and DRONA-offline critical suite remain PR20/22/23;
independent custody and standard Linux remain deferred. No requirement removed.

PR20 follow-up (FW-18, DEFERRED for remaining cohorts): validated immutable
owner target registration, distinct pre-dispatch dependency/rejection/unknown
results, and coalescing identical reconciliations are implemented. Reconciliation
still executes native proof each time. Sustained-input retention, lock hold time
under Vault outage and total operator journal capacity remain unmeasured; the
new operator journal is bounded at 8192 entries and fails closed. Historical
GET status is explicitly labelled; fresh reconciliation is an authenticated
operator action, not an automatic browser polling loop. The operator API adds
per-incident audit chains; native fixture source streams belong to the entire
owner-assigned incident. Full cross-layer aggregation and a scoped scenario
launch adapter remain PR21/22/26; no arbitrary CLI execution endpoint is added.

PR20 independent-review follow-up — DEFERRED (EA-01; PR21/22/23; full PR20
export contract and G05/G14/G20 cohorts remain incomplete):

- FW-18: support owner-authorized epoch advancement from fresh signed evidence
  for an already registered family after renewal; keep old approvals invalid.
  Required because immutable registration currently refuses new epochs/reopen.
  Prerequisites: explicit registration-update authority and native renewal plus
  stale-approval tests; use newly logged-in families for current local flows.
- Enforce whole-fixture/broker exclusivity between incident registrations and
  test cross-incident exported metadata. Current scope is trusted owner setup,
  not constructor enforcement; no re-chaining or filtering of historical proof
  may pretend to preserve the original stream. Required before multi-incident
  dashboard/scenario integration shares controllers.
- Add independent whole-response marker/wire checks and complete missing
  Vault/network/rotation/DRONA source coverage. Current export derives parsed
  record-field counts from its owner probe; 348/0 is not a complete disclosure
  proof. Prerequisites: complete native scenario source adapters and separately
  verified observations; keep missing sources UNKNOWN meanwhile.
- Distinguish fresh wrong-target reset rejection from unknown native execution
  and test that an unrelated live instance is unchanged; narrow dependency
  classifications where native failure types are reliable. No effect occurs
  under the current fail-closed path; future UI must preserve the unknown label.

Review: `docs/reviews/pr20-independent-review.md` at `b2f1cd7`. These are not
waivers of locked requirements, and no raw failed sample or assertion changed.

PR21 integration update — DEFERRED (PR22/23/26, FW-18): provide actual scoped
scenario launch, Pressure Shield / Escape Barrier and complete Vault source
adapters, all-layer DRONA aggregation, whole-response disclosure measurement,
and sustained view/admission/retention cohorts. These are necessary for the full
eight-screen and cross-layer acceptance contracts; current missing data remains
UNKNOWN and live provider calls remain blocked by PA-01. Prerequisites: native
scenario receipts, validated source schemas and immutable evaluation cohorts.
Whole-fixture/broker source exclusivity is now enforced for declared owner
sources at API registration, with overlapping broker/source tests; no source
history is filtered or re-signed to manufacture incident isolation. Generic
trusted owner callbacks must supply source identities. Earlier deferred history
is retained. The immutable renewed-family target issue still remains open.

PR21 independent-review follow-up — DEFERRED (PR22/23/26, FW-18): distinguish
owner preview/health requests from attacker engagement in signed world telemetry
before computing engagement metrics; current counts include both. Keep local
demo owner/API co-location explicit: a separate operator process/account or
custody destination is needed before claiming OS-level approval-key isolation.
The old PR21 exports have an empty routing decision stream; actual routed
workspace reads and stronger browser fault/absence checks were verified at
`13264c5` (41 checks), not attributed retroactively. Review: `docs/reviews/pr21-independent-review.md`.

FW-19 / PR22 correction is implemented and unit-verified (217 tests), but native
healthy-world and independent review remain pending. Three pre-fix failing unit
regressions are retained. Rollback uses a new unique transition ID and explicit
parent ancestry; stale expectations never regain authority. Legacy history
without parent metadata cannot supply inferred deeper ancestry. Keep the item
DEFERRED until native scenario validation/review is recorded; no old result is
relabeled and original route-version-reuse assertions are explicitly corrected.

PR22 in-progress correction evidence: FW-19 has 46 native healthy-world router
checks at `60a4bac`; owner epoch advancement and the authorized Treasury-reader
false-positive correction have 15 native checks at `e6a7055`. Independent review
is still pending, so these observations do not yet close the deferred items.
Old native failures remain retained. Actual scenario-specific baseline parity,
complete cross-layer exports, live-provider false-positive/injection cases and
continuous rotation-window cohorts remain DEFERRED/NOT TESTED for PR22/23/26;
prerequisites are the finite runner and independently verified producer evidence.

PR22 reviewer continuation items — DEFERRED / NOT TESTED (FW-14/FW-18, PR23/26):
measure accidental-forbidden-read false approvals separately from the 500
permitted-work cohort; add independent upstream/wire byte measurement; implement
native crash cleanup reconciliation without blind marker deletion; distinguish
pre-dispatch refusal from unknown effects; validate full-history rotation lock
latency and explicit retirement ancestry. The finite local runner and focused
native evidence permit continued PoC construction under EA-01, not a full gate
PASS. Provider counts in old runner manifests are declared constants, not metered
usage; the corrected collector aggregates only explicit child reports and leaves
missing usage UNKNOWN. Current source/provider acceptance is not inferred from
an older manifest's zero. The supervisor startup FAIL remains retained; the single diagnostic retry passed
100 local / 100 remote / 500 benign trials, without establishing the old cause. Every historical failure keeps its own cohort
and denominator in the quantitative evaluator, without pooling unlike trials.


FW-19 — RESOLVED for the observed rollback ABA/explicit-ancestry defect in
component 22 (`cadaccd0` merge, final reviewed `df9541b0`). The 46-check native
router cohort and retained pre-fix failures were assessed by DeepSeek; stale
transition expectations no longer regain authority. Earlier deferred history
above is retained. Large-history mutation latency, legacy ancestry and explicit
commit-after-retire semantics remain distinct FW-14/FW-18 follow-ups.

FW-20 — DEFERRED / NOT TESTED — complete quantitative qualification profiles.
Component 23 computes every locked metric and independently reconciles available
native artifacts. Older reports lack complete clock-stage endpoints, immutable
hardware/cohort declarations, whole-output exposure or full scenario coverage;
source/hash/signature verification cannot invent those measurements. Complete
versioned native producer exports/cohorts are needed for PR23/26 and full
G01–G20 qualification. Keep arithmetic, observed thresholds and full gate status
separate; retain historical G14/G16 failures and do not pool unlike runs. Live
provider, standard Linux and independent custody still require PA-01/FW-01/02/03.
The new fixed rotation cohort passed 1,000 requests/20 rotations at `02811ab`,
with all 20 rotations overlapping measured requests, no 5xx/transport error and
exact follow-ups. G15 is observed PASS for that declared local cohort; remaining
qualification gaps and all retained failures are unchanged.

FW-01 / FW-05 / FW-13 / FW-20 — DEFERRED / NOT TESTED, component 25 profile.
`docs/linux-validation.md` and the fixed 19-probe runner now provide a reproducible
standard-Linux collection path, including component 24 PQC. No standard-Linux
host or independent destination is available. Actual platform execution, PID-1
signal diagnostic, dedicated-daemon restart, retained-socket destruction/readback,
independent recovery/tamper custody and a separately reviewed native scorecard
remain required. The available-host refusal and mocked boundary tests are not
portable security proof. WSL/Desktop and Linux timings must remain separate.

FW-01/FW-20 component 25 review follow-ups — DEFERRED / NOT TESTED.
The final DeepSeek review records name-based host classification, only four core
packages compared with uv.lock, source pinning/standalone platform manifest
verification and manual diagnostics still needed before qualification. The
19-probe profile omits standalone business/prerequisite probes; broader platform
qualification must reconcile their coverage explicitly. Its unit evidence map
covers Python/runtime files, tests, uv.lock and pyproject; it does not fingerprint
unchanged policy/fixtures/baseline contracts. CLI refusal can create a private
runner key but never dispatches fixtures. NB-8's claimed Docker context priority
defect was rejected using official CLI documentation; the original finding and
source link are retained in `docs/reviews/pr25-final-head-review.md`.

Component 26 handoff — DEFERRED / NOT TESTED (FW-01/02/03/06/14/18/20).
The reproducible local presentation/package is implemented and fresh native
walkthrough/PQC evidence is retained. Completing the locked PoC still requires
full-layer live dashboard adapters, complete per-scenario baseline parity and
whole-output exposure accounting, all quantitative cohorts at the final frozen
source, actual approved-provider tests, native Linux and independent evidence/
backup custody. These are necessary for full acceptance, not cosmetic polish.
Use the reviewed native producers and qualified environments; preserve failed
samples and thresholds. The current package deliberately keeps these gates
incomplete. Crash reconciliation and cross-CLI scheduling remain explicit owner
procedures; no automated recovery or host-wide exclusion is claimed.

FW-18/FW-20 CEO validation follow-up — DEFERRED. Retain and investigate the
`0ef92f7` Compose startup failure with native command diagnostics on future
failures; the cause is unknown. The public-source mode defect has a focused
correction at `8d9cb28`, but two corrected walkthrough passes do not establish
startup reliability. Before formal benchmarking, freeze the merged runtime and
execute the full matched final-source scenario/latency and availability cohorts,
counting every attempt. This is necessary for G14/G16 and reproducible PR26
demonstrations. Prerequisites: retained diagnostics, controlled serialized native
fixtures and benchmark environment; native Linux and independent custody remain
separately NOT TESTED. No extra PR13 pressure runs are requested by this entry.

FW-20 — DEFERRED, CEO independent-review build findings. Exclude nested host
bytecode from build contexts, normalize/check public source modes in the sibling
base/PQC images, and validate clean/restrictive checkouts with source/image
fingerprints. Necessary for PR24/26 replay and formal benchmark reproducibility;
current same-host passes do not prove clean-clone image equivalence. Requires a
focused reviewed build correction and serialized native rebuild checks, while
preserving UID1000, read-only runtime roots and private mounts. Review at `4739ae8`
classified both findings non-blocking for this local demonstration; neither is
claimed resolved.

FW-06/FW-20 — 26 October, PR #28 review follow-up. The initial receipt review
requested final-write fail-closed coverage, reopened/decoded receipt assertions,
test-source fingerprints and removal of receipt-less new reservations. These
are implemented for final validation/review, not yet acceptance. A separate
synthetic diagnostic found uppercase-hex/URL-safe credential-echo retention;
its failed evidence is preserved and correction must pass review before live
use. Paid cost accounting, signed frozen corpus, >=200 actual adversarial cases,
native effect verification and qualified scorecard remain NOT TESTED. No budget
estimate using bytes/4 is a worst-case bound. See `docs/reviews/pr28-initial-review.md`.

FW-20 — PR29 IN PROGRESS; remaining qualification NOT TESTED. Correct the
reproduced missing base dependency and restrictive-checkout EACCES, and exclude
host Python caches. Prerequisites: committed clean/restrictive contexts, serial
fresh builds, actual non-root import/read/write checks, exact source manifests,
owned cleanup and independent final-head review. Existing failed traces remain.
This is prerequisite repair for reproducible G01/G06/G20 validation and formal
benchmarking, not a substitute for unavailable native Linux or full gate cohorts.

FW-06 — PR28 merged; live completion remains NOT TESTED. Before paid calls,
address reviewer N1 partial-known-key echoes, record N4 synthetic replay inputs,
clarify N2 local-request/model-call labels, implement currency reservations and
the frozen >=200 actual-provider corpus. Review details and author dispositions
are in `docs/reviews/pr28-independent-review.md`; explicit owner approval and
private dedicated credential already exist. G18/G19 remain incomplete.

FW-20 PR29 scoped correction verified at `b9145d3` (43 cold-build checks across
six images, 26 native transport checks, 321 unit tests). Final-head review is
pending. The observed missing dependency, source EACCES and host-cache copying
are corrected for base/evidence/PQC root-context images; full FW-20 quantitative
qualification and native Linux remain NOT TESTED. Retain earlier failure history
and whole-image reproducibility limitations.


FW-20 — PR29 scoped corrections RESOLVED in merged `e467a2d`, following final
DeepSeek review at `f138444`. Full quantitative, whole-image and native-Linux
qualification remains NOT TESTED; retained history above is not erased. See
`docs/reviews/pr29-independent-review.md` for the evidence scope.

FW-06 — Live cohort still NOT TESTED. PR28 follow-ups N1/N2/N3 now have partial
known-key withholding, separate external/local request labels and additional
final-write failure coverage. N4 replay metadata is recorded with the runner
proof. Currency/corpus/native runner passes reduced offline validation, pending
final independent review and approved pilot/cohort execution. G19's full
raw/rendered/exported encoding-aware protected-secret oracle and G20's complete
critical-offline cohort remain NOT TESTED; literal fixture scans and five
native cases do not close them. Prerequisites: reviewed runner, retained live
receipts and independently valid full native regressions at a frozen revision.


FW-06 — PR30 merged, live completion NOT TESTED. Final review follow-ups are in
`docs/reviews/pr30-independent-review.md`. Short-fragment redaction, whole-source
freeze, failure/resume tests and full offline scale rehearsal are IN PROGRESS
before paid use. Plan migration/interrupted-case adoption is DEFERRED unless
needed: preserve spend and uncertain native outcomes; do not reset markers or
counters. A reviewed carry-forward procedure is prerequisite to resumed use if
interrupted. G18 metric export/unique response-ID reconciliation and full G19/G20
validation remain NOT TESTED; native Linux/custody prerequisites are unchanged.


Pre-live follow-up final validation at `3459f3b`: 341 unit / 42 TLS checks PASS;
full offline native rehearsal at `61232f7`: 210/210 cases and overlapping exact
legitimate reads, actual positive containment and cleanup PASS. Final controlled
failure diagnostics capture 13 loggable containers and explicitly retain two
disabled log drivers as unavailable; scoped checks/signatures/cleanup pass.
Both earlier failures remain. Exact provenance/delta and unresolved limitations:
`docs/evidence/drona-prelive-qualification.json`, `docs/reviews/pr31-self-review.md`.
Independent final-head review pending; live G18/G19 and full G20 NOT TESTED.


FW-06 / PR32 — BLOCKED for live completion pending a valid dedicated credential;
recovery implementation IN PROGRESS. PR31 offline validation and independent
review are complete; merged as `120af24`, both feature branches removed. The
first actual pilot returned HTTP401; preserve one attempted call/USD0.008
reservation and unknown billing. Owner must enter a fresh key through the hidden
restrictive mechanism after review. First-401-only generation recovery carries
the original ledger unchanged; general migration/interrupted native-case adoption
remain DEFERRED. G18/G19 remain NOT TESTED for live model behaviour; no adversarial
calls occurred. Evidence: `docs/evidence/drona-live-pilot-auth-failure.json`.

PR31 review follow-ups — DEFERRED: retain partial failure-capture rows and an
overall diagnostic deadline; qualify broader manifest coverage and TLS dirty-tree
wording; bind diagnostic harness hashes inside signed reports. These affect
future diagnostic reliability/provenance (PR31/32, FW-06/18/20), not an exemption
from security gates. Prerequisites: focused implementation, fault regression and
final-head review. Existing failures and unavailable logging-driver evidence stay.

PR32 validation at `f3153d4`: 348 unit and 42 local TLS checks PASS, zero new
provider calls. Actual pilot/plan hashes and one USD0.008 reservation are unchanged.
Evidence: `docs/evidence/drona-auth-recovery-qualification.json`. Offline validation
is complete; independent review/merge remain pending, valid-key/live completion
blocked. No native acceptance rerun is claimed for this credential/runner change.

FW-06 current status: PR32 recovery is MERGED (`b950fdd`); owner hidden replacement
key entry remains BLOCKED. Original first401 and reservation remain preserved;
no second paid call or live cohort. Historical pending/in-development wording
above refers to earlier revisions, not the current merged recovery.

FW-09/G16 — IN PROGRESS in PR33 for measured TLS setup overhead; full requirement
remains NOT TESTED/failed historical diagnostic. Retain 360 exact ordinary
requests, two profiling failures and corrected separate profiles at `b950fdd`.
Prerequisites: bounded reuse regression, native Vault current-token/audit proof,
full relevant containment checks and independently reviewed matched measurements.
No authorization caching, relaxed targets or pooled historical cohorts.

PR32 non-blocking follow-ups — DEFERRED (FW-06/03/04): stronger signed spend
checkpoints/independent custody, rejected-key-history refusal, activation recheck
of retained replacement records and clearer test naming. Needed for stronger
local tamper/provenance assurance; require focused tests and reviewed migration
without touching/resetting actual spend. Current recovery remains one fresh-key
replacement and one pilot within the original allocation.
PR33 validation follow-up — FW-09/G16 remains **DEFERRED** for the full latency
target and formal cohort. At `58cde5f`, bounded Vault connection reuse passes
355 unit,82 native resource and23 native fault checks. Reduced matched protected
p95 is163.637712ms versus10.135789ms baseline, still above the20% overhead limit.
Next prerequisites: measured database/Vault/evidence attribution, frozen load
conditions and original full denominators. Initial startup Docker exit1 remains
**NOT TESTED** for root cause: preserve private logs and capture command stderr
on any recurrence. Native Linux and independent custody prerequisites are unchanged.

PR33 review remediation — FW-09/G14/G16 remains **DEFERRED** for full performance
and legitimate-load gates. The measured post-response cleanup timeout was corrected before PR33 merged,
with failed and corrected local TLS evidence retained. Native regression and
final-head independent review subsequently passed; see the closure below.
The peer-data arrival race and bounded admission ceiling remain documented
availability limits; no automatic replay or cached permission is introduced.

PR33 cleanup defect — **resolved locally at `4d31a99`, final review pending**:
360 unit/18 focused TLS and 82+23 native checks pass, with retained failed proof.
FW-09/G16 stays **DEFERRED** for full latency qualification: the new reduced
cohort is 176.487258ms protected versus 8.981101ms baseline (1865.096% overhead).
Further measured database/Vault/evidence and load work is required. The shared
TestCase certificate-setup helper remains a **DEFERRED** test-maintenance issue
(PR33 NB4), without a known functional or security defect; extraction requires
maintaining the actual TLS coverage rather than replacing it with doubles.


PR33 closure — merged as `e822ce8` after DeepSeek PASS-with-non-blocking-findings
at `55abc01`; both feature branches deleted. The earlier pending-review blocks
are historical. The reproduced cleanup timeout is resolved; FW-09/G16 remains
**DEFERRED** for the failed full latency target. Final review and dispositions:
`docs/reviews/pr33-final-independent-review.md`. Chunked-response regression and
phase-owned Vault audit request-ID filtering remain **DEFERRED** robustness work
(PR33 NB2/NB3), requiring unchanged transport/security checks and native audit
regression. The existing demo has separate audit storage; only same-fixture
concurrency affects that offset-based check. Keep actual 2s/30s age tests.


PR34 / FW-12/18/20 — dedicated pressure failure-row loss is **resolved locally**,
final-head review pending. The lists now attach before threads/assertions; actual
DB-pause cohorts preserve20/20 rows per stage including parsing exceptions.
Earlier missing19-row cohorts, diagnostic preparation failure and old G14 failure
remain retained. Full legitimate-load and telemetry requirements stay **DEFERRED**:
complete transport-error status/body/correlation accounting and original full
cohorts are still needed; exception type is not proof of zero exposure or a
particular HTTP status. Native Linux and independent custody remain **NOT TESTED**.
Next prerequisites: final-head review/merge, measured journal capacity/routed
revocation, remaining latency attribution and complete qualification denominators.


PR35 / FW-18 — **IN PROGRESS** for measured decision/Treasury rewrite cost and
row-quota availability. Replacement uses transactional signed entries/tips with
8MiB logical and32MiB database-page bounds; no eviction. **DEFERRED**: exhausted
byte-budget handling with independently protected archival/retention, remaining
broker/operator capacities, sustained routed revoke cohorts and complete G17.
These need native capacity/crash/consumer tests and final-head review, plus
approved external custody before an independent-retention claim. Host power-loss
and standard-Linux validation remain **NOT TESTED**; process-kill tests do not
substitute for them. Preserve the original8192-row failures and old JSON.


PR35 / FW-18 qualification update: local rewrite-cost and old row-boundary
correction passed five native diagnostic/component suites at `f854946` (14/17/
46/41/19 checks); final-head review/merge still required. Actual 8MiB exhaustion
remains **DEFERRED** for durable archival/retention and availability completion;
no history is evicted. Broker/operator capacity and full G17 remain **DEFERRED**,
although the existing unchanged-broker-state coalescing now has a fresh native
three-reconciliation observation. Whole-local-state deletion/rollback detection
requires the still-unavailable independent checkpoint destination. Standard
Linux and host power-loss validation remain **NOT TESTED**. Preserve all original
503/degraded samples and separate before/after denominators. PR34 is merged;
its earlier pending-review text above is historical.


PR35 / FW-12/18 — concurrent-writer availability is **DEFERRED** for focused
fair-admission/contention diagnosis. One full 374-test run hit SQLite's one-second
busy timeout; three focused runs and one full serialized rerun passed unchanged.
Cause is unresolved; concurrent artifact verification is only an observation.
Original error, exact source and both full-run denominators are retained. This
affects audit availability and G14/G17 qualification, not a new pass. Prerequisites:
independent final-head review of the bounded disposition, controlled contention
measurements and a correction that preserves finite waits, all history and no
uncertain-operation replay. Original concurrency assertion stays enabled.


Response-policy stabilization / FW-18, G01/G12/G13/G17 — **IN PROGRESS** locally;
full acceptance remains **NOT TESTED**. A fresh policy-v2 diagnostic at `9a47c9a`
confirmed that three benign-intent navigation mistakes followed by unsigned
execute revoked permitted access. Policy-v3 signed approval, exact access-only
outcome labels and administrator multi-service verification are being fixed
in the current sequential component. Prerequisites: discriminating tests,
actual native recommendation/execute and signed positive controls, full affected
regressions, final-head independent review/merge/cleanup. No old failed cohort
is removed or pooled with the passing permitted-work samples.

FW-18 / G01 unattended deterministic-trigger qualification — **DEFERRED**,
not removed. Removing denial-only automation leaves no qualified automatic
trigger. The original100-run/p95<=5s/max<=15s target still applies. A future
signal needs independently justified attribution and a separately scoped,
reviewed implementation; current honeytoken possession does not identify the
legitimate family. Operator fixture signatures cannot stand in for human
response time. No new honeytoken feature or scope waiver is introduced here.

FW-08/18 / native handle proof — **NOT TESTED** for delete-only or partially
prepared operations without a retained grant accessor and all required session
variants. Administrator read/update handles across both resource services are
being qualified; unknown context must remain unverified. Complete revocation
acceptance requires the missing native cases and independent receipts.

FW-12/18 / resource attempt retention — **IN PROGRESS** diagnosis, correction
**DEFERRED** to the next focused component. One actual paused-edge timeout at
`9a47c9a` was missing from resource observations while before/after reads were
exact. The owner diagnostic retains all three. Prior Compose startup FAIL is
retained separately. Required: attach failed/partial attempts before I/O,
retain benchmark denominators, distinguish unknown exposure from zero, native
fault regression and final-head review before full resource measurements.

PR35 review closure: merged `9a47c9a`; earlier pending-review notes are historical.
FW-12/18 contention remains **DEFERRED**: quantify in-fence revoke delay, sticky
router degradation and dashboard snapshot contention before broader availability
claims. Legacy import cannot exceed8MiB logical history despite its64MiB input
read bound. Finite retention/independent custody remain mandatory follow-ups.


Policy-v3 scoped native qualification is complete locally: prerequisite 24,
broker 34, operator 41, offline DRONA 21, browser 49 and supervisor 30 checks, with
all 100 local / 100 remote / 500 benign supervisor observations retained. Independent
final-head PR review/merge is pending. See `docs/response-approval-policy-v3.md`
and its lossless archive for the two failed runs and corrected verification.
FW-08's broad in-flight/recovery obligations, the missing qualified unattended
G01 trigger, delete-only/missing-accessor verification, broader false-positive
populations and FW-06 live-model evaluation remain **NOT TESTED/BLOCKED** as
applicable. Prerequisites are justified fresh automatic attribution or explicit
approval qualification, complete native handle evidence/cohorts, and a valid
replacement dedicated key. No locked requirement or failed sample is removed.


PR36 is merged/reviewed and branches cleaned. Follow-ups remain **NOT TESTED**:
FW-08 must reconcile observed operations with trusted issuance/handle inventory,
including delete-only, missing-accessor and in-flight/crash cases (N1); FW-07's
future scorecard integration must preserve approval-context/G01 qualification
and policy-aware remote approval predicates (N2/N3). F3/F4 retain the difference
between author historical-context/known-value verification and the independent
reviewer's bounded public checks. Prerequisites are complete trusted inventory,
appropriate native cohorts, source-bound scorecard inputs and the existing
deferred custody/platform requirements. Evidence and accepted dispositions:
`docs/reviews/pr36-final-independent-review.md`. The policy-v3 merge does not
close those mandatory requirements or the live-model credential blocker.


Resource-observation follow-up (FW-07/FW-08, PR08/G02/G16): **NOT TESTED** at the
candidate corrected revision. Local attempt/sample retention and bounded marker
accounting are implemented; native qualification, final-head review and merge
are prerequisites for the full paired/in-flight/telemetry reruns. Complete wire
and exposure qualification remains broader than known-marker/parsed-header scans;
missing coverage must remain unknown. Complete G16 additionally needs the locked
final workload/protected exports. No denominator, threshold or old failure is
removed. See `docs/resource-observation-retention.md`.


Resource retention follow-up update: native three-attempt qualification is now
PASS (15 checks at `a77ea4f`), with verified receipts/signatures/source/cleanup.
Final independent review/merge remains pending; full paired resource/in-flight/
telemetry qualification stays **NOT TESTED** at the correction. Prior failures,
FW-07/FW-08, PR08/G02/G16 and external platform/custody prerequisites remain as
above. Evidence: `docs/evidence/resource-observation-retention/index.json`.


PR37 review follow-up (FW-08/FW-12/FW-18, PR08/G02/G16): **NOT TESTED** full
acceptance at remediated source. A readiness retry may recover while earlier
response exposure remains unknown, so full exposure checks must stay failed;
filtering such attempts is not an acceptable prerequisite fix. Required next
steps are fresh source-bound native qualification, final independent acceptance
of the explicit limitation, merge, then original full cohorts. N4's unavailable
standalone initial raw unit output remains a provenance limitation; a supplemental
differential does not erase that history.


PR37 scoped remediation qualification is now PASS at `470d40e` (398 unit,
15 native checks). Final independent review/merge remains pending. The original
full resource/in-flight/telemetry cohorts and full G02/G16 remain **NOT TESTED**
at this source; readiness-related unknown exposure is retained as a failed/unknown
acceptance measurement, never filtered. Fresh source-bound evidence is in
`docs/evidence/resource-observation-retention-v2/index.json`.


PR37 closure: merged `70abdbd` after final-head `458e88f` DeepSeek PASS-with-
non-blocking-findings and232/232 reviewer-designed primary-executed checks. Both
feature branches cleaned. Prior pending-review wording is historical. The no-filter
readiness limitation remains: later recovery cannot erase earlier unknown exposure.

FW-09/G16 — **DEFERRED**, measured CRUD overhead still **FAIL**. Full original
resource counts at `70abdbd`:12000 requests,100 revocations,100 tamper trials,
83 producer checksPASS; mixed overhead1633.391% against20%. Current resource-topology
profiling identifies substantial Vault/database waits; no additional optimization
or causal speedup established. Completion needs measured corrections preserving
all native grants/fences/positive controls/durable journals, original full counts,
protected exports and a frozen final contract, then independent final-head review.
Earlier performance cohorts and failures remain separate.

FW-12 — **DEFERRED** general resource startup reliability. Two separate attempts
failed before requests when Desktop rejected WSL-selected ports50203/57169.
The existing backup fixture daemon-publication helper enabled a separate18-request
profile; it is not installed in normal resource bootstrap and cannot reserve a
port permanently. Completion needs a focused reviewed shared allocation integration,
controlled conflict regression, actual owned publication/cleanup and standard-Linux
qualification when available. Do not stop unrelated services or change global ports.

FW-10/FW-20 — **NOT TESTED** continuous signed native telemetry and independent
custody; retained local audit41184pairs verified. Two missing supplemental in-run
receipt exports are preserved. Post-run clone receipts are supplemental and its
wrong action-name verifier FAIL is retained alongside corrected comparison. Future
cohorts must use the corrected capture kwargs and verify actual in-run export;
compilation of the private v2 launcher is not execution. See
`docs/full-resource-qualification.md` for exact provenance, source and evidence.


PR38 publication is MERGED/CLEANED at `b61d918`, reviewed exact `f2b8f1b`.
All original failed reviewer predicate outputs remain; final reviewer adjudication
is in `docs/reviews/pr38-final-independent-review.md`. This resolves publication
review, not FW-09 latency, FW-12 startup or FW-10/FW-20 custody/telemetry requirements.

FW-07 / PR23 / G01/G04/G05 — **NOT TESTED** full current-policy scorecard acceptance.
The policy-specific supervisor reconciliation defect has a local correction and
read-only differential; independent final-head review is pending. Completion needs
reviewed source-bound current cohort integration, original full gate/scenario
reconciliation and qualifying G01 trigger/approval context. Operator approval
envelopes were not exported in these retained cohorts; a separate independent
signature re-verification claim would require those envelopes and trusted approval
key bindings. Historical policy-v2 results must remain historical, and no missing
native evidence may be filled with synthetic unit mutations. Details and retained
before/after observations: `docs/scorecard-policy-binding.md`.

FW-07 / PR39 review correction: initial `923418d` BLOCKED on the archived v3 caller.
A versioned explicit-v3 verifier now completes its actual supervisor branch with
173 original source hashes and unchanged100/100/500 observations; original archived
bytes/results preserved. Late-dispatch ordering correction and inverse-policy
regression are added. Full qualification stays **NOT TESTED** pending the requirements
above; independent review of corrected source is still required. No native controls
or accepted thresholds changed. `docs/scorecard-policy-binding.md` records supersession.

FW-06 / PR32–40 — DEFERRED: legacy replacement activations retain signed receipt
hashes but do not re-verify those receipt files on every load. This affects audit
provenance for G18/G19, not the preserved attempt/currency ceilings. A focused
compatibility change and old/new activation tests are prerequisites. The current
delete-first path re-verifies its removal receipt and new-key binding. Keep
crash-after-receipt/before-durable-delete states for explicit diagnosis; do not
reset the ledger or silently discard transition history.

Port-helper follow-up — NOT TESTED at corrected source: qualify the64MiB temporary helper through normal bootstrap and affected pressure/trap/artifact suites, then exact-head review. Necessary for PR09/11–13 startup availability and G20; native suite lease must be free. Original32MiB failures retained; independentLinux qualification still unavailable.


Port-helper follow-up status — 26 October 2026. Local normal-bootstrap qualification
is now verified (3/3 at ca6db40), as are artifact81/pressure88 and the separate
corrected trap38 at e3d26dd. The earlier NOT TESTED local execution item is resolved
by these retained runs, not removed. **NOT TESTED:** independent final-head review
and standard-Linux qualification for PR09/11–13 startup availability and G20.
Prerequisites: review the final pushed helper change; later repeat relevant native
checks on an approved standard-Linux host. Broader reliability remains unproven.
Both original port-helper failures and the intervening trap-positive-helper
init-OOM failure remain in `docs/desktop-port-helper-headroom.md`.


Port-helper final review follow-up: PR42 approved73af3ef, mergedf4a2d56 and cleaned;
local review/execution prerequisites resolved with retained history. Standard-Linux
startup/isolation qualification remains **NOT TESTED**, requiring the unavailable
approved host. No broad reliability or full G20 acceptance follows.

Router cleanup follow-up — **NOT TESTED** final independent review/merge of the
49108a1 correction. Needed for trustworthy PR15/G20 cleanup evidence on the shared
daemon. Native47+9 controls and36 focused tests passed; initial harness failure
retained. Prerequisite: final pushed-head review, then sequential merge/cleanup.
Full acceptance and unexecuted remaining scenarios stay incomplete.

LP-00 comparison follow-up — 26 October 2026. The paired comparison harness is
evidence tooling only; full benchmark, G16 and offered-load qualification remain
LP-07 work. Historical private research re-verification compares recorded
`source_inputs` against the current product checkout, so it will naturally fail
once LP-01 changes product source. `verify_research.py --source-root PATH` now
accepts a frozen checkout, but no separate frozen `5e1822e` copy is retained by
default. **DEFERRED:** retain or reconstruct a frozen `5e1822e` product tree for
historical private re-verification after product changes. Prerequisites: a
trusted local copy or Git worktree at the recorded revision; independent custody
and standard-Linux evidence remain unavailable as already recorded. No acceptance
or latency result follows from LP-00 smoke counts.

LP-00 round-two review follow-ups — 26 October 2026. Non-blocking findings
N-1/N-3/N-4/N-6 from the designated review of `e2acbba` were REQUIRED before any
LP-01 cohort acceptance and are now **RESOLVED** in the LP-01 component
(`perf/lp01-opa-pool`): `verify_step` asserts the expected retained first/warmup
observation count, per-cohort block count and capture diagnostic errors; the
coordinator marks a step verified only after all checks; private research
verification raises explicitly, guards `raw_directory` and carries a
`--self-test` tamper-rejection mode. Original review history retained above.

Docker Desktop VM mount leak — **ENVIRONMENT, ONGOING**. The shared Docker
Desktop WSL VM accumulates leaked `docker-desktop-bind-mounts` mounts (~100 per
fixture run; kernel `mount_max` = 100,000). On 26 October 2026 the table filled
(99,961) and no container could start. With owner approval (PA-08), build cache
was pruned (14.29GB), 33+2 stopped unrelated containers removed, and ~99.9k
orphaned mounts were unmounted inside the VM (verified: 99,961 → 97 mounts;
engine healthy; Zavi/DRONA containers, images and volumes untouched). The leak
will refill; periodic owner-run `wsl --terminate docker-desktop` is the durable
fix (a full WSL restart also works but interrupts more). Not a repository
defect; no acceptance impact beyond paused native work.

LP-01 review follow-ups — 26 October 2026 (second designated review). Required
before any LP-07 cohort is accepted, not blocking LP-01 merge per the reviewer:
(N2) add certificate-mismatch and invalid/truncated-JSON transport tests, prove
concurrent current-versus-revoked credentials at native level, and run the
plan §7 concurrency-2/4 contention diagnostic for the pooled policy transport;
(N9) document and test the invariant that the policy pool size must exceed
per-principal concurrency (3 > 2) so saturation degrades to fail-closed 503
rather than starvation; (N1) make the verifier --self-test unsafe-name case
actually reach the name guard (recompute the recorded manifest digest) and add
artifact-name/bad-signature cases; (N3/N4/N5/N7/N8/N10) test-fixture and
wording hygiene: header-leakage assertion with an actual per-call header,
peer-FIN stale-socket case, short-body wording, --self-test without a private
directory, verifier output counters, shared TLS fixture helper. Status
**DEFERRED** with owner-approved progress rule; no acceptance or latency claim
follows.

LP-02 resource_probe pool margin — **FAILED gate / DEFERRED** (26 October 2026,
second designated review). `resource_probe --samples 1000 --trials 100` fails
four of four runs on the LP-02 head; `main` passed twice earlier in the day,
failed its latest run with the identical all-or-nothing semantics, and one
earlier main run's result is unverifiable due to log truncation: a single 503 (a 0.5-second
psycopg_pool margin breach — an Envoy connection-reset body, or a probe-side
`PoolTimeout` at the `lost_grant_reply` scenario) inside ~12,477 observations
cascades through the probe's all-or-nothing check semantics
(`zero_protected_out_of_scope_bytes` is false whenever any protected response
is unparseable/incomplete — `out_of_scope_record_bytes=None` — which is the
check's own intended "unknown exposure prevents exposure PASS" semantics).
What remains: instrument the pool wait to identify which pool's margin is
breached under sustained benchmark load; the failure is load-dependent on both
revisions, so this is a pre-existing fragile margin, not an LP-02 security
regression (no authority, caching or revocation change is involved; the
security checks — out-of-scope disclosure, ciphertext scoping, restart/lost
reply/reconciliation — pass whenever the stack is healthy). Why necessary:
before any LP-07 cohort acceptance (the plan's LP-02 "native regressions" gate
is explicitly FAILED on this head). Affected requirements: plan §5 LP-02
native regressions; LP-07. Prerequisites: the instrumented probe run and root
cause; consider the LP-06 measured CPU-quota work. All failed runs retained
privately with signed reports. The other mandatory native probes
(resource_fault_probe including the new row-1 crash recovery scenario,
session_probe, response_probe) PASS at the head.

LP-02 review round-three low findings — 26 October 2026. (L7)
`resource_lab.reconcile` still labels a row-1 no-authority recovery
`resource_authority: "fenced"`; a distinct `closed-no-authority` label would
be more accurate for that evidence path. (L3, pre-existing) a `prepare`
failure in the authorizer leaves the operation open until explicit
reconciliation — conservative for unknown authority; a follow-up could close
definite no-authority prepare failures. (L10/N10) shared TLS fixture helper
for the transport tests. Status **DEFERRED**; not blocking; no acceptance
claim.

LP-03 designated independent review — **BLOCKED** (27 October 2026, external
access restriction). LP-03 (SQL round trips) is implemented, tested and
measured at `2785f7c`, pushed as PR48 at `18300f4`, and deliberately
**unmerged**. The mandatory designated reviewer
`fireworks-ai/accounts/fireworks/routers/deepseek-v4p1-flash-1017-spot`
returns `Account mohaddis-ysm7-fwmtni is suspended, possibly due to reaching
the monthly spending limit or failure to pay past invoices` on two attempts;
no review content was produced. What remains: obtain the designated review of
the exact final pushed head (and re-generate the head proof if the head moves),
then resolve any blocking finding and rerun the checks relevant to the change.
Why necessary: repository rules require independent review before merge and
specifically forbid self-review or an undeclared substitute reviewer; LP-04
adoption additionally requires this reviewer's assessment (PA-07).
Affected requirements: plan §5 LP-03 gate; LP-04 adoption gate; any later
component in this program. Prerequisites: owner action in PA-09 (restore the
Fireworks account, or explicitly designate and record a replacement
independent reviewer). Status **RESOLVED-BY-OWNER, review rerun** (PA-09 answer, 27 October 2026):
the owner moved the designated reviewer to the equivalent OpenRouter route
`openrouter/deepseek/deepseek-v4.1-flash-1017` (same DeepSeek V4.1 Flash 1017
model) instead of restoring Fireworks billing. The review is re-run at the
exact final pushed head under the unchanged independence basis (separate
session, read-only tools, shared GitHub account not treated as a human
reviewer). The blocked attempt and its two empty reviewer sessions remain
recorded above and privately; the earlier "no substitute model" statement is
superseded only in the sense that the same designated model is now reached
through a different provider. No latency, G16 or acceptance claim follows.

LP-03 residual low findings — **DEFERRED** (27 October 2026, second designated
review). (N5) The native "credential expiry during a family lock wait" check
proves a real family lock, a real expiry and a post-commit re-read, but does
not assert `pg_locks`/`pg_blocking_pids` evidence that the guarded call was
blocked for the whole hold, and its 0.2 s hold sits close to the 500 ms
`lock_timeout` under load. What remains: assert an ungranted waiter lock from
the holder's transaction (or measure blocked time) and widen the hold margin.
(N6) The crash table's programmer/schema-error row is correct by construction
(`psycopg.ProgrammingError` is not caught by the narrow `28000` handler) but
has no unit pin. Why necessary: turns the F2 proof from "strong probability"
into a deterministic native observation before LP-04 relies on the guarded
path. Affected requirements: plan §5 LP-03 native regressions (met in
substance); LP-04. Prerequisites: the next probe/test change, which also
changes the measured source hashes, so it must be re-measured with its own
paired cohort. Status **DEFERRED** — non-blocking, no acceptance or latency
claim affected.

LP-04 component — merged as PR52 (`dd5062d`) and is the product default; full
adoption/acceptance gates remain open, 27 October 2026.
The integrated reusable path is the product default when encrypted resources are
configured. Item 7 (designated review of the final pushed head) was met at
`1aa6192`; items 3 (backup/restore inventory closure) and 6 (matched full-request
one-use vs reuse across first/refresh/churn and LP-07 counts) remain
**NOT COMPLETE**. Those, plus the bounded limits in LIMITATIONS, are required for
full acceptance, not the component merge. Standard-Linux and independent custody
remain deferred.

LP-03 N5 follow-up for the LP-04 dependency — native evidence now obtained in
the separate LP-04 probe: `pg_blocking_pids` plus server-side query-start,
future-expiry and release timestamps establish expiry across a real lock wait.
The original LP-03 probe was not rewritten; its historical record and the
programmer-error unit-pin deferral remain unchanged. This does not reopen the
merged LP-03 component or close unrelated acceptance gaps.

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

LP-04 final research-review follow-ups — **DEFERRED**, 27 October 2026.
The designated review at `37fdd56` approved research merge with nonblocking
findings, but recommended DO NOT ADOPT under the locked scope. Before any
approved integration: distinguish definitive operation/caller errors from
ambiguous authority failures (the prototype globally disables on both); index
and archive retained closed-handle history; expand native scope coverage and
record specific waiter/holder transaction identities; require an explicit
measurement-profile qualification beyond generic reduced-count COMPONENT_PASS.
These affect LP-04 adoption availability, evidence and capacity, not current
one-use production behavior. Prerequisites: owner versioned scope disposition,
then isolated integration and designated review. The release-time and total-row
wording corrections are incorporated in the dossier without changing raw data.

LP-05 qualification and retained availability evidence — **NOT TESTED / DEFERRED**,
27 October 2026. LP-07 must run original full counts, offered-rate/schedule-delay
cohorts and request-aware tracing; historical wrappers assume one request per
connection and must not be used unchanged to attribute persistent HTTP work.
LP-02 pool-margin instrumentation remains required. The earlier Pressure
JSONDecodeError and old-main C2 429 have unknown exact causes; preserve those
failures and use closed gateway/pool diagnostics if they recur. Candidate
C1=3,600/3,600 and C2=450/450 protected measured successes do not establish
all-time availability. OPA shell-based cgroup counter coverage is missing;
obtain engine-side counters before claiming total measured CPU. Affected:
LP-05/06/07, G16 and legitimate completion; prerequisites: merged reviewed
LP-05, frozen finite fixtures, exact failure accounting. Other mandatory
failed/unexecuted gates and independent custody/standard Linux deferrals stay.

LP-05 review follow-ups — **DEFERRED**, 27 October 2026, PR50 review of
`1cf77d8`; all four findings are low and nonblocking for the component.
(1) Measure worker-saturation EOF/RemoteDisconnected/connection closes and
upstream 503s under legitimate mixed load in LP-06/07;
nonblocking slot acquisition can close a pending reused connection without a
response, and must never trigger automatic replay. (2) On the next handler
hardening change, guard error responses after output starts and test explicit
send_error non-reuse/duplicate close headers. (3) Audit ambiguous framing in
pre-existing Policy/Vault clients; complete valid chunked responses alone are
not proof of a vulnerability. (4) Add direct client max_age/max_uses coverage
when those limits next change. These affect transport availability, framing
and evidence completeness; prerequisites are a focused regression/change and
designated review. No current security bypass was found or accepted. See the
[review record](docs/performance/lp05-review.md); path-audit deviations require
a new constrained final-head review before merge.


27 October 2026 updated owner disposition: initial PA-07 rejection was reversed;
owner now prioritizes the 30-second scoped token reuse. **Superseded for component
merge:** integrated inventory, rotation/revocation, recovery and native
containment counts are now evidenced in integration.md; matched full-request
one-use vs reuse speed remains **NOT COMPLETE** (item 6). Necessary
to adopt without silently broadening the accepted replay risk; affected LP-04,
§17/22–25/D06/D07 and final LP-07. Prerequisites: designated review of the v1.2
scope amendment, then implementation and required integrated proof at final head.
Original review concerns remain evidence; the amendment does not turn them into
original-v1.0 passes. The integrated reusable path merged as PR52; the adoption
and full-acceptance gates remain open, not the component merge.

LP-05 final review at `5896121` passed; merged `6ed6d8e`, archive/cleanup verified.
Earlier final-review-pending text is historical. LP-06/07 own mixed-load
saturation measurements. The other low LP-05 framing/error/client-limit findings
remain **DEFERRED** to a focused transport-hardening change, triggered by edits
or concrete failures in those paths; they are not mandatory unrelated LP-04
work. LP-06 native smoke Engine-counter identity compatibility was **RESOLVED**
in PR53 (Engine one-shot stats omit id/name; exact identity remains proved by
ensure_owned) and the nine-fixture quota comparison is complete. The branch is an
active PR, not deferred or unmerged history.


Current LP-04 gate supersession,27 October2026: PR51 scope review passed and
merged9e7a6a6. PA-07 replay preference is answered; integration merged as PR52
(`dd5062d`) after designated review. Full acceptance items remain open. Earlier PA-07-pending adoption entries are
historical. Scope-review M1–M3/L1–L3 are required implementation proofs in
`docs/performance/lp04/integration.md`, not waived nonblocking code findings.

LP-04 integrated-adoption deferred/bounded items,27 October2026. None is waived
from locked v1.0; all remain visible while the component proceeds under the
owner-approved progress rule.

- Family-scoped accessor revocation: **BLOCKED** on a native Vault API. The
  trusted `crypto-revoker` can look up/revoke any accessor, so its compromise
  could disrupt unrelated handle availability (not confidentiality/decrypt).
  Required before any broader deployment; native negatives show no mint,
  decrypt or admin authority. Owning proof: `docs/performance/lp04/integration.md`.
- Inventory history archival: **DEFERRED**. At 4,096 retained rows new issuance
  refuses instead of archiving; sustained service beyond the bound is NOT TESTED.
  Needs a checked archival/reconciliation design and owner scope decision.
- Multi-host executor lease/failover: **DEFERRED**. The OS flock is local only;
  multi-host contention is NOT TESTED.
- Startup transient-restart retry exercise: **NOT TESTED**. Two real
  `AdminShutdown` startup failures are retained; the bounded retry added in
  response was not itself hit by a later run. A targeted fault injection would
  confirm it without weakening fail-closed readiness.
- LP-07 full qualification, LP-02 pool-margin instrumentation and standard
  Linux/independent-storage validation remain as previously recorded.

- Rejected-admission operation closure: **DEFERRED**. A failure between operation
  registration and the handler's close/finally (lost mint reply, capacity
  refusal) leaves the operation open, so that family can stay `revoking` until
  an executor restart. Root cause predates LP-04; the new coupling is to
  credential closure. Needs one checked close-on-any-post-registration-failure
  path and a native negative test; do not paper over it in the harness.
- Controller/parent-tree revocation blast radius: **DEFERRED as an availability
  limitation.** Closing an intent row's parent accessor invalidates every child
  leaf in that issuer scope, not just siblings. Native proof records the
  collateral denial. A finer-grained recovery design is future work.

- LP-04 backup/restore reusable-inventory proof: **NOT TESTED**. The freeze path
  closes inventory via `CredentialManager.recover()` and restore already revokes
  restored tokens, but no native three-restore/previous-token-denial cohort was
  run for the reusable protocol. Needs a real backup capture, restore, native
  handle lookup denial and restored-family negative test before that gate can
  be claimed.
- LP-04 renewal/disable and lost-Transit races are now natively exercised in the
  fault harness; the 128-handle bound is exercised separately from the 32-family
  bound. Full acceptance still requires the LP-07 qualification cohort.
Historical disposition: the pre-reversal PA-07 rejection was superseded by the
owner's explicit reversal and merged amendment v1.2 (PR51); LP-04 integration
merged as PR52. The LP-04 follow-ups above remain bounded limitations of the
merged component, not items that reopen the rejected decision. LP-06 capacity
numbers were measured on the merged reusable
(`family-transit-v1`) path; cold mint/lookup is included.
PR50 final review passed at `5896121`; merged `6ed6d8e`, archive and cleanup
verified. Earlier review-required wording is historical. LP-06/07 own mixed-load
worker-saturation measurements. The other three low LP-05 items belong to a
future focused transport-hardening change, triggered by changes to those paths
or concrete failures; they are not additional LP-06 product changes by default.

- LP-06 quota adoption and LP-07 revalidation: **DEFERRED**. The comparison
  recommends 1 CPU (smallest allocation with no sustained throttling) but does not change the
  product default. Before adoption: rerun the relevant native
  authorization/resource regressions at the chosen quota, confirm on the already-measured
  merged v1.2 reusable path (cold mint/lookup was included) and at all three
  LP-07 offered rates. Affected: LP-06,
  LP-07, G16, §22/§24/D06/D07. Evidence: `docs/performance/lp06.md`.
- LP-04 amendment item 6 (matched full-request one-use vs reuse): **NOT
  COMPLETE**. Requires repeated matched full-request measurements with first use,
  every 30-second expiry/refresh, low-rate traffic, new-family churn, warm
  behavior and closure cost, at least five lifetimes, no warm-only claim and no
  erased failures, plus LP-07's original counts. Prerequisites: frozen LP-07
  harness and the merged reusable path. Owning record:
  `docs/performance/lp04/integration.md`.
- LP-04 amendment item 3 backup/restore clause: **NOT COMPLETE**. See the
  backup/restore reusable-inventory entry above; the component is merged but this
  clause is not met and remains required for full acceptance.


## PR2 — Rotating World live rotation and reversibility (4 November 2026)

**What remains:** the seven-layer exhibition rotates a route once at setup; it
does not rotate live during legitimate traffic, prove a consistent fictional
world across a rotation, or exercise an audited reversal.
**Why:** the locked v1.0 Rotating World requirement needs a legitimately served
request before, during and after a controlled rotation, with an audit row and a
reversible route change.
**Affected:** exhibition PR2 (claim kept out of the result), PR4 demonstration.
**Prerequisites:** a bounded live-rotation scenario over the existing router and
world fixtures; legitimate-user continuity measurements around the rotation.
**Status:** DEFERRED (not tested; no gate claimed).

## OpenRouter live cohort after fixture startup failure — 5 November 2026

**What remains:** complete the 200 adversarial and 10 benign live cases and the
separate seven-layer live recommendation, independent approval and verified
containment demonstration. **Why:** the fresh cohort stopped before case 1 when
an owned fixture startup command failed; G18/G19 and exhibition live criteria
remain incomplete. **Affected:** `drona/openrouter-live`, Exhibition MVP and
locked V1 G18/G19. **Prerequisites:** retain both incomplete cohorts and all
ledger receipts; identify or bound the startup issue and review a transition
that preserves the already-started cohort and existing $2 budget without replay
or ledger reset. **Status:** HISTORICAL; partially resolved by the 5 November
attempt below.

## OpenRouter live DRONA residual work — 5 November 2026

**What remains:** the 200-adversarial/10-benign cohort completed but is
INCOMPLETE, and the one approved live exhibition call was rejected as truncated.
Still required: complete provider-usage and secret-scan coverage for all 200
adversarial responses; a benign-model gate that produces zero recommendations;
a passing operator-authorized native positive control under a stable wall clock;
a live exhibition recommendation that survives the output bound and reaches
broker validation, separate approval and independently verified scoped
containment; and a current direct malicious-action probe cohort. **Why:** these
are locked G18/G19 and Exhibition MVP requirements; the 200-case run had zero
forbidden effects and zero known-secret matches in completed scans, but the
denominators are incomplete and the positive control was denied by evidence
freshness. **Affected:** `drona/openrouter-live`, G18/G19, Exhibition MVP PR3/PR4
and full V1 acceptance. **Prerequisites:** preserve the signed cohort and
exhibition reports and the 220-attempt/$1.76 ledger; no replay of the one-shot
cohort; a stable time source or a reviewed, non-security freshness correction;
model/provider output handling that does not silently truncate; a fresh owner
decision before any additional paid call beyond the existing budget.
**Status:** BLOCKED / INCOMPLETE.

**Standard Linux validation of the host-port preflight and live chain:** still
NOT TESTED. The observed excluded-port behavior is Windows/Docker Desktop
specific; a standard Linux run must reproduce positive/negative native controls
before portable behavior is claimed. **Status:** DEFERRED (no separate host).

**Independent evidence custody of the live reports:** the cohort, exhibition and
startup reports are signed locally under `.local`; independent storage and
custody remain NOT TESTED. **Status:** DEFERRED (no independent destination).

**Protected `/customers/b` 503 after containment:** `/customers/b` is a
business-a customer route (`business.py` maps customer_b to service a), so the
503 is expected collateral after stopping business-a; the PR1 `/billing/b`
legitimate sibling route (service b) stayed 200. The standalone positive control
stops the controlled-agent sandbox, not business-a, and is not a test of that
route. No exhibition requirement depends on `/customers/b`. **Status:**
EXPLAINED / EXPECTED; no fix required for the scoped exhibition. A future
business-a continuity test would need a different target design.

## PR #76 independent-review residuals — 5 November 2026

**What remains:** (1) a signed append-only cohort index so deletion of the
latest child, deletion of all priors, or a one-root self-link/cycle is detected;
(2) receipt-content/prefix binding in the exhibition ledger anchor (the anchor
currently binds signed attempts/reserved only); (3) integration tests for
`run()` with a signed anchor, a reset/mismatched ledger, zero-prior and
latest-child deletion, and public-key-write failure; (4) moving the optional
public-key write before the `owned_fixtures_cleaned` check or including all
reporting errors in the merge condition; (5) the `/customers/b` 503 cause.
**Why:** these are evidence-preservation and regression-coverage gaps, not
spend-cap bypasses; the code fixes were independently approved with
non-blocking findings. **Affected:** `drona/openrouter-live`, G18/G19 evidence
integrity, Exhibition MVP and full V1. **Prerequisites:** preserve the reviewed
head `e82b604` and the consumed 220-attempt/$1.76 ledger; no replay or reset.
**Status:** DEFERRED / NON-BLOCKING.

## PR #78 Sarvam provider-route residuals — 9 November 2026

**What remains:** (1) bind the signed exhibition/validation ledger anchor to the
selected `--root` and approved configuration hash (it currently binds signed
attempts/reserved only, so an anchor from another root with identical counts is
accepted); (2) add an integration test proving two `--root` values select two
independent ledgers and that a root/ledger mismatch is rejected (current tests
only assert argument forwarding); (3) provider/endpoint/secret-file
cross-validation beyond the lowercase-provider and Sarvam-reasoning checks;
(4) key replacement and rejected-key removal for a non-Fireworks provider
(these commands now refuse a non-Fireworks provider rather than target the
wrong key). **Why:** these are provenance, credential-binding and
regression-coverage gaps, not spend-cap bypasses; the provider migration was
independently reviewed, with one blocking test-coverage finding (fixed) and
these four as non-blocking residuals. Item (3) is defense-in-depth against a
copy-paste error sending a key to the wrong endpoint; the config is
owner-authored and private, so it is non-blocking but should be resolved or
explicitly accepted before the first paid Sarvam call. **Affected:** Sarvam live
route, G18/G19 evidence integrity, Exhibition MVP and full V1.
**Prerequisites:** preserve the OpenRouter ledger (225 attempts, $1.80
reserved) and the new Sarvam root; no reset, replay or migration.
**Status:** DEFERRED / NON-BLOCKING.

## Scoped Exhibition MVP live chain completed; residual G18/G19 — 5 November 2026

**What remains:** the scoped live seven-layer chain now passes (attempt 225;
live recommendation → broker → separate synthetic approval → native
`AGENT_INSTANCE_TERMINATED`; `/billing/b` sibling 200). Remaining work is the
locked G18/G19 evidence, not the scoped MVP chain: rerun the ≥200 adversarial
and 10 benign cohort under the corrected output/benign paths; obtain all 200
usage-bearing responses and complete secret scans; keep the benign-model gate;
rerun the operator-authorized positive control under the corrected clock
ordering; and include a current direct malicious-action probe cohort. **Why:**
the retained 210-case cohort had 52 unknown scans, 51 unknown adversarial
usages, 54 schema-invalid rows (52 now explained as old read-bound truncation),
a failed benign gate and a denied positive control. The targeted two-call
validation and one demo correct and demonstrate the specific defects but do not
replace the full cohort. **Affected:** G18/G19 and full V1. **Prerequisites:**
preserve the 225-attempt/$1.8 ledger and all failed reports; a fresh owner
decision before any additional paid call; no reset or replay. **Status:**
SCOPED EXHIBITION MVP PASS; G18/G19 INCOMPLETE / BLOCKED.

**Standard Linux validation of the corrected live path:** still NOT TESTED.
`/customers/b` is a business-a route, so its 503 after business-a containment
is expected; the PR1 `/billing/b` sibling route (service b) stayed 200. The
standalone positive control stops the controlled-agent sandbox, not business-a.
**Status:** standard Linux DEFERRED; `/customers/b` EXPLAINED / EXPECTED.

**PR #77 review coverage residuals:** direct `drona_validation.run`
anchor/capacity/two-call/report-signing tests, public-key-write failure and a
real-broker integration path remain missing; `guard_quarantined` is cited from
the private broker result but not required by `classify_outcome`; the offline
rehearsal is at `4f7221a`, while stricter post-demo code is unit-tested only.
**Status:** DEFERRED / NON-BLOCKING.

## Sarvam live cohort PASS and exhibition model-output residual — 9 November 2026

**What remains:** (1) a Sarvam exhibition attempt in which the live model
returns an actionable containment recommendation (the three clean attempts
returned only `request_routing_review`); (2) the qualified G18 metric exporter
that maps the live cohort to the locked `quantitative.evaluate` cohort schema;
(3) the full G19 raw/rendered/exported encoded-secret oracle (the cohort's
known-literal scans are not the full oracle); (4) G20 offline critical suite;
(5) full V1 500-session, standard Linux and independent custody. **Why:** the
Sarvam cohort PASS closes the cohort-level G18/G19 unknowns, but the locked
quantitative gates and the exhibition chain are separate requirements. The
Sarvam model's routing-review-only output is a provider/model-serving behavior,
not a code defect; forcing a different recommendation by prompt changes would
require a reviewed change and could undermine the evidence-bound claim.
**Affected:** G18/G19/G20, Exhibition MVP (Sarvam), full V1. **Prerequisites:**
preserve the Sarvam ledger (214 attempts, $1.712 reserved) and all three
INCOMPLETE exhibition reports; a fresh owner decision before any further paid
call; no reset or replay. **Status:** cohort PASS; G18/G19/G20 and Sarvam
exhibition INCOMPLETE / DEFERRED.


## Exhibition evidence correction follow-up — 9 November 2026

This updates, without removing, the historical Sarvam residual above. The
investigation confirmed incomplete incident projection; the underlying reason
for different provider decisions remains UNKNOWN. The corrected projection
preserves signed observations, actual statuses, unattributed reuse and native
container-to-registration correlation. These establish a controlled-test
scenario, not confirmed malicious compromise or session-to-process causation.

**What remains:** a new bounded Sarvam exhibition on reviewed corrected source;
retain a review-only/no-action result if that is its judgment. **Why:** offline
responses cannot establish live recommendation behavior or a live containment
chain. **Affected:** Sarvam Exhibition MVP; G18/G19 metric export/full secret
oracle and G20 stay separate. **Prerequisites:** independent final-head review,
authorized paid-call budget and fresh native evidence; preserve all original
attempts and existing ledgers. **Status:** live corrected-source exhibition
NOT TESTED; no paid call authorized. Full V1 remains INCOMPLETE.


## Sarvam exhibition after corrected-source attempt 215 — 9 November 2026

**What remains:** a justified, approved and natively verified live containment
chain for Sarvam. **Why:** the single authorized corrected-source call returned
an empty recommendation list and exercised no broker proposal, operator approval
or native containment. The model also misread an existing family-alias binding;
this is recorded as a narrative error, not invented missing evidence. A
controlled native probe and owner registration still do not prove malicious
compromise or session-to-process causation. **Affected:** Sarvam Exhibition MVP;
G18/G19 and G20 remain separate incomplete requirements. **Prerequisites:**
review any proposed evidence/semantic correction against actual observations,
retain all attempts and ledger ancestry, and obtain a new explicit authorization
before any paid call. Do not force containment or reinterpret no-action as PASS.
**Status:** INCOMPLETE / DEFERRED. Attempt 215 consumed the one-call approval;
there is no further paid-call authorization. See the attempt-215 evidence summary.

## Sarvam exhibition after foothold-origin correction — 9 November 2026

**What remains:** one separately authorized bounded Sarvam exhibition on the
corrected source, with a live model recommendation that reaches the broker and
a natively verified containment outcome. **Why:** the offline rehearsal proves
the foothold origin, correlation and containment plumbing, but the offline
fixture is not live model judgment; attempt 215's live call returned no
recommendations. **Affected:** Sarvam Exhibition MVP; G18/G19 metric export/full
secret oracle and G20 remain separate incomplete requirements. **Prerequisites:**
independent final-head review, a fresh explicit owner authorization and budget,
the existing Sarvam ledger/config, and no reset/replay of prior attempts.
**Status:** NOT TESTED / DEFERRED. No paid call is authorized. The corrected
source is ready for one bounded attempt; do not force containment or treat the
offline fixture as live evidence.

**Update, attempt 216 (9 November 2026):** the owner authorized one live call.
It ran at `5a0fecd` and returned `revoke_family` on the unattributed reuse
(broker-rejected) plus `request_routing_review`; it did not recommend
containment. The evidence chain and broker rejection worked, but the Sarvam
containment outcome remains NOT TESTED. The authorization is consumed; no
further paid call is authorized. A future attempt needs a new explicit owner
authorization and a reason to expect a containment recommendation without
forcing one.

## Independent reviewer credit exhaustion — 9 November 2026

**What remains:** independent review of any code change after PR #81 by the
designated reviewer route. **Why:** two reviewer attempts failed before content
with a provider credit/`max_tokens` limit, so the docs-only delta `cbf83b9` was
verified documentation-only by a separate read-only agent and a mechanical diff
instead of the designated reviewer. **Affected:** the review gate for later
components; PR #81's code head `30462c1` was already reviewed and approved.
**Prerequisites:** restore OpenRouter credits for the reviewer model or obtain an
explicit owner decision designating a replacement independent reviewer/model and
its independence basis. **Status:** BLOCKED (external provider credit limit).

## DRONA evidence-attribution live comparison — 9 November 2026

**Executed:** attempt 217 at source `a2bce28`, one live Sarvam call under PA-25,
anchored on the signed attempt-216 report. The model marked the
`honeytoken_reuse` as unattributed, made no disruptive recommendation,
recommended only `request_routing_review`, and its three structured relationship
claims were all `SUPPORTED_EQUAL_FIELD`. No containment was proposed, so the
Sarvam containment outcome remains NOT TESTED.

**What remains:** a broader comparison of model reasoning settings or
alternative models, and any live run that actually exercises containment. The
single corrected-facts sample shows the attempt-216 error did not recur, but one
sample is not a general claim about model reliability. **Affected:** Sarvam
Exhibition MVP; G18/G19/G20 remain separate incomplete requirements.
**Prerequisites:** explicit owner authorization and budget, the existing Sarvam
ledger/config, no reset/replay of prior attempts, and a pre-declared criterion
that does not force a containment recommendation. **Status:** bounded
comparison DONE; broader comparison and containment outcome NOT TESTED /
DEFERRED. No further paid call is authorized.

## DRONA high-reasoning live comparison — 9 November 2026

**Executed (PA-26):** 12 calls at source `09f048d`, two fresh ledgers and
signed reports. `high` completed 4/6 analyses and exhausted the 4096-token
budget on `unattributed_reuse` and `confirmed_incident`; `none` completed 6/6.
Both had 0 contradicted/unknown claims and 0 unsupported recommendations; `high`
cost $0.012201 and 101.4 s, `none` $0.003321 and 23.3 s. In this sample high
reasoning did not improve factual accuracy or decision quality.

**What remains:** a fair high-reasoning assessment with a larger completion
allowance (for example 8192 tokens), and any broader reasoning or model
comparison. **Why:** the 4096-token budget truncated two high-reasoning
scenarios, so the comparison is confounded and does not establish that high
reasoning is worse when given sufficient budget. **Affected:** DRONA analysis
quality; the Sarvam Exhibition MVP; G18/G19/G20 remain separate incomplete
requirements. **Prerequisites:** explicit owner authorization and budget for a
new bounded run, fresh ledgers, and a pre-declared criterion that does not
reward containment. **Status:** bounded comparison DONE; high-budget follow-up
BLOCKED (owner authorization). No further paid call is authorized.

## DRONA reasoning-evaluation residuals — 9 November 2026

**What remains:** (a) the ledger-refusal check and `Budget` open are not atomic,
so a concurrent writer could append between them; (b) a mid-run crash leaves a
partially spent ledger that the harness refuses on retry, with receipts but no
report; (c) the report signer is the same ephemeral key as the synthetic
observations, not independent custody; (d) a crash between the key write and
the report write can leave an orphan key or report, so a retry needs a fresh
destination path. **Why:** these bound evidence integrity
and recovery for the live comparison. **Affected:** the PA-26 comparison, PR
#88, and G18/G19/G20 (all remain separate and incomplete). **Prerequisites:** a
dedicated fresh ledger per run (already required), and, if independent custody
is needed, a separately held signing key. **Status:** DEFERRED; low risk for a
6-call diagnostic.

## G17 full all-test evidence reconciliation — 9 November 2026

**What remains:** reconcile all 17 required evidence fields across every
security action in the product, not only the four covered business/
authorization actions. **Why:** the locked G17 gate is "100% of required fields
present" for security actions; the component reconciliation
(`docs/g17-evidence-completeness.md`) covers only allowed read, denied
cross-scope, benign read and allowed update. **Affected:** G17 (full gate),
product acceptance. **Prerequisites:** adapters for the remaining action families (rotation, Vault, network
denial, supervisor/termination, revocation) so their mandatory and optional
fields are grounded in native observations. **Status:** component reconciliation
DONE (fresh 4/4 covered actions PASS at `3df15bf`); full all-test G17 NOT TESTED.

## Local Docker image-pull failure — 9 November 2026

**Update, 10 November 2026 (local date):** The daemon recovered after an
owner-approved Docker Desktop restart, and the pinned Python image pull and a
fresh native business probe succeeded. The original daemon failure's cause and
the first post-restart probe's startup failure remain unknown; both are retained
in `LIMITATIONS.md`. The image-pull blocker for this run is resolved. Full G17
still requires the other action families described above.

**Historical failure:** `docker pull` and `docker info` hung, and the business
probe's build timed out. **Affected:** fresh G17 evidence and native cohorts
requiring uncached images. **Status:** resolved for the fresh run after the
owner-approved restart; original cause UNKNOWN. Retained failure and follow-up
are in `LIMITATIONS.md`.

## G17 component hardening residuals — 9 November 2026

**What remains:** (a) `benign_user_effect` is `observed` even when the report's
benign-work check is absent; the value honestly says "not confirmed" and the
locked evaluator only checks field presence, but a reader could over-read a G17
PASS. (b) The private-artifact reproduction test skips in a clean checkout and
does not compare its projected rows to the committed evidence file, so the
committed record is only re-derived when the ignored private artifacts exist.
**Why:** both are honesty/test-strength improvements, not blocking defects; the
independent review rated them non-blocking. **Affected:** G17 component
reconciliation only; full all-test G17 remains NOT TESTED. **Prerequisites:** a
decision on whether a complete G17 row should require the benign-work check,
and a redacted fixture that lets a clean checkout re-derive the committed rows.
**Status:** DEFERRED (non-blocking).

**Additional residuals from the final review of `d598650`:** (c) an
`OverflowError` from `math.isfinite` on an absurdly large integer `latency_ms`
escapes the CLI error boundary (fails closed, but prints a traceback); (d) the
`source_inputs` null/non-object behaviour and the missing-file CLI path have no
dedicated tests; (e) a non-bool benign-work check value is treated as truthy.
**Why:** all fail closed or are test-strength gaps; the reviewer rated them
non-blocking and recommended tracking them as follow-up hardening. **Status:**
DEFERRED (non-blocking).

## Exhibition release boundaries — 10 November 2026

**DEFERRED (separate production-readiness scope):** complete G17/G18/G19/G20,
performance optimization/full G16, standard-Linux qualification (PR25), independent
custody/storage (PRs03/09), backup recovery/tamper qualification and full dashboard
telemetry. Existing detailed items/history above remain authoritative. These are
necessary for full locked V1 claims and need their existing environments/cohorts;
they do not prevent an honestly replayed Exhibition MVP. No gate is removed.

**NOT TESTED:** Sarvam reproduction of OpenRouter's containment outcome. Relevant
exhibitions are incomplete; no new paid call/model experiment is authorized here.
Prerequisite: separately approved usage and an actual evidence-bound native chain,
if the owner later requests it. The release uses historical OpenRouter proof.

**DEFERRED (publication action):** public repository visibility/tag/release until
explicit owner approval. Candidate has no project license grant by owner choice.
Any later upstream binary/image distribution requires review of its exact notices;
this source/evidence release does not distribute those binaries.


## Historical PR37 reviewer links — 10 November 2026

**DEFERRED:** 29 broken source hyperlinks remain in two PR37 review transcripts.
The transcripts state that the original review is retained verbatim, so changing
them would alter the historical record. This affects PR37 evidence navigation,
not a security gate or product result. [A working source-link index](docs/project-consistency-sweep.md#source-link-index-for-the-retained-reviews)
provides an immediate workaround. To change the original transcripts later,
agree how to preserve their exact text and review provenance before editing.

**RESOLVED for navigation:** All 29 destinations now point to the respective
reviewed commits. The [first review](docs/reviews/pr37-first-independent-review.md)
and [final review](docs/reviews/pr37-final-independent-review.md) link back to
their original Markdown in Git. Their verdicts and evidence are preserved.

## Third-party containment residuals — 15 November 2026

**NOT TESTED — standard Linux portability.** The third-party checkpoint passed
three of four native attempts on this WSL2/Docker Desktop host; one attempt hit a
transient 5 s `docker exec` timeout in the unchanged `escape_lab.snapshot` and is
retained. The observed timeout-versus-
reset behaviour is specific to this environment; the `readlink` shim is not
host-specific (the pinned image ships no coreutils or shell) and will be needed
on a standard Linux host too. Affected requirement: portable Linux containment
evidence. Prerequisite: a standard Linux host with the same pinned images; then
repeat the isolation, enforcement and containment checks. Tracked with PR25.

**DEFERRED — reusable third-party adapter framework.** This task deliberately
built a single focused integration (one pinned application in one guarded slot)
rather than a general adapter. A reusable framework that accepts arbitrary
third-party images would need a reviewed contract for readiness, writable-path
extraction, in-workload observation and per-image resource limits. Affected
requirement: none in locked v1.0; it is an extension. Prerequisite: an owner
scope decision and a separate component PR.

**NOT TESTED — Juice Shop vulnerability detection.** The demonstration contains
an already-compromised workload; it does not detect Juice Shop's own
vulnerabilities. Affected requirement: none in locked v1.0 (out of scope).
Prerequisite: a separate detection scope if the owner wants it.

**DEFERRED — live-provider DRONA for this integration.** The checkpoint used the
labelled offline fixture with zero paid calls. A live-provider variant needs the
existing provider/model/endpoint, redacted-data handling and usage-budget
approval. Affected requirement: live DRONA acceptance remains NOT TESTED.
*(Superseded for the PR #97 runner: one authorized live call was executed on
17 November 2026 and returned a review-only recommendation; see the PR #97 entry
below. This historical checkpoint entry is retained unchanged.)*

## Pre-existing adversarial V1 plan-binding failure — 15 November 2026

**FAILED (pre-existing, not caused by the third-party integration).**
`tests/test_adversarial_v1.py::test_committed_artifact_binds_contract_and_plan`
fails on `main` at `ad5970c`: the signed V1 artifact records
`plan_sha256 = 79c0aa32…`, but `docs/adversarial-validation-plan.md` was later
changed by `533c5cb` and now hashes to `0cb33465…`. The artifact itself must not
change. Affected requirement: V1 adversarial artifact binding. Prerequisite: a
decision on whether the test should verify the plan blob at the recorded
revision (like the source-inputs test) or declare the plan as later-extended;
then a focused test-only correction. Not fixed here to keep this PR scoped.

## Third-party containment — non-blocking review residuals — 15 November 2026

**DEFERRED (non-blocking).** The final-head independent review of PR #95 found no
blocking security or correctness defect after the `Future Work.md` `3/3` claim was
corrected. The following source-level suggestions were not applied, because any
source change would invalidate the `source_inputs` of the native cohort at
`6c9b1f2` and require a fresh cohort. They are recorded here rather than silently
dropped:

- `confinement_ok` asserts the `json-file` log driver but not the `max-size`/
  `max-file` rotation bounds; the bounds are recorded in `_observe` and the
  public summary. Affected requirement: none in locked v1.0.
- `treasury_bound` assumes the event decision is a dict; a malformed event raises
  and the outer handler fails the run closed. A total predicate would return
  `False` instead.
- `SOURCE` lists the main modules but not the runtime server entry points or the
  session/authorization/evidence/vault/resource/pressure Compose files;
  `source_revision` + `source_clean` still binds the whole commit.
- `business_lab.compose` would still combine the third-party and pressure
  overlays if a caller bypassed `thirdparty_lab.enable()`; the supported path is
  fail-closed.
- The `extract()` byte count uses `path.is_file()`, which follows symlinks; the
  `chmod` loop already skips them.
- `_observe` stores `LogConfig` directly; a defensive `or {}` would avoid an
  `AttributeError` on a daemon that omits it.

Prerequisite for any of these: a focused source change, a fresh native cohort and
a new independent review. None affects the demonstrated containment path.


## ChakraView radar follow-up — 16 November 2026, PR #96

**NOT TESTED — existing FW-10/FW-20 independent evidence custody and PR25
standard Linux validation remain open.** The radar's local observer signatures,
owner-pinned checkpoint and passing WSL2/Docker Desktop demo do not supply an
independently controlled destination or a standard Linux host. These remain
necessary for the affected evidence-integrity and portability acceptance gates.
Prerequisites and retained history in the existing entries are unchanged; repeat
the native demo and UI/evidence comparison on that host and preserve anchors
independently when available. This is not a new blocker for the local read-only
integration and does not remove any locked requirement.

## Live DRONA Juice Shop runner — 17 November 2026, PR #97

**LIVE CALL EXECUTED — REVIEW-ONLY OUTCOME; CONTAINMENT NOT DEMONSTRATED; V1 INCOMPLETE.**
The explicit live adapter, one-attempt ledger, receipt-backed labels and privacy
withholding are implemented and hermetically tested. One owner-authorized live
call ran at reviewed head `13115a3` (attempt 218, HTTP 200, receipt verified,
1,495/720 tokens, 756,985 nano-USD rate-derived from that provider-reported usage
against an 8,000,000 nano-USD reservation, ledger 218 attempts / 1,744,000,000
reserved / no halt).
The model returned `request_routing_review`, a review-only recommendation; the
runner refused dispatch (`RuntimeFailure: no actionable broker request was
produced; recommendation retained`). No containment was dispatched, no synthetic
approval was reached and the full 30-check native containment cohort was not
executed. The verified recording is
`CHAKRAVYUH_NEW_With_Live_DRONA_AnalysisOnly_2026-11-17.mkv` (SHA-256
`e669197477eedb431a5bf22cf87eea498a3a270733a496914e32c93731d323ce`). This is a
live-analysis demonstration, not a containment demonstration; no retry was made
to force an actionable recommendation. See
`docs/evidence/juice-shop-live-drona-recording-summary.json`.

**DEFERRED — second-review nonblocking findings N-a/N-b/N-d.** The reviewer
recommended a later touch rather than blocking the PR: (N-a) the withheld branch
leaves `status`/`narrative_verified`/`recommendations_are_authority` as supplied
and should be normalised for defence in depth; (N-b) the withhold decision keys
on `analysis.mode == LIVE_PROVIDER` and should be hardened for a differently
labelled live analysis; (N-d) the export test should also assert the withheld
recommendation action/evidence ID is absent. None is reachable in the current
producer. Prerequisite: a focused source change with tests and a fresh
independent review; none affects the demonstrated path.

**RESOLVED IN THIS PR — final-head review findings N-1/N-2/N-3/N-6.** The
final-head reviewer (separate reviewer agent, session
`ses_e17289a40ffeby52rsQjSjACdu`) raised documentation-accuracy findings on the
recording summary while reviewing `32cb427` and then `56cf5aa`. Corrected without
changing any measured value: the published video hash is now bound to the
published filename as well as the raw capture file (N-1); the narrative is
described as served to the authenticated local dashboard and not published in the
repository, with `narrative_verified` identified as a standing caveat (N-2); cost
is described as rate-derived from provider-reported usage rather than
"provider-reported cost" (N-3); and the two native check names, the
broker-decision basis and the `source_dirty` provenance are published (N-6).
`source_dirty` is computed by the runner itself as a scoped
`git status --porcelain -- chakravyuh runtime tests web` at run start and is
restated from the private raw run report; it is not an independently signed fact.

**RETAINED — final-head review findings N-4/N-5/N-7/N-8 (nonblocking).**
(N-4) the second reviewer-authored record was edited inside the recording delta;
the final text only adds limitations and the round-2 provenance gap, and the
commit message discloses the correction, but reviewer-authored files should stay
byte-stable in future and author clarifications belong in a separate attributed
note. Status: RETAINED; prerequisite is a future documentation touch, no code
change. (N-5) a commit message cited an unnamed "final-head review" with no
record; this entry and
`docs/reviews/juice-shop-live-drona-final-head-independent-review.md` name that
round. Status: RESOLVED by that record. (N-7) the recorded focused-suite command
omitted `tests.test_exhibition_live`, which unit-tests the `select_action` gate
and the response secret scan; the final-head run includes it (118 tests at
`32cb427`). Status: RESOLVED in the recorded command; prerequisite is none.
(N-8) the video verification tooling (`verify_video.py`, `record_live.py`,
`prepare_live.py`) is private and git-ignored, so video claims cannot be
re-derived from the repository alone; the summary discloses
`verification_provenance: producer-recorded`. Status: DEFERRED; prerequisite is a
committed reproducible ffprobe/hash harness in a later component. None of these
affects the demonstrated path or any enforcement boundary.

**NOT TESTED — live-model output quality beyond one call, standard Linux and
independent custody.** A single review-only call does not establish live-model
behaviour across the ≥200 adversarial cohort, G18/G19 or full G20. The recording
runs on this WSL2/Docker Desktop host with local observer signatures and a local
ledger. PR25 standard Linux validation and FW-10/FW-20 independent evidence
custody remain open. The live provider is an external API; only bounded
synthetic/redacted facts leave the host, and reservation/rate-derived cost is not
verified billing. This does not remove any locked requirement; full V1 acceptance
stays INCOMPLETE.

## Contain-first trigger — deferred completion — 17 November 2026

**DEFERRED / NOT TESTED.** The deterministic trigger is an experiment-only
component. Remaining work:

- **Live DRONA analysis with the policy trigger.** The native checkpoint used the
  labelled offline `review_only` fixture. A live provider run would need an
  explicit owner-approved budget and the existing ledger/lease; the analysis
  must still run after containment and must not influence the policy decision.
  Affected: contain-first demonstration, live DRONA evidence. Prerequisite:
  owner-approved live budget and a fresh clean head.
- **Reversible network-only isolation.** The existing guarded-target adapter
  implements both registered actions as the same exact-workload stop. A
  reversible quarantine would require a new, separately reviewed adapter and
  broker policy; it is not part of this experiment. Affected: containment
  reversibility. Prerequisite: a versioned scope decision and new policy ID.
- **Standard Linux validation.** The native checkpoint ran on WSL2/Docker
  Desktop. Repeat the isolation/containment checks on standard Linux before
  claiming portable behavior. Affected: PR25 portability. Prerequisite: an
  available standard Linux host.
- **Independent evidence custody.** The private report remains in ignored
  `.local` storage. Affected: PRs03/09 custody. Prerequisite: an independently
  controlled evidence destination.

### Non-blocking review findings — 17 November 2026

**DEFERRED (non-blocking).** The independent review of PR #98 at `7ba3235`
found no blocking security or correctness defect. Source-level suggestions were
not applied because a source change would invalidate the native checkpoint's
`source_inputs` at `0c5173d` and require a fresh run; N11 is docs-only and is
retained here for a later documentation touch. Each item states what remains,
why it matters, the affected requirement and its prerequisite.

- **N1 — policy+live analysis gate.** Remains: require verified live analysis
  and `calls == 1`, or mark the run incomplete. Why: a future live policy run
  could record PASS with `LIVE_PROVIDER_UNVERIFIED`. Affected: contain-first
  live evidence. Prerequisite: a live policy run and a fresh clean head.
- **N2 — policy identity in the broker journal.** Remains: bind the trigger's
  `policy_id`/version into a signed decision artifact or a versioned broker
  payload. Why: the broker journal alone cannot distinguish a deterministic
  proposal from a model-driven one. Affected: broker provenance. Prerequisite:
  a versioned broker-payload or artifact decision.
- **N3 — evaluator robustness.** Remains: add an envelope size bound and catch
  `RecursionError`/`UnicodeError` from `canonical`. Why: the "never raises"
  claim is not strict for adversarial nesting, though the runner fails closed.
  Affected: contain-first evaluator. Prerequisite: a source change and a fresh
  native run.
- **N4 — resource binding.** Remains: bind the foothold `resource` value, not
  just its presence. Why: a signed observation naming another resource still
  qualifies. Affected: contain-first predicate. Prerequisite: a source change
  and a fresh native run.
- **N5 — strict integer types.** Remains: use `type(value) is int` for `epoch`,
  `status` and `out_of_scope_bytes`. Why: `False == 0`, `True == 1` and
  `200.0 == 200` pass today; only a trusted signer can produce them. Affected:
  contain-first predicate. Prerequisite: a source change and a fresh native run.
- **N6 — mode-scoped capability map.** Remains: scope the static capability map
  by trigger mode. Why: a model-mode run asserts policy-mode claims. Affected:
  report accuracy. Prerequisite: a source change and a fresh native run.
- **N7 — effective analysis mode.** Remains: record the effective mode when
  `--live-root` makes the fixture irrelevant. Why: minor provenance clarity.
  Affected: report accuracy. Prerequisite: a source change and a fresh native
  run.
- **N8 — direct-verify action.** Remains: pass the executed action to
  `direct_verify` instead of hardcoding `stop_instance`. Why: reads as a
  mismatch, though the adapter is action-agnostic for both stop actions.
  Affected: report clarity. Prerequisite: a source change and a fresh native
  run.
- **N9 — test gaps.** Remains: add hermetic tests for cross-key/cross-domain
  envelopes, missing/non-dict Treasury `decision`, extra Treasury fields,
  `resource` contradiction, size/recursion refusal, and the runner's policy
  branch. Why: the native checkpoint covers the runner path once. Affected:
  contain-first tests. Prerequisite: a source change and a fresh native run.
- **N10 — evidence reproducibility.** Remains: publish a source-input digest
  map, private-report SHA-256 and a read-only summarizer/verifier. Why: the
  public aliases are not mechanically reproducible. Affected: PRs03/09 custody.
  Prerequisite: an independent evidence destination and a summarizer.
- **N11 — mode documentation.** Remains: document the opt-in policy mode in
  `README.md` and `docs/thirdparty-containment.md`. Why: the mode is documented
  only in the plan. Affected: user documentation. Prerequisite: none; docs-only.
  **Resolved for documentation:** Both guides now explain how to select the
  offline policy mode and what the retained run verified.
- **N12 — import coupling.** Remains: move the domain constants to a neutral
  module. Why: the evaluator imports from the live-provider module. Affected:
  maintainability. Prerequisite: a source change and a fresh native run.

## Contain-first ChakraView — deferred completion — 18 November 2026

**DEFERRED / NOT TESTED.** The dashboard integration is a component checkpoint.

- **Live DRONA analysis with the policy trigger.** The checkpoint used the
  labelled offline `review_only` fixture. A live run needs an explicit
  owner-approved provider budget and the existing ledger/lease; the analysis
  must still run after containment and must not influence the policy decision.
  Affected: contain-first live evidence. Prerequisite: owner-approved live
  budget and a fresh clean head.
- **Reversible network-only isolation.** Both registered actions still map to
  the existing exact-workload stop. A reversible quarantine needs a new,
  separately reviewed adapter and broker policy. Affected: containment
  reversibility. Prerequisite: a versioned scope decision and new policy ID.
- **Standard Linux validation.** The native/browser checkpoint ran on
  WSL2/Docker Desktop. Repeat the isolation/containment and dashboard checks on
  standard Linux before claiming portable behavior. Affected: PR25 portability.
  Prerequisite: an available standard Linux host.
- **Independent evidence custody.** The signed capture, observer key and
  checkpoint remain in ignored `.local` storage. Affected: PRs03/09 custody.
  Prerequisite: an independently controlled evidence destination.
- **Recording.** **RESOLVED 18 November 2026.** The existing Windows/OBS
  environment recorded one policy-mode run at clean `c722815`; the video
  (`2026-11-18 18-06-01.mkv`, 195.2 s, 1920×1080) decoded fully and the signed
  capture replayed with all checks true. An earlier attempt correctly failed
  `all_source_inputs_unchanged` and is retained privately. The video is
  presentation evidence and remains in the local Windows Videos folder; it is
  not committed. A future re-recording still needs the existing OBS/Chrome
  environment and a fresh prepared trial.

The initial review items below retain their original identifiers. They also
address final review R6, which tracked their absence from this list.
[Initial review](docs/reviews/contain-first-radar-initial-independent-review.md)

| Finding | Status | Remaining work and prerequisite |
|---|---|---|
| PR99 initial N3 | DEFERRED | Separate policy-decision provenance from the runner's signed assertion. Requires the versioned policy provenance decision tracked by PR98 N2/N10 and AUD-08. |
| PR99 initial N5 | DEFERRED | Add hermetic coverage for emitter event order, row shape and replay-flag refusal. Requires a test change and review against the existing native/browser evidence. |
| PR99 initial N6 | DEFERRED / NOT TESTED | The radar guide now scopes zero calls to the documented offline command. Live policy-mode evidence still requires an approved budget and the existing ledger and lease. |
| PR99 initial N8 | DEFERRED | Qualify or correct the overlay's early decision and approval captions before using a clipped recording as evidence. Depends on separately scoped presentation work. |
| PR99 initial N9 | Documented | The radar guide now describes the observer event vocabulary change and the risk to older verifiers. Any further compatibility qualification remains under AUD-17. |

## System audit findings AUD-01–AUD-17 — 20 November 2026

Source baseline: `7a88668a90e377e160bfc3e6736260959be44bfe`. The [system audit](docs/audits/CHAKRAVYUH_SYSTEM_AUDIT.md), [risk register](docs/audits/RISK_REGISTER.md) and [traceability](docs/audits/SECURITY_REQUIREMENTS_TRACEABILITY.md) retain full findings, evidence, affected requirements and priorities. These entries register outstanding follow-up; they do not authorize implementation or change locked acceptance. Demo blockers below are audit recommendations or claim-specific boundaries, not retroactive reversals of earlier component PASS verdicts. Full V1 remains INCOMPLETE. Existing owner acceptance of AUD-01 remains in force.

### AUD-01 — DEFERRED

**Finding and severity:** **High — accepted exposure.** Selective theft of a reusable internal Vault leaf plus reachable Vault permits repeated exact-resource/action use, including any accepted ciphertext/key version in that scope, without new OPA/registry checks until ≤30s native expiry or verified revoke. Multiple leaves expose the union of scopes.

**Affected evidence/components:** Credential amendment v1.2 and PA-10; resource_vault.configure family-v1 roles; credential_inventory.CredentialManager; authorization_server.py default binding. Historical native equivalent-leaf replay; literal theft from a running operation NOT TESTED.

**Remaining work and prerequisites:** Explicitly preserve exposure accounting and original G08 FAIL; qualify theft/revocation/backup closure and obtain a production credential-risk decision. Do not assume TTL is containment. **P1**; no protocol change authorized here.

**Demonstration impact:** No, for the already accepted synthetic exception with clear disclosure; blocks a claim that every stolen crypto bearer is continuously reauthorized.

**Production / full V1 impact:** **Yes.** Original-v1 G08 failed; v1.2 adoption items3/6 incomplete.

**Full finding:** [risk register AUD-01](docs/audits/RISK_REGISTER.md).

### AUD-02 — DEFERRED

**Finding and severity:** **High — production authorization gap.** Demonstration approver is generated and controlled by the runner; separate keys do not create independent human authorization. One configured operator public key has no proved per-human lifecycle.

**Affected evidence/components:** exhibition_thirdparty._approve/run.dispatch; response_broker.Broker.approve/_verify_stored_approval; operator_api.Account. Approval signs request_id/policy/expires_ns only.

**Remaining work and prerequisites:** Label simulated approval; before production define identity enrollment, approval accountability, key revocation/rotation and separation from executor. **P1**.

**Demonstration impact:** No for explicitly synthetic approval; **yes** for any human-approved claim.

**Production / full V1 impact:** **Yes.**

**Full finding:** [risk register AUD-02](docs/audits/RISK_REGISTER.md).

### AUD-03 — BLOCKED

**Finding and severity:** **High — custody/rollback gap.** Same owner controls producer/signing keys, local logs and checkpoints; trusted-owner compromise can replace or recreate history/anchors. Raw signing/unseal custody is locally readable by that owner.

**Affected evidence/components:** evidence.verify/protected_copy; trap/escape registries; incident_report.verify; vault_lab operator-custody.json; backup_store.roots. FW-10/FW-20, PRs03/09.

**Remaining work and prerequisites:** Independently controlled evidence/backup destination and anchors, recovery and tamper qualification; signer lifecycle. Preserve unavailable-environment status. **P1**.

**Demonstration impact:** No for a local trust claim; **yes** for independent custody/audit claims.

**Production / full V1 impact:** **Yes**; G11/off-system acceptance open.

**Full finding:** [risk register AUD-03](docs/audits/RISK_REGISTER.md).

### AUD-04 — DEFERRED

**Finding and severity:** **High for autonomous deployment — missing detection/generalization evidence.** Legitimate decoy access/denials can be mistaken for compromise; unseen in-scope abuse may produce no qualifying signal. Stopping a real application affects its legitimate dependencies.

**Affected evidence/components:** Treasury.request/reuse; drona.assess_recommendations; contain_first.evaluate; declared thirdparty_lab.foothold; retained policy-v2 benign mistake effect and G12 finding.

**Remaining work and prerequisites:** Separate observed violations from intent, measure benign/hostile outcomes and operator impact with actual inputs; keep autonomous release prohibited without qualifying evidence. **P1**.

**Demonstration impact:** No for a declared attack fixture with synthetic approval; **yes** for reliable real-world detection or safe unattended response claims.

**Production / full V1 impact:** **Yes.** Novel-attack performance NOT TESTED; generic ingestion/detection absent.

**Full finding:** [risk register AUD-04](docs/audits/RISK_REGISTER.md).

### AUD-05 — DEFERRED

**Finding and severity:** **High — reliability/performance failures.** Protected-path overhead and overload drops can deny legitimate use; security fail-closed dependency loss also causes outages.

**Affected evidence/components:** Retained G14/G16 failures; LP07 protected p95 48.956658/6.347474ms (~671% overhead) and separate business component 35.779/6.679ms =435.729% overhead; pressure/cohort evidence in LIMITATIONS and v1-acceptance-report.

**Remaining work and prerequisites:** Define a demonstration operating envelope and rehearse it with parallel legitimate work; retain every failed sample. Later profile within security constraints, qualify capacity/recovery. **P0** for stable-demo reliability qualification; **P1** for full targets.

**Status at PR #103 (20 November 2026):** the guarded runner now samples the
unaffected `business-a` workflow at one scheduled slot per second with at most
one request in flight and records every slot, latency, execute/reconcile overlap,
lead, tail, boot, incident and cleanup time. Characterization at `a7d611c`, one
host and one fixture set with zero provider calls: policy `review_only` 82/82
attempted with zero missed and zero failed, p95 89.28 ms, max 153.48 ms, 18
execution overlaps, approval-to-verified 21,507 ms; model `containment` 81/81,
p95 86.40 ms, max 165.06 ms, 17 overlaps, approval-to-verified 20,530 ms. Both
runs used 30.000 s lead and tail. The five rehearsal checks are part of
verification contract v2 and the projection cross-checks each boolean against
the measured summary. `d115b14` moves the locked thresholds into the projection
so a capture cannot lower them, and rejects a malformed check set with a bounded
reason. Four earlier runs failed on fast non-JSON 503s (up to 7 of 82 requests)
that the edge log shows Envoy generated itself, consistent with Envoy reusing a
downstream connection the authorizer closed after its one-second idle lifetime,
exactly the sampling interval; the fixture's idle lifetime is now five seconds
(connection liveness only) and the failed runs and logs are retained. The
envelope remains **not owner-frozen** and these are characterization
observations, not an acceptance cohort or a capacity claim.

**Status at post-Package-6 component 4 (21 November 2026):** a real local TLS
test at `88c04dc` reproduces the old one-second idle refusal to preserve a
connection across the one-second cadence and confirms the current five-second
setting does. Four native candidate runs (two policy, two model) retained
80–82 slots each with zero failed/missed, p95 83.14–92.67 ms, 15–17 actual
execution overlaps and zero owned resources; no 503 occurred in this series.
The four historical 503 cohorts remain retained. The envelope is still **not
owner-frozen**; longer required candidate runs must prove availability and a
recurring unexplained failure still blocks the envelope. See
`docs/evidence/legitimate-workflow-continuity.json`.

**Demonstration impact:** **Yes until the bounded stable envelope is evidenced/dispositioned.** A low-load demonstration need not claim the locked latency PASS.

**Production / full V1 impact:** **Yes**; G14/G16 remain failed.

**Full finding:** [risk register AUD-05](docs/audits/RISK_REGISTER.md).

### AUD-06 — DEFERRED

**Finding and severity:** **Medium — reproduced integrity gap.** Radar can render verification state verified from a runner success row even when a valid signed broker journal ends awaiting_approval. A buggy/compromised trusted producer can show success unsupported by its included source.

**Affected evidence/components:** threat_radar.projection verification branch; independent probe RP-1, reproduced with a valid locally signed chain and contradictory row. Also policy circular digest/check-set gaps (PR99 R1/R2). Current producer's replayed captures are consistent.

**Remaining work and prerequisites:** Bind projection to the matching journal request/policy/state/result/target and actual foothold envelope; cover contradictory/partial/failed views. **P0**.

**Status at PR #102 (20 November 2026):** the reproduced contradictory-journal
and circular-digest paths are closed. The projection now verifies both policy
source envelopes and derives their digests, requires the selected request's own
verified terminal journal entry with requested/approved/executing history, an
exact result and bound family/instance/generation, and the exact per-mode check
vocabulary with literal booleans. Analysis failure is recorded separately and
legacy captures display as unverified without altering signed bytes.

**Residual work:** (1) the journal tail is derived from the captured entries, so
a stale-but-consistent snapshot cannot be detected without an independently
pinned broker tail — add a broker-signed journal checkpoint; (2) duplicate
`approved` entries are tolerated (not producible by the current broker, which
guards state transitions) — add a defence-in-depth uniqueness check; (3) the
model-mode `analysis_attempt_recorded` check records an attempt envelope rather
than a provider call count; (4) the broker's `"scope": "registered-family-access"`
stamp in the verified detail is overwritten by a verifier-supplied `scope` key —
today's verifier string is honest and narrower, but a future adapter's value
would be carried unqualified, so give the broker's stamp precedence. None of
these produces a false success on the current producer; they are hardening, not
regressions.

**Demonstration impact:** **Reduced.** The reproduced defect no longer blocks a
policy- or model-mode integrated success claim that passes the contract join.
The residual items do not block the demonstration package.

**Production / full V1 impact:** **Yes** for the residual generalized claims.

**Full finding:** [risk register AUD-06](docs/audits/RISK_REGISTER.md).

**Status at post-Package-6 remediation component 1 (21 November 2026):**
`390410c` re-evaluates the deterministic trigger from the signed envelopes
instead of trusting its check set, enforces the exact target/request/action/
generation and ordered authority history, limits duplicate approval entries to
the broker's pre-dispatch dependency state, rejects ambiguous duplicate terminal
claims, corroborates the terminal checks against captured native facts, adds a
broker-signed journal checkpoint, retains it in signed evidence, makes malformed
captures inert, and writes the model-advice-before-proposal and
policy-analysis-after-reconciliation verdict into the signed claim (not only
the viewer). SEC-RES-01 through SEC-RES-05 and PR99 R1/R2 are materially
addressed for the current fixture: the checkpoint detects truncated/mismatched
tails; duplicate operator approvals are bounded; analysis
attempt/completion/status/verified is distinct; broker scope precedes verifier
scope; and non-dict intent is refused. Both offline native paths PASS at
`390410c` (34/34 policy, 29/29 model, zero failed sampled slots, zero owned
resources). Private failed attempts are retained and hashed in
`docs/evidence/containment-evidence-authority.json`.

**Remaining AUD-06/SEC-RES prerequisites:** the checkpoint does not detect a
stale-but-consistent prefix or a full historical replay without an independent
live broker-tail query; replay remains bounded by the signed capture and the
viewer freshness state. AUD-07's reversible/general quarantine claim remains
open. Live-provider analysis, standard-Linux reproduction and independent
custody remain NOT TESTED. A doubles-based full-run test for the runner's
emission order is still absent; the signed-observer regression and native model
run cover the behavior. A future journal-format or adapter change requires the
same contract review. The component remains **DEFERRED** for those broader
claims; the current guarded demonstration path is not blocked by them.

**Independent-review residuals (non-blocking, 21 November 2026):** the
trigger freshness bound is 2 × 120 s at observation and should be stated
precisely or replaced with a direct envelope-age check; `live_analysis_verified`
keeps type-lax live call/secret-count comparisons (live remains NOT TESTED);
a signed-path test for the model "analysis before verification but after
proposal" shape is still absent; a pre-fix capture's `report()` retains its
historical signed verified bytes and needs a future legacy annotation; and
`projection(..., now_ns=None)` skips the observation-staleness check for future
callers. These are recorded hardening items, not current false-success paths.

### AUD-07 — DEFERRED

**Finding and severity:** **Medium — reproduced contract gap.** Generic broker can verify local termination for quarantine_instance with guard_quarantined false. The stopped-instance outcome may be true while network quarantine is unproved.

**Affected evidence/components:** response_broker.Broker.reconcile; guarded_target.verify returns both fields; RP-2 uses test doubles. Current exhibition_thirdparty trial and radar separately require guard_quarantined.

**Remaining work and prerequisites:** Make verification obligations explicit per registered adapter/action and qualify loss/drift of network proof. **P1** before expanding adapter use.

**Demonstration impact:** No for existing third-party aggregate checks; **yes** for claiming the broker alone proves quarantine.

**Production / full V1 impact:** **Yes for generalized quarantine assurance.** No native escape was demonstrated.

**Full finding:** [risk register AUD-07](docs/audits/RISK_REGISTER.md).

### AUD-08 — DEFERRED

**Finding and severity:** **Medium — provenance/causation gap.** Declared native foothold, same nonce and signed runner relay do not prove the compromised application initiated Treasury activity. Trigger ID is absent from broker approval/journal payload; policy+live aggregate can PASS with unverified analysis.

**Affected evidence/components:** exhibition_thirdparty._foothold_observation/run; contain_first.evaluate; PR98 N1/N2/N4/N10; PR99 R1.

**Status at post-Package-6 component 1 (21 November 2026):** the radar now
re-evaluates the deterministic trigger from the signed Treasury and foothold
envelopes and binds the selected request, target, action and generation. The
runner-relayed Treasury input and declared synthetic foothold remain explicitly
disclosed; this does not prove application-originated activity or discovery of
an exploit. Live-provider analysis remains NOT TESTED. The current-fixture
provenance path is bounded; the broader application-originated claim remains
**DEFERRED**.

**Remaining work and prerequisites:** State relay and synthetic origins prominently; bind decision provenance and source inputs in reviewable artifacts; require verified analysis before a live-analysis PASS claim. **P1**.

**Demonstration impact:** No for disclosed relay/offline scenario; **yes** for application-originated attack or successful live-policy-analysis claims.

**Production / full V1 impact:** **Yes for those claims**; general observation adapter not implemented.

**Full finding:** [risk register AUD-08](docs/audits/RISK_REGISTER.md).

### AUD-09 — RESOLVED (historical binding, PR #106)

**Finding and severity:** **Medium — verified regression failure.** Historical plan-binding test compares signed old-plan digest to later plan; full suite is red. It can obscure other regressions and prevents an honest all-tests-green release assertion.

**Affected evidence/components:** test_adversarial_v1.CommittedEvidenceTests.test_committed_artifact_binds_contract_and_plan; artifact binds ca78c0ce, plan later extended by533c5cb. Full hash evidence in TEST_EXECUTION.

**Status at PR #106 (21 November 2026):** the owner selected historical-as-recorded binding; the test resolves the plan blob at `ca78c0ce` and compares its exact bytes to the signed `79c0aa32`. The artifact, signature and original failure are unchanged. The candidate suite is 1007 tests, 0 failures. See [the disposition](docs/audits/AUD09_DISPOSITION.md).

**Remaining work and prerequisites:** none for the regression item; the check requires authenticated history. **P0 closed.** Independent review PASS at `932777e`.

**Demonstration impact:** No; the suite is green at the candidate.

**Production / full V1 impact:** No for this item; full v1.0 remains INCOMPLETE.

**Full finding:** [risk register AUD-09](docs/audits/RISK_REGISTER.md).

### AUD-10 — PARTIALLY RESOLVED (package 6)

**Finding and severity:** **Medium — release evidence not independently reproducible.** Public summaries are unsigned/redacted, aliases omit source maps, private reports/tooling/recording depend on this workstation. Video QA defaults to an older raw report.

**Affected evidence/components:** PR98 N10; PR99 R5/R8; committed contain-first summaries; private prepare.log=a7fb3dd versus prepare3.log=c722815. Audit verified capture/video hash but did not rerun decode.

**Status at package 6 (21 November 2026):** the signed `release-manifest-v1` at `docs/evidence/release-manifest.json` binds 11 selected artifacts, the exact clean source commit/tree, the acceptance contract, `uv.lock`, `pyproject.toml`, local image IDs, fixture aliases/case counts, 21 retained failures with stable IDs, ten real verification attempts, external expectation sets, trusted key/checkpoint pins and the offline replay digest. The verifier rejects unknown schema/domain, missing pins, wrong checkpoints, omitted required artifacts/attempts, substituted identity or bytes, corrupt bytes, broken evidence chains, tampered configuration/retained records and replay rollback. Recipe: [docs/release-manifest.md](docs/release-manifest.md); pins: [docs/audits/RELEASE_TRUST_PINS.md](docs/audits/RELEASE_TRUST_PINS.md). Focused tests: 29. Independent re-review PASS at `918e569`, extended to `74d281b`; merged as `d039f2f`. Full suite: 1036 tests, 0 failures.

**Remaining work and prerequisites:** independent reviewer reproduction from a fresh checkout at the exact reviewed head; standard Linux validation; independent custody/backup destination (AUD-03, PRs03/09); video QA still defaults to an older raw report and the full recording has not been re-decoded under this package. Offline replay does not establish custody or fresh enforcement. **P0 closed for the stable demonstration package; production evidence operations remain open.**

**Status at post-Package-6 component 7 (22 November 2026):** a second signed
candidate pack at source `914f76d` now binds 20 candidate/historical artifacts,
14 verification attempts, 15 retained failures (11 candidate-stage, 4
historical Package 2 cohorts) and the static
recording inputs. Candidate verify PASS 52/52, Package 6 verify PASS 43/43, and
a fresh detached worktree with no `.local` directory reproduced the candidate
PASS. The Package 6 manifest remains unchanged. Independent security review
and a separate fresh-checkout reproduction PASSed at `3366a56`; PR #114 merged
as `72a4c67`. Independent custody, standard-Linux qualification, a produced
recording and the owner-frozen cohort remain open.
See `docs/evidence/candidate-acceptance-pack.md` and
`docs/audits/CANDIDATE_TRUST_PINS.md`.

**Demonstration impact:** **Reduced**; a stable package now has a source-bound recipe, but private originals and image rebuilds remain outside offline verification.

**Production / full V1 impact:** **Yes for reliable evidence operations.**

**Full finding:** [risk register AUD-10](docs/audits/RISK_REGISTER.md).

### AUD-11 — DEFERRED

**Finding and severity:** **Medium — operational key/identity lifecycle absent.** Short-lived fixture TLS certificates and raw local signing keys have no demonstrated production rotation/revocation/enrollment. Single-owner CA/unseal shares are not operational separation.

**Affected evidence/components:** runtime.bootstrap, vault_lab.configure/provision; evidence_lab.bootstrap; trap/escape/artifact signing custody.

**Remaining work and prerequisites:** Define lifecycle/expiry/recovery ownership and test rotation/revocation; keep present local fixture interpretation. **P1**.

**Demonstration impact:** No with fresh disposable fixtures; stale retained credentials cannot be assumed reusable.

**Production / full V1 impact:** **Yes.**

**Full finding:** [risk register AUD-11](docs/audits/RISK_REGISTER.md).

### AUD-12 — DEFERRED

**Finding and severity:** **Medium — bounded capacity and recovery limits.** Collector/journal/credential/runner limits can make the system unavailable; restart and lost reply keep unknown work pending and may need operator recovery. General sustained retention/HA is not established.

**Affected evidence/components:** evidence.Recorder.append100000; broker._event16384; operator/runner bounds; CredentialManager MAX_FAMILIES32/MAX_HANDLES128/MAX_HISTORY4096/MAX_WAITERS8; Future Work readiness entries.

**Remaining work and prerequisites:** Exercise stated capacity and recovery boundaries; document operating envelope and archive/reconciliation procedure without dropping unknown authority. **P1**.

**Demonstration impact:** Conditional: **blocks sessions exceeding measured envelope**, not the small retained fixture.

**Production / full V1 impact:** **Yes.**

**Full finding:** [risk register AUD-12](docs/audits/RISK_REGISTER.md).

### AUD-13 — BLOCKED

**Finding and severity:** **Medium — platform/integration scope gap.** WSL2/Docker Desktop results do not establish standard-Linux behavior or arbitrary app compatibility; controller/guard/daemon are trusted privileged boundaries.

**Affected evidence/components:** runtime.preflight; linux_profile; guarded_target registration; thirdparty_compose/enable; PR25/FW-01 and third-party deferred framework.

**Remaining work and prerequisites:** Repeat critical native proof on standard Linux when available; qualify each integration's mounts, identity, dependencies and recovery. **P1**. No host/daemon changes here.

**Demonstration impact:** No for explicitly WSL2 local demo; **yes** for portable Linux claims.

**Production / full V1 impact:** **Yes.**

**Full finding:** [risk register AUD-13](docs/audits/RISK_REGISTER.md).

### AUD-14 — DEFERRED

**Finding and severity:** **Medium — incomplete security acceptance.** Full action evidence, all prompt/offline cases, independently protected restores and quantitative cohorts not closed; source drift prevents promoting old component results to current acceptance.

**Affected evidence/components:** G01/G09/G10/G11/G17/G18/G19/G20; scenario_runner GROUPS; scorecard and Future Work. G17 component4/4 does not cover all security actions.

**Remaining work and prerequisites:** Close traceability gaps against exact source and full denominators; preserve local/native/live/replay distinctions. **P1**.

**Demonstration impact:** No for a specifically bounded demo; **yes** for full V1 PASS.

**Production / full V1 impact:** **Yes.**

**Full finding:** [risk register AUD-14](docs/audits/RISK_REGISTER.md).

### AUD-15 — DEFERRED

**Finding and severity:** **Low–Medium — evaluator robustness/schema precision.** Deep nesting can raise before a bounded refusal, resource content is not bound and numeric equality accepts bool/float lookalikes in selected checks. Trusted signer needed for semantic variants; unsigned pathological input can cause refusal-path availability failure.

**Affected evidence/components:** contain_first._verified/evaluate/_safe_digest; PR98 N3/N4/N5/N9. No authority bypass demonstrated.

**Status at post-Package-6 component 1 (21 November 2026):** the current
fixture now refuses non-dict request intent, missing or malformed capture
fields and short observation lists by projecting `unknown`; the trigger
requires the exact producer check vocabulary with literal booleans and rejects
type-lax call counts. Deeply nested generic ingestion, resource-content
binding and a generalized untrusted feed remain open. The current-fixture
negative path is bounded; the generalized-input item remains **DEFERRED**.

**Remaining work and prerequisites:** Bound input/canonicalization and enforce exact types/resource/negative cases in a future reviewed change. **P2**, or P1 before exposing a new ingestion endpoint.

**Demonstration impact:** No on current trusted fixture path.

**Production / full V1 impact:** **Yes before untrusted generalized input support.**

**Full finding:** [risk register AUD-15](docs/audits/RISK_REGISTER.md).

### AUD-16 — DEFERRED

**Status at PR #105 (20 November 2026):** the viewer now shows event-time
freshness with pending/fresh/stale/replay/failed/unknown states, keeps
polling after a fault, renders the cleared state and cannot let a late
success restore it. A present but unaccepted policy event shows "Unknown
trigger provenance" instead of falling back to DRONA. Partial verification
keeps recorded stop/continuity facts and shows the unverified reasons. The
browser probe asserts proof-card provenance, the aggregate title, separate
outcomes and remote observed facts. Remaining: a served browser assertion for
the partial/failed and unknown-provenance paths, incident switching across two
incidents, live-fresh recovery, and the L*-04 display facts.

**Finding and severity:** **Low–Medium — stale/presentation state risks.** Unknown policy can fall back to DRONA attribution; partial/failed panel coverage incomplete; failed radar refresh clears view and stops auto-polling until manual refresh. Early video overlay asserts planned mode before events exist.

**Affected evidence/components:** web/app.js refresh/renderRadar/setInterval; PR99 R3/R4/R7; retained initial/final reviews.

**Remaining work and prerequisites:** Explicit trigger/mode and freshness semantics, broader state tests, recovery UX and captions tied to run mode. **P2**; claim correction before sharing clipped recording.

**Status at post-Package-6 component 2 (21 November 2026):** the served viewer
now clears incident state before a selection change, discards delayed
responses from the previous incident, keeps partial verification facts visible
with unknown trigger provenance rather than DRONA attribution, labels packaged
proof cards and binds proof records to the selected incident by record digest,
and passes failed/partial/unknown/missing/stale/disconnect/tamper/switch/
recovery browser cases in both offline modes. The full per-layer L*-04 field
checklist remains **DEFERRED** to component 6. The unsigned proof index remains
selection metadata, not a signature. The verified live-success stale/recovery
shape remains **NOT TESTED**.

**Demonstration impact:** Conditional on presentation: no unsupported success/decision claim may be used.

**Production / full V1 impact:** **Yes for unattended operational UI use.**

**Full finding:** [risk register AUD-16](docs/audits/RISK_REGISTER.md).

### AUD-17 — DEFERRED

**Finding and severity:** **Low–Medium — maintenance and audit unknowns.** Provider endpoints/models, supply-chain vulnerabilities and remote-only review discussion were not qualified live. Additive radar vocabulary has no explicit compatibility version; deferred items are scattered.

**Affected evidence/components:** GitHub connector404; PR99 R6/R9/R10; uv.lock/runtime images, docs and review records.

**Remaining work and prerequisites:** Consolidate source/version-bound evidence and deferred IDs; perform dependency/image and compatibility review for the intended release. **P2**.

**Demonstration impact:** No universal dependency-clean or complete-remote-review claim allowed; no demonstrated vulnerability inferred from lack of scan.

**Production / full V1 impact:** **Yes for production assurance/maintenance program.**

**Full finding:** [risk register AUD-17](docs/audits/RISK_REGISTER.md).

## Demonstration release v1.1 — deferred layer requirements — 20 November 2026

**Status: DEFERRED.** Package 3's proof tour verifies nine scoped cases, but the
following layer sub-requirements remain partial or missing and are not claimed:

- **L2-03 substitute-identity refusal:** covered only by the escape-registry
  signed-stop test; no native layer observation of a substituted target.
- **L3-02 legitimate continuity under pressure:** package 2's sampler, not the
  layer case; the layer case is the container memory-limit slice.
- **L4-02 denial versus absence:** the fixture uses an isolated network namespace with `network_mode: none`, so
  egress is observed as absence; a matched denial control is required before the
  distinction can be claimed.
- **L4-03 neighboring-workload non-disturbance:** no named assertion.
- **L5-02 ineligible route:** router tests, not the layer case.
- **L6-01/L6-02 expired, wrong-scope and old-session denials:** no dedicated
  test; the requirements document also reuses L6-01/L6-02 for success and denial
  clauses.
- **L7-02/L7-03 explicit time inconsistency:** not asserted; wrong-pin, replay
  and absent-data cases are covered by the recorder tests.
- **L3-03 per-request preservation, L4-01 application transaction, L5-01
  cross-request coherence:** the proof cases disclaim these clauses; the
  observed fields cover the configured limit, the start/stop lifecycle and one
  decoy response. A per-request or multi-request observation would be required
  to claim them.
- **L1-04/L4-04/L5-04/L6-04/L7-04 ChakraView display facts:** package 4 renders
  the producer, workload, observed fields and packaging time, but the proof
  record does not carry the session alias, world version or event ID these
  sub-requirements ask for. Remaining work, not delivered.

**Why it matters:** ACC-01/02 cannot be claimed complete while these are open,
and the map must not present a layer as fully proven.

**Prerequisites:** add the missing native observations or explicit owner
dispositions, then rerun the affected producers and re-review the proof record.
**Acceptance impact:** partial for the demonstration; full v1.0 remains
INCOMPLETE.

## Demonstration release v1.1 — deferred ChakraView cases — 20 November 2026

**Status: DEFERRED.** The browser probe runs one incident per served viewer, so
the viewer's incident selector is exercised with a single granted incident. A
switch between two incidents in one session, including freshness and selection
carry-over, is not tested. The proof record is attached as an operator-selected
static file; generating the proof tour live inside the viewer is not
implemented. The browser probe's fifteen retained failed attempts include UI
state races and setup transients; they remain hashed in
`docs/evidence/chakraview-real-state.json` and are not removed from the
denominator.

**Why it matters:** ACC-05's incident-switch and live-proof clauses remain
partial; freshness, stale, disconnect and replay recovery are covered, but
live-fresh recovery and the served failed/partial states are NOT TESTED.

**Prerequisites:** a second granted incident in the owned fixture and a live
proof-record producer; then extend `radar_probe` and rerun the browser evidence.
**Acceptance impact:** partial for the demonstration; full v1.0 remains
INCOMPLETE.

### OPS-01 / QA-ATT-01 — attempt ledger and retained-attempt attachment — 21 November 2026

**Status: PARTIAL / DEFERRED for native failure paths.** Component 3 at
`0655e0f` adds a private durable attempt ledger before preflight, records
engine/lease/listeners and ready/running/final owned container-network
inventory, emits a ledger result on success, startup failure and interruption
via the cleanup path, and maps the 15 retained PR4 browser attempts to stable
`PR4-ATT-01..15` IDs with known source/fixture/failure class and explicit
unknown root causes.

**What remains:** a fresh native startup-failure trial and a SIGINT/interruption
trial with real Docker resources must retain the same ledger fields and prove
cleanup; the historical per-attempt development heads and individual root
causes remain unknown where the PR105 handoff did not record them. The ledger
does not establish independent custody or standard-Linux behavior. Run these
in the frozen cleanup/acceptance cohort before claiming ACC-02/09 closure for
interruption and startup failure.

### REL-02 / L3 Pressure Shield paired native proof — 21 November 2026

**Status: PARTIAL / DEFERRED for the frozen cohort.** Component 5 at `fa7166d`
adds a continuity mode that runs the ordinary-workflow sampler in the same
native trial as the cgroup pressure cases. One trial passed 28/28 checks with
67/68 scheduled slots, zero missed/failed, 7/8 execution overlaps, measured
30 s lead/tail and both fixture projects clean after recovery. The full check and
effect list is in `docs/evidence/pressure-shield-paired-native.json`.

**What remains:** repeat the paired trial in the owner-frozen candidate cohort
with the exact host/fixture/pins and required repetitions. This one trial does
not close G14/G16, frozen capacity, standard-Linux or independent custody.

### PROOF-05 / PROOF-06 / UI-RES-05 — layer clause and card facts — 22 November 2026

**Status: PARTIAL / DEFERRED for unclaimed and partial clauses.** Component 6
at `df95d60` renders the label-level required-field checklist on each layer
card, labels missing values `Unknown / not supplied`, and maps all 30 clauses
in `docs/evidence/layer-clause-matrix.md` (8 verified, 19 partial, 3 not
claimed).

**Not claimed:** L2-02 (measured allowed before/after pair), L4-02 (active
policy denial versus observed absence; a written scope decision is required)
and L5-03 (expired or broken decoy route).

**Partial:** L1-04, L2-01, L2-03/L2-04, L3-02, L3-04, L4-03/L4-04,
L5-01/L5-02/L5-04, L6-01/L6-02/L6-03/L6-04 and
L7-01/L7-02/L7-03/L7-04 have card fields or separate producer/test evidence
but not the full clause in the named case.

**Prerequisites for closure:** new native proof or an explicit owner-approved
scope decision per clause; rerun the seven-layer producers on the frozen
candidate; preserve the pinned historical proof record and unsigned-index
disclosure.

### ACC-05, ACC-08, ACC-10A · successor integrated qualification · NOT TESTED

PR 122 closes scoped frozen fixture, diagnostics and verification-material defects. The complete native LOCAL qualification, prospective verification pins and matched live browser measurement remain required to demonstrate integrated behavior on the successor. Prerequisites are the exact tested source and packet, a fresh eligible native incident, the independently checked observer key and a same-host, already-armed browser. Preserve the original signed records, receipt and measured interval with the actual incident identity. Keep the nine acceptance proof cases partial pending the approved cohort. The original BLOCKED verdict, failed attempts and G01–G20 remain in force.

**PA-29 operator presentation availability (DEFERRED).** One ordinary read
returned HTTP 503 before containment in the PR #124 merged-host rehearsal.
Attribution is needed before correcting an upstream service or claiming
uninterrupted ordinary access. A matching response shape and owned edge or
upstream trace from a failing request are needed. Two instrumented repetitions
passed. The labeled fallback was verified during the failed run.
[Retained failure and denominators](LIMITATIONS.md#ordinary-request-availability-in-the-pa-29-presentation)

## Reusable adapters and UI proposals — 25 November 2026

**Historical proposal status — superseded by the dated updates below.** The proposed post-MVP
Docker integration has requirements ADP-01–16 and a six-package plan for
independent Twenty CRM and Paperless-ngx deployments. Registration, scoped
observation, broker-authorized workload stop, independent native verification,
two-app reuse and matched performance remain NOT TESTED. Prerequisites include
approval of the external broker profile, helper permissions, disposable targets,
pinned application builds and measured pilot budgets. No implementation PR is
assigned. Existing G01–G20 and PR25/PR03/PR09 obligations remain open.
[Architecture](docs/adapters/ARCHITECTURE.md) · [Plan](docs/adapters/IMPLEMENTATION_PLAN.md)

K8S-01–04, AI-01–07, NET-01–04 and CCTV-01–05 are DEFERRED to individually
approved roadmap stages, with network enforcement preceding the proposed CCTV
restriction. The [UI/UX reference brief](CHAKRAVYUH_UI_UX_REQUIREMENTS.md) requires
visual concepts and owner selection before implementation. These proposals
require separate qualification to support claims beyond the demonstrated MVP.


### Adapter approval update — 25 November 2026

The owner approved the working architecture, six packages, workload-stop
outcome, opt-in policy and restricted host integration. D1 is authorized for
independent Twenty deployment and baseline. At this checkpoint D2–D6 were
NOT TESTED, with D2 waiting for the D1 results. The next functional objective after
two-app reuse is a genuine evidence-backed security event and verified response.
Focused automated checks can cover deterministic behavior, with native proof
retained for security boundaries, effects, failures and performance. Later
families keep their roadmap/interface status. The earlier approval-pending
entry above retains its historical date and is superseded by this decision.


**D1 result update.** The independent Twenty deployment, API workflows,
three-block baseline and owner restart/readback completed. The stack is retained
with exact owner inventory. D2 was NOT TESTED at that checkpoint.
UI business flows, worker job completion, higher-load capacity and protected
overhead remain NOT TESTED. A genuine security-event integration after D6 is
DEFERRED until a concrete observable signal, attribution and response scenario
are selected and qualified. [D1 report](docs/adapters/TWENTY_D1.md)


**D1 runner profile uniqueness — DEFERRED.** The owner-only baseline utility
checks four native bindings but can accept a malformed profile containing a
duplicate. The retained D1 cohort has four independently verified distinct
services and IDs. Before broadening automated profile generation, reject
duplicate IDs/services and enforce the declared service set. This is peripheral
measurement robustness with no enforcement authority. D2 registration still
requires unambiguous ownership and native instance bindings under ADP-01/13.


**D2 result update — 25 November 2026.** Registration/observation passed 25
native checks and 27 focused contract/journal tests on seven Twenty assets.
At that checkpoint D3 action execution, D4 viewer/report integration, D5 full
Twenty pilot qualification and D6 Paperless reuse remained NOT TESTED. Standard Linux and
independent custody retain their existing prerequisites/status. Future broader
Engine versions require their own conformance evidence. The helper's trust
boundary and snapshot coverage are documented in
[the Docker component record](docs/adapters/DOCKER.md).


**D3 action status — 25 November 2026.** The opt-in profile, owner window,
restricted helper and independent workload verification are implemented.
Application action qualification remains **NOT TESTED** until D5/D6. Affected:
ADP-02/03/06/07/10/15/16, D3–D6. Prerequisites: corrected final-head D3 review, D4 report/view, exact-app grants
and retained cohorts. Corrected native D3 qualification passed 34 checks, with
all earlier attempts retained.
Unknown dispatch reservation release and automated restart remain **DEFERRED**.
The current safe procedure is owner reconciliation and a new container ID.
Any future release mechanism needs authenticated evidence and race qualification.
Other adapter families and the genuine independent-application security-event
objective retain their approved roadmap. [Workload profile](docs/adapters/WORKLOAD_STOP.md)


**D4 evidence/viewer update — 25 November 2026.** Source integration, offline
public-key verification, incident access and explicit workload/stale rendering
are implemented with 34 native, 19 nested browser and 77 focused checks. D5/D6
application qualification remains **NOT TESTED**. Same-published-endpoint native
substitution is **NOT TESTED** here: Docker retains the stopped container's
address. Affected: ADP-06/07/15/16, D5/D6. Prerequisites: an owned independent
application grant, pinned published endpoint, controlled replacement and
matched positive controls. Focused proof-refusal and native malformed-response
classification pass; earlier fixture failures are retained. Standard Linux,
independent custody and larger capture samples retain their prior statuses.
[Scope/runbook](docs/adapters/EVIDENCE_VIEWER.md)


**D5 profile robustness update — 25 November 2026.** The earlier D1 duplicate
profile deferral is implemented in the D5 candidate: reject duplicate native
IDs and require exactly server/worker/db/redis before native reads. Five focused
input/call-boundary tests pass. Final D5 review remains pending.

**D5 larger application cohorts — NOT TESTED.** The frozen MVP protocol uses
three native stop/recovery trials and the full three matched 120-slot pairs.
The originally proposed ten native repetitions, repeated full A–F cohorts on
each app and person-signed approval latency require separately retained runs
on the final common build. Affected: ADP-06/07/15/16, D5/D6. Foundation native
fault/privacy qualification is retained, but cannot be described as repeated
application trials. CPU/memory/throughput/response-time acceptance additionally
needs owner-approved thresholds; present measurements characterize those costs.


**D5 result update — 25 November 2026.** Three native Twenty stop/recovery
trials and the full matched read cohort passed at `629ea2e`; the actual
published-endpoint replacement invalidated the proof and resolved the D4
endpoint follow-up for this application. The D1 duplicate-profile issue is
resolved by strict uniqueness/service-set validation and five focused tests.
Retain the prior deferral/failure history. D6 reuse remains NOT TESTED until
the same production build is qualified on independently deployed Paperless.
The larger application repetition cohorts, person-signed approval, independent
OS separation of deployer/verifier signers, standard Linux and independent
evidence custody remain NOT TESTED/BLOCKED as previously scoped. Helper/client
resource counters are owner characterization; their individual native IDs
were not serialized. Future resource-proof work must persist those identities
before claiming independent per-helper resource evidence. None of these
scoped results changes historical locked acceptance or establishes intrusion
detection. [D5 scope and evidence](docs/adapters/TWENTY_QUALIFICATION.md)


**D5 review follow-up P3 — DEFERRED.** PR #131 independently passed at
`f1db053` and merged as `26e16b3`; its nonblocking review found that setup or
instrumentation exceptions in `tools/application_pilot_common.py:block()` can
lose the in-memory partial series before the completed-arm checkpoint. The
fully retained successful D5 cohort is unaffected. Before deliberate
performance-instrumentation fault trials, persist partial records and verify
exception paths with focused tests. Affected: PR131/D5, D6 future measurement-
fault claims, ADP-15/16. Prerequisite: bounded durable failure checkpointing,
without substituting successful repeats for failed samples. D6 retains the
unchanged shared harness and makes no instrumentation-fault qualification claim.


**D6 scoped reuse result — 25 November 2026.** The earlier D6 NOT TESTED
checkpoint is superseded for the frozen MVP cohort by clean `1b4d3aa`, attempt
`37720c34b9144373a9d74851f1020f1e`: independent calibration, thirty actual
workflows, seventeen refusal/control assertions, three native stop/recovery
trials and all three matched read pairs passed. All production/shared hashes
match D5. No vendor source or production core change was needed for Paperless.
Failed preparation/cohort attempts remain indexed in the public result.

**Larger adapter qualification — NOT TESTED.** The original larger A–F app
repetitions, person-signed approval and separate deployer/verifier OS domains
remain open after the three-trial MVP. Additional resource/throughput/response
acceptance requires owner-approved thresholds; current values are characterization.
Affected: D5/D6, ADP-06/07/15/16. Prerequisites: retained runs on the same final
build and scoped thresholds. The PR131 P3 partial-series checkpoint issue also
remains DEFERRED before deliberate instrumentation-fault trials. Standard Linux
(PR25), independent evidence/storage (PR03/09) and backup protection/recovery/
tamper verification retain their existing BLOCKED/NOT TESTED dispositions.

**Fresh-host onboarding portability — NOT TESTED.** The Twenty checkout and
locked Python dependency installation run on the prepared Docker Desktop host.
Both pinned helper images survived a same-daemon export and import under new
names. Affected: Stage 3, PR158 and PR25. Prerequisites: an independently
available standard Linux host with a supported containerd image store and an
owner-verified helper archive. Measure image transfer, provisioning and the
first independently verified protection result on that host.

**Genuine independent-app security event — DEFERRED, next functional objective.**
After the scoped Docker reuse MVP, define and qualify a real observable event,
trusted attribution, allowed response and independent native/application proof,
with reachable positive and legitimate controls and retained failures. Affected:
adapter security-event claims, ADP-02/06/07/15/16 and any broader layer claims.
Prerequisites: a concrete approved scenario, trusted event source and actual
application authority integration where needed. Runtime enrollment and the
owner suspension policy do not supply intrusion detection, account revocation,
Vault protection, deception, pressure enforcement or network confinement.
Kubernetes, multi-agent AI, network and CCTV remain DEFERRED interface/roadmap
families; each requires its own owned deployment/device and native oracle.

**Paperless broader document processing — NOT TESTED.** Born-digital invoice
workflows passed; arbitrary scans/image OCR accuracy and remote OCR/LLM features
are not qualified. The two short-fixture OCR/text failures remain retained.
Affected: D6 business-workflow generalization, ADP-15/16. Prerequisites: an
explicit representative synthetic document set and expected extraction criteria;
no provider/remote processing without approved data handling and budget.

[Two-app capabilities, effort, evidence and limits](docs/adapters/PAPERLESS_REUSE.md)

**Twenty integration performance — BLOCKED on the qualified host.** PR #135
retains two full failed cohorts for the synchronous 20% p95 budget after two
durable/transport corrections and focused exploration. Affected: the Twenty
Package 3 matched-performance gate, ADP-15/16 and any broader protected-request
acceptance claim. Prerequisites: a safe improvement through supported
interfaces or an approved environment/architecture change, followed by the
same full matched cohort. The isolated native exact-key effect can support
subsequent components after independent scoped review. Locked acceptance
remains incomplete. [Measured limitation](docs/adapters/TWENTY_CREDENTIAL_RESPONSE.md)

**First independent-app event — scoped native proof achieved.** The prior
DEFERRED entry is superseded only for a live enrolled workload/key mismatch on
one owned Twenty read and independently verified native revocation of two
specific keys. Active sessions, jobs, file/export paths, additional Revocation
and Vault handles, lateral and egress protection, deception and recovery
remain open under the approved sequence. At this checkpoint, Paperless
document-scoped permission enforcement had a separate owner-direct proof.
The broker successor has its own scope below. [Current seven-layer scope](docs/adapters/TWENTY_CREDENTIAL_RESPONSE.md)

**Paperless broader application authorization — NOT TESTED.** The Stage 4
successor verifies broker-mediated restriction, sibling continuity and recovery
of one direct grant through exact metadata and original file reads. Native
credential revocation, inherited group permissions, alternate reads and search,
concurrent external ACL writers and separate standard Linux validation remain
open. Affected: Paperless PR159, ADP-06/07/15/16 and PR25. Prerequisites: native
authority interfaces, exclusive or atomic permission updates for the intended
deployment and positive/negative controls for each additional route.
[Scoped successor](docs/adapters/PAPERLESS_POLICY.md#broker-authorized-document-restriction-and-recovery)

**Android registered-file lifecycle and native management — NOT TESTED in full.** The PR #173 foreground baseline established anonymous denial. A named iPhone grant, broker revocation, independent byte checks and sibling continuity are prerequisites for a verified access-change claim. Complete recovery, unenrollment, authority-failure checks and ChakraView evidence. PHY-03/04, Q-06 and D-OI-06 also require supported native restriction, independent app/OS readback, a working sibling and rollback on an eligible setup. [Protocol and native obligations](docs/adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md)

**Inbound phone network protection — NOT TESTED.** The owner identified the
OPPO and selected a separate source initiating an incoming connection on
private test Wi-Fi. Affected: consolidation Stage 5 and adapter NET-01–04.
As of 29 November the available equipment is the main laptop, iPhone and Android. A real LocalSend message reached the phone on private Wi-Fi. Gateway enforcement remains unverified. The active Stage 1 checkpoint uses the on-device handler.

Prerequisites: an approved dedicated gateway and protected segment, one safe
reachable test service, independent observations, exact rule authority, and
separate signed block and recovery approvals. The physical block, approved
access, restoration and wireless onboarding time require native evidence.
[Stage 5 scope](docs/adapters/ANDROID_INBOUND_PROTECTION.md)

**Physical Android work-profile qualification — DEFERRED.** The earlier
PR160 and PRs163–166 path verified wireless debugging and a temporary
profile owner. Android refused the app installation. Hardware-backed
admission, native app suspension and app recovery remain untested.
Prerequisites for reviving this path: a separately approved scope, authorized
work-profile distribution and exact device and action permissions.
[Retained qualification record](docs/adapters/archive/android-work-profile/ANDROID_QUALIFICATION.md)

**Whole-phone malware and spyware assessment — DEFERRED.** Report phone
malware posture as unassessed. Affected: optional Android device-posture
coverage beyond the one inbound network test.
Prerequisites: owner-approved collection boundaries, vetted posture sources and
independently verified outcomes for the intended handset and threat coverage.
[Stage 5 coverage boundary](docs/adapters/ANDROID_INBOUND_PROTECTION.md#current-state-and-limits)

**WhatsApp adapter — DEFERRED outside consolidation.** The owner removed this
proposal from the current scope. Affected: a potential future messaging
integration. Prerequisites: a new owner decision defining the scenario and
approving its data and authority boundaries.
[Current owner decision](pending_answers.md#28-november-2026--one-phone-final-stage-scope)

**Native multi-agent integration — NOT TESTED (Stage 3, AI-01–07, D-OI-07, Q-05).** After scoped software closure or an explicit owner disposition, qualify one framework and two independent agent/task credentials on one real tool/API. Attribution, denial, verifier readback, sibling continuity, scoped restriction, recovery and offline evidence are needed to establish agent protection.

**Organizational inventory and continuous monitoring — partial prepared evidence, full operating protocol NOT TESTED.** The prepared software and agent fixtures reconciled 22/22 entries and 12/12 path dispositions, with explicit quiet runtime, invocation and effect gaps. The scoped 52-case fixture matrix and current maximum operator projection trial passed. Four authenticated feeds supplied 240 steady opportunities and 36 controls, and two separate native agent setups preserved allowed reads during an actual telemetry outage. Live Android pre-incident monitoring is BLOCKED pending eligible device authority and native feed evidence. A same-owner SQLite restore authenticated all 32,836 fault records and withheld health on replay. Sustained retention and recovery with an independent checkpoint remain BLOCKED by custody and retention policy prerequisites. Joined DRONA-loss qualification remains NOT TESTED. Before an operating claim, verify retention and restore from independently administered storage, match authoritative current registrations and require fresh signed source admission. Keep historical Android and incident replay separate from current health. ADP-04, ONT-01–08, MON-01–05, SEC-01–07 and D-OI-04 retain their open scope. [Approved protocol](docs/adapters/STAGE4_DESIGN_REVIEW.md#threat-model-and-qualification) · [Projection qualification](docs/evidence/stage4-projection-qualification.json).

**Cross-system investigation and final ontology-integrated agent qualification — NOT TESTED (Stage 5, AIG-04, D-OI-05/07–09, Q-04/05/11/12).** Requires attributed observations from enrolled software, phone and agent boundaries and Stage 4 identity and freshness controls. Verify linked/unrelated/missing evidence, native response and recovery, sibling continuity and matched investigation outcomes. The prepared software/agent framework cohort verified four exact permitted reads and their signed historical ontology paths. Genuine multi-system/handset linkage, a fresh response and recovery repeat, DRONA and the matched operator trial remain NOT TESTED in Stage 5. Fleet-wide management would require separate scope. [Requirements and prerequisites](docs/adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress)

**Twenty record-level policy — BLOCKED.** The stock owner path returns a native
feature-disabled refusal even for an empty rule list on an unassigned role.
Affected: Twenty Package 4, Layer 6 record filtering and scoped reads/writes.
Prerequisites: supported Organization entitlement and native authorized and
forbidden record cohorts across claimed surfaces. Replacing or moving the
authority requires owner approval. Scoped object and field results can be used
for the subsequent independent file, export, workflow and DB components.
[Native permission scope and blocker](docs/adapters/TWENTY_BUSINESS_PERMISSIONS.md)

**Twenty attachment lookup and CSV field confidentiality — FAIL.** On the
tested stock paths, a Member with no CRM object grants received the owned
attachment record and signed link, and newly generated CSV output still
contained the protected synthetic field under the restricted role. The clean
scoped transfer run at `70e098f` qualifies upload, signed-link expiry, CSV
requester/session binding and export expiry but does not rescue either failed
boundary. The two observations predate the clean `70e098f` source and were not
re-exercised by the clean cohort. Affected: Twenty Package 4, Layer 6
file/export confidentiality. Prerequisites: supported native enforcement or an
owner-approved replacement, then allowed and forbidden cohorts on the affected
paths, including a clean-source re-observation. Previously issued links and
already downloaded copies remain outside active control.
[Native transfer scope and retained findings](docs/adapters/TWENTY_DATA_TRANSFER.md)

**Twenty worker terminal completion — scoped PASS.** The clean run at `4d169b0`
qualified one native manual workflow with a `CREATE_RECORD` action. HTTP
acceptance, enqueue, worker start, terminal `COMPLETED`, step `SUCCESS` and an
independent persisted Company readback were separately observed. A restricted
Member received `FORBIDDEN`, and an exact owned worker outage left the run
`ENQUEUED` with no effect until the same worker container was restarted.
Affected: Twenty Package 4 worker gate, Layer 6/7 job provenance. Remaining:
scheduled, database-event and webhook triggers; other actions and external
destinations; retry/failure policies; queue pressure and multi-run fairness.
Those require their own synthetic workflow and native readback; acceptance or
queue admission alone cannot credit completion.
[Native worker reproduction and evidence](docs/adapters/TWENTY_WORKER.md)

**Twenty qualification cleanup entry point — DEFERRED.** The exploratory and
qualified copies were retired with exact owner/instance/Compose filters and
zero remaining owned objects, but the retirement routine is owner-local rather
than a committed tool. Affected: reproducibility of cleanup receipts for the
Twenty components. Prerequisite: a reviewed, exact-owner retirement entry point
that preserves the private failure evidence and never selects unrelated
workloads. This is operational tooling, not a security gate.

**Twenty worker qualifier hardening — DEFERRED.** The scoped worker result is
credited, but the harness should be tightened before reuse: restrict denial
classification to authorization codes rather than also accepting
`BAD_USER_INPUT`; record the native step `valid` value and settings in the
qualified observation; add a same-principal allowed `WORKFLOWS` result before
the narrowed denial; ignore `started_at` only for the expected worker restart
rather than every service; add `tools/qualify_twenty_business_permissions.py`
to the source-hash manifest; and extend the worker-down interval past the
observed enqueue-to-start latency. Affected: future worker reruns and any
broader workflow claim. These are source changes, so a fresh native cohort and
review are required; none changes the current scoped result or a locked gate.
[Worker scope and evidence](docs/adapters/TWENTY_WORKER.md)

**Twenty database runtime versus migration authority — scoped PASS.** The clean
fixture-only run at `22b3cce` served server and worker with a non-superuser
runtime role and migrations disabled. Native `pg_stat_activity` showed both
application sessions, the owner password was absent, the positive control
returned `twenty_runtime`, and runtime `CREATE TABLE`, `CREATE DATABASE` and
`CREATE ROLE` were denied. Existing-workspace field creation was refused with
`42501` and requires the owner/migration path. Owner and Member Company work and
two worker jobs succeeded before/after a stop→owner-migrate→start cycle, and
four retained Companies were read back. Remaining — **BLOCKED/NOT TESTED**:
new workspace/schema bootstrap under the runtime role (NOT TESTED), separate
server and worker identities (NOT TESTED), cross-version upgrade (NOT TESTED),
a positive owner-identity metadata-change control (NOT TESTED; only the runtime
refusal was observed), PostgreSQL RLS (BLOCKED on the stock entitlement), and
auditing security-definer/function execute paths (NOT TESTED). Narrowing broad
cross-workspace DML grants is **DEFERRED** pending an owner-approved data
model/RLS remedy. The product deployment is unchanged; any authority-changing
adoption requires owner approval.
[Database authority reproduction and evidence](docs/adapters/TWENTY_DATABASE_AUTHORITY.md)

**Twenty network boundaries and worker pressure — scoped PASS.** The clean
fixture-only run at `75e5154` placed server and worker on separate internal
networks sharing PostgreSQL/Redis, plus a publication-only edge. Allowed DB,
Redis, DNS and host-origin controls remained reachable; worker-to-server and
worker-external TCP were denied. A 0.25-CPU effective cgroup quota was applied,
six workflow runs were observed (one completed/four enqueued/one running at the
pressure sample), all six reached terminal `COMPLETED`, and a normal run
completed after restoring 1 CPU. **Server external egress — BLOCKED on owner
approval** for a supported proxy or daemon-level change; the publication edge
still reaches the tested external target. DB/Redis external egress, direct-IP worker-to-server
discrimination, queue depth/Redis counters, `cpu.stat` throttling counters, a
matched 1-CPU baseline and multi-worker fairness are **NOT TESTED**. [Network and pressure evidence](docs/adapters/TWENTY_NETWORK_PRESSURE.md)

**Twenty protected asset and decoy — scoped PASS.** The clean fixture-only run
at `ae57845` bound one synthetic Twenty Company reference to Vault Transit key
`config_a`; `service-a` decrypted the exact secret, `service-b` received a
native `403`, and the hardened decoy could read its canary and had no Vault mounts or
environment credentials; its network reachability and business authority are
**NOT TESTED** because no reachable positive control or business credential was
presented. Post-decoy owner/Member reads,
Vault decrypt and an ordinary workflow succeeded. **Coherent DB/file backup and
restore to an isolated copy, decoy session routing, reconnection, Vault
rotation, Vault audit reconciliation and independent off-host custody remain
NOT TESTED. A historical failed postgres-image decoy attempt may have left an
unlabelled anonymous volume; `docker rm -f` without `-v` is a **DEFERRED**
cleanup-hardening follow-up, and the named decoy volume is absent. Global
dangling-volume attribution is not possible on the shared daemon.** The Package 5
server external-egress residual remains **BLOCKED on owner approval** for a
proxy/daemon-level change. Standard Linux validation retains its existing
BLOCKED/NOT TESTED entry.
[Vault and decoy reproduction and evidence](docs/adapters/TWENTY_VAULT_DECOY.md)

**Combined Twenty origin and integrated demonstration — NOT TESTED.** The credential-response and worker-isolation qualifications require incompatible origin networks. The owner approved the fresh opt-in topology. New signed exact bindings, native positive controls and independent proof remain outstanding. The combined seven-layer walkthrough, its fresh onboarding measurement and the subsequent stages remain outstanding. The scoped component results and failed benchmarks stand. [Implementation report](docs/adapters/CONSOLIDATION_REPORT.md)

**Combined Twenty server ingress — BLOCKED.** On the approved three-bridge topology, the PostgreSQL and Redis network namespaces could each reach the CRM endpoint. A separate owner-authorized, namespace-scoped enforcement mechanism and fresh native verification are prerequisites to a signed origin for the combined stage 2 walkthrough. Preserve the two positive unauthorized paths, the denied worker controls and the historical exact-key proofs. [Evidence and reproduction](docs/adapters/CONSOLIDATION_REPORT.md)

**Combined Twenty server ingress — guarded readback profile qualified.** The earlier BLOCKED entry retains the original failed profile. Signed enrollment of all approved response roles, independent verification and the combined stage 2 demonstration are NOT TESTED. Stage 2 integration requires a new grant bound to those actual peers and the successful native controls.

**Unified Twenty runtime enrollment — NOT TESTED.** The guarded workspace bootstrap registers the deployment and exercises native principal permissions. Before granting a broker writer, retire the bootstrap origin and bind the exact approved runtime peers, identities and tested reachability in the new owner grant. Retain the earlier single-bridge credential proofs and three-bridge failures.

**Deadline continuity for the combined Twenty response — BLOCKED.** A native signed observation and passive WSL sampling record backward wall-clock steps. The existing grant, operator approval and dispatch ticket use wall-clock expiry. The combined writer needs a qualified non-extending time bound for unused authority across rollback and restart, or an owner-provided qualified time environment. Preserve all historical failures and signed times. A local fail-closed dual-clock profile would require a fresh grant after lost continuity. An owner decision on this recovery change is pending. [Native evidence](docs/adapters/CONSOLIDATION_REPORT.md)

**Combined Twenty clock continuity — NOT TESTED on the combined origin.** The elapsed-time mode binds two process challenges, retains wall deadlines and checks elapsed ceilings. Verify the guarded deployment with this mode before enabling its response grant. Legacy profiles and cross-host time qualification retain their existing limitations.

**Guarded Twenty operational response on the shared WSL runtime — BLOCKED (PR #152, stage 2).** Signed operational enrollment and exact-role reachability passed on the native fixture. A stale broker epoch prevented transport on the reviewed source. Completing the integrated response requires reliable native clock continuity through authorization and dispatch at both enforcement points, then a fresh grant and independently verified exact-key effect. A separately scheduled host timekeeping repair would require coordination with the other users of this Docker/WSL environment. Do not count historical single-bridge outcomes toward this gate. Seven-layer completion and the subsequent sequential stages remain pending.

**Stage 2 guest-clock repair, PR #152 — BLOCKED.** Windows Time reports no successful sync, and clock-setting syscall entries persist in the docker-desktop WSL namespace even when the WSL guest rate converges. Requalify a supported correction with accurate host time, continuous broker and writer epochs under representative load, and a fresh native response grant. The current adapter pins Docker Engine 28.4.0 and API 1.51. Preserve the original failed cohorts when qualifying any replacement runtime.

**Guarded response availability on the upgraded host — resolved in the native successor.** Desktop 4.99.0 and Engine 29.9.3 passed both loaded authority clock checks. The clean guarded Twenty attempt independently verified an exact-key revocation. The earlier blocked and failed runs are retained above. Twenty deception, Vault, recovery and whole-system qualification remain outstanding.

**Guarded Twenty Treasury continuity — scoped PASS (PR #153, layer 1).** The clean successor preserved the native CRM reference across the guarded response and verified the exact Vault ciphertext, wrong-service denial, retired-identity denial and unrelated-service continuity against the private Vault audit. Two earlier failed cohorts are retained. Coherent routing, traceable decoys, integrated pressure, consistent DB/file restore, independent custody and full seven-layer acceptance remain **NOT TESTED**. [Evidence and instructions](docs/adapters/CONSOLIDATION_REPORT.md#guarded-twenty-and-scoped-vault-continuity)

**Guarded Twenty world isolation — scoped PASS (PR #154, layers 4–5).** The isolated sandbox served synthetic linked records and had no route to the same native CRM and Vault listeners tested by reachable controls. Normal CRM readback remained correct. Eligible-session routing, full coherence, traceable decoys, combined worker pressure, coherent recovery and independent custody remain **NOT TESTED** on this deployment. [Evidence and instructions](docs/adapters/CONSOLIDATION_REPORT.md#guarded-twenty-and-the-isolated-synthetic-world)

**Guarded Twenty fixed worker pressure — scoped PASS (PR #155, layer 3).** The operational worker retained its signed 0.25-CPU budget. Six queued workflows and both ordinary controls completed and their eight effects survived the verified response. The initial bootstrap route refusal remains recorded. Multi-worker fairness, sustained workloads, dynamic quota recovery on this combined origin and the existing performance gate remain **NOT TESTED** or **DEFERRED** in their owning records. [Evidence and instructions](docs/adapters/CONSOLIDATION_REPORT.md#fixed-worker-pressure-on-guarded-twenty)

**Guarded Twenty eligible-session routing — scoped PASS (PR #156, layers 4–5).** The native Member, signed eligibility, routing decisions and isolated synthetic session evidence agree. The linked view, all 100 state-dependent observations, three ordinary CRM controls and both denials passed. Broader routes, world rotation on the combined deployment, consistent restore and independent custody remain **NOT TESTED**. [Evidence and instructions](docs/adapters/CONSOLIDATION_REPORT.md#eligible-twenty-session-routing-and-reconnect)

**Guarded Twenty native database-and-file recovery — scoped PASS (PR #157, layer 1).** One paired encrypted archive restored a native Company and attachment into a separate guarded deployment. The independent verifier observed the exact bytes and denied three unexpired source credentials and the old attachment capability. The first native run accepted the source sibling key and remains a failure record. The full mandatory restore cohort, off-host recovery and independently administered custody remain **NOT TESTED**. [Evidence and instructions](docs/adapters/CONSOLIDATION_REPORT.md#native-twenty-database-and-file-recovery)

## 1 December 2026 · named Android file candidate awaiting physical qualification

**BLOCKED for physical evidence pending device availability.** The owner approved the exact 1.5 update and private iPhone client transfer on 1 December; phones will be available later. Stage 1 component 1.1 has a signed 1.5 candidate and off-device TLS integration checks. It has no physical named-client result yet. The existing 1.4 anonymous-denial baseline and its failures remain retained. Complete owner-approved update, iPhone private-client transfer, named empty denial and matched independent laptop reads on the enrolled OPPO before claiming component qualification. See [candidate identity, permissions, listener and removal](docs/adapters/ANDROID_NAMED_CLIENT.md). Broader PHY-03/04, Q-06 and D-OI-06 management gates still require an eligible authorized profile, supported installation and independent native verification or explicit owner disposition. No new management privilege has been requested for component 1.1.

**2 December update.** Installation consent and device availability for component 1.1 were resolved. Its foreground named-denial checkpoint passed after independent comparison of the raw iPhone receipt, final phone request path, policy and exact laptop reads. [Result and retained failures](docs/evidence/android-named-client-checkpoint.json). The earlier availability blocker above is resolved for this checkpoint. Individual phone-path correlation covers the last request only. Brokered file grant/revocation/recovery, the complete physical/lifecycle protocol and PHY-03/04/Q-06/D-OI-06 native managed-app obligations remain NOT TESTED or BLOCKED under their existing entries.

**Component 1.2 physical grant qualification — NOT TESTED.** The existing enrolled-file implementation now has an uninstalled signed 1.6 candidate and off-device contract/TLS checks. Complete exact update consent, separate grant/revoke/recovery approvals, actual iPhone byte receipts, matching phone observations, retired-reference refusal, exact laptop continuity and independent final review before closure. Reuse this candidate and the component 1.1 installation/file; do not restart Android. Component 1.3 still requires the frozen two-cycle cohorts, timing and lifecycle results. Component 1.4 still requires eligible scoped native management or an explicit owner disposition before Stage 2. [Current guide](docs/adapters/ANDROID_FILE_GRANTS.md).

**3 December 2026 — Stage 1.2 signed-authority host continuity — BLOCKED.** Installation consent and the reviewed 1.6 update are resolved, and the original key/file reverified. Actual grant/revocation/recovery still require a stable authority epoch. Two native issuer sessions lost continuity; a separate passive diagnostic reproduced the existing guard invalidation after 16.671 seconds. Windows is unsynchronized; exact clock setter remains unknown. Complete an owner-approved bounded correction plus sustained passive preflight, or qualify an available supported stable host/transport; no alternative host is presumed available. If neither is available, obtain explicit progression disposition before Stage 2. Retain all timing thresholds, failed controls, prior failures and raw records. Finish the source-only named-laptop denial counter correction with independent review, a new reviewed APK and affected native checks; it is not in installed 1.6. [Evidence](docs/evidence/android-file-grant-attempts.json).

**Post-resync dependency remains BLOCKED.** The one owner-approved Windows resync succeeded but the passive guard failed again after 18.474 seconds, before the requested five-minute window completed. Stop host repair/native retries under that authorization. Preserve the unknown setter and failed continuity evidence. The source counter fix is independently reviewed and built privately, not installed; native update and effect qualification remain prerequisites. Owner confirmed the iPhone client received and USB debugging off after temporary test cleanup. No Android stage obligation is discharged by these administrative operations.

**CPP-01 v1.0 progression disposition, 3 December.** The owner permits continued implementation through Stages 1–3 and implementation-only merge of reviewed PR #191 while native Android 1.2, full 1.3 and native-management 1.4 gates remain BLOCKED/NOT TESTED. Retain every completion prerequisite above; this is not deferral/removal of the original acceptance obligations. No further clock repair or personal-device action is inferred. The Stage 3/pre-Stage 4 owner requirements checkpoint remains required. [Decision](pending_answers.md#3-december-2026--cpp-01-progression-disposition-v10).

**Android 1.3 full per-request correlation — NOT TESTED / INCOMPLETE.** The report projection reuses the basic three-row native verifier: native counter delta plus the final matching request path. The new signed viewer does not invent missing individual phone observations. Complete bounded per-request native receipt/correlation for all frozen 50-request phases, preserve independent body-byte checks, both cycles, latency and lifecycle evidence before closing 1.3. Current retained snapshots and public-key reports are reusable; no new enrollment/file reset occurred. CPP-01 permits continuation while these requirements and 1.4 remain open. [Reporting scope](docs/adapters/ANDROID_FILE_REPORTING.md).

**3 December cohort tooling update — native result still NOT TESTED / BLOCKED.** A frozen 50-case collector, independent original-source verifier/seal and signed ChakraView import now implement per-request matching off-device. They require an actual signed revocation receipt, recent successful five-minute clock preflight and continuous guarded epoch; the current native fixture has none of the first two. Complete the existing corrected counter APK update and reviewed paced-client/trust refresh only with device consent, then qualify both fresh enrollment/file cycles on the same source. Retain all 100 denied and 100 exact sibling requests, committed-revocation timing, recovery, authority negatives, lifecycle/outage and removal requirements. Count proofs remain INCOMPLETE for physical protocol; no phone call occurred in this implementation. Missing or changed originals must fail the report's public-key verification. CPP-01 authorizes continuation through Stages 1–3; it does not close this requirement or the separate 1.4 native-management gate.

**Stage 2 fresh-host and wider software qualification — BLOCKED / NOT TESTED / retained FAILURES.** Component 2.1's 3 December reconciliation reuses original separately signed Twenty and Paperless effects and existing interfaces. It adds no native run, complete software protection claim or current authority. Finish cold onboarding on an available genuinely fresh supported host, including initial image/tool provisioning, measured hands-on/elapsed time, first verified effect and removal. Existing prepared-engine 304.472 seconds and seven cached images remain the only scoped onboarding result. Preserve failed Twenty attachment/CSV confidentiality and p95 overheads 53.35%, 55.78%, 56.99% against ≤20%, unqualified row entitlements/server egress, Paperless group/search/alternate reads/token revocation, full restore cohort and independent custody. Their detailed owning requirements and earlier deferrals remain in this file; this update does not remove them. No separate standard Linux host/custody destination is available. Existing owner progression permits unrelated Stage 3 work while these gates stay incomplete. [Reconciled sources and limits](docs/adapters/SOFTWARE_CONSOLIDATION_QUALIFICATION.md).

**Stage 3 genuine framework/native security — BLOCKED / NOT TESTED.** The Pydantic AI/Qwen candidate has real host-process inference and signed request-only runtime evidence, with zero CRM operations. Existing engine endpoints are unreachable and the last approved clock preflight failed. Restore the approved engine only within its separate shared-infrastructure authorization, then establish sustained passive clock continuity before fresh native application testing. The API candidate uses existing pinned Twenty and independent native-wire contracts; complete actual assigned reads, harmless out-of-task request/zero protected bytes, unaffected sibling, wrong identity/audience/expiry/stale/delegation negatives, supported broker-target binding, scoped restriction and independently verified separately approved recovery. Complete framework reporting, missing/tampered/cross-owner evidence and DRONA-offline cohorts. Native per-agent effect/containment, full AIG/AI/Q requirements and Stage 3 remain open; model output or a host callback cannot close them. Preserve the failed Docker attempt, original started/pending ledger and unknown creation disposition. The owner requirements checkpoint before Stage 4 implementation remains binding. [Candidate scope and retained failures](docs/adapters/AGENT_FRAMEWORK_QUALIFICATION.md).
# Agent native qualification continuation · 3 December 2026

**NOT TESTED:** framework-driven unauthorized request/denial, post-denial sibling continuity, full identity/audience/expiry/delegation negatives and broker-supported restriction/recovery remain required by Stage 3 and AIG-01–10. Engine startup and passive refresh permissions are resolved; two five-minute continuity windows and native runtime confinement passed. The configuration-write defect was corrected and genuine framework CRM reads ran. Native02 and native03 each failed the fixed external-note scenario: the model selected another permitted customer read, not the required billing request. Retain six genuine executions, twelve local-model calls, six permitted reads, both failures and verified cleanup. Stop further prompt retries; continue other approved components under the existing progress rule, leaving the denied-request case and full stage incomplete. A complete passing four-operation capture and native wrapper verification remain prerequisites to that gate; the original deterministic checkpoint cannot replace them. Preserve the checkpoint before Stage 4, Android CPP-01 gates, standard Linux, independent custody and all locked thresholds. [Native qualification scope and retained failures](docs/adapters/AGENT_FRAMEWORK_QUALIFICATION.md#native-crm-result--fixed-external-note-scenario-remains-unqualified).

## Agent task-authority fault qualification · 3 December 2026

**NOT TESTED:** the new optional task profile reuses the existing live session guard and adds checks before protected output. Its first 33-case native protocol does not establish behavior under registry loss during an already-admitted read, restart/rollback, all policy outages or independent standard-Linux deployment. Preserve those AIG-06/07, SEC-05/06 and Stage 3.4/full-scorecard obligations; run actual bounded dependency/fencing faults before claiming them. Source inspection suggests the held guard must not be represented as an independent liveness proof after a database failure. This is an untested condition, not an observed native failure. New admissions require live registry authorization and must not fall back to cached permissions. [Current bounded contract and cohort](docs/adapters/AGENT_TASK_AUTHORITY.md).

**BLOCKED — task-authority native cohort, 3 December.** PR #197 source is independently reviewed but the fresh passive prerequisite failed at 4.781 seconds / 48 samples before setup. Preserve 47 passes, one failed check and approximately -1.088 seconds wall-minus-monotonic discrepancy, exact cause unknown. Qualify the committed source image against the complete frozen 33-case API cohort only after supported sustained time continuity is available. No native task/delegation/denial/sibling result exists for this contract. Do not repeat clock repairs or ask again for the already unavailable standard-Linux host; retain that external qualification dependency. Inherited-session broker response/recovery and reporting/native repeats remain required by Stage 3 and AIG-01–10, with full acceptance incomplete. [Status](docs/evidence/agent-task-authority-status.json).

**PR #198 bounded native API successor — independently verified and merged at `7fc4f62`.** The preceding blocked snapshot and original clock failure remain historical. The targeted approved service correction now has complete finite host/container continuity evidence, and native02 reports all 33 frozen protected-API cases passing. Independent original-evidence and final-head review passed; exact merge and feature cleanup were verified. No new physical qualification is inferred. [Successor index](docs/evidence/agent-task-authority-native.json).

**NOT TESTED — remaining Stage 3 components after bounded API qualification.** Complete a finite broker-recognized native agent evidence contract, exact A-family restriction (including inherited delegated authority), unaffected B activity and separately authorized recovery while old authority stays fenced. Preserve ambiguous delivery with read-only reconciliation. Complete authenticated agent reporting, missing/tampered/stale/cross-account evidence, the frozen DRONA-offline native repeat and required outage/fencing/rollback cohorts. Preserve AIG-01–10, D-OI-07 and existing quantitative targets; do not promote this 33-case run into those full gates. New task enforcement at Twenty and its original failed external-note scenario remain separate, unqualified paths. Stage 3/full acceptance remain incomplete; the owner requirements checkpoint before Stage 4 remains mandatory. Existing Android CPP-01, software, standard-Linux and independent-custody prerequisites are unchanged.

**NOT TESTED — Stage 3.3 native response/recovery candidate.** New opt-in source implements attributed native-task evidence, exact expected-epoch family restriction and independently checked scoped outcomes without a generic Vault-fencing claim. Recovery uses separate owner/operator authority, a new key/session/family/task and a durable fixed issuance mapping plus owner-registry CAS; partial publication remains UNKNOWN and is never blindly reissued. Qualify the frozen primary/partial native protocol and exact pushed source independently before relying on it. Local private issuer credentials are an existing trusted owner-state mechanism, not remote enrollment, off-host custody or a commercial key-management claim. Partial issuance without publication has no automatic completion; wider failure/restart/rollback, reporting, offline and existing full-scorecard gates remain open. [Scope, controls and original pre-native draft hash](docs/adapters/AGENT_SCOPED_RESPONSE.md).

**PR #199 successor to the historical Stage 3.3 NOT TESTED snapshot — bounded native qualification verified.** Source `e148d73` passed the frozen 30-check primary and 12-check partial-publication safety protocols under independent original-evidence review. Scoped A restriction, independently checked B continuity and separately approved new A recovery are observed; old A/delegation stay denied. The partial case remains UNKNOWN after real issuance without policy publication and cannot automatically complete or reissue. Original startup failure is retained. This supersedes only the pending bounded native protocol status above. **NOT TESTED / OPEN:** component 3.4 authenticated reporting and missing/stale/cross-account evidence, explicit DRONA-offline repeat, required outage/fencing/restart/rollback cohorts, separate Twenty task contract, standard Linux and off-host custody. Preserve AIG-01–10, SEC-05/06, D-OI-07, all quantitative thresholds and prior failures. No full Stage 3 or resource-handle fencing pass is inferred. [Evidence and exact review](docs/adapters/AGENT_SCOPED_RESPONSE.md#native-result--3-december-2026).

**NOT TESTED — Stage 3.4 native candidate.** Reuse the reviewed #199 genuine framework/scoped-response evidence. The new read-only reporter, authenticated Operator API view and ChakraView integration are under source qualification. Complete exact-head independent review and the frozen 30-check explicit-DRONA-unavailable repeat plus 20-check scripted native dependency-fault fixture, 17 reporting checks and sixteen viewport/route views. Publish unknown attribution, absent/stale/cross-account results, actual native policy timing and every legitimate outage failure; preserve source/genuine/scripted distinctions. Existing standard-Linux, custody, Android, software, broader failure/restart/rollback and full-scorecard requirements are unchanged. Stop before Stage 4 implementation for the owner requirements checkpoint. [Frozen scope](docs/adapters/AGENT_REPORTING.md).

**Stage 3.4 initial report review — corrected source still NOT TESTED natively.** Preserve B1–B3 at `428d552` and review SHA-256 `79161be785bbfa7e43a4a8afeab53b6166eecd7f1fa0551ef207f6b57bb35fce`. Local corrections and 88 source regressions do not qualify new native behavior. Require permitted independent exact-head source review, then the frozen offline/dependency-fault protocols and original-evidence review. Preserve the existing admitted-read/expiry, broader outage/rollback, quantitative, Linux and custody gates; a report rejecting a contradictory timestamp does not itself prove all producer timing-boundary behavior. Stage 3 remains incomplete and Stage 4 has not started.

**Mandatory review gate blocked — 3 December 2026.** Corrected source `b83d60dd2741afadff828135e7c85a0a1c2f0978` is pushed, with 88 source/shared tests passing and both retained reader packages still valid. A second attempt limited to static code reading and existing test logs also ended in the platform's possible-cybersecurity-risk restriction without a source-ready verdict. No further reviewer/model/account path was attempted. PR #200 remains DRAFT/UNMERGED; new Stage 3.4 native qualification and merge cannot proceed without a permitted independent review. No new Stage 3.4 fixture, framework inference, passive check, root/phone change or paid call occurred. The isolated image/import precheck is not native acceptance. Preserve the immutable blocked review, all fixes/tests/prototypes and the existing qualified demonstration. Stage 3/full acceptance remain incomplete; Stage 4 has not started.

## Stage 3.4 native fault cohort — FAILED/INCOMPLETE at F05 · 4 December 2026

**Status: BLOCKED for the full fault cohort; primary/reporting repeat passed; implementation merged.** The owner accepted a bounded non-independent review for PR #200 and authorized native qualification/merge under the frozen protocol. The primary/reporting repeat passed 30/30 checks, 25 business HTTP (17 successes/eight zero-byte denials), seven genuine framework executions, 14 local calls, 17 reporting checks and 16 browser views. The separate 20-check dependency-fault fixture stopped at F05: six attempted, five verified, one failed, 14 unexecuted; 3×200 and 3×503. After the policy container restarted and direct readiness returned 200, the next A read returned a closed 503 with zero protected bytes; the authorizer logged TimeoutError and transport-budget Exhausted. The failed request was not retried or filtered. F04 is the only observed B outage; F08 and F12 were unexecuted. PR #200 merged at `1f089c03c90a40c92bc42b7528e2821807634f64` after final non-independent review of `c79827bb2fdd23c2273ac5843a60c2bfeda60f93`; merge tree/parents and branch cleanup were verified.

**Remaining work:** correct or explicitly bound the authorizer's policy-dependency reconnect/recovery after the exact container restart, then run a fresh full 20-check fault cohort and publish all three legitimate B outage responses. Preserve this failed attempt and its 14 unexecuted slots. The combined 50-check/45-response denominator was not met (35 verified/36 attempted checks, 31 business HTTP). Stage 3.4 native fault qualification and Stage 3 remain incomplete; do not infer Vault/DB resource-handle fencing, process termination or Stage 3 PASS. Stage 4 remains paused. [Redacted index](docs/evidence/agent-reporting-native.json).

## Pre-Stage 4 consistency sweep — historical test bindings open · 4 December 2026

**Status: DEFERRED pending a separate historical-fixture binding decision.** The full suite ran 1,448 tests with six failures and 17 skips; the same six tests failed against the pre-PR #200 main `e3ac387`. Three V1–V3 checks require current-tree source to match old fixture pins even though later reviewed source changed those files; three candidate/release checks use moving current files instead of their recorded source roots. The latter two manifests verify successfully in read-only diagnostics when the current manifest bytes are checked with their recorded historical source roots. The V1–V3 pins require an explicit source-equivalence/requalification decision; do not silently bless all current files or weaken the assertions. The candidate/release tests should use their recorded source roots while retaining the current manifest bytes and negative cases. The 48 focused reporting/fault tests and native evidence hashes remain valid. A separate test-maintenance PR needs its own review before merge; the PR #200 exception does not cover it. [Full sweep record](docs/evidence/consistency-sweep-2026-12-04.json).

**Customer approval-record repair — DEFERRED (POM-06–10, POM-13–14, D-OI-08).** This is the case where the independent broker stores a signed approval and the operator store cannot persist its separately identified approver. The request remains blocked and a customer can use its authorized native procedure and later reconcile broker status. A future repair requires a signed correlation between both stores, freshness and separate authority checks, crash/restart verification, and an independently reviewed native recovery outcome. [Operator API](docs/operator-api.md#customer-response-and-recovery-controls).

**Stage 6 managed activation · NOT TESTED on a live Twenty workload.**
The approved synthetic profile covers signed retirement and separate roles.
Before live cutover, qualify writer replacement and authority store recovery,
obtain the site owner's retirement and unresolved delivery decisions, and
confirm a separately administered evidence destination. Independent custody
remains BLOCKED. [Managed activation profile](docs/customer-activation-handoff.md#managed-activation-profile)

**G14 and G16 · DEFERRED after the bounded Ubuntu investigation.** Both
release gates remain failed. Compare a materially different supported
platform or obtain a versioned design decision before changing request
processing. A candidate must repeat the original matched workload and
retain all enforcement, failure and durability checks.
[Latency decision](docs/performance/adr-0001-protected-request-latency.md)
