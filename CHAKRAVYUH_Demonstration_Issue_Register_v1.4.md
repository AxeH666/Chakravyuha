# CHAKRAVYUH — Consolidated Issue & Remediation Register

> The opening metadata describes the original 21 November intake. Later
> dispositions are appended in chronological order. Start with
> [the latest 25 November decision](#p--adapter-working-direction-and-d1--25-november-2026) for current navigation.

**Version:** 1.4 — consolidation candidate  |  **As of:** 21 November 2026  |  **Approval:** owner review pending; NOT reconciled against the latest live repository

**Project baseline:** owner-reported merged `main` at `6e11c20` following PR #107 (`d039f2f`). Earlier merges: PR #106 `393352a` plus ledger `3639746`; PR #105 `a4f102d`; PR #104 `af23547`; PR #103 `ae2aa21`; PR #102 `1fbc217`. The author has not directly checked the Git checkout or rerun tests. Audit facts originate from 18 November 2026 source `7a88668`; the later PR results below are owner-supplied handoffs and must be validated against the release candidate.**

## Decision and purpose

This document preserves the **known** audit risks, PR98/99 deferred items, PR102–107 residuals, and unqualified demonstration acceptance requirements identified in the supplied materials. It is **not evidence that those items have been fixed**. It is intended as a living owner-controlled issue register; append new findings from remediation and acceptance without overwriting earlier failed attempts.

**Sequence:** Packages 1–6 are reported merged; next reconcile this register against the live repository, approve a risk-ranked fix plan, remediate in scoped PRs, and run the frozen full demonstration acceptance cohort; obtain independent build/recording review; only then record/release the final video; only after the demo move to reusable adapters. New release-blocking defects discovered during a package should still be fixed or explicitly bounded before merging that package; do not knowingly defer a dangerous false-success or wrong-target effect.

**Owner policy proposed:** no known issue may disappear or be silently treated as solved. Before the demonstration, every item gets an owner, evidence reference and one of: **FIXED + RETESTED**, **DEMO-SCOPED + VERIFIED + OWNER-ACCEPTED**, **OUT-OF-SCOPE / DISCLOSED + OWNER-ACCEPTED**, or **BLOCKED**. Any unresolved demo-blocking, wrong-target, unauthorized-effect, dishonest-status, repeatability, integrity, cleanup or independently verifiable evidence failure means **NO DEMO RELEASE**. Production-only gaps are not automatically fixed by declaring a local demo; they remain open and prevent broader claims. The locked G01–G20 obligations may not be weakened or relabeled as passing.

## Status key

- **OPEN:** gap remains unaddressed or needs qualification. **PARTIAL / MITIGATED:** engineering change reportedly made, but the full original or proposed claim is not yet qualified. **ACCEPTED LIMITATION:** explicitly bounded owner-approved demo behavior, not a PASS on full V1. **CLOSED:** requires exact-build test evidence and review, not simply a merged PR.
- **Demo blocker:** must be resolved or receive a documented bounded owner disposition *consistent with the demo requirements* before the build can be accepted. A factual unauthorized effect or false-success result must be corrected, not merely relabeled.
- **Production / future scope:** track and disclose now, but do not force unrelated production credential lifecycle, arbitrary workload adapters or generic real-world detection into a synthetic demonstration milestone without a new owner scope decision.

## A. Immediate pre-demonstration resolution queue

| ID | Required closure | Scheduled point | Trace | Status |
|---|---|---|---|---|
| M-01 | Nine-case proof pack exists (seven layers, Vault, remote); complete unclaimed layer clauses and retest final candidate | P3 merged; remediation after P6 | PROOF-01 through PROOF-06; REL-02 | PARTIAL — source pack 9/9 verified, full clauses NOT proven |
| M-02 | ChakraView: all seven inspectable, fail-closed current/replay/invalid states; complete remaining browser negatives and evidence-detail fields | P4 merged; remediation after P6 | AUD-16; UI-RES-01 through UI-RES-07; AUD-06 residual | PARTIAL — PR105 viewer delivered; some required browser proofs and fields open |
| M-03 | Provisional P2 continuity: investigate recurring transient Envoy 503; repeat clean runs and distinguish attempts | Post-P4 / characterization and remediation | REL-01; REL-04; AUD-05 | OPEN — one transient 503 also observed in PR105 series |
| M-04 | Freeze measurable demo envelope, host/source/fixture and pin set with owner | Before acceptance | REL-03; AUD-05; ACC-06 | OPEN |
| M-05 | Historical plan SHA binding corrected while preserving signed evidence; verify on frozen candidate | P5 merged; final candidate check | AUD-09; QATEST-01 | RESOLVED FOR REGRESSION — PR106 1007/1007 and PR107 1036/1036 full-suite runs reported; final-candidate recheck due |
| M-06 | Verify Package 6 evidence from a genuinely fresh independent checkout with externally trusted pins; resolve remaining reproducibility qualifications | P6 merged; remediation/independent verification | AUD-10; EVID-01; ACC-08 | PARTIAL — 25/25 manifest checks and 1,036/1,036 tests reported on merged HEAD; fresh-checkout reviewer pending |
| M-07 | Prove selected journal/intent negative invariants on final contract | P4/P6 | SEC-RES-01 through SEC-RES-05 | OPEN |
| M-08 | Run full candidate acceptance: 3 per layer, 5 incidents / 2 fresh fixtures, negative matrix, cleanup | After remediation + owner freeze | ACC-01..10A; QA-REC-01; OPS-01 | OPEN |
| M-09 | Independent exact candidate PASS, recording QA and public disclosure review | After accepted build | ACC-10A/B; QA-REC-01 | OPEN |
| M-10 | Explicitly record retained V1 G08/G12/G14/G16 failures and all other NOT TESTED | Throughout | AUD-01/04/05/14 | OPEN |

## B. Audit master register — AUD-01 through AUD-17

Source: [`docs/audits/RISK_REGISTER.md`](docs/audits/RISK_REGISTER.md) and [`docs/audits/RELEASE_READINESS.md`](docs/audits/RELEASE_READINESS.md). Later status annotations use owner-reported PR102–107 handoffs; source and original severity are unchanged until reviewed against the live checkout.

### AUD-01 | High
- **Issue:** Vault reusable internal leaf: stolen reachable exact-scope bearer can be reused for <=30 s or until verified revoke; original G08 failure persists.
- **Current status:** OPEN - accepted v1.2 exception.
- **Disposition / next evidence:** Disclosure + separate scoped Vault positive/negative proof (P3); full credential-risk decision later.
- **Claim boundary:** No universal one-use or continuous reauthorization claim.

### AUD-02 | High
- **Issue:** Trusted demo runner signs synthetic operator approval; no independent human identity, signer enrollment, rotation or revocation proof.
- **Current status:** OPEN - intentionally synthetic.
- **Disposition / next evidence:** Explicit labels in ChakraView, export and video (P4/P6); production identity later.
- **Claim boundary:** Never call this a human-approved operation.

### AUD-03 | High
- **Issue:** Same operator controls signing keys, evidence, checkpoints and backups; no independently controlled custody or rollback anchors.
- **Current status:** OPEN - production limitation.
- **Disposition / next evidence:** Local source/pin verification (P6); external custody and restore tests remain separately gated.
- **Claim boundary:** Do not claim independent audit custody or off-system resilience.

### AUD-04 | High
- **Issue:** Finite declared foothold is not detection of unknown exploitation; false intent attribution and benign-mistake harm remain risks (G12).
- **Current status:** OPEN - product limitation.
- **Disposition / next evidence:** Controlled harmless scenarios, explicit provenance and no autonomous claims (P3/P4); later benign/hostile evaluation.
- **Claim boundary:** No real-world novelty-detection or safe unattended response claim.

### AUD-05 | High
- **Issue:** Historical G14/G16 availability and overhead failures; initial P2 503 failures at sampling cadence; bounded demo envelope not yet owner-frozen.
- **Current status:** PARTIAL - P2 instrumented; provisional results.
- **Disposition / next evidence:** Review 4 failed P2 runs and post-fix behavior; characterize, freeze host/fixtures/numeric budget before acceptance; repeat cohort.
- **Claim boundary:** Do not present 82/82 and 81/81 as general capacity qualification.

### AUD-06 | Medium
- **Issue:** Radar could show verified despite contradictory signed broker state; circular foothold digest and permissive check set.
- **Current status:** MITIGATED FOR BOUNDED PATH - PR102/103; final revalidation required.
- **Disposition / next evidence:** Re-run contradictory/missing/malformed journal and v2 sampling-contract negatives on frozen build (P4/P6).
- **Claim boundary:** No success without matching verified source and native facts.

### AUD-07 | Medium
- **Issue:** Generic Broker.reconcile can verify a stopped runtime without network-quarantine proof; current guarded aggregate checks separately.
- **Current status:** OPEN - adapter/generalization risk.
- **Disposition / next evidence:** Retain exact-stop and guard readback checks; no generic/reversible quarantine claim; revisit before adapters.
- **Claim boundary:** AUD-07 remains open beyond guarded instance.

### AUD-08 | Medium
- **Issue:** Runner-declared foothold and runner-relayed Treasury request do not prove app-originated access; trigger causation not fully durable.
- **Current status:** PARTIAL - source envelope projection improved PR102.
- **Disposition / next evidence:** Keep origin/source labels, trusted observer assumptions and analysis order explicit (P4/P6).
- **Claim boundary:** Do not claim discovered exploit or application-originated Treasury request.

### AUD-09 | Medium
- **Issue (historical):** Original regression compared the signed plan digest at the recorded historical revision to an updated current plan.
- **Current status:** CLOSED FOR AUD-09 REGRESSION on the reported PR106 tested tree (48/48 focused; 1007/1007 full suite), subject to frozen-candidate revalidation. Original failed audit/PR105 runs are retained.
- **Disposition / next evidence:** Historical-as-recorded test uses authenticated commit `ca78c0ce...` via hardened `git show`. Signed artifact and contract unchanged; negative cases cover invalid/unavailable/mismatched history. Re-run on the frozen candidate and keep historical records.
- **Claim boundary:** A green regression suite does not resolve locked V1 G08/G12/G14/G16 or prove the entire demonstration.

### AUD-10 | Medium
- **Issue:** Release evidence not independently reproducible from clean checkout, pinned public trust roots and exact report/capture IDs.
- **Current status:** PARTIALLY RESOLVED for Package 6: manifest verified with external pins on the merged tree; independent fresh-checkout replication and primary-source custody qualification remain open.
- **Disposition / next evidence:** Verify from an independent fresh checkout with pins obtained outside the untrusted bundle, replay the exact selected inputs, challenge redactions/substitutions, and distinguish source-level from derivative verification.
- **Claim boundary:** Historic video/checkpoint hashes alone are not a complete pack.

### AUD-11 | Medium
- **Issue:** Production key/CA/signer enrollment, rotation, revocation and operational lifecycle are not demonstrated.
- **Current status:** OPEN - production limitation.
- **Disposition / next evidence:** Use fresh disposable fixtures; do not reuse stale keys or claim operational key lifecycle.
- **Claim boundary:** Resolve before production, not falsely as demo-tested.

### AUD-12 | Medium
- **Issue:** Bounded event/journal/credential capacities; recovery, interruption, HA and lost-reply handling incompletely qualified.
- **Current status:** OPEN - capacity/recovery limitation.
- **Disposition / next evidence:** Enforce measured demo envelope and exact cleanup/ownership; broader capacity and restart plan later.
- **Claim boundary:** No sustained operation or HA claim.

### AUD-13 | Medium
- **Issue:** Only WSL2/Docker Desktop host qualified; arbitrary app/standard Linux and privileged trust boundaries not tested.
- **Current status:** OPEN - portability limitation.
- **Disposition / next evidence:** Pin exact host and images for demo; Docker adapter after video then second app; Linux validation later.
- **Claim boundary:** No general Linux or customer-application compatibility claim.

### AUD-14 | Medium
- **Issue:** Full locked G01-G20 V1 acceptance remains incomplete and historical results are not current-head qualification.
- **Current status:** OPEN - full V1 gap.
- **Disposition / next evidence:** Run independent scoped demo gates; preserve original-v1 G08/G12/G14/G16 FAIL and all not-tested gates.
- **Claim boundary:** Demo PASS never implies locked V1 PASS.

### AUD-15 | Low/Medium
- **Issue:** Some evaluator depth/size/type checks and resource binding are incomplete, especially before generalized ingestion.
- **Current status:** OPEN - deferred hardening.
- **Disposition / next evidence:** Test bounded current fixture; review strict-input handling before accepting untrusted feeds.
- **Claim boundary:** Do not expand ingestion interface without separate review.

### AUD-16 | Low/Medium
- **Issue:** ChakraView attribution, stale/disconnect states, partial failure views and old video captions can mislead.
- **Current status:** PARTIAL - PR105 supplies cards and freshness/recovery, with browser and detail-field gaps still open.
- **Disposition / next evidence:** Verify PR105 tests on final head; complete browser tests for served partial/failed and unknown provenance, two-incident switching, fresh recovery, and missing layer evidence fields.
- **Claim boundary:** Unknown must not turn green or be attributed to DRONA.

### AUD-17 | Low/Medium
- **Issue:** Provider/supply chain and remote-only review gaps; compatibility vocabulary and deferred reviews previously scattered.
- **Current status:** PARTIAL - PR101 docs + PR102 contract v1 + P2 contract v2.
- **Disposition / next evidence:** P6 pin compatibility/replay and build provenance; no unsupported security scan/provider qualification claim.
- **Claim boundary:** Unknown external risk is not proof of vulnerability.

## C. PR102 / PR103 and implementation follow-ups

**PR #102 (merged, reported):** 109/109 focused tests; full suite 954 total/one known failure. Policy native 29 checks and model native 24 checks, both zero provider calls; exact journal/source/target binding, contract version 1; legacy evidence stays viewable but not verified. Earlier defects (model-mode action check not firing, inverted `_dispatch_epoch` rationale) were corrected before PASS review. Retain the failed native attempts and below residuals.

**PR #103 (merged, reported):** full suite 971 total/one known failure; native policy 82/82, model 81/81 ordinary sampled responses, 17 action overlaps each, p95 98.90/86.40ms, zero missed or failed in those two successful runs; contract version 2 and 34 literal-true checks. Four earlier runs had 4, 3, 2 and 7 fast Envoy 503s; source and diagnosis are recorded, not erased. Pressure native limit not rerun; envelope not approved.

| ID | Finding | Status | Trace / timing | Required disposition |
|---|---|---|---|---|
| REL-01 — Post-P2 503 reliability incident | P2 initially had four failed native cohorts: 4, 3, 2 and 7 ordinary requests failed; fast non-JSON 503 from Envoy. Hypothesis: Envoy reused a closed downstream connection at one-second sampler cadence. Authorizer idle keepalive changed to 5s with max two idle; authorization behavior unchanged. | **OPEN - regression confidence** | AUD-05; P2/P3; repeated clean characterization & acceptance | Preserve failure logs and every attempt; instrument causal tests if reproducible. |
| REL-02 — Pressure Shield native proof missing | P2 pressure reconciliation helper has unit tests but no native runner caller; post-P2 native limit trial was NOT rerun. | **OPEN** | L3-01/L3-02/L3-03; P3 | Run actual limit + simultaneous legitimate workflow and evidence reconciliation. |
| REL-03 — Characterization not frozen | P2 policy 82/82, p95 98.90ms; model 81/81, p95 86.40ms with 30s lead/tail and 17 overlap slots each, on one machine. Proposed budget and pin set still owner-unconfirmed. | **OPEN - approval gate** | ACC-02/04/06; before cohort | Freeze host, fixture, tool/image hashes, workload and thresholds; no retroactive threshold edits. |
| SEC-RES-01 — Journal-tail pin | PR102 reviewer retained possible journal-tail pinning/terminal-state assurance limitation. | **OPEN - investigate residual** | AUD-06; P4/P6 | Confirm whether current verified journal truly anchors the selected terminal entry under all allowed captures. |
| SEC-RES-02 — Duplicate approved entries | PR102 reviewer retained duplicate-approved tolerance semantics. | **OPEN - investigate residual** | AUD-06; P4/P6 | Bound accepted duplicate/idempotent events and reject ambiguity or repeated effects. |
| SEC-RES-03 — analysis_attempt_recorded semantics | PR102 reviewer retained meaning/coverage of analysis_attempt_recorded event/check. | **OPEN - investigate residual** | AUD-06/08; P4 | Keep attempted vs completed vs verified analysis distinct. |
| SEC-RES-04 — Scope precedence | PR102 reviewer retained a scope-precedence / conflict-handling question. | **OPEN - investigate residual** | AUD-06/07; P4/P6 | Assert exact request/target/scope decision precedence under conflicting records. |
| SEC-RES-05 — Non-dict intent refusal | PR102 reviewer retained fail-closed behavior when intent is not an object. | **OPEN - negative test** | AUD-06/15; P4 | Malformed input must fail safely without execution or false success. |
| PROOF-01 — Seven-layer ChakraView coverage | PR104 reports seven-layer source PASS and nine-case verified pack; ChakraView seven-layer display remains unimplemented. | **PARTIAL — P3 data produced; P4 UI needed** | ACC-01; PR104 proof pack; P4 cards | Make verified case evidence and each unclaimed clause visible; incident does not need all seven rings to trigger. |
| PROOF-02 — Independent Vault pair | Treasury rejection alone is not proof of real Vault wrong-scope access rejection. | **PARTIAL — PR104 native PASS 41/41; final-candidate retest required** | VAULT-01 | Authorized and denied operation against same reachable Vault with redacted evidence. |
| PROOF-03 — Separate remote neutralization | Remote client can stay alive while protected access is fenced; not the same as local container stop. | **PARTIAL — PR104 native PASS 7/7; final-candidate retest required** | REMOTE-01 | Prove pre-revoke access, post-revoke denial, registry/handle state and client liveness. |
| PROOF-04 — Layer-level negative coverage | Some layer controls have partial evidence: allowed network path after denial, pressure concurrent continuity, harmless trap denial vs absence, routed Hall-of-Mirrors cases, actual session renewal, full source-integrity recorder cases. | **OPEN — deferred clauses identified by PR104** | L1-L7; ACC-01 | Reuse existing native fixtures/probes; do not infer a stronger claim from simpler evidence. |
| UI-RES-01 — State and freshness/fault cases | Live evidence may be stale, disconnected, partial, contradictory or replayed; must not inherit a prior incident PASS. | **OPEN - P4** | UI-02 through UI-08; ACC-05 | Browser tests for unknown, incomplete, stale, disconnect/recovery and incident switching. |
| EVID-01 — Share-safe verification package | PR107 reportedly bound 11 artifacts, 21 retained failures, 10 verification attempts, external pins and replay digest; 25/25 checks passed, with tamper rejection. | **PARTIAL - P6 merged, independent fresh-checkout verification outstanding** | ACC-08/10A/10B | Independently reproduce on clean checkout; reconcile manifest source commit `ef91bda` with verified descendant main `6e11c20`; confirm trusted pin provenance and boundaries of derivative/runner statements. |
| QATEST-01 — Historical signed plan contract | PR106 reports signed history binding and negative tests, 48/48 focused, and full suite 1007/1007. Prior failed suites remain historical evidence. | **CLOSED FOR REGRESSION — final-candidate recheck required** | ACC-07 | Preserve signed bytes, commit object and reviewer record; rerun complete suite on frozen candidate and retain all results. |
| QA-REC-01 — Freeze, retest, recording QA | No accepted candidate cohort, independent build decision, final video verification or public release authorization yet. | **OPEN - after P6** | ACC-01 through ACC-10B | Owner approval and independent exact-build review then real video hash/decode/claims/redaction. |
| OPS-01 — Precise fixture ownership and cleanup | P1/P2 reported zero remaining owned resources, but interruption and uncertain-ownership tests must pass frozen candidate. | **OPEN - acceptance test** | ACC-09 | Do not alter unrelated Docker state or proceed if ownership/cleanup uncertain. |
| OPS-02 — Spending/route observation | OpenCode session could not observe USD 20 coding/review cap; runtime DRONA USD 2 ledger separate, with zero provider calls reported. | **OPEN - owner check** | Before next billable run | Verify billing externally; keep runtime offline and keys out of evidence. |

## D. Historical review findings retained (cross-index; no silent closure)

The original PR98 `N1–N12` and PR99 `R1–R10` findings are cross-indexed so updates do not erase their origins. The original reviewer evidence remains authoritative for the original baseline; each contemporary classification requires exact current-head verification. PR101 reported repairs to PR37 links and ownership ledgers, but a doc repair is not native security proof.

| Finding | Original unresolved concern | Maps to | Present disposition |
|---|---|---|---|
| PR98 N1 | Live policy analysis count not verified; policy fixture only | AUD-08 | Open for live claims |
| PR98 N2 | Trigger identity not durably embedded in broker authority | AUD-08 | Open / partial provenance work |
| PR98 N3 | Size/depth bounds and canonical exception path | AUD-15 | Open |
| PR98 N4 | Foothold resource value not sufficiently bound | AUD-15 | Open / partial stronger projection |
| PR98 N5 | Type-lax numeric comparisons | AUD-15 | Open |
| PR98 N6 | Static capability map may imply inactive-mode capabilities | AUD-08 | Open |
| PR98 N7 | Unused fixture metadata confuses effective mode | AUD-08 | Open |
| PR98 N8 | Action verifier hard-coded to stop for quarantine action | AUD-07 | Open before adapters |
| PR98 N9 | Cross-domain/malformed/resource/size/depth/runner negatives | AUD-14/AUD-15 | Partial: P1/P2 added selected negatives |
| PR98 N10 | Source aliases and private-report binding | AUD-10 | Open until P6 |
| PR98 N11 | Legacy startup/thirdparty documentation coverage | AUD-17 | Check PR101 reconciliation |
| PR98 N12 | Domain constant imported from provider module | AUD-17 | Informational/open |
| PR99 R1 | Decision-digest self-comparison | AUD-06 | Mitigated PR102: source digest independently derived; revalidate |
| PR99 R2 | Any nonempty all-true check set could pass | AUD-06 | Mitigated PR102/P2: canonical exact check vocabulary; revalidate |
| PR99 R3 | Unknown policy provenance could show DRONA | AUD-16 | Open until P4 browser proof |
| PR99 R4 | Missing partial/failed browser panel assertions | AUD-16 | Open until P4 |
| PR99 R5 | Video verifier default uses old private raw report | AUD-10 | Open until P6 exact input recipe |
| PR99 R6 | Earlier review IDs not all registered in owning records | AUD-17 | PR101 improved docs; confirm all residual dispositions |
| PR99 R7 | Early captions and browser popup display risks | AUD-16 | Open until final video QA |
| PR99 R8 | Model capture not fully mapped in public evidence | AUD-10 | Open until P6 |
| PR99 R9 | Radar stage vocabulary compatibility unclear | AUD-17 | Partial versioned contracts in P1/P2; P6 cross-version tests |
| PR99 R10 | Checks field missing in original policy-field prose | AUD-17 | PR101 documentation improved; confirm |

## E. Locked V1 and demonstration acceptance are different contracts

| Item | Retained evidence / current status | Release handling |
|---|---|---|
| G08 original V1 | FAIL: bounded reusable internal Vault leaf accepted in v1.2 | Disclosure; never rewrite original FAIL. |
| G12 | FAIL: prior benign-mistake disruption finding | No unattended real-world detection/containment claim. |
| G14 | FAIL: load completion under locked throughput cohorts | A 1 request/s bounded demo is not G14 PASS. |
| G16 | FAIL: protected-path overhead above locked threshold | Do not reinterpret p95 in P2 as locked overhead proof. |
| All remaining G01–G20 | Latest audit records include NOT TESTED/older local component evidence | Requalify any claims made on the demo candidate; retain original locked scoreboard. |
| Full-suite `plan_sha256` | PR106 reportedly resolved historical binding: 1,007 tests, 0 failures; PR105 999/1000 retained as earlier baseline | Retest on frozen candidate; this is not full V1 security acceptance. |
| Proposed demo counts | 3 executions/layer, 5 local incident runs over >=2 fresh fixture sets | Do not start cohort or freeze envelope before owner sign-off. |
| Proposed bounded operating envelope | 1 request/s, one in flight, >=60 ordinary requests, p95 <=1s, 30s lead/tail, <=45s approval-to-terminal; plus UI/boot/cleanup budgets in v1.1 | Characterization and owner-frozen exact host/inputs first; all attempt denominators retained. |

## F. Post-Package-6 remediation gate — mandatory sequence

1. Collect PR3–PR6 reports, review findings, native/browser failures, source hashes and owner decisions; add a row per new issue. No deduplication that loses provenance.
2. On fresh main, reconcile every AUD, N, R, REL, SEC-RES, PROOF, UI, EVID, QA and OPS item against current implementation. Mark duplicate links, but keep historical issue IDs.
3. Triage: any actual wrong-target effect, unauthorized action, false green status, broken native positive/negative proof, unexpected legitimate request failure, unreproducible accepted evidence or uncertain cleanup is a demonstration blocker.
4. For every blocker, make a minimal fix in a focused reviewed PR; retest its direct negative and positive cases. On source changes, restart affected acceptance cohorts rather than hiding earlier failures.
5. For every non-demo production gap, record why it is excluded, its exact claim boundary, owner sign-off and next release milestone. If owner insists it must be fixed before the video, explicitly revise scope/requirements and schedule it as a new gate.
6. Characterize with frozen inputs, confirm operational budget and pin set, obtain owner approval of numerical demo thresholds and exact machine/fixture identity. Then run the full required cohort without filtering retries or failed attempts.
7. Obtain independent exact-build, replay, signed-evidence, UI and native acceptance reviews. Any blocked mandatory gate means HOLD; a known red locked V1 gate remains red even if bounded demo passes.
8. Only then authorize recording; separately inspect full decode, chronology, live-versus-replay labels, source binding, secret redaction and public claims. Publish only after explicit owner clearance.

## G. Issue update template (append, never overwrite)

```text
Issue ID: [AUD-xx / PRxx-Rx / REL-xx / NEW-YYYYMMDD-##]
First observed (commit/run/fixture/time):
Finding and actual impact:
Evidence (source, test, private log digest, linked PR):
Scope: demo blocker / demo-disclosed / product / future adapters
Owner / package:
Status: OPEN / PARTIAL / MITIGATED / FIXED-RETESTED / ACCEPTED LIMITATION / BLOCKED
Fix PR and final exact source commit:
Positive & negative verification, independent reviewer and verdict:
All failed attempts retained (IDs):
Claim boundary / disclosure / approval decision:
Final disposition date and owner:
```

## H. Referenced project artifacts

- **System audit:** `docs/audits/CHAKRAVYUH_SYSTEM_AUDIT.md`
- **Original audit risk register:** `docs/audits/RISK_REGISTER.md`
- **Audit release readiness:** `docs/audits/RELEASE_READINESS.md`
- **Audit test execution:** `docs/audits/TEST_EXECUTION.md`
- **Requirement traceability:** `docs/audits/SECURITY_REQUIREMENTS_TRACEABILITY.md`
- **Current proposed v1.1 requirements:** `CHAKRAVYUH_Demonstration_Release_Requirements_v1.1.md`
- **Current proposed v1.1 implementation plan:** `CHAKRAVYUH_Demonstration_Release_Implementation_Plan_v1.1.md`
- **Future Work ownership log:** `Future Work.md`
- **Reported PR102 independent review:** `docs/reviews/verified-evidence-join-independent-review.md`
- **Reported PR103 characterization:** `docs/evidence/bounded-rehearsal-characterization.json`
- **Locked acceptance contract:** `contracts/acceptance-v1.json`

**Change control:** This standalone register is not committed to the project and does not update `Future Work.md` or audit status until the owner copies it into the repository and review reconciles it. The creator did not verify the current Git tree or run the named tests.


> **Historical appendices notice:** Sections I–K preserve the decision state at PR #104, #105 and #106 respectively, including statements that later packages were not started. Those statements are historical, not the current release status. Section L and the top-level queue give the latest PR #107 reported status; reconcile all with `main` before turning them into implementation tasks.

## I. Package 3 / PR #104 reconciliation — 20 November 2026

**Source:** Owner-provided PR #104 handoff. Reported merge `af23547` (base `ae2aa21`); native proof source `ec66951`; exact current-head and release-candidate reruns remain outstanding. This addendum records evidence and gaps, **not independent reproduction or owner acceptance**.

### What PR #104 proved within its stated cases

- `chakravyuh/proof_tour.py` packages **nine named cases**: seven layers, independent Vault and remote neutralization. It **does not execute** probes. Its case status needs exact observations and `component_result: PASS` with six component checks; missing is partial/unknown, mismatched or duplicate rows fail. Its `9/9 verified` result applies to **the declared observations only**, not all v1.1 clauses.
- Native seven-layer exhibition reported PASS, clean source and fixture cleanup in 89.5 s; Vault PASS **41/41**; remote case PASS **7/7**, with remote process alive after protected access revocation and a separate local termination outcome. The recorded proof map and redacted report are `docs/evidence/seven-layer-proof-tour.{md,json}`.
- Full suite reported **993 tests, 992 passed and one pre-existing AUD-09 `plan_sha256` failure**. Reviewer rounds were BLOCKED at `98ead66`, BLOCKED at `8caea66`, PASS at `217ca7f` and CONFIRMED at `436db64`. These are reported AI-review findings, not proof of a human audit. The first rounds caught a real fail-open source gate and overclaimed requirement/provenance labels; the final version reportedly corrected them.

### New and updated tracked issues

| ID | Finding and demonstrated boundary | Current disposition | Required next proof / target |
|---|---|---|---|
| **PROOF-05 — Trap Chamber egress: absence ≠ denial** | `network_mode: none` makes the egress route unreachable. This does **not** prove an active policy denial; **L4-02 is not claimed** by PR104. The prior 'denied egress' description was corrected. | **OPEN — scoped proof gap** | Use a harmless, reachable, owned fixture with observable refusal if claiming explicit policy denial, or revise the owner-approved demo claim to a proven isolation/absence assertion. Recheck native evidence before demo; do not turn unreachability into enforcement. |
| **PROOF-06 — Deferred requirement clauses** | PR104 explicitly does **not** claim `L4-02`, `L4-03`, `L5-03`, the denial parts of `L6-01` and `L6-02`, and parts of `L3-03`, `L4-01`, `L5-01`. Nine verified case envelopes do **not** complete these clauses. | **OPEN — demonstrate or owner-disposition after P6** | For each sub-clause record the exact missing positive/negative test, native source, and verdict. Use existing fixtures where safe; do not silently weaken v1.1 or hide unclaimed status in ChakraView. |
| **PROOF-07 — Packager/source-gate regression** | Earlier review found a fail-open path: intact layer rows from a source report marked FAIL could be shown as a complete tour. PR104 reportedly added the exhibition PASS + six-check source gate and partition tests. | **MITIGATED — final-candidate verification pending** | On the frozen build, test source FAIL with intact rows, missing and duplicate observations, mismatched IDs, wrong provenance, invalid boolean/check vocabulary and mixed case state. Preserve source hashes and do not infer native behavior from packaging alone. |
| **REL-02 — Native pressure continuity (continued)** | P3 reported the seven-layer exhibition PASS, but its handoff does **not** establish that the Pressure Shield native limit case was rerun with the P2 sampler measuring a concurrent legitimate workflow. | **OPEN — evidence required** | Supply the exact run IDs showing the actual limit and simultaneous ordinary-workflow continuity, including reconciliation and all attempted slots, or add that safe bounded test during remediation. |
| **UI-RES-01 / PROOF-01 — ChakraView handoff** | P3 produced the nine-case evidence map but **not** the final ChakraView seven-layer cards or accurate `not_claimed` displays. | **OPEN — Package 4** | Display each case with source, PASS/PARTIAL/FAIL/UNKNOWN and individual not-claimed clauses. Keep independent Vault and the two containment outcomes separate; do not equate '9/9 verified declared observations' with 'all requirements PASS'. |
| **AUD-09 — Historical test** | Full suite now 992/993 (one known failure). | **OPEN — Package 5** | Preserve historic signed bytes and audit failures; reviewed historical binding, full suite rerun. |
| **REL-03 / AUD-05 — Envelope** | PR104 does not freeze or requalify P2's host-specific 82/82 and 81/81 characterization; earlier four 503-failure attempts remain evidence. | **OPEN — owner gate** | Characterization, pin set, explicit owner sign-off before final acceptance; repeat tests on candidate. |

### Package 4 authorization boundary

Package 4 may proceed **without pretending the unclaimed layer clauses are finished**. It must render the verified nine-case proof with exact source/case references and explicit gaps; retain a local, read-only viewer; distinguish live versus historical/replay, provisional versus verified, missing/unknown versus failed, and synthetic approval versus real identity. It must preserve trustworthy fail-closed reconciliation and independent Vault. A missing requirement should appear as **not demonstrated**, never a green layer-level acceptance claim. No demo acceptance or public video follows from merging Package 4.

### Release stop rule

After Packages 4–6, reconcile this addendum and the existing register against current main. Any clause required by the approved demo that remains `not_claimed`, missing native proof, failed, or contradicted is **BLOCKED** until fixed and retested or subject to an explicit owner-approved, specification-consistent scope adjustment. No blanket waiver applies to wrong-target actions, false success or unexpected legitimate-service failures. Product-wide G01–G20 failures are still disclosed as open and cannot be relabeled by demo tests.


## J. Package 4 / PR #105 reconciliation — 21 November 2026

**Source and evidence boundary:** Owner-supplied Package 4 handoff, not a direct local source inspection or rerun. Reported PR #105 merge `a4f102d` onto `af23547`; policy test source `a9d4191`, model test source `0f2ab8a`. Final frozen candidate remains untested and package-4 approval does not qualify the full demonstration.

### Reported accomplishments (bounded)

- Seven ChakraView layer cards, separate Vault and remote-neutralization cards, DRONA center, source/observed fields, workload, declared scope and `not_claimed` identifiers. The card index is **unsigned and operator-selected** and lacks its own evidence ID or pin; verified underlying case facts and selection metadata have different integrity properties.
- Viewer now uses the latest **signed event timestamp** (`observed_at_ns`) rather than response arrival for freshness, renders pending/fresh/stale/replay/failed/unknown, expires repeatedly delivered old snapshots, and clears on refresh failure. An old in-flight result cannot restore cleared state; polling continues.
- Unknown policy provenance no longer defaults to DRONA. Partial verification retains supported stop/continuity facts with unverified reasons; stale live results are marked historical. Remote access neutralization is separate from local termination, and the remote process may remain alive.
- Read-only browser; untrusted proof strings rendered as text. Reported browser policy **32/32**, model **26/26**, with native **40** policy and **35** model checks and 9/8 event counts, respectively. Full suite **1,000 total, 999 pass, 1 pre-existing AUD-09 failure**.
- Fifteen failed probe attempts are retained and hashed: **4** native-checkpoint/source-dirtiness/503, **3** freshness, **2** tamper, **3** cleared-ring tracebacks, **1** navigation, **1** fresh-view-scope, **1** crafted-payload-placement. These are a mix of development/probe failures, not necessarily 15 separate production defects; preserve their exact evidence before assigning root causes. One transient Envoy 503 remains in the series; a retry passed.
- AI reviewer rounds BLOCKED at `efccde5`, BLOCKED at `33b3839`, PASS at `32e3342`, packaging CONFIRMED at `f50afd2`. Blocked rounds found misleading 'Verified' status independent of record, unknown-policy fallback to DRONA, hidden partial facts, stale/recovery overclaims, and incomplete assertions; the final handoff reports corrections and scoped tests. Reviewer is an AI agent, not independent human certification.

### Updated and new open items

| ID | Current finding | Status / scope | Required closure before final demonstration |
|---|---|---|---|
| **UI-RES-01 — ChakraView core behaviors** | PR105 reports working proof cards, signed-event freshness, cleared/recovery logic, explicit provenance, separate outcomes and read-only rendering. | **PARTIAL / MITIGATED** — native/browser success reported on PR105 sources, not all v1.1 UI clauses | Re-test on frozen build and verify all mandatory UI faults, exactly bound case facts and no false green; do not mark full UI-01..08 PASS yet. |
| **UI-RES-02 — Served partial/failed and unknown provenance** | Browser assertions against the actual served viewer for partial/failed outcomes and unknown-trigger provenance were deferred. | **OPEN — demo UI evidence gap** | Positive and negative served browser tests confirm unsupported integrated success remains unknown, supported individual facts are still visible, and missing policy provenance never becomes a DRONA decision. |
| **UI-RES-03 — Incident switch isolation** | Switching between two distinct incidents with independent evidence was not fully tested in the browser. | **OPEN — demo blocker if a multi-incident viewer is claimed** | Show exact current incident/request binding and no prior-success leakage after selection; verify unknown or stale states on transition. |
| **UI-RES-04 — Live-fresh recovery test** | Logic for clearing and resuming polling was added, but a full served browser recovery on fresh valid source evidence was deferred. | **OPEN — reliability qualification** | Exercise disconnect, old in-flight response, repeated old snapshot and fresh signed recovery; prove no stale PASS survives and only same-incident verified evidence restores live status. |
| **UI-RES-05 — Layer evidence detail fields** | Some L*-04 card details (session alias, world version, event ID and potentially other per-layer referenced fields) are still missing or unproven. | **OPEN — ACC-01/UI-02 coverage** | Create exact per-layer field checklist from v1.1 and test selected case's producer, observed values, timestamp/freshness, evidence identity, scope, individual claimed vs not-claimed clauses and native verifier reference. Missing fields display unknown/not supplied, not fabricated values. |
| **UI-RES-06 — Unsigned operator-selected proof index** | Nine cards are selected by an unsigned index with no independent evidence ID or pin; card text discloses this. | **OPEN / DISCLOSED TRUST BOUNDARY** | Require evidence-bound validation of each selected case on the frozen build. Document what the index can and cannot authenticate; either pin/sign index if needed for ACC-08 claims or constrain exported claims to independently checked underlying records with owner approval. Do not equate selection with evidence authenticity. |
| **UI-RES-07 — Model final-head regression** | Model-mode browser/native tests were reported at `0f2ab8a`, not explicitly rerun at final merged PR105 source. | **OPEN — regression qualification** | Rerun the appropriate offline model-mode browser/native and relevant source-binding tests on the frozen candidate; preserve no-provider-call guarantee and report actual test/commit identities. |
| **REL-04 — PR105 transient Envoy 503** | One short-lived 503 appeared despite the earlier authorizer keepalive mitigation; retry passed. No exact cause established by this handoff. | **OPEN — repeatability / potential ACC-04/06 blocker** | Preserve its exact run/log ID; compare with P2 events and determine whether cause is the same. Retest identical pinned request cadence and source on repeated clean fixtures. Failed scheduled legitimate requests count as failures, including if a retry succeeds. Do not freeze/accept zero-error cohort before investigation and repeat tests. |
| **QA-ATT-01 — Fifteen failed PR105 probes** | Attempt-level failure classes retained and hashed but root cause and dispositions not individually supplied here. | **OPEN — attempt inventory reconciliation** | Map each of the 15 attempts to commit, fixture, class, digest, root cause, correction, regression test and final disposition; do not count them all as independent product bugs or omit failures from accepted cohort denominators. |
| **AUD-09 / QATEST-01 — Red full suite** | PR105 full suite 999 pass / 1 fail of 1,000; only historical `plan_sha256` identified. | **OPEN — Package 5 NEXT** | Verify signed historical artifact against exact authenticated historical plan revision, not the current changed plan, if the approved historical-as-recorded invariant applies; keep original bytes and failure record; add negative tests and full-suite rerun. |
| **REL-03 / AUD-05 — Unfrozen operating envelope** | Reported P2 characterization still 82/82 and 81/81 on one host, with later transient 503 and no owner-approved pin set. | **OPEN — owner gate** | Characterize using exact latest stable build, pin source/host/Docker/images/fixtures and all thresholds, and obtain owner approval **before starting** the final cohort. Do not reinterpret bounded demo as locked G14/G16 PASS. |
| **PROOF-05/06 and REL-02 — Unclaimed layer clauses** | PR105 displays `not_claimed` rather than implementing missing native proof. This is honest presentation, not closure. | **OPEN — post-P6 remediation** | Close each required sub-clause using native positive/negative evidence, including Trap Chamber egress denial-versus-absence and Pressure Shield active-limit continuity, or obtain specific owner-approved scope changes. |
| **EVID-01 / AUD-10 — Verifiable release package** | Proof-card selection metadata and source records remain distinct; P6 has not started. | **OPEN — Package 6** | Independent clean-checkout verification with trusted pins, exact source and attempt manifest, negative substitutions and share-safe export. |

### Package 5 boundary and approval

- Package 5 is **only** the historical `plan_sha256` contract repair (**AUD-09**). The owner has previously approved historical-as-recorded binding: resolve exact signed historical source revision, compare original bytes, fail safely when missing/mismatched, preserve existing signed artifact and prior failed-suite evidence, then run relevant focused/full tests and independent exact-head review. **No signed-file rewrite, current-plan hash substitution, skip or expected-failure workaround.**
- Do not start Package 6, retroactively freeze performance limits, or declare the six-package release accepted. Submit Package 5 results and request specific owner approval **before merge**. Preserve unrelated untracked owner drafts and control billable provider spend separately from offline DRONA.
- The dedicated post-P6 remediation pass remains mandatory. Every required demo case must be verifiable, repeatable and honestly represented before official recording; product-wide V1 gates remain separately incomplete.


## K. Package 5 / PR #106 reconciliation — 21 November 2026

**Evidence boundary:** Owner-supplied PR106 handoff, not a direct Git checkout, signed-record inspection or independent test execution by this document's editor. Reported PR #106 merge `393352a` with post-merge ledger commit `3639746` on `main`. The earlier sections recording PR104 and PR105 as *red at those historical baselines* remain intentionally unchanged. Use the present top-level queue and AUD-09 entry for current reported status.

### Confirmed by handoff (not frozen release qualification)

- **Historical binding:** Test resolves `plan_sha256` from the recorded commit `ca78c0ce4cc2e57b2caf0e72c4aa29335a062814` rather than the later-edited current plan. Historical plan digest `79c0aa32…` and current digest `0cb33465…` are intentionally different. The signed artifact `f9099c00…` and acceptance contract `4dc3bf7c…` remain byte-identical.
- **Defensive Git lookup:** Recorded-revision resolution disables replacement objects and strips environment inputs capable of redirecting Git commands or injecting config. The reviewer detected one remaining raw lookup in a source-inputs test, corrected before PASS. Timeouts are bounded to 60 seconds. Failed lookup, non-commit, short/nonhex revision, missing path and wrong-revision digest have negative coverage.
- **Reported validation:** `tests.test_adversarial_v1`: **48 tests OK**. Full suite: **1,007 tests, zero failures**. Prior `941 PASS / 1 FAIL` audit, PR105 `999 PASS / 1 FAIL`, and original signed bytes remain preserved as historical evidence; a later green run does not erase their occurrence.
- **Review:** AI reviewer reported BLOCKED at `003d888`, PASS at `932777e`, CONFIRMED at `5e3b275`; stored under `docs/reviews/aud09-historical-binding-independent-review.md`. This is an AI-agent review, not independent human certification.
- **Disposition:** `AUD-09` and `QATEST-01` **closed for the specified historical plan-binding regression on the reported source**; re-run on frozen acceptance candidate is still required. The current-tree contract continues to be checked separately.

### Issues remaining after Package 5

| Issue | Status | What must happen |
|---|---|---|
| **AUD-10 / EVID-01** — reproducible release evidence | **OPEN; Package 6 NEXT** | Fresh-checkout verifier; pinned exact source, fixture, journals, reports and trusted keys/checkpoints; negative substitution tests; share-safe export; attempt inventory. |
| **AUD-05 / REL-01 / REL-04** — intermittent Envoy 503, unfinished acceptance | **OPEN** | Investigate PR103 and PR105 503 attempts; repeat on exact frozen fixture; record every failed scheduled legitimate request; obtain owner-approved performance envelope before acceptance. |
| **UI-RES-02..07** — ChakraView negative/recovery/incident switching/details | **OPEN** | Execute served-browser fault scenarios, validate event provenance, and fill or disclose per-layer proof fields. |
| **PROOF-05/06 / REL-02** — layer clauses not proved | **OPEN** | Trap Chamber denial versus absence; Pressure Shield native pressure with simultaneous ordinary-workflow sampling; remaining L*-specific positive/negative clauses. |
| **SEC-RES-01..05 / AUD-07** — narrower evidence and generic quarantine limits | **OPEN / scoped** | Assert relevant negative invariants on frozen candidate; do not infer reversible network-only isolation or generic quarantine from exact-stop evidence. |
| **ACC-01..10B** — frozen acceptance and recording | **NOT STARTED** | Finish Package 6, reconcile entire register, fix all demonstration blockers, freeze budget/pins, execute acceptance, independent review, then authorize recording. |
| **Locked V1 G08/G12/G14/G16 and other NOT TESTED gates** | **UNCHANGED / incomplete** | Preserve FAIL/NOT TESTED results and scope claims honestly. A green unit suite is not complete V1 acceptance. |

### Package 6 boundary — authorization to start only

Package 6 should implement **independently reproducible, share-safe release evidence** using existing signed records, verifier and replay paths, with verified pin provenance and a complete all-attempt manifest. Keep runtime DRONA offline and operator-side security actions restricted to owned test fixtures. Treat the unsigned operator-selected proof-card index as presentation metadata, never as signed source evidence. Do not modify signed historical artifacts, weaken the verification contract, silently waive missing layer clauses, freeze the demo envelope, start the final cohort, record the official video or begin the post-package remediation without separate owner approval. Require focused, negative, clean-checkout and relevant full-regression tests, exact-head independent review, and owner signoff **before merging Package 6**.

## L. Package 6 / PR #107 reconciliation and remediation handoff — 21 November 2026

**Evidence boundary:** Owner-supplied post-merge handoff. No independent local Git inspection or test execution by this document's editor. This section updates current planning status; it does not rewrite prior failed attempts or certify product acceptance.

### Reported merged implementation and verification

| Evidence | Reported result | Qualification |
|---|---|---|
| PR #107 | Merged at `d039f2f`; subsequent reported `main == origin/main` at `6e11c20` | Source status from owner handoff; verify remotely in reconciliation |
| Manifest | `docs/evidence/release-manifest.json` verified with external pins; **25/25** checks true, no reasons | Verifies manifest contract in reported recipe, not independent evidence custody |
| Manifest source binding | Captures `ef91bda` (tree `b5b1d216`, clean) as ancestor of merged main; 11 artifacts, 21 retained failures, 10 verifier attempts | Do not conflate manifest-recorded source with the later documentation-only HEAD; confirm tree/input relationships |
| Tampered artifact | Manifest verification rejected the modification due to failed signature | Expected negative-test refusal; do **not** count as a malfunction |
| Replay | `chakravyuh.exhibition_replay` exited 0 | Historical replay check, not a fresh native enforcement run |
| Focused tests | `tests.test_release_manifest`: 29 tests OK | Test scope is the release manifest implementation |
| Full suite at `6e11c20` | **1,036 tests OK; zero failures** | Regression suite green; no implication that ACC-01–10B or locked G01–G20 passed |
| Product / custody | `product_acceptance: INCOMPLETE`; independent custody **not established** | Must remain explicitly labeled |

### PR107-related open items (do not duplicate existing IDs)

| Existing issue ID | Current disposition after PR107 | Required next evidence or action |
|---|---|---|
| **AUD-10 / EVID-01 / M-06** | **PARTIAL / MITIGATED**: local merged-head verification and tamper-negative PASS, fresh independent checkout still missing | Different reviewer obtains fresh checkout, documented selected inputs and external trust pins; executes reproducible recipe; records exact build, public key/checkpoint source, expected digest and negative cases |
| **AUD-03** | **OPEN, production limitation**: verification does not establish independently controlled custody, off-machine backup or restore | Disclose for bounded demo; if source provenance for demo requires independent pin custody, confirm pin distribution independent of reviewed artifact |
| **AUD-17 / ACC-10B** | **OPEN for final recording**: finished distributable video has not been fully re-decoded/independently inspected | After candidate PASS, verify exact recording hash, full decode, visible claims, sensitive content and chronology; separate owner public-release decision |
| **ACC-01–10A / M-08/M-09** | **NOT STARTED as a frozen acceptance cohort** | First remediate demo blockers and approve measured envelope and pins; then repeat whole frozen candidate cohort and independent review |
| **AUD-05 / REL-01 / REL-03 / REL-04** | **OPEN**: intermittent Envoy 503 and unapproved envelope | Reconcile 503 attempts/cause; characterize current candidate; owner freezes exact host/fixture/workload/thresholds before acceptance |
| **PROOF-04/05/06 / REL-02** | **OPEN**: unclaimed individual clauses notwithstanding 9/9 verified envelopes | Confirm each required L1–L7 positive/negative clause; native active pressure with concurrent ordinary workflow; distinguish Trap Chamber observed absence from active denial |
| **UI-RES-02..07 / AUD-16** | **OPEN**: incomplete served-browser negatives and evidence fields | Served-browser tests for partial/failed, unknown trigger, live-fresh recovery, cross-incident switching and per-layer L*-04 evidence fields |
| **SEC-RES-01..05 / AUD-06** | **OPEN for residual review**: bounded source-based claim stronger, but retained residual semantics need disposition | Determine which need source changes, negative tests or scope disclosure without weakening fail-closed projection |
| **AUD-09 / QATEST-01** | **RESOLVED for historical binding regression** | Keep prior red logs and signed bytes; rerun suite on final frozen candidate; do not reopen historical mismatch as current defect without new evidence |
| **AUD-07** | **OPEN beyond guarded exact-stop** | Do not claim generic network-only isolation or adapter quarantine; revisit with adapters after demonstration |
| **G08/G12/G14/G16, G01–G20** | **FULL V1 ACCEPTANCE INCOMPLETE** | Preserve failed and untested historical scorecard; a bounded demo release cannot silently satisfy locked gates |

### Source of truth and reconciliation rules

The repository already contains live tracking in `docs/audits/RISK_REGISTER.md`, `Future Work.md`, `LIMITATIONS.md`, `IMPLEMENTATION_PLAN.md`, `docs/release-manifest.md`, `docs/README.md`, review records, the v1.1 release requirements and the v1.1 implementation plan. This *external working register* is an intake/checklist and **is not the canonical repository record until reconciled**. It may preserve older statuses because it intentionally carries historical appendices. Do not copy every row into a second active tracker without mapping aliases.

1. Start a **read-only Codex/OpenCode reconciliation** of current `main` and these files. For every issue ID, determine current source evidence, whether a native test or exact-source review resolves it, and whether it is a real defect, missing proof, documentation inconsistency, acceptance gate or out-of-scope production limitation. Flag duplicates and contradictory statuses; preserve original identifiers and linked historical reviews.
2. Produce a **risk-ranked remediation plan** for owner review, with a stable ID, severity, demo impact, evidence/paths, root-cause confidence, minimal targeted fix, specific positive and negative tests, PR grouping/dependencies, regression risk and definition of done. **Do not fix issues or merge PRs during this planning step.** Do not classify an item as resolved solely because PR #107 merged or a global suite is green.
3. After owner approval, implement **small focused PRs** in the accepted priority order: **P0** false-success, authorization, wrong target, evidence integrity, unexpected legitimate-workflow failures, unsafe cleanup or any violated mandatory demo acceptance contract; **P1** missing required layer and browser proof, provenance details and independent verifier replay; **P2** cosmetic/nonessential improvements. Scope-excluded production risks remain tracked and disclosed, not silently closed.
4. Require tests and exact-head independent review per PR, then explicit owner merge approval. Retain all failed attempts and source bindings. Update the repo's existing records and this companion checklist without changing locked specifications or old signed evidence.
5. **Only after remediation**, characterize the approved exact candidate, present the envelope and pin set to the owner for freeze, and run the full accepted cohort: three repetitions for each required layer case, five integrated incidents across at least two fresh fixtures, standalone Vault and remote proofs, browser fault cases, complete suite and fresh-checkout evidence reproduction. Any threshold changes must precede acceptance and require owner decision.
6. Obtain independent frozen-build acceptance, then separately approve the finished recording and any public presentation. No final video/release while a demo blocker is unresolved. Adapters follow the accepted final demonstration, not the six packages.

**Current decision:** all six implementation packages reportedly merged; **post-package remediation planning is next**. The project is **not yet demo accepted** and **not full V1 accepted**. This document does not authorize coding, repository edits, automatic merge, billable provider calls or public release.

## M. Acceptance blockers on 562b9d5 — 23 November 2026

The original frozen cohort on `562b9d5bd2c571ff3e4b9b04581ed0355d7cc74b` remains **BLOCKED**. Its three L4 executions passed their native checks and retained partial cards. All 25 other executions were unstarted. Original reports, signatures, instances and ledger entries stay under that build. Successor cohort credit is zero.

[PR #121](https://github.com/AxeH666/Chakravyuha/pull/121) merged at `d6765c3d97da0770d60996ecbd84270ad2acf643`. The independently reviewed head was `0b87d83ba0c68d0116bacb153303c32fe218c11e`. Both share tree `c1505f6edf17089ea33745ccb34792ae22ae5cb6`.

| Existing issue | Disposition on the successor | Outstanding acceptance evidence or decision |
|---|---|---|
| REL-03, M-04, OPS-01 | Frozen startup, normal case ownership, actual image and confinement verification, and owned cleanup use the same fixture. Guarded and pressure qualifications passed. A deliberately failed ready fixture also cleaned up. | Owner approval of the new freeze. Full per-attempt native observations, interruption and cleanup remain in the schedule. |
| REL-02, PROOF-04 | Each ordinary pressure sample now requires HTTP 200, exact expected response and at most two seconds elapsed. Wrong HTTP 200 records failed on real fixtures. Focused tests retain late successes and missed slots. | Active native limit, ordinary overlap, recovery, complete denominator and repeated runs under the new freeze. |
| PROOF-05/06, UI-RES-01/05, EVID-01 | Fresh reviewed case selections bind exact source, incident, fixture instance, setup, finish and original report. A real Trap card cleared after byte substitution. The separate signed-event browser timing qualification exercised the new observer. | Bind all nine cases to their own independently checked evidence, preserve unknowns, measure a live verified integrated event and establish verifier custody of fresh pins. |
| M-08, M-09, QA-REC-01 | No replacement cohort or recording has begun. The independent PR review passed. The previous ACC-10A verdict remains BLOCKED. | Owner freeze decision, complete frozen cohort, independent acceptance review and separate recording decision. |

L4-02 remains the approved read-only-root EROFS refusal. Network absence is a separate observation. All locked G01–G20 obligations, historical failures and original case IDs stand. [Prior cohort](.local/acceptance-562b9d5-EICFFB/results.md) · [Successor owner packet](.local/successor-562b9d5/freeze-proposal/proposal.md).

## N. Frozen acceptance on d6765c3

ACC-10A remains **BLOCKED** on `d6765c3d97da0770d60996ecbd84270ad2acf643`. Eleven of 28 scheduled executions passed native checks, four failed and thirteen never started. The three L4 passes on this build and the three earlier passes on 562b9d5 retain separate source identities. Successor acceptance credit is zero. [Original results](.local/acceptance-d6765c3-lnd0gvA3/results.md) · [Independent verdict](.local/acceptance-d6765c3-lnd0gvA3/ACC-10A.md).

| Existing issue | Observation and disposition |
|---|---|
| REL-03, M-04, OPS-01 | The frozen parser rejected the routed control's literal no-pull flag. The remote case demonstrated protected access loss but failed network cleanup and two completion bindings. A port-control diagnostic subsequently reproduced a host refusal on the failed Vault port. The original Vault command's underlying error remains unknown. |
| REL-02, PROOF-04 | 401/402 ordinary slots were valid with no misses. The failed slot lost its HTTP status during decoding. The contemporaneous edge 503 lacks the failing request's correlation and its upstream cause remains open. Both restored pressure fixtures lacked finish bindings. |
| PROOF-05/06, UI-RES-01/05, EVID-01 | Retain the first Trap run's chronology gap and the nine owner-local input dependencies. Require a checked packet before allocating scheduled fixtures, bind the receipt to setup, retain original native reports and show missing fields as unknown. Native integrated browser timing is still open. |
| M-08, M-09, QA-REC-01 | No integrated executions started. Qualification and source review carry zero replacement acceptance credit. Recording and release remain on hold. |

### PR 122 disposition on 23 November 2026

PR 122 merged at `3e0a0c80ade6c4cf8c5a3225fbfc0e1cb0b5e9c4` with reviewed tree `7087a32be74ae2c048a7699ea32737fe83574155`. The final pushed head was `da7fd9ea271f9a4c2732800139f565efe0a42020`. The four original bounded qualification reports retain source `70b1248ab2257ba3e71c324017afd2f3358df09a`. Its first full regression retained three current-file pin failures. The final tests verify both the signed historical hashes and the exact qualified current fixture hashes. The final regression passed 1,098/1,098 in 238.839 s.

| Existing issue | Component evidence and remaining scope |
|---|---|
| REL-03, M-04, OPS-01 | The actual routed positive control accepted the exact no-pull option. Scoped qualification passed 31 checks, with 72.252 s to readiness and 6.988 s cleanup. REMOTE passed seven checks with the same live client moving from 200 to 403. Vault passed 41 checks. All seven actual fixture and restore pairs bound and cleaned up. Final-head ownership-mismatch and live-attachment removal attempts were refused, health continued, and cleanup was empty. Original Vault stderr remains unknown. |
| REL-02, PROOF-04 | Two native sustained-pressure samplers each recorded 68/68 valid exact responses and eight requests overlapping their native limit, with zero missed slots. Maximum elapsed 198.959497 ms. The historical 401/402 remains recorded. Its upstream cause is unknown. |
| PROOF-05/06, UI-RES-01/05, EVID-01 | A fresh native report appeared, cleared on substitution and recovered in Chromium. An independent fresh checkout verified nine non-Git inputs and original historical replay chains. Its portable qualification subset verifies 11 world observations, 17 Trap registry records and 536 Vault records. Routed verification material was first observed after result; same-host custody remains explicit. Nine acceptance proof cases retain partial status. |
| M-08, M-09, QA-REC-01 | Component merge independently approved. Complete native LOCAL qualification and the actual five-second verified-incident browser observation are **NOT TESTED** on the successor. Freeze, cohort, acceptance, recording and release remain on HOLD. Zero acceptance executions carry forward. |

[Revised owner proposal](.local/remediate-d6765c3/freeze-proposal/proposal.md) · [Final independent source review](.local/remediate-d6765c3/review/independent-da7fd9e.md). Externally supplied proposal manifest SHA-256 `1eb2eb143f90b142e0bb09844c0d58bd32553ba8cd9f00e6f4fe7a631fa6e649`.

## O — Reconciliation on 25 November 2026

Verified source baseline is main `f2e03769bcc890628aaff5d8297b9b15aa662ce4`,
including PRs #123–125. This documentation sweep checks current records and
source references. It supplies no new native acceptance results.

| Record | Current disposition and evidence |
|---|---|
| v1.1 approval | Both demonstration v1.1 documents were approved on 20 November. Their original pending/proposal language is retained with a later provenance notice. [Owner decision](pending_answers.md#20-november-2026--demonstration-release-v11-approval-and-constraints) |
| M-08 / M-09 / QA-REC-01 | Frozen Juice Shop acceptance remains blocked as recorded in M/N. The PA-29 live operator exercise plus labeled seven-layer historical replay is a separate owner-selected presentation. Recording/distribution approval and full v1.0 remain separate. [PA-29](pending_answers.md#pa-29--public-mvp-presentation-format-v1-24-november-2026) |
| REL-01 / AUD-05 | Three stage rehearsals at merged `5ec496f` verified local stop, same-PID remote denial and historical replay. Ordinary reads were 62/63, 64/64 and 63/63. The first run's 503 issuer remains unknown. No fix is established by the repeats. [Availability](LIMITATIONS.md#ordinary-request-availability-in-the-pa-29-presentation) |
| Reusable adapters | v0.2 requirements and the two design documents are proposed. Docker implementation awaits owner approval. The other four families remain roadmap scope. [Architecture](docs/adapters/ARCHITECTURE.md) · [Plan](docs/adapters/IMPLEMENTATION_PLAN.md) |
| UI/UX | The 24 November brief records approved reference direction, with concept selection before implementation. [Requirements](CHAKRAVYUH_UI_UX_REQUIREMENTS.md) |
| Locked gates / external prerequisites | Full v1.0 remains incomplete. Standard Linux and independent evidence/backup custody remain unqualified. Existing failed cohorts and unresolved requirements retain their original dispositions. [Future Work](Future%20Work.md) |

Earlier remediation instructions remain historical. Resume only the work the
owner has authorized in the current session. The current request covers a
documentation consistency PR, independent review, merge and branch cleanup.


## P — Adapter working direction and D1 — 25 November 2026

The owner approved the architecture, six Docker packages, separate workload-stop
outcome, opt-in broker policy and restricted host integration for owned labs.
This supersedes the adapter-approval-pending status in reconciliation O.
The initial stop proves reusable authorized containment. The next functional
objective after Docker reuse is a genuine evidence-backed security event and
verified response on an independent application.

D1 independently deployed Twenty and completed normal API workflows, three
baseline blocks and an owner-controlled restart/readback. It retained its
initial health-window failure, pre-activation 500 and pre-measurement setup
errors. No core or Twenty source change occurred. D2 remains unstarted.
[Working plan](docs/adapters/IMPLEMENTATION_PLAN.md) ·
[Deployment and measured results](docs/adapters/TWENTY_D1.md)
