# Documentation map

Start with the [project overview](project-overview.md), the [six-stage progress table](adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) and the [17 December reconciliation](project-consistency-sweep.md#reconciliation-on-17-december-2026). The [roadmap amendment](../CHAKRAVYUH_SIX_STAGE_EXECUTION_ROADMAP_AMENDMENT_v1.1.md) governs order, the [endpoint plan](../CHAKRAVYUH_ENDPOINT_AND_UNIFIED_PLATFORM_PLAN_v0.1.md) governs Stage 1 and the [organizational intelligence requirements](../CHAKRAVYUH_ORGANIZATIONAL_SECURITY_INTELLIGENCE_REQUIREMENTS_v0.1.md) govern native agent qualification, subsequent ontology research and the final cross-system qualification. The [historical demonstration brief](agent-and-cross-system-demo.md) preserves the earlier cross-system preview. See the [named-client checkpoint](evidence/android-named-client-checkpoint.json) for the OPPO and the [consolidation report](adapters/CONSOLIDATION_REPORT.md) for software results.

> Dated reports and plans preserve their original scope and conclusions. Later
> component results may supersede a historical status without completing the
> original test or changing the V1 scorecard. Start with the [project overview](project-overview.md)
> and [exhibition release report](exhibition-release-report.md) for current context.

### Current operating guides

- [Stage 4 design](adapters/STAGE4_DESIGN_REVIEW.md), [inventory](evidence/stage4-native-inventory.json) and [monitoring](evidence/stage4-feed-fault-cohort.json)
- [Stage 5 joined investigation](adapters/STAGE5_JOINED_INVESTIGATION.md), [approved response and recovery](adapters/STAGE5_CUSTOMER_RESPONSE_RECOVERY.md) and [operator comparison](adapters/STAGE5_OPERATOR_COMPARISON.md)
- [Stage 6 distribution](customer-distribution.md), [site package](customer-site-package.md) and [activation handoff](customer-activation-handoff.md)
- [Ubuntu performance results](performance/native-operating-capacity-20261212.md), [latency decision](performance/adr-0001-protected-request-latency.md) and [validation environment](linux-validation.md)

| Document | Role / maintenance rule |
|---|---|
| [System audit](audits/CHAKRAVYUH_SYSTEM_AUDIT.md) | Reviewed audit baseline at `7a88668`: architecture, security claims, observations and limitations; full V1 acceptance remains incomplete |
| [Audit traceability](audits/SECURITY_REQUIREMENTS_TRACEABILITY.md) | Existing requirements, source, tests and evidence status; not a new requirements baseline |
| [Audit risk register](audits/RISK_REGISTER.md) | AUD-01–AUD-17 severity, evidence, release impact and proposed follow-up; open work is indexed in `Future Work.md` |
| [Audit release readiness](audits/RELEASE_READINESS.md) | Bounded demonstration claims and recommended dispositions; not a release or production approval |
| [Audit test execution](audits/TEST_EXECUTION.md) | Executed tests and retained failure, replay scope and tests not run |
| [Audit independent review](audits/INDEPENDENT_REVIEW.md) | Reviewer findings, corrections, disagreements and limits of independent review |
| [Release trust pins](audits/RELEASE_TRUST_PINS.md) | Reviewed public-key and checkpoint pins for the offline release manifest; cross-check against the PR record |
| [Customer executable distribution](customer-distribution.md) | Local console installation, owner account administration and staged replacement |
| [External qualification infrastructure](qualification-infrastructure.md) | Mandatory prerequisites and recommended capacity for standard Linux, Android, independent custody and operator qualification |
| [Release manifest recipe](release-manifest.md) | Offline, source-bound verification of committed evidence; negative checks, redacted export and explicit custody limits |
| [Audit source inventory](audits/evidence/source-inventory.json) | Hashes and source symbols for the audited revision; an inventory, not a coverage or security attestation |
| [Audit OpenCode handoff](audits/HANDOFF_OPENCODE.md) | Historical intermediate handoff; its then-missing-deliverable status is superseded by the completed audit files |
| `docs/v1-release-readiness-plan.md` | PA-11 approved sequential R0–R4/R7 roadmap; R5/R6 require their evidence/security gates |
| `docs/exhibition-mvp-plan.md` | Owner-confirmed four-PR exhibition plan (PR1 containment checkpoint, PR2 seven layers, PR3 DRONA/both outcomes, PR4 demonstrations and export); separate from the V1 scorecard |
| `docs/chakraview-threat-radar.md` | Launch ChakraView with the native Juice Shop runner; live/replay labels, evidence trust and UI verification |
| `docs/thirdparty-containment.md` | Third-party integration checkpoint: pinned OWASP Juice Shop in the guarded slot, declared foothold, existing-control containment, native evidence, retained failures and explicit claim limits |
| `docs/performance/r0-readiness.md` | Current R0 diagnostics, matched comparison, native defect reproduction and remaining review/proof status |
| `docs/performance/r1-readiness.md` | Registered-operation cleanup, native failure/reconciliation proof and review status |
| `docs/performance/r2-readiness.md` | Closed credential-history archive, component-native lifecycle proof, retained HTTP/integration failures and review status |
| `docs/performance/r3-readiness.md` | Three native restores, corrected-source 7,200 comparison, retained startup failure and recovery/rollback gaps |
| `docs/performance/r4-readiness.md` | Capacity correction, 500-session outcome, CPU/latency envelope, retained resource-outage/503/clock failures and the post-merge failure ledger |
| `docs/performance/r7-readiness.md` | Final local resource, supervisor, fault and offered-load cohorts; G14/G16 failures; unexecuted gates and incomplete acceptance |
| `docs/performance/v1-acceptance-report.md` | Dated gate-by-gate PASS/FAIL/NOT TESTED scorecard, A–T/BO disposition, blockers and production-readiness verdict |
| `docs/g17-evidence-completeness.md` | G17 component reconciliation: 17-field envelope builder, four covered native actions, provenance, limitation and what remains NOT TESTED |
| `docs/adversarial-validation-plan.md` | Owner-approved V0–V10 adversarial validation contract; protects R7 failures and separates protected assertions from baseline observations |
| `docs/adversarial-validation-v0.md` | V0 inventory, baseline-difference table, contract/preflight evidence and V1 handoff |
| `docs/adversarial-validation-v1.md` | V1 test-only paired foothold, native identity/safety evidence, signed artifact and V2 handoff |
| `docs/adversarial-validation-v2.md` | V2 paired F1/F3/F4/F5/F6 trials against the real encrypted deployment, baseline ablation, v1.2 copied-leaf arm, positive controls, cohort counts and retained failures |
| `docs/adversarial-validation-v3.md` | V3 F2/F7 network, lateral, decoy-aware direct-core and DRONA-offline validation against the guarded protected deployment and matched baseline |
| `docs/adversarial-validation-poc-revision.md` | Owner-approved P1–P3 revision after V3: reduced components, execution rules, pass conditions and claim limits; does not change locked v1.0 or R7 results |
| `docs/adversarial-validation-p1.md` | P1 active-compromise revocation: genuine V1 foothold, app-used one-use capability, native revocation/fencing evidence, surviving authority, Vault-outage unknown and retained diagnostics |
| `docs/adversarial-validation-p2.md` | P2 predeclared four-cell legitimate-work impact: 300-request quiet/attack cells with retained rows, overlap counts, protected-vs-baseline and quiet-vs-attack latency, retained calibration failures and limits |
| `docs/adversarial-validation-p3-report.md` | P3 consolidated claim-to-evidence report: verified inputs, ATT&CK mapping of executed actions, limitations, reproduction and verdict |
| `docs/adversarial-validation-p3-executive-summary.md` | P3 one-page executive summary: what the PoC prevents, what it contains and what it cannot yet claim |
| `AGENTS.md` and the two v1.0 specification files | Binding source documents; do not silently edit or weaken |
| `CHAKRAVYUH_Execution_Amendment_v1.1.md` | EA-01 owner authorization to continue with documented limitations; does not alter v1.0 test targets |
| `IMPLEMENTATION_PLAN.md` | Component sequence, current implementation/review/test ledger and architecture; update with each PR |
| `LIMITATIONS.md` | Confirmed observed deviations/limitations that are **not yet resolved**; separate from deferred `Future Work` and never a passed gate |
| `Future Work.md` | All deferred requirements/external validation, with reason, affected gate, prerequisites and explicit status; retain resolved history |
| `pending_answers.md` | Owner inputs needed; keep secrets out, record answers/date, avoid repeated requests |
| `README.md` | Commands that actually work now; add startup/demo instructions only when implemented |
| `docs/evidence-recorder.md` | Implemented recorder, signatures, copy protocol, startup and explicit custody limits |
| `docs/sessions.md` | Registry API, actual stream revocation, cookie/CSRF and durable evidence delivery; keep downstream limits visible |
| `docs/authorization.md` | OPA/Envoy policy boundary, finite grants, real fixture/baseline and unresolved performance measurements |
| `docs/encrypted-resources.md` | Encrypted company deployment, native effect fencing, scoped grants, fault tests and honest validation limits |
| `docs/backup-recovery.md` | Encrypted repositories, isolated native recovery, old-credential fencing and independent-custody limitations |
| `docs/protected-artifacts.md` | Finite encrypted artifacts, signature/version checks, runtime exposure and backup integration; current test/review status |
| `docs/vault.md` | Persistent Vault, exact-resource ACLs, operator custody, audited lifecycle and actual verification limits |
| `docs/business-testbed.md` | Actual business services, DB scope, matched baseline, mutation uncertainty and reproduction |
| `contracts/business-baseline-v1.json` | Frozen initial business workloads and explicit control differences; changes must be versioned and explained |
| `docs/hall-of-mirrors.md` | Seeded synthetic world, actual Unix API/files/writes, provenance, isolation and coherence evidence |
| `docs/poisoned-treasury.md` | Authorized mixed projections, synthetic provenance, exact-token monitoring, native proof and remaining integration limits |
| `docs/response-broker.md` | Evidence-bound finite response policy, signed approval, durable states and independent native revocation verification |
| `docs/benchmark-reference-map.md` | Explicit NIST/MITRE/OWASP mapping, measured local benchmark scope and untested external coverage |
| `docs/performance/README.md` | Permanent latency research, correlated measurements, retained failures, primary-source research, candidate security trade-offs and owner decisions; no implementation approval implied |
| `docs/performance/lp04/decision.md` | Measured isolated Vault credential-reuse experiment, explicit stolen-token replay delta, native recovery proof and pending adoption conditions |
| `docs/performance/lp05.md` | Bounded internal HTTP contract, native regressions, paired latency/concurrency results and retained limitations |
| `docs/pressure-shield.md` | Principal/transport/resource budgets, finite database boundary, native saturation/cancellation evidence and remaining validation |
| `docs/escape-barrier.md` | Network boundary, exact allowed flows, quarantine, native counters and protocol/path evidence; keep unsupported checks explicit |
| `docs/trap-chamber.md` | Immutable sandbox identities, actual lifecycle, filesystem/privilege boundaries, failure handling and reset evidence |
| `docs/runtime.md` | Actual Docker/TLS commands and runtime observations |
| `docs/image-source-qualification.md` | Serial committed-source cold builds, checkout-mode/cache regressions and source/image comparison limits |
| `docs/evidence-format.md` | Actual producer/validator contract and limitations; update with schema changes |
| `docs/reviews/` | Self-review and independent-review provenance; identify tested commit and scope accurately |
| `tools/independent_review.py` | Assembles and dispatches independent PR reviews with DeepSeek V4.1 Flash 1017 via OpenRouter per PA-09; requests retained under ignored `.local/review-requests/` |
| `tools/edge_case_debug.py` | DeepSeek V4.1 Flash 1017 edge-case/concurrency/security-failure analysis requests; requests retained under ignored `.local/debug-requests/` |
| `contracts/acceptance-v1.json` | Machine-readable locked inventory/thresholds; reviewed changes only, never test results |

Documentation checks in each PR: commands correspond to implemented tools;
statuses match actual tests and review outcomes; links resolve; no secrets or
invented measurements; pending/deferred items remain visible; locked source
digests remain unchanged except explicitly authorized source-fingerprint updates;
record the exact scope of any update. Independent review comments can be recorded on GitHub
without falsely claiming a separate GitHub identity when a separate agent used
the same repository account.

- `runtime-supervisor.md`: registered runtime authority, fresh outcome verification, fixed cohorts and fault reproduction (PR18).

- `drona-adapter.md`: minimal evidence, provider transport/budgets, read-only CLI and offline/native validation boundaries (PR19).

- `operator-api.md`: incident grants, finite controls, historical signed exports and native verification (PR20).

- `dashboard.md`: local eight-screen Chakra View, private owner setup, independent approval and browser proof boundaries (PR21).

- `scenario-runner.md`: finite A–T/BO catalogue, paired native cohorts, collection signatures and unresolved acceptance coverage (PR22).

- [quantitative-evaluation.md](quantitative-evaluation.md): locked metric arithmetic, signed historical scorecard, input provenance and full rotation cohort; no numerical universal security score.

- [supported-endpoint-pqc.md](supported-endpoint-pqc.md): isolated standardized signing/key-confirmation reproduction and bounded proof scope (PR24).

- [linux-validation.md](linux-validation.md): fixed standard-Linux collection, environment refusal and unexecuted external/manual qualification prerequisites (PR25).

- [ceo-demo.md](ceo-demo.md): reproducible local preflight/start/reset/run/verify/export, fresh recorded walkthrough and incomplete acceptance boundaries (PR26).

- [ceo-validation-2026-10-25.md](ceo-validation-2026-10-25.md): fresh CEO validation, retained failures, focused image correction and benchmark-readiness limits.

- [drona-fireworks-activation.md](drona-fireworks-activation.md): dedicated private key entry, verified candidate configuration, proposed approval limits and remaining live-evaluation prerequisites.
- [post-poc-stabilization.md](post-poc-stabilization.md): prioritized measured limitations, stabilization sequence and formal benchmark qualification rules.
- [drona-receipts.md](drona-receipts.md): durable attempt/response/usage evidence, crash uncertainty, credential redaction and capture bounds.

- [drona-live-evaluation.md](drona-live-evaluation.md): frozen corpus, integer monetary ledger, private signed reports, native effects, pilot/cohort commands and remaining acceptance limits.
- [vault-transport-reuse.md](vault-transport-reuse.md): bounded issuer connections, native authority regressions, retained startup failure and separate reduced latency cohorts (PR33).
- [reviews/pr32-independent-review.md](reviews/pr32-independent-review.md): final PR32 reviewer verdict and author disposition.
- [reviews/pr33-initial-independent-review.md](reviews/pr33-initial-independent-review.md): initial PR33 review; later source changes require a fresh final-head review.

- [reviews/pr33-final-independent-review.md](reviews/pr33-final-independent-review.md): final pushed-head approval, merge closure and author dispositions.
- [pressure-failure-evidence.md](pressure-failure-evidence.md): normal pressure/recovery regression, separately injected native failures, failure-retention correction and unchanged acceptance limits (PR34).

- [decision-journal.md](decision-journal.md): measured history/capacity failures, transactional signed journal, explicit legacy migration and validation limits (PR35).

- [reviews/pr34-final-independent-review.md](reviews/pr34-final-independent-review.md): final approval, merge disposition and disclosed review-process limitation.

- [response-approval-policy-v3.md](response-approval-policy-v3.md): retained benign-mistake failure, explicit approval correction, policy-store cutover and unchanged acceptance obligations.
- [reviews/response-policy-v3-design-review.md](reviews/response-policy-v3-design-review.md): independent design advice; not final implementation approval.
- [reviews/pr35-final-independent-review.md](reviews/pr35-final-independent-review.md): final journal review, author corrections and merge/cleanup closure.

- [response-policy-v3 qualification](evidence/response-policy-v3-qualification/index.json): exact source-bound native reports, both retained failed runs, corrected verification and unit results; independent PR review pending.

- [PR36 independent review and closure](reviews/pr36-final-independent-review.md): retained initial BLOCKED, reviewer-designed verification executed by the author, final exact-head approval and remaining limitations.

- [resource-observation-retention.md](resource-observation-retention.md): failed-attempt/sample retention, bounded exposure observations, regression evidence and remaining qualification limits.
- [resource-observation-retention/index.json](evidence/resource-observation-retention/index.json): original startup/omission failures and corrected three-attempt native proof, signed plans/manifests, exact source/instrumentation and scoped unit evidence.
- [PR37 first review](reviews/pr37-first-independent-review.md): retained BLOCKED review, exact reviewer-designed primary-executed verification and no-filter readiness disposition.
- [Resource observation remediation](evidence/resource-observation-retention-v2/index.json): fresh source-bound native proof, supplemental differential and bounded scanner provenance after review corrections.

- [Full resource qualification](full-resource-qualification.md): original full-count CRUD/revocation/tamper cohort, retained failures, post-run receipt provenance, measured latency FAIL and separate current-source profiles.
- [Full resource evidence index](evidence/full-resource-qualification/index.json): source-bound public artifacts and explicit private-surface omissions for five separate runs.
- [PR37 final independent review and closure](reviews/pr37-final-independent-review.md): final exact-head approval, primary-executed reviewer checks, merge/cleanup and retained limitations.

- [ChakraView threat radar](chakraview-threat-radar.md): native Juice Shop evidence feed, live/replay labels, UI verification and explicit live-provider mode.
- [Threat radar initial review](reviews/threat-radar-initial-independent-review.md): retained BLOCKED findings and corrections.
- [Threat radar final review](reviews/threat-radar-final-independent-review.md): final exact-head approval and merge closure.
- [Live DRONA self-review](reviews/juice-shop-live-drona-self-review.md): explicit bounded live mode, receipt-backed labels and retained limits.
- [Live DRONA initial independent review](reviews/juice-shop-live-drona-initial-independent-review.md): retained BLOCKED privacy finding and required correction.

- [PR38 first review and remediation](reviews/pr38-first-independent-review.md): original verification block, unchanged reviewer program and two retained scan-scope failures. The final review and merge are recorded below.

- [PR38 final review and closure](reviews/pr38-final-independent-review.md): exact-head approval, retained failed verifier predicates and reviewer adjudication, merge and cleanup.
- [PR38 review evidence](evidence/full-resource-review/index.json) and [final rounds](evidence/full-resource-review/final/index.json): unchanged programs/results and scoped scan attestation published after the reviewed head.
- [Scorecard policy binding](scorecard-policy-binding.md): confirmed approval-reconciliation defect, separate v2/v3 producer policies, retained differential and approval-proof limits.
- [Scorecard policy evidence](evidence/scorecard-policy-binding/index.json): read-only before/after program, results and unit evidence; no new native acceptance run.
- [PR39 initial review](reviews/pr39-first-independent-review.md): retained BLOCKED caller-compatibility finding and ordering edge case.
- [Policy-binding remediation evidence](evidence/scorecard-policy-binding/remediation/index.json): preserved old/new verifier hashes, actual retained-fixture branch regression and corrected differential/tests.

- `drona-delete-first-recovery.md`: guarded local key deletion/re-entry, signed
  provenance and preservation of the existing failed-pilot usage ledger.


- `drona-json-compatibility.md`: retained HTTP200/schema-failed pilot, unchanged aggregate ledger, guarded JSON output configuration correction and crash disposition.

- [Exhibition foothold-origin offline evidence](evidence/exhibition-foothold-origin-offline-2026-11-09.json): native foothold origin, Treasury correlation, unattributed reuse and containment plumbing; synthetic model reply, not live-provider evidence.

- [Sarvam exhibition attempt 216](evidence/exhibition-sarvam-attempt-216-2026-11-09.json): one live call on the foothold-origin source; model recommended revoke_family on unattributed reuse (broker rejected) and routing review; no containment, INCOMPLETE.

- [Sarvam exhibition attempt 217](evidence/exhibition-sarvam-attempt-217-2026-11-09.json): one live call on the attribution-corrected source; model marked the reuse unattributed, made only a routing review, and its three relationship claims were supported; no containment, INCOMPLETE.

- [drona-reasoning-evaluation.md](drona-reasoning-evaluation.md): attempt-217 reasoning setting, Sarvam documented reasoning/token accounting, bounded high-effort configuration, fixed six-scenario scoring, offline checks and the executed 12-call high-vs-none comparison.

- [DRONA reasoning comparison evidence](evidence/drona-reasoning-comparison-2026-11-09.json): redacted 12-call high/none results, config/report hashes, ledger snapshots, spending and the truncation limitation; formal G18/G19/G20 remain INCOMPLETE.

- [Juice Shop live DRONA recording summary](evidence/juice-shop-live-drona-recording-summary.json): one receipt-verified live call (attempt 218) that returned a review-only recommendation; no containment dispatched, redacted usage/cost, cleanup and video hash; `AnalysisOnly` recording, not a containment demonstration.

- [Juice Shop live DRONA PASS review](reviews/juice-shop-live-drona-second-independent-review.md): PASS at `13115a3` after two earlier BLOCKED rounds (`84be482`, `37f9c7f`) closed the unverified-text publication finding; nonblocking N-a/N-b/N-d deferred. The [initial BLOCKED review](reviews/juice-shop-live-drona-initial-independent-review.md) is retained, and the `37f9c7f` round's record is only the self-review summary (retained provenance gap).

- [Juice Shop live DRONA final-head review](reviews/juice-shop-live-drona-final-head-independent-review.md): PASS at `32cb427` and again at `56cf5aa` after the recording-evidence precision corrections; reviewer shell denied, so the mechanical checks are recorded as primary-executed.

- [Contain-first trigger summary](evidence/contain-first-trigger-summary.json): one native checkpoint at `0c5173d` with the labelled offline review-only fixture; the deterministic trigger qualified, the broker refused before approval, the synthetic operator approved, the exact container stopped, the sibling stayed HTTP 200, and DRONA recommended review only after containment. Component PASS; V1 INCOMPLETE.

- [Contain-first trigger independent review](reviews/contain-first-trigger-independent-review.md): BLOCKED at `7ba3235` only on the check denominator and a missing review record, with no blocking security or correctness defect; PASS at `f06075b` after the docs-only corrections, with N1–N12 deferred in `Future Work.md`.

- [Contain-first ChakraView summary](evidence/contain-first-radar-summary.json): native policy-triggered runs at `c722815` with the labelled offline review-only fixture; the signed `policy_trigger` event, broker refusal, simulated approval, exact targeted stop, unrelated workload's continued HTTP 200 and post-containment review-only analysis are shown in ChakraView. Native 35/35, browser 21/21; component PASS; V1 INCOMPLETE.

- [Contain-first ChakraView independent review](reviews/contain-first-radar-independent-review.md): independent review of the dashboard integration at the final pushed head; see the record for the verdict, findings and exact reviewed commit.

- [Contain-first ChakraView initial independent review](reviews/contain-first-radar-initial-independent-review.md): BLOCKED at `78aad9e` on the missing review record and a claim-integrity defect in the summary panel; the final-head review records the correction and re-verification.

- `desktop-port-helper-headroom.md`: measured startup correction for two temporary
  validation helpers, retained failed runs, three actual bootstraps, distinct
  artifact/pressure/trap native cohorts and unchanged security limits.

- `router-cleanup-scope.md`: exact run ownership for native cleanup, actual leftover and separate-fixture controls, retained failed harness and PR42 closure.

[LP-05 review record](performance/lp05-review.md) owns independent findings/provenance.
[Credential reuse amendment v1.2](../CHAKRAVYUH_Credential_Reuse_Amendment_v1.2.md)
records the owner's revised LP-04 direction and narrow risk exception. The
integration merged as PR52 (`dd5062d`). LP-07 ran and G16 remains **FAIL**.
[LP-07 measurement and limits](../LIMITATIONS.md#lp-07-final-qualification--retained-limits-28-october-2026)

- [Exhibition walkthrough](exhibition-walkthrough.md): supported native/offline
  modes, replay, expected outcomes, exact cleanup and claim-to-evidence map.
- [Exhibition closure plan](exhibition-closure-plan.md): bounded release scope.
- [Exhibition release report](exhibition-release-report.md): candidate, tests,
  hygiene, limitations and release disposition; separate from full V1 acceptance.
- [Third-party notices](../THIRD_PARTY_NOTICES.md): attribution and owner's
  decision to retain existing terms without a project license grant.

- [Exhibition independent review](reviews/exhibition-release-independent-review.md):
  exact-head substantive review; final provenance-delta confirmation is on PR #93.

- [Project overview](project-overview.md): plain-language brief for investors and
  nontechnical readers, with evidence, limits and commercial unknowns.
- [Repository consistency sweep](project-consistency-sweep.md): scope, checks,
  dated-record clarifications and retained historical link limitations.

- [Seven-layer proof tour](evidence/seven-layer-proof-tour.md) and [proof record](evidence/seven-layer-proof-tour.json): nine-case requirement map, native producer results, source-gated verification and the partial/missing areas.
- [Proof-tour self-review](reviews/seven-layer-proof-tour-self-review.md): component self-review; the independent review is recorded separately.

- [ChakraView real state](evidence/chakraview-real-state.json) and [self-review](reviews/chakraview-real-state-self-review.md): event-time freshness, stale/replay/failed/unknown states, proof cards, separate local/remote outcomes, browser evidence and the retained failed attempts.
- [ChakraView real-state independent review](reviews/chakraview-real-state-independent-review.md): PASS at `32e3342`, the two earlier BLOCKED rounds and the accepted conditions.

- [Containment evidence and authority](evidence/containment-evidence-authority.json), [self-review](reviews/containment-evidence-authority-self-review.md) and [independent review](reviews/containment-evidence-authority-independent-review.md): remediation component 1 signed trigger/authority binding, journal checkpoint, native paths and the retained failures.
- [ChakraView incident and proof integrity](evidence/chakraview-incident-integrity.json) and [self-review](reviews/chakraview-incident-integrity-self-review.md): remediation component 2 incident switching, delayed-response isolation, packaged proof binding and served browser cases.
- [Fixture attempt ledger](evidence/fixture-attempt-ledger.json), [retained PR4 attempt map](evidence/chakraview-retained-attempt-ledger.json) and [self-review](reviews/fixture-attempt-ledger-self-review.md): remediation component 3 durable attempt records, owned inventory and historical attempt IDs.
- [Legitimate-workflow continuity](evidence/legitimate-workflow-continuity.json) and [self-review](reviews/legitimate-workflow-continuity-self-review.md): remediation component 4 liveness reproduction, four candidate runs, retained 503 cohorts and the unfrozen envelope.
- [Pressure Shield paired native proof](evidence/pressure-shield-paired-native.json) and [self-review](reviews/pressure-shield-paired-native-self-review.md): remediation component 5 native cgroup limits with the ordinary sampler, slot accounting, overlap, recovery and the unfrozen envelope.
- [Layer clause matrix](evidence/layer-clause-matrix.md), [layer card facts](evidence/layer-proof-card-facts.json) and [self-review](reviews/complete-layer-proof-cards-self-review.md): remediation component 6 required card fields, 8 verified/19 partial/3 unclaimed clauses and the preserved pinned proof record.
- [Candidate acceptance pack](evidence/candidate-acceptance-pack.md), [signed pack](evidence/candidate-manifest.json), [pins](audits/CANDIDATE_TRUST_PINS.md), [self-review](reviews/candidate-evidence-reproduction-self-review.md) and [independent review](reviews/candidate-evidence-reproduction-independent-review.md): remediation component 7 source-bound candidate evidence, attempt inventory, retained failures, negative verification and fresh-checkout reproduction.

- [AUD-09 disposition](audits/AUD09_DISPOSITION.md), [self-review](reviews/aud09-historical-binding-self-review.md) and [independent review](reviews/aud09-historical-binding-independent-review.md): owner-approved historical plan binding, explicit missing-history failure modes, the green candidate suite and the PASS at `932777e`.


## Requirements and proposals in review

| Document | Responsibility and status |
|---|---|
| [Adapter requirements v0.2](../CHAKRAVYUH_ADAPTER_REQUIREMENTS_v0.2.md) | Original post-MVP scope draft and design baseline. The active phone pilot is the Stage 1 endpoint checkpoint. The v0.1 predecessor named in the brief is absent from this checkout/history. |
| [Adapter architecture](adapters/ARCHITECTURE.md) | Owner-approved working contracts, reuse, core changes, permission boundaries and per-family applicability. |
| [Adapter implementation plan](adapters/IMPLEMENTATION_PLAN.md) | Approved six-package Docker direction; scoped two-app native and performance results, review/merge links and explicit remaining qualification. |
| [Consolidation report](adapters/CONSOLIDATION_REPORT.md) | ChakraView walkthrough, Twenty origin reconciliation, measured coverage, onboarding scope and outstanding stages. |
| [Android inbound network protection](adapters/ANDROID_INBOUND_PROTECTION.md) | Historical gateway proposal and retained network failures. The [current phone plan](adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) uses the app file handler. |
| [Agent framework qualification](adapters/AGENT_FRAMEWORK_QUALIFICATION.md) | Maintained framework/model research, real isolated local-inference runtime, bounded tool bridge, read-only provenance verifier and incomplete native CRM qualification. |
| [Agent task authority](adapters/AGENT_TASK_AUTHORITY.md) | Per-call owner/agent/task contracts, one-hop scope intersection, common live-session enforcement, retained clock/startup failures and the independently verified complete 33-case native API successor and remaining Stage 3 boundaries. |
| [Scoped agent response and recovery](adapters/AGENT_SCOPED_RESPONSE.md) | Stage 3.3 opt-in native evidence, manual exact-family restriction, separately authorized fixed-mapping recovery and frozen native qualification; implementation in progress. |
| [Scoped software consolidation qualification](adapters/SOFTWARE_CONSOLIDATION_QUALIFICATION.md) | Original Twenty/Paperless signatures, source compatibility, distinct evidence scopes and remaining fresh-host/coverage gates. |
| [Android file evidence in ChakraView](adapters/ANDROID_FILE_REPORTING.md) | Signed capture/export, public-key verification, scoped viewer, strict per-request cohort tooling and retained native clock failures. Full physical qualification remains blocked. |
| [Android enrolled-file grants](adapters/ANDROID_FILE_GRANTS.md) | Component 1.2 authority, pinned policy channel, independent verification and consent-gated physical qualification. Native grant/revocation/recovery remain untested. |
| [Twenty system protection assessment](adapters/TWENTY_SYSTEM_PROTECTION_ASSESSMENT.md) | Approved post-D6 system inventory, threat model, seven-layer coverage matrix and sequential implementation plan. |
| [UI/UX requirements](../CHAKRAVYUH_UI_UX_REQUIREMENTS.md) | Approved reference direction. Visual concept selection precedes implementation. |
| [Demonstration requirements v1.0](../CHAKRAVYUH_Demonstration_Release_Requirements_v1.0.md) | Retained historical proposal preceding v1.1. |
| [Demonstration requirements v1.1](../CHAKRAVYUH_Demonstration_Release_Requirements_v1.1.md) | Approved on 20 November. Original proposal text retained with current provenance notice. |
| [Demonstration implementation plan v1.1](../CHAKRAVYUH_Demonstration_Release_Implementation_Plan_v1.1.md) | Historical package plan and startup prompt. Consult the ledger for merged work. |
| [Issue register v1.4](../CHAKRAVYUH_Demonstration_Issue_Register_v1.4.md) | Original intake and chronological dispositions through the current reconciliation. |
| [Post-Package-6 guide](../CHAKRAVYUH_Post_Package_6_Remediation_Guide.md) | Historical execution instructions with current navigation. |
| [Archived Android work-profile plan](adapters/archive/android-work-profile/ANDROID_IMPLEMENTATION_PLAN.md) | Earlier app-based scope, component runbooks and retained qualification failures. |

- [Twenty D1 deployment and baseline](adapters/TWENTY_D1.md) and
  [native measurement summary](evidence/adapter-d1-twenty-baseline.json) record
  independent startup, normal API workflows, three baseline blocks, retained
  setup failures and owner recovery. This is the historical unattached D1 checkpoint; D2–D4 have since merged.

- [Docker registration and observation](adapters/DOCKER.md) and
  [D2 signed qualification](evidence/adapter-d2-observation.json) cover the
  owner registry, mTLS read boundary, seven assets, failure cases and cleanup.

- [Owned Docker workload stop](adapters/WORKLOAD_STOP.md): D3 opt-in authority, exact native effect, independent verification, uncertainty and reproduction.

- [Adapter evidence and viewer](adapters/EVIDENCE_VIEWER.md): D4 source ownership, public-key-only offline review, incident access, staleness and native reproduction.

- [Twenty application qualification](adapters/TWENTY_QUALIFICATION.md): D5 native cohort, retained diagnostic failures, signed export, owner recovery and matched performance results. Final review/merge is recorded on its PR.

- [Paperless reuse qualification](adapters/PAPERLESS_REUSE.md): D6 independent deployment, actual document processing, unattached baseline, unchanged D5 build, paired results, retained failures and two-app effort/capability report. Final review/merge is recorded on [PR #132](https://github.com/AxeH666/Chakravyuha/pull/132).

- [Twenty native principal controls](adapters/TWENTY_PRINCIPAL_CONTROLS.md)
  and [qualification evidence](evidence/twenty-principal-qualification.json)
  record Package 1 business workflows, distinct scoped keys and native refusals.

- [Twenty workload-bound ingress](adapters/TWENTY_INGRESS.md) and
  [qualification evidence](evidence/twenty-ingress-qualification.json) record
  Package 2 prevention and signed attribution on one protected read.

- [Twenty exact-key response](adapters/TWENTY_CREDENTIAL_RESPONSE.md) and
  [native proof and performance evidence](evidence/twenty-credential-response-qualification.json)
  record Package 3 issuer binding, approval, native effect and failed latency
  gate, with a seven-layer coverage update.

- [Twenty browser and native data permissions](adapters/TWENTY_BUSINESS_PERMISSIONS.md)
  and [qualification evidence](evidence/twenty-business-permissions-qualification.json)
  record Package 4's stock browser, REST and GraphQL business checks, role changes
  and the blocked row-level gate.

- [Twenty attachment and CSV transfer](adapters/TWENTY_DATA_TRANSFER.md)
  and [qualification evidence](evidence/twenty-data-transfer-qualification.json)
  record the scoped upload, signed-link, CSV and role-restoration controls, both
  retained confidentiality failures, all earlier attempts and verified cleanup.

- [Twenty workflow worker completion](adapters/TWENTY_WORKER.md) and
  [qualification evidence](evidence/twenty-worker-qualification.json) record the
  manual `CREATE_RECORD` job, terminal state, independent business readback,
  restricted-principal refusals, worker outage/recovery and cleanup.

- [Twenty database runtime and migration authority](adapters/TWENTY_DATABASE_AUTHORITY.md)
  and [qualification evidence](evidence/twenty-database-authority-qualification.json)
  record the fixture-only non-superuser runtime role, denied DDL/administrative
  and metadata operations, stop→migrate→start owner path, two worker jobs and
  retained records.

- [Twenty network boundaries and worker pressure](adapters/TWENTY_NETWORK_PRESSURE.md)
  and [qualification evidence](evidence/twenty-network-pressure-qualification.json)
  record the project-scoped peer/egress results, the server publication-edge
  residual, effective 0.25-CPU pressure, terminal workflow outcomes and cleanup.

- [Twenty protected asset and isolated decoy](adapters/TWENTY_VAULT_DECOY.md)
  and [qualification evidence](evidence/twenty-vault-decoy-qualification.json)
  record the scoped Vault binding, wrong-service denial, decoy separation,
  post-decoy continuity and cleanup.

- [Paperless document-scoped policy and reuse](adapters/PAPERLESS_POLICY.md)
  and [qualification evidence](evidence/paperless-policy-qualification.json)
  record the retained D6 fixture reuse, synthetic user/document grants,
  permitted and denied reads, owner permission effect, unaffected sibling and
  scoped cleanup.

- [Scoped agent restriction and separately approved recovery](adapters/AGENT_SCOPED_RESPONSE.md) owns Stage 3.3's frozen native protocol, independent review, original startup failure and partial-publication UNKNOWN semantics. The [unsigned native index](evidence/agent-scoped-response-native.json) records historical artifact hashes and scoped counts; it is not current authority or full Stage 3 acceptance.

- [Agent reporting and native offline/fault qualification](adapters/AGENT_REPORTING.md) owns Stage 3.4 public-source verification, authenticated ChakraView enrollment, historical/unknown semantics and the frozen offline/dependency-fault protocol. PR #200 merged at `1f089c03c90a40c92bc42b7528e2821807634f64` under the owner's bounded non-independent review exception. The [redacted native index](evidence/agent-reporting-native.json) records the primary/reporting pass and the F05 fault failure, while [the 4 December sweep](evidence/consistency-sweep-2026-12-04.json) records its 1,448-test/six-failure reconciliation and corrected review metadata. The [prepared successor](evidence/agent-f05-policy-recovery.json) passed 20/20 checks. Stage 3 remains incomplete.
