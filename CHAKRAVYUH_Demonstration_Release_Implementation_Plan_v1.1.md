# CHAKRAVYUH Demonstration Release Implementation Plan v1.1

> **Reconciled on 25 November 2026.** The owner approved the v1.1 requirements
> and implementation plan on 20 November. Packages 1–6 and later remediation
> have since merged. The later PA-29 presentation decision is recorded separately.
> Original proposal wording and startup prompts below are historical. Use the
> [owner decision ledger](pending_answers.md#20-november-2026--demonstration-release-v11-approval-and-constraints),
> [implementation ledger](IMPLEMENTATION_PLAN.md) and [current overview](docs/project-overview.md)
> when resuming work. Acceptance, recording and distribution keep their own gates.

**Proposed. Implementation starts after owner approval.** Companion to the [v1.1 demonstration requirements](CHAKRAVYUH_Demonstration_Release_Requirements_v1.1.md). Planning baseline is main `071e8b755c9868f0366ea505a74a2a63af694b71`. The [audit](docs/audits/CHAKRAVYUH_SYSTEM_AUDIT.md) describes source `7a88668`. PRs #100 and #101 preserved and reconciled that audit. Use current Git state to detect drift. The historical test results, demonstrations and review qualifications keep their original source and scope.

## 1. Start in OpenCode

1. Open `/home/axehe/chakravyuha`. Read [AGENTS.md](AGENTS.md), the [locked product spec](CHAKRAVYUH_Final_Product_Spec_v1.0.md) and [decision log](CHAKRAVYUH_Spec_Lock_and_Decision_Log_v1.0.md), the [v1.1 execution](CHAKRAVYUH_Execution_Amendment_v1.1.md) and [v1.2 credential](CHAKRAVYUH_Credential_Reuse_Amendment_v1.2.md) amendments, the companion requirements, and the [audit index](docs/README.md). Start with `git status --short --branch` and `git rev-parse HEAD`. Confirm the repo is `AxeH666/Chakravyuha`, the base is `main`, and the approved drafts are available in the chosen checkout. Preserve the owner's untracked v1.0 and v1.1 drafts. Keep unrelated working-tree changes outside the work package.
2. Use **OpenRouter** in OpenCode and select `openrouter/deepseek/deepseek-v4.1-flash-1017` with `/models`. The provider's published model ID is `deepseek/deepseek-v4.1-flash-1017`. Set up authentication privately through OpenCode's `/connect` if needed. Never paste the key into a prompt, terminal transcript, repo file or evidence. Verify the selected model before submitting the implementation prompt. If the model is unavailable or the approved coding/review budget is exhausted, carry forward the handoff and ask the owner about the provider choice. Record the selected model and route where observable, excluding credentials. [OpenRouter model card](https://openrouter.ai/deepseek/deepseek-v4.1-flash-1017) · [OpenCode models](https://opencode.ai/docs/models/) · [OpenCode providers](https://opencode.ai/docs/providers)
3. Confirm the owner's approval of v1.1, this plan, the data and routing permissions for the external coding and reviewer sessions, and an explicit usage budget. Restrict external context to authorized project source and synthetic or redacted findings. Exclude secrets, private reports, provider ledgers and unrelated user data. Perform inspection of restricted material locally with allowlisted summaries. Use the approved route and retention controls before sending project context. Treat OpenRouter's routing controls as eligibility filters and apply the owner's data limits separately. Stop before sending disallowed material if those limits cannot be implemented. The coding model selection supplies no runtime DRONA configuration. Demo rehearsals and acceptance use offline DRONA fixtures and make zero DRONA provider requests. [OpenRouter ZDR documentation](https://openrouter.ai/docs/guides/features/zdr)
4. Confirm exact pinned repo tooling and cached images, the intended existing Docker Desktop context, fixture ownership mechanism, local binding and redacted evidence location. Keep raw failure traces and signing materials in ignored restrictive local storage. Verify only task-owned containers, networks and volumes, using exact IDs, project labels and a fresh lease. Run native work serially. Leave daemon restarts, second engines and host-wide changes for a separate owner decision. Stop the affected run when ownership or cleanup is uncertain. Record the fixture's expected initial and final inventories.
5. Confirm the disposition of AUD-09 and the presentation mode with the owner. Characterize the candidate against the draft sample rates and budgets when instrumentation is in place. Keep characterization labeled and use its results to confirm or request adjustments to the proposed demo budgets **before** acceptance. Freeze the resulting workload, host profile, version pins, expected observations and acceptance parameters in the release record.

Each implementation package uses one component branch and PR against fresh `main`. Apply the focused checks and self-review, then request independent review of the final pushed commit via the repository's authorized review path. Record the verdict, scope and exact head. Rerun relevant checks and request fresh review after source changes. For component PRs, merge and clean up verified merged branches after PASS, including any specifically accepted limitations. Keep the acceptance build, recording and public release decisions separate. If independent review is unavailable, leave that PR open and report the blocker. Record real statuses and dispositions in [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md), [LIMITATIONS.md](LIMITATIONS.md), [Future Work.md](Future%20Work.md) and [pending_answers.md](pending_answers.md) as applicable.

## 2. Sequential implementation packages

The file references are the entry points at the planning baseline. Follow their callers and reuse existing policies, signing, broker actions, native verifiers and evidence formats wherever they support the claims. The readiness criteria in each package add focused proof to those in v1.1.

### 1. Bind response evidence before projecting success

**Coverage** AUD-06, guarded scope of AUD-07, AUD-08 provenance limits, SEC-01–07, UI-04–06, ACC-03/05.

- Trace `contain_first.evaluate`, the runner's nested `dispatch` and final verification, `Broker.approve/execute/reconcile`, `GuardedWorkloadSupervisor.verify` and `threat_radar.projection/RadarJournal`. Reuse the verified broker-journal reader and existing evidence trust roots. Before a success projection, verify and select the matching journal request and terminal state. Compare incident, request, policy, action, target/instance and generation, result and relevant sequence/times. Derive the trigger digest from the verified source envelope, not a field already copied from the decision. Require literal booleans and the exact canonical required set for the recognized contract. Preserve supported evidence for partial outcomes. Legacy streams lacking necessary proof remain viewable with an explicit unverified/legacy status for those claims. Document a format version and compatibility rule if the accepted vocabulary changes.
- Verify locally observed process stop and the required registry and handle proof. For the guarded integrated outcome also require the quarantine readback. Keep the broker's current stopped-process conclusion separate from guard network proof. Route new generic quarantine adapters, reversible network isolation and migrations of signer or authority policy through separate scope decisions. Leave AUD-07 open for those broader guarantees. Use the tool-independent approval path in both trigger modes. Show the deterministic decision and offline analysis on their actual sides of dispatch in each mode. For policy mode, distinguish post-dispatch reconciliation and the later emitted final verification. Keep the runner's synthetic approver and relayed Treasury input explicit. Keep supported action facts if analysis times out, errors or never arrives. Show the analysis status separately and require the planned offline analysis for the successful audience incident.
- Add focused regression coverage using bounded synthetic records for a validly signed contradictory journal, missing journal, source substitution, unknown trigger version, falsified or mismatched scope, empty/short/extra required check sets, wrong target or generation, stale context, cross-request approval and duplicate-effect prevention. Keep valid negative rows and prove that a review-only, malformed or unavailable analysis has no authority to dispatch. Exercise origin labeling and guarded partial results. For a positive integrated trial, retain the authoritative signed source and native verification alongside the viewer stream. Preserve signed historical originals and verify the compatibility disposition.

[Projection and journal](chakravyuh/threat_radar.py) · [Predicate](chakravyuh/contain_first.py) · [Runner](chakravyuh/exhibition_thirdparty.py) · [Broker](chakravyuh/response_broker.py) · [Guarded adapter](chakravyuh/guarded_target.py) · [Radar tests](tests/test_threat_radar.py) · [Predicate tests](tests/test_contain_first.py) · [Broker tests](tests/test_response_broker.py) · [Verification tests](tests/test_response_verification.py) · [Adapter tests](tests/test_guarded_target.py) · [Runner tests](tests/test_exhibition_thirdparty.py) · [DRONA tests](tests/test_drona.py) · [AUD-06/R1–R2](docs/audits/RISK_REGISTER.md)

### 2. Instrument bounded rehearsal and sibling continuity

**Coverage** AUD-05, L3-02–04, UI-07, ACC-02/04/06/09. This creates measurement infrastructure before the presentation cards consume it.

- Reuse the existing sibling and business probes. Instrument the selected guarded runner to sample the same legitimate workflow through preapproval and dispatch/reconciliation and into post-action verification. Capture actual request intervals and the action interval on a common monotonic clock. Align dispatch with an already scheduled ordinary request where needed and require measured overlap, without extending the enforcement operation. Maintain one in-flight request per workflow and emit a record for every scheduled slot, even if it cannot start. Verify predeclared application semantics and native instance liveness. Distinguish a target's expected outage from an unaffected workflow. Include named dependencies only when they are sampled.
- Reuse the Pressure Shield's bounded selected limit trial and keep that actor distinct from legitimate work. Reconcile sampled slots, expected limit effects, missing observations, actual responses, timeout, resource ownership and cleanup. Report counts, per-workflow latency distribution including nearest-rank p95 and individual incident/boot/cleanup times. Use elapsed monotonic intervals for deadlines and wall timestamps for presentation. Retain startup failures, partial runs and retries individually.
- Verify the sampler's accounting and timeout behavior locally, then characterize on the approved host and fixture set. Separate characterization from gated rehearsals. Any schedule or load change needed for reliable sampling goes through the owner-approved freeze before acceptance. A reproducible availability failure blocks the proposed envelope. Diagnose without removing enforcement or dropping failures. Report locked G14 and G16 results alongside the separate demo envelope. Avoid any latency or capacity claim inferred from five demo incidents.

[Guarded runner](chakravyuh/exhibition_thirdparty.py) · [Business probe](chakravyuh/business_probe.py) · [Pressure probe](chakravyuh/pressure_probe.py) · [Pressure tests](tests/test_pressure.py) · [Failure evidence tests](tests/test_pressure_failure_evidence.py) · [Audit readiness](docs/audits/RELEASE_READINESS.md) · [Known limitations](LIMITATIONS.md)

### 3. Assemble the seven-layer proof tour and the two standalone checks

**Coverage** L1–L7, VAULT-01, REMOTE-01, ACC-01/02. Keep scenario execution operator-side. Reuse each `layerN_*` observation function or its native probe and existing test fixtures. Package each layer's permitted and prohibited or fault observations as selectable evidence for ChakraView. Before any package changes, list its requirement IDs and distinguish verified existing evidence, partial proof and missing checks. Map each requirement to an implementation location, named executable case and planned evidence ID. Give each result its own case ID, approved synthetic workload identity, producer, expected/observed values, proof references, timestamps and provenance. Leave a field unknown until its native proof exists. The seven-layer aggregate stays distinct from the guarded incident capture. Where an existing assertion already proves the scoped claim, map it and rerun it on the candidate.

| Layer or check | Start from | Work required for release evidence |
|---|---|---|
| Poisoned Treasury | [Exhibition layer1](chakravyuh/exhibition.py) · [Probe](chakravyuh/treasury_probe.py) · [Tests](tests/test_treasury.py) | Tie the eligible session, synthetic view, planted-token denial, attribution qualification and reachable protected positive control to one case. Record facts and producer separately. |
| Escape Barrier | [Exhibition layer2](chakravyuh/exhibition.py) · [Probe](chakravyuh/escape_probe.py) · [Registry tests](tests/test_escape_registry.py) | Record the native policy/owned identity and guard observation with timed allowed reachability, prohibited reachability and a bounded substitute-identity refusal. Label the workload stop separately. |
| Pressure Shield | [Exhibition layer3](chakravyuh/exhibition.py) · [Probe](chakravyuh/pressure_probe.py) · [Tests](tests/test_pressure.py) | Record the native or application-level limit and the legitimate continuity evidence from package 2. Exercise timeout/incomplete telemetry without rendering verified limit or availability. |
| Trap Chamber | [Exhibition layer4](chakravyuh/exhibition.py) · [Probe](chakravyuh/trap_probe.py) · [Registry tests](tests/test_trap_registry.py) | Record actual descriptor/profile and a benign successful action, denial/absence observation, then exact owned lifecycle effects. Verify refusal of a stale registered identity without disturbing a neighboring workload. |
| Hall of Mirrors | [Exhibition layer5](chakravyuh/exhibition.py) · [Router probe](chakravyuh/router_probe.py) · [Router tests](tests/test_router.py) | Use routed sessions for eligible coherent world and expected ineligible route. Show expired/broken route behavior and preserve proof of genuine record scoping. |
| Rotating Gates | [Exhibition layer6](chakravyuh/exhibition.py) · [Session registry](chakravyuh/sessions.py) · [Rotation probe](chakravyuh/rotation_cohort_probe.py) | Demonstrate actual scoped access, rotation/renewal and fresh scope success. Capture expired, revoked, wrong-scope and old-session denials, native follow-up and sibling continuity. Show unknown fencing separately from registry denial. |
| Silent Watchman | [Exhibition layer7](chakravyuh/exhibition.py) · [Recorder tests](tests/test_evidence.py) · [Replay and pin tests](tests/test_threat_radar.py) | Correlate both sides of the test with their producer and signature coverage. Exercise wrong pin, invalid link, replay/rollback, time inconsistency and absent data. |
| Independent Vault | [Vault probe](chakravyuh/vault_probe.py) · [Vault transport tests](tests/test_vault_transport.py) · [Credential amendment](CHAKRAVYUH_Credential_Reuse_Amendment_v1.2.md) | Bind the authorized/denied pair to the same native Vault service. Redact all bearer material. Disclose that a reachable stolen internal leaf can repeat the exact native action within the at-most-30-second window until expiry or verified revocation. |
| Remote access neutralization | [Offline DRONA exhibition](chakravyuh/exhibition_drona.py) · [Exhibition tests](tests/test_exhibition_drona.py) · [Response verification tests](tests/test_response_verification.py) | Establish positive protected access and independently supported fencing, follow-up denial and client liveness using the existing owned simulation. Retain a separate outcome and evidence chain from local termination. |

Add focused tests only for missing assertions or regressions. If a required observation has no safe native probe, make the smallest scoped change to the owned fixture or leave it incomplete and report the blocker. Use synthetic marker data and predeclared defensive test cases. Avoid introducing general attack runners or a new management surface.

### 4. Make ChakraView describe real state

**Coverage** AUD-06, AUD-16, UI-01–08, PUB-01/02/04, ACC-05.

- Extend the existing viewer and projection for the seven verified layer cards, independent Vault, DRONA in the center and two separate outcome views. Route all verdicts through package 1's verified join and package 3's proof results. Unrecognized or missing evidence shows unknown. Keep replay and current incidents visually and structurally distinct. Show synthetic approval and offline analysis wherever the viewer could otherwise imply real operator identity or live inference.
- Separate failed, pending, stale, disconnect, recovery and unknown incident states. Base live freshness on a verified observation or trusted refresh scoped to the selected incident. Keep event time intact and expire the live status even if the server keeps returning the same old snapshot. Test a disconnect during a known success, a structurally valid signed contradiction, missing data, partial native evidence, invalid data, fresh recovery and incident switch. Verify exact identity and source labels as assertions, including explicit unknown trigger provenance. Ensure untrusted content is escaped and a read-only browser cannot change policy or execute actions. Maintain neutral default indicators and textual labels alongside color.
- Extend the existing browser probe and test both the actual served local viewer on owned fixtures and deterministic malformed/evidence cases without native side effects. Test waits on visible evidence-backed state within the approved UI budget. Save browser version, page output, selected case IDs, event times, failure traces and screenshots. Do not retry a UI failure out of the denominator. Use the approved Playwright version and browser in the existing pinned environment.

[Viewer](web/app.js) · [Radar server](chakravyuh/radar_demo.py) · [Browser probe](chakravyuh/radar_probe.py) · [Dashboard probe](chakravyuh/dashboard_probe.py) · [Browser-state guidance](https://playwright.dev/docs/test-assertions) · [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)

### 5. Disposition AUD-09 in isolation

**Coverage** ACC-07. This independent package can move earlier in the sequence if the owner approves the invariant. Finish it before the frozen acceptance run.

- The historical artifact `plan_sha256` is `79c0aa3208244e8c146428cc0c09e16c70255f5cf6b612b787688bab3efcec3f` at signed recorded revision `ca78c0ce4cc2e57b2caf0e72c4aa29335a062814`. The audit found the matching historical Git blob, verified the signature, and retained the mismatch against the later plan beginning `0cb33465`. The historical suite recorded 941 passes and one failure.
- If the owner approves **historical-as-recorded binding**, use a test-only change to resolve the exact named historical plan blob from the authenticated source revision and compare its exact bytes to the signed hash. Keep artifact signature, source, contract and existing related assertions. An unavailable Git object or a mismatch must fail with a precise explanation and the candidate recipe must provide authenticated history. A missing checkout or hash match from a different revision must never be treated as a pass. Exercise mismatch/missing-revision handling safely with local unit data. Retain unmodified artifact bytes and signed evidence, the audit failure and the new focused/full-suite result.
- If the owner retains a **current-plan binding** requirement, preserve the real failure and record any explicit, independently reviewed demo disposition and what it permits. Until resolved or dispositioned under ACC-07, hold build approval. Reject skips, expected failures, changing historical hashes or substituting generated evidence for the failed check.

[Historical test](tests/test_adversarial_v1.py#L469) · [Signed artifact](docs/evidence/adversarial-validation-v1-foothold.json) · [Audit hash reproduction and test totals](docs/audits/TEST_EXECUTION.md)

### 6. Make acceptance evidence independently reproducible

**Coverage** AUD-10, AUD-17 compatibility record, ACC-05/08/10A/10B, PUB-03/05.

- Build a versioned, offline verification recipe around the existing replay and signature checks. Bind the manifest to the source Git commit/tree and dirty state, configuration and schema, dependency and image digests, fixture aliases, execution and chronology, all attempt IDs, exact input files/hashes, signed journal/report, trusted pins/checkpoints, and recording inputs if present. Give all retained failed attempts stable IDs. Include unambiguous input selection and reject ambiguous or missing defaults. An owner/reviewer obtains trust pins from the reviewed release record or separate trusted channel. A pin shipped in the same untrusted bundle alone is insufficient to establish origin. Document version and domain checks and explicit unknown-version behavior.
- Make the reusable export allowlist share-safe signed values and metadata. Preserve original signatures over their original bytes. When including originals would disclose restricted values, leave originals private and generate a separately signed redacted summary using approved existing tooling and explicit provenance and claim limits. Include safe independent supporting material where required to verify the scoped conclusion. If only an aggregate/derivative can be checked, say so and leave source-level verification incomplete. Never extrapolate independent custody from offline replay.
- An independent reviewer in a fresh checkout reproduces the evidence result using the packaged instructions, public verification material and expected exact source. Verify negative cases for omitted report/attempt, wrong checkpoint, substituted incident/target/artifact, corrupt bytes, unsupported version and replay rollback. Record whether each verification was from a primary signed source, checked derivative or runner observation. A mismatch blocks acceptance.
- Check the evidence recipe and recording QA use explicit input identities. Carry forward the AUD/R findings and statuses in owning records and list which changes discharge the demo treatment. Preserve historical audit documents and prior failures.

[Historical replay entry point](chakravyuh/exhibition_replay.py) · [Replay tests](tests/test_exhibition_replay.py) · [Radar replay options](chakravyuh/radar_demo.py) · [Audit on reproducibility](docs/audits/RELEASE_READINESS.md) · [Risk register and review findings](docs/audits/RISK_REGISTER.md) · [Public-facing notices](THIRD_PARTY_NOTICES.md)

## 3. Candidate acceptance and public package

1. **Freeze and test.** Pin the candidate tree, configuration and capture/verifier versions and collect the approved acceptance scope and machine/budget profile. Use repo-pinned `.venv/bin/python`. Run the required focused, full regression, browser, offline replay and owned native suites on the frozen candidate. The audit's full regression entry point was `.venv/bin/python -m unittest discover -s tests -v`. Verify the same suite contract, test counts, native opt-ins and any expected skips in the approved checkout. Begin with the respective relevant test modules and existing entry points `chakravyuh.exhibition`, `chakravyuh.radar_probe`, `chakravyuh.radar_demo`, and `chakravyuh.exhibition_replay`. Verify arguments from the approved checkout before each run. For the offline policy incident use the recognized policy trigger with the `review_only` analysis fixture. For model-trigger tests use approved local fixtures. Do not pass `--live-root`. For replay use `radar_demo --replay` with the selected capture, `--public-key` and `--checkpoint`. Keep execution, observed failure and replay distinct. Record commands, exits, verdicts, timings, faults, cleanup and hashes per attempt. Apply ACC-01 through ACC-09 literally, including required repetitions and cohort restarts when tested code changes.
2. **Independent build verdict.** Reviewer maps each requirement ID to checked evidence and records PASS, FAIL, NOT TESTED, NOT IMPLEMENTED or UNKNOWN with scope and source. Build PASS requires no unresolved demo blocker and an explicit AUD-09 disposition when applicable. Report G08 original-v1, G12, G14 and G16 as retained failures, and other open product gates current to the reviewed scorecard. Preserve AUD-01 (reusable leaf), AUD-02 (synthetic approval), AUD-07 (bounded guard proof), AUD-08 (declared foothold and relay) and AUD-13 (host/integration limits) in the script and evidence summary. A packaging-only commit can bind the already tested tree if reviewer verifies that executed inputs match. Source-affecting changes require reruns and re-review.
3. **Rehearse the presentation.** Aim for a 5–8 minute narrated cut sourced from the accepted full evidence, allowing elapsed times to be shown without implying an instantaneous run. In a clean browser start with scope, walk the seven proof pairs and a harmless invalid-evidence state, show the policy decision and synthetic approval, exact local stop and sibling activity, then offline analysis and final signed-evidence status in actual event order. Show remote access denial and continued liveness separately, then the Vault pair and evidence verifier. Captions label live or replay, offline DRONA and synthetic approval as applicable. Rehearse from readiness through verified cleanup. On readiness, integrity, continuity, ownership or cleanup failure, retain the stopped/failed attempt and switch only to the approved labeled fallback. Never show replay under the live session label.
4. **Approve exact distributables.** With build acceptance recorded, verify the actual host's Windows and WSL listening/publication state, use a clean profile and capture only the operator window. Scan pixels, captions/audio, UI payloads, attached reports, names, device paths and media metadata for secrets, private identifiers and unsupported claims. Decode the entire video. Record source, selected attempts, replay inputs and video hash. Independently review the exact package under ACC-10B. Obtain owner clearance for public release and applicable third-party terms. Keep the operator surface local. No public deployment, repo publication or endpoint access follows from acceptance.

[Acceptance contract](contracts/acceptance-v1.json) · [Scorecard report](docs/performance/v1-acceptance-report.md) · [Archived exhibition walkthrough](docs/exhibition-walkthrough.md) · [Docker host port binding](https://docs.docker.com/engine/network/port-publishing/) · [Third-party notices](THIRD_PARTY_NOTICES.md)

## 4. Paste-ready OpenCode implementation prompt

After selecting the specified model in OpenCode, fill in the bracketed owner decisions before submitting. Share the approved files through the project checkout, preserving any untracked source drafts.

```text
Work in /home/axehe/chakravyuha for AxeH666/Chakravyuha on base main.
Use the selected OpenCode coding model openrouter/deepseek/deepseek-v4.1-flash-1017.
I approve implementation of CHAKRAVYUH_Demonstration_Release_Requirements_v1.1.md
and CHAKRAVYUH_Demonstration_Release_Implementation_Plan_v1.1.md in sequential
component PRs under AGENTS.md.

Approved OpenRouter coding/review data and route constraints [fill in].
Approved OpenRouter coding/review budget [fill in]. All runtime DRONA work is offline.
Authorized independent review path and budget [fill in].
AUD-09 binding decision or explicit demo disposition [fill in].
Presentation mode and approved local fixture host [fill in].
Proposed budgets for characterization [confirm draft or list revisions].
Bring the characterized envelope and pin set back for my confirmation before
starting the acceptance cohort. Public distribution is a later owner decision.

Read AGENTS.md, the locked spec, decision log, both amendments, v1.1 requirements,
plan and audit artifacts before changes. Verify Git and working-tree state and
preserve owner drafts. Start with the first authorized package. Follow the
documented dependencies, exact ownership checks and existing defensive fixtures.
Implement the smallest changes that produce verified behavior and trace every
requirement to source, a test and evidence. Keep known failed runs, review
qualifications and locked requirements. Keep DRONA outside signing, approvals,
policy and execution. Avoid new offensive automation, new management surfaces,
unapproved tooling and any work on external targets.

Use repo-pinned tooling and serial owned native fixtures. Keep private evidence
local; export only approved redacted material. Check successful and failing
paths, absence of unauthorized effects, and exact owned cleanup. Verify both
trigger modes, with policy-triggered dispatch/reconciliation before offline
analysis, model advice before proposal in model mode, and broker approval before
either can execute. Use UI success only where the signed sources and required
native facts agree.

Proceed through focused checks, exact-head independent PR review, merge on
PASS and cleanup before each next component. Report the requirement IDs,
changed files, exact commands/results, risks and dispositions, reviewed/matched
commits, failed attempts and upcoming owner gates. Stop the affected action on
uncertain ownership, budget or missing mandatory authority or verification.
Continue independent authorized work where possible. After preapproval and a
frozen acceptance PASS, prepare the candidate recording and fallback for my
decision. Keep the product scorecard and demonstration verdict distinct.
```
