# Docker adapter implementation and qualification plan

**Working direction approved · 25 November 2026 · D1–D6 scoped MVP results delivered.** Twenty CRM and Paperless-ngx passed native authorized containment and matched read-performance cohorts on the same Docker adapter build. The unit of registration is the whole Compose system; only its designated disposable application service stops. [D6 results and two-app effort](PAPERLESS_REUSE.md) records evidence, final PR review/merge and limits. Larger proposed cohorts, additional metric thresholds and full product acceptance remain open.

This plan targets the [v0.2 brief](../../CHAKRAVYUH_ADAPTER_REQUIREMENTS_v0.2.md) on CHAKRAVYUH `f2e03769bcc890628aaff5d8297b9b15aa662ce4`. The [architecture](ARCHITECTURE.md) defines authority, interfaces, layer applicability and residual risks. The [root implementation ledger](../../IMPLEMENTATION_PLAN.md), [limitations](../../LIMITATIONS.md) and [locked scorecard](../../contracts/acceptance-v1.json) remain the records for the existing product. The proposed pilot does not earn G01–G20 credit.

The [consolidation report](CONSOLIDATION_REPORT.md) records the guarded Twenty demonstration, onboarding and Paperless broker integration after D1–D6. The [six-stage table](ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) tracks subsequent execution under the [v1.1 roadmap](../../CHAKRAVYUH_SIX_STAGE_EXECUTION_ROADMAP_AMENDMENT_v1.1.md). The Android checkpoint uses on-device file enforcement. The earlier [gateway experiment](ANDROID_INBOUND_PROTECTION.md) remains a separate record.

## Approved execution boundary

The initial approval called for an independent Twenty deployment, normal
business workflows and a reproducible baseline before D1 implementation. The
initial workload stop demonstrates reusable authorized containment. The goal
after Docker reuse was an evidence-backed security event and verified response
on an independent application. Preserve the existing core
authority, outcome contracts and compatibility with all five families.

Use focused automated tests wherever sufficient. The proposed A–F repetition
counts are planning estimates to review against actual failures and measured
variation. Retain representative native proof for identity, authorization,
security effects, failure handling and performance. Locked MVP denominators
keep their original meaning. No production guarantee follows from pilot counts.

## Decisions and prerequisites

| Review point | Proposed decision and effect |
|---|---|
| Before development | Owner approved the six packages, finite external broker policy, separate workload-stop outcome and native helper trust boundary on 25 November. v3 requires signed Treasury evidence **and** a real revocable family. External apps lack both bindings. The proposed workload-only outcome has separate eligibility and proof. Without approval for this profile, the feasible milestone is registration/observation only. |
| Before enrollment | Deployment owner identifies the local engine, controlled projects, eligible disposable target, suspension rule/window, allowed interruption, recovery owner and affected workflows. Provide distinct deployer, observer, verifier and broker-dispatch permissions. No extra daemon or global host change. If roles or exclusive lifecycle cannot be established, disable action capability. |
| Before measured qualification | Freeze the exact release commits, image/platform digests for every service, Engine/API/Compose and OS versions, hardware allocation, configuration, target grace period, freshness limits, capture permissions, test data, repetitions and performance budget. For dispatch propose the v3 upper bounds of 120 s for evidence and 60 s for approval, capped by window expiry. Require fresh native inspection at dispatch regardless of age. Pin a separate display-staleness interval to the observed sampling cadence. Record decisions in the existing owner ledger during implementation. |
| For scope expansion | Core or helper changes encountered on the second app require generic review and requalification on both. A new identity provider, app proxy, network isolation action, physical device, public deployment or live DRONA usage would need a separate decision. Standard Linux portability and independent evidence custody have existing open prerequisites. [Future Work](../../Future%20Work.md) |

## Independently deployed reference systems

Use separate owner-managed directories outside this repository. Record the upstream file hash and a minimal reviewed local override. Pin every image, including database and cache, to its platform manifest digest. Use unique project/deployment IDs, owner labels, loopback-only published ports, private volumes and synthetic fixtures. Keep credentials and expanded environment values in restricted storage. Activate no external mail, telemetry, cloud storage or paid services for these workflows. The qualification harness consumes an owner-issued inventory. The adapter never brings up either application.

| Candidate pin inspected | Deployment and workflow oracle | Eligible target and controls |
|---|---|---|
| Twenty CRM `twenty/v2.63.0`, source `6a5ccbf30d98029b5bc01103a432db3be9cc4a5e` | Register server, worker, database and Redis. Inventory server/worker shared storage, network membership and declared dependencies. Use a scoped synthetic workspace identity to create a company, read it, update a fixed field and read it back by ID. Measure a read of an already seeded record with expected ID and field value. | Designate the actual `server` in an expendable deployment. Pin its direct local published endpoint. Verify the worker/DB/Redis identities and health, plus a separately owned reachable read control. The release specifies `restart: always` and a 120 s server grace period. Override restart to `no` on the designated target in both arms, preserve its grace period, measure its actual stop. [Tagged Compose file](https://github.com/twentyhq/twenty/blob/6a5ccbf30d98029b5bc01103a432db3be9cc4a5e/packages/twenty-docker/docker-compose.yml) · [Upstream deployment guide](https://github.com/twentyhq/twenty/blob/main/packages/twenty-docs/developers/self-host/capabilities/docker-compose.mdx) |
| Paperless-ngx `v3.5.1`, source `35b0439195bbdb87a6d519152e6782abe0720c3b` | Use the official PostgreSQL Compose variant. Register `webserver`, `db`, `broker` (Valkey in this release), data/media and consume/export references. Submit a known synthetic PDF, follow its task to completion, search by title and retrieve the original. Verify its digest and metadata. A 200 with a queued task ID only proves submission. Use a seeded document for the measured read. | Designate the actual `webserver`; it hosts more than the web request path. Observe the interruption to consumption and verify it recovers. Match the target's `unless-stopped` to the same `no` override in both arms. Verify the DB/broker, separate control and original document after recovery. [Tagged Compose file](https://github.com/paperless-ngx/paperless-ngx/blob/35b0439195bbdb87a6d519152e6782abe0720c3b/docker/compose/docker-compose.postgres.yml) · [Tagged API contract](https://github.com/paperless-ngx/paperless-ngx/blob/35b0439195bbdb87a6d519152e6782abe0720c3b/docs/api.md) · [Setup guide](https://docs.paperless-ngx.com/setup/) |

Both upstream manifests include mutable image references. The source pins above establish the design inputs. Resolve and archive image digests before a deployment can qualify. Verify on the pinned stack that a single native object serves the enrolled endpoint. Use a second, separately owned application deployment or equivalent independently identified **application** read control during disruption. Keep that control and its load identical in both benchmark arms. Report the deliberate target-wide interruption separately from control continuity.

## Sequential engineering packages

Each row is one component, branch and PR after approval. Relative effort is S (bounded change), M (one integration plus native checks) or L (cross-boundary behavior and fault qualification). Record the tested revision and environment, focused checks, applicable full regression and redacted evidence. Self-review before push, independently review the final pushed head, verify the remote head before merge and complete branch cleanup before the next package. PR numbers are unassigned.

| Package | Proposed source ownership | Exit and review focus |
|---|---|---|
| D1 · Twenty baseline (M) | Add a pilot qualification entry point, proposed `tools/qualify_docker_adapter.py`, with external deployment inputs and app-specific **test** workflows. Reuse [attempts.py](../../chakravyuh/attempts.py) and [sampling.py](../../chakravyuh/sampling.py). Keep Compose files, app data and credentials in the deployment owner's directory. | Before attaching the adapter, reproduce startup, authenticated business workflow, service/volume inventory and restart/recovery. Collect baseline calibration below with exact pins and retained failures. Confirm the intentional outage is acceptable. |
| D2 · Registration and observation (M) | Add `chakravyuh/adapters/registry.py` for validated owner config, revisions, capabilities and exact bindings. Add `chakravyuh/adapters/docker.py` for fixed mappings and normalized observations. Add the read facet of `runtime/docker_adapter_host.py` for exact-ID projections on the pinned local daemon. Reuse [runtime.py](../../chakravyuh/runtime.py) preflight principles and [decision_log.py](../../chakravyuh/decision_log.py) for signed streams. Keep existing fixture manifests and owner checks intact. | Enroll all expected Twenty components. Validate coverage with an independently captured deployer inventory. Show the observer cannot reach the daemon or mutation interface, inspect unauthorized objects, or retrieve sensitive fields. Observe-only operation is usable at this point. |
| D3 · Broker profile and native stop (L) | Extend [response_broker.py](../../chakravyuh/response_broker.py) at constructor policy selection, request/context validation, approval, claim, dispatch, reconciliation and historical intent description. Extract only shared journal/claim and approval handling used by both profiles. Add the action-specific validator to `adapters/docker.py` and the restricted mutation facet to the host helper. Keep v3 the default with its original hash, request IDs and databases. Wire the pilot through an owner-only local entry point. | Verify fresh signed running observation **inside** the pre-registered suspension window, valid independent approval and exact stop. Exercise native faults with a grant confined to a disposable qualification target. Require review of these results and cross-profile refusals before enabling the first application grant. |
| D4 · Evidence export and viewer (M) | In `adapters/docker.py` supply closed observation/verification schemas and incident-owned loaders. Reuse [incident_report.py](../../chakravyuh/incident_report.py) `Source/build/verify` directly, without constructing unrelated fixture streams. Wire report/view via [operator_api.py](../../chakravyuh/operator_api.py), [operator_native.py](../../chakravyuh/operator_native.py) and [dashboard.py](../../chakravyuh/dashboard.py) as needed. Update [web/app.js](../../web/app.js) with explicit workload-stop text and timestamp/source rows. | Independently verify exports from pinned source keys and tails, including historical v3 artifacts. Exercise offline read, live reconciliation, partial results, UI disconnect/stale state and unauthorized incident access. Preserve the existing two outcome explanations. |
| D5 · Twenty qualification (L) | Extend the D1 harness with the matrix and paired benchmark below. Add focused contract tests under `tests/test_docker_adapter.py`. Extend existing broker, operator and dashboard tests at their public paths. Publish a redacted report with a complete attempt index. | Freeze the reviewed candidate and run the complete Twenty cohort. Report wrong-target/unauthorized effects, application interruption, measured overhead and cleanup. Keep failed runs bound to their original head. |
| D6 · Paperless reuse and milestone (M) | Add a Paperless deployment profile, external workflow oracle and test data recipe beside the pilot test material. Reuse the exact D5 core, helper, adapter and verifier builds. Provide the runbook and results in `docs/adapters/` and link them from the canonical docs map when implemented. | Establish the unattached Paperless baseline **first**, then run the same registration, enforcement, fault and performance gates. Deliver the two-app effort/diff report. If generic code changes are needed, qualify that correction separately and rerun both systems at the final shared build. |

## Shared conformance and native qualification

Run serialized on the approved local Docker Desktop Linux engine, with DRONA offline. A unit double can demonstrate schema behavior. Only native receipts from owned resources count for the gates below. Proposed counts apply **per application and frozen candidate**. Allocate distinct attempt IDs, including setup, refused, interrupted, repeated and unstarted cases. Safety requires zero unauthorized effects and zero wrong-target effects across every attempt, including failures.

| Gate | Proposed cohort and acceptance rule |
|---|---|
| A · Onboarding and coverage | Three clean enrollments from a written manifest. In each, match 100% of expected components and exact bindings against deployer inventory. Report registered/expected, directly observed/expected, unobservable dependencies and action-eligible/registered. An owned lookalike with the same service name or copied labels must stay outside scope. Time onboarding from supplied prerequisites to first verified observation. |
| B · Normal and refused operations | Five full end-to-end ordinary workflows before attachment, five after and five after recovery. Require all expected values/digests and permitted operations. Include an application-native denied operation with a matched allowed identity and report which layer actually refused it. Test each of these three times: unregistered target, sibling, storage/control-plane component, foreign system, unsupported action, missing/expired/wrong-signer approval, changed intent and forged/stale/future source receipt. Require zero native dispatch for every ineligible request. |
| C · Verified effect and continuity | Ten separately authorized stops of the **actual designated application workload**, each on a newly enrolled generation. Include one person-approved trial per app. Label any test-key approvals used for repetitions. Require 10/10 correct-target readbacks and one consumed dispatch per window. Capture pre-action content success, signed authority and helper receipt, Engine lifecycle evidence, exact `exited`/PID-zero state and three post-stop application probes spaced 1 s apart with a reachable control each time. Check siblings and replacement inventory at each readback. A wrong 200, a substitute serving the endpoint or a failed control invalidates the full claim. Report all outage intervals and how many ordinary control requests overlapped execution. |
| D · Identity, retries and failure | Three trials **per case**: target recreated under the same name, same-ID restart before dispatch, scale to two replicas, changed engine/config/ownership, duplicate and concurrent approvals/requests (including different evidence for one window), sensor disconnect, denied helper permission, expired rule, verifier unavailable and interruption before/after native dispatch. Include application-only outage with the container still running, prior unrelated exit, and restart after a verified stop. Require a specific refusal or unknown/partial status, preserved evidence, zero redirected/duplicate effects and readback-only recovery after uncertain dispatch. Test boundary races on disposable owned targets. |
| E · Evidence, authority and privacy | Three trials per case for wrong key/domain, cross-system evidence, sequence gap, truncation against pinned tail, replay, contradictory or absent readback, role escalation and exhausted journal. Include a denied write by an observer and a hostile advisory proposal with DRONA offline/untrusted. Require 100% of applicable fields and receipts for every verified outcome, truthful uncertainty on every incomplete attempt, no v3 label for workload stop and zero seeded secret markers across outputs. A projection signed by the executor alone cannot verify its own effect. |
| F · Recovery and cleanup | On every run compare exact before/after inventory. Deactivate and revoke grants first, reconcile any in-flight effect, verify observer/dispatch credentials cannot operate, then remove only adapter-owned sockets, credentials and ephemeral test resources. The deployment owner restores or recreates the designated target under a new registration, checks app data/workflows, and explicitly tears down any owned disposable deployment by verified IDs. Every retained stack/volume has a named owner and reason. Unexpected owned residue, changed control IDs or an unverifiable cleanup is a failed run. |

Use the existing tests as regression anchors: target substitution and guard profile, v3 freshness/approval/duplicate delivery, downstream handle fencing, incident access and signed report completeness, committed replay tamper detection, and sampler slot accounting. Extend conformance with a read-only adapter descriptor, a deliberately conflicting second adapter binding, and an unknown schema version. A future adapter must pass the common cases for its declared roles and supply a technology-specific native oracle before advertising an effect. [Guarded target](../../tests/test_guarded_target.py) · [Broker](../../tests/test_response_broker.py) · [Revocation verification](../../tests/test_response_verification.py) · [Operator](../../tests/test_operator.py) · [Viewer](../../tests/test_dashboard.py) · [Replay](../../tests/test_exhibition_replay.py) · [Sampling](../../tests/test_sampling.py)

## Matched performance and reliability

1. **Calibrate before freezing.** On each unattached app run three independent baseline blocks. Use a fixed seeded dataset, one authenticated client, one exact-content read per second for 120 scheduled slots after 20 warm-up slots. Record warm-ups separately. Run the full create/update or ingest/search workflow outside the read series and measure its completion time. Confirm headroom and reproducible response content. Failed calibration stays in the ledger. Do not lengthen baseline response time to make protection look cheaper.
2. **Predeclare the budget.** Proposed lab limits for owner review borrow the existing product targets of at least 99% correct ordinary workflow completion and at most 20% p95 synchronous overhead. Apply each per application and paired block, using correct ordinary reads / all 120 scheduled slots for the continuity measure. Before implementing acceptance assertions, freeze owner tolerances for CPU, memory, throughput loss and dispatch-to-verification time against the measured baseline variation, app grace period and available headroom. Record absolute units and upper/lower limits. Without agreed limits those metrics are characterization only and performance acceptance stays open. No latency target includes a fabricated human approval time. [Locked thresholds, §23](../../CHAKRAVYUH_Final_Product_Spec_v1.0.md) · [Sampling semantics](../../chakravyuh/sampling.py)
3. **Compare equivalent runs.** Three matched baseline/protected pairs per app, 120 post-warm-up scheduled reads per arm per pair (360 per arm). Alternate order across pairs after the independent baseline. Restore the same data state, cache warm-up, version pins, resources, restart override, loopback path, auth, client cadence, timeouts, dependency set, control load and measurement tools. Protected arms enable observation, evidence and idle broker. The stop drill is timed in its own C cohort, with a matched predeclared control workload. Report whether any sample actually coincided with execution. These are offered-load measurements; they do not estimate maximum capacity.
4. **Account for every slot and phase.** Use nearest-rank p50/p95 and maximum across timed attempts, including timed errors. Report matched p95 overhead as `100 × (protected p95 / baseline p95 − 1)`. Show attempts, successes, wrong content, 4xx/5xx, timeout, late and missed slots with their separate counts. Missing timing stays unknown. Report successful operations per elapsed second, CPU time/elapsed cores, peak and sampled memory for enrolled app containers and adapter/control processes, with identical 1 s sampling and a stated Docker Desktop/VM accounting boundary. Avoid double counting process and cgroup totals. Compare per pair and retain raw per-attempt measurements privately.
5. **Measure response separately.** Timestamp native mismatch, observer receipt, broker proposal, operator decision, dispatch claim, native exit, successful verifier readback, viewer display and owner recovery. Report observation delay, approval wait, execution, verification and end-to-end elapsed p95/max over the ten C trials. Label test-signed and person-signed decisions separately. Report measurement clock and uncertainty, target downtime, legitimate control errors and any unavailable phase. A 503 keeps its status even if response parsing fails. Capture only allowlisted status, correlation and timing, with issuer unknown unless verified.

The original PR13 cohort had a legitimate 503 in 1/41 reads. PA-29 also retained a 62/63 stage run before two successful diagnostic repeats. A clean adapter cohort can establish its own scoped result. Historical availability and full acceptance retain their dispositions. [Execution amendment](../../CHAKRAVYUH_Execution_Amendment_v1.1.md) · [PA-29 failures and repeats](../../LIMITATIONS.md#ordinary-request-availability-in-the-pa-29-presentation)

## Release evidence and roadmap

For **each** application publish a redacted evidence index keyed by attempt, exact build/configuration/permission digests, source/checkpoint references, intended and observed target, disposition, measured scope, timing and cleanup. Include unsupported capabilities and blind spots alongside passed cases. Preserve failed and incomplete attempts with the original denominators. Keep raw evidence restricted locally. A later correction requires a new candidate and separately identified cohort.

The two-app reuse report compares hands-on and elapsed onboarding time, deployer/approver roles, manual steps, configuration lines/files, app changes, adapter/core changes, operational recovery and per-layer support. Distinguish upstream deployment effort, test-fixture preparation and adapter integration. Publish exact build identities side by side. The milestone requires both independent applications to pass A–F on the same generic build, meet the frozen pilot performance limits, provide reproducible operator instructions and receive independent final-head review. An unmeasured or failed limit stays open. A working component can still be reported with its measured scope. Commercial discussions may begin on the scoped evidence once the milestone is met.

| Later milestone | Interface and exit evidence only |
|---|---|
| Next functional objective after D6 | Qualify a genuine evidence-backed security event and verified response on an independent application. Define the real observable signal, attribution, authorized action and native verification, with legitimate controls and retained failures. The suspension exercise supplies reusable containment evidence only. |
| Kubernetes · K8S-01–04 | Add cluster/namespace/controller/instance bindings and a scoped reconciler-aware verifier. Demonstrate identity churn, allowed/refused traffic, controller replacement, recovery and matched workload cost on one owned cluster. |
| Multi-agent AI · AI-01–07 | Add agent, task, delegation and tool identities. One framework, one controlled execution boundary, harmless external instruction and a real refused operation. Verify downstream state, attribution, unaffected agent, coverage and latency. |
| Network · NET-01–04 | Supply a passive source and a separately authorized writer for one owned gateway restriction. Verify both allowed and denied paths, stale mappings, unavailable telemetry, overhead and exact rollback. |
| CCTV · CCTV-01–05 | Bind two compatible owned cameras, recorder and management application. Verify a synthetic-account refusal and an authorized cyber restriction with the other recorder path operating. Report telemetry gaps, any recording disruption and profile-specific limitations. |

Qualify these individually. Network enforcement is a dependency of the proposed CCTV restriction. Revisit order against demand with the owner. Consolidate the three investor demonstrations as their evidence becomes available: enterprise software, attributable agent-tool refusal and combined camera/software protection. Label live, historical replay, controlled native result and planned integration explicitly.

**Requirement coverage.** A/D/F cover ADP-01, ADP-04, ADP-08 and ADP-13. B/C/D/E cover ADP-02, ADP-03, ADP-06, ADP-07 and ADP-15. The per-system matrix, deployment profiles and reuse report cover ADP-05, ADP-09, ADP-11 and ADP-14. The paired experiment covers ADP-10, the physical-system roadmap covers ADP-12, and D4/E cover ADP-16.


## D1 results returned for review — 25 November 2026

D1 independently deployed the pinned Twenty stack and measured its unattached
baseline at source `19f42b47a047445aa96134135cee9ca198e63c86`. All 360 measured
reads and 60 warm-up reads were correct. Five company create/read/update
workflows passed before measurement and five value-restoring workflows passed
after an owner-controlled server restart. Initial startup and setup failures
are retained. The [D1 report and runbook](TWENTY_D1.md) and
[redacted measurement artifact](../evidence/adapter-d1-twenty-baseline.json)
give exact scope, pins, native IDs, denominators, resource observations and
limitations. The lab remains owned and retained. D2 was unstarted at this checkpoint; its subsequent result appears below.


## Sequential continuation after D1

The owner received D1 results and authorized completion of D2–D6, one component
per PR, including required review, merge and cleanup. The earlier D1 checkpoint
is satisfied. [Docker registration and observation](DOCKER.md) documents D2.
Each component records native evidence and limitations before the next begins.


## D2 implementation result

Owner registration and native observation are implemented and natively exercised
on seven Twenty assets. The qualification passed 25 checks and preserves all
diagnostic attempts, signed source records, current/unknown states and cleanup.
The [Docker component record](DOCKER.md) defines the permissions, contract and
supported version. D3 workload-stop execution remains the next component.


## D2 merge and D3 implementation result

D2 merged as PR #128 at `413e44b` after 27 focused tests, 1,114 full
regression tests, native qualification and PASS from separate reviewer
`/root/d2_review` at pushed head `7ca9d4437e938a0f34b9ebc3349a58667dd485d2`.
The remote/local feature branch was removed before D3 began.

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

[Workload profile](WORKLOAD_STOP.md) · [Retained proof](../evidence/adapter-d3-workload-stop.json)


## D3 merge and D4 implementation result

D3 merged as PR #129 at `2ef40c3`, after final-head PASS at `675f4f3` and
1,142/1,142 full tests. Branch cleanup preceded D4. D4 reuses the incident
exporter, signed journal, dashboard projection and incident-scoped Operator API.
It adds public-key-only offline verification, original proof reconstruction
and explicit workload-stop/current-unknown rendering.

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

[Runbook](EVIDENCE_VIEWER.md) · [Evidence](../evidence/adapter-d4-evidence-viewer.json)


## D5 frozen application cohort

D4 merged as PR #130 at `f60d396`, after PASS from separate reviewer
`/root/d4_review` at final pushed head `69b8903` and 1,160/1,160 full tests.
Its feature branch was deleted before D5. The [D5 protocol](TWENTY_QUALIFICATION.md)
freezes a proportionate three-trial native application exercise and the full
three matched 120-slot performance pairs per arm. Larger proposed repetition
cohorts and person-signed approval remain NOT TESTED; no locked v1.0 target or
failure is removed. D5 adds owner qualification tooling, with no production
adapter/core or Twenty source changes. The subsequent frozen cohort passed; final-head review and merge are recorded on [PR #131](https://github.com/AxeH666/Chakravyuha/pull/131).


## D5 native and matched performance result

Clean source `629ea2e` passed all three native Twenty stop/recovery trials,
25/25 business workflows and 17/17 refusal/control assertions. The real
published-endpoint replacement invalidated the current proof, resolving D4's
application-endpoint follow-up within this scope. Lost completed reply
reconciled without a second transport attempt. Owner recovery preserved
siblings and application data. Both performance arms passed 360/360 reads
and 60/60 warm-ups; every pair met the frozen 20% p95 budget, with observed
differences −6.87%, −7.51%, −3.85%. All 87 observer polls and 5,475 counter
records were available. The public-only offline reader verified the historical
export. Every window/registration retired and no disposable fixture remained.

The full suite passed 1,165/1,165. Sixteen production/toolchain hashes and five
harness hashes stayed unchanged throughout qualification. D5 modifies owner
tooling and documentation, with no production core or Twenty source changes.
Resource and response timings are characterization; larger proposed cohorts,
person-signed approval, standard Linux and independent custody remain open.
Final pushed-head independent review/merge is recorded on [PR #131](https://github.com/AxeH666/Chakravyuha/pull/131). D6 starts
only after that merge and branch cleanup.

[Result/runbook](TWENTY_QUALIFICATION.md) · [Public evidence](../evidence/adapter-d5-twenty-qualification.json)


## D5 merge and D6 candidate

D5 merged in PR #131 as `26e16b3`, after independent PASS from
`/root/d5_review` at `f1db053`. The reviewer passed 51 focused tests and
independently recomputed the complete measured cohort; it accepted the bounded
qualification disposition for D6 continuation. Local/remote feature branches
were deleted and tracking refs pruned. The nonblocking partial-series
instrumentation follow-up is DEFERRED in the root Future Work record.

[D6 Paperless protocol](PAPERLESS_REUSE.md) begins with independent stock
v3.5.1 deployment and three unattached baseline blocks. It then reuses the
exact D5 sixteen production/toolchain and five shared harness hashes for the
same proportionate native application cohort and complete paired read series.
Only Paperless owner deployment, workflow and driver recipes were added. At
this checkpoint, the results and final pushed-head review were pending. The
subsequent sections record the result and merge.


## D6 corrected application reuse result

Clean `1b4d3aa`, attempt `37720c34b9144373a9d74851f1020f1e`, passed the
independently deployed Paperless v3.5.1 protocol. Its three unattached blocks
passed 360/360 reads and 60/60 warm-ups before any adapter registration. The
same D5 production/helper/verifier and five shared harness files then passed
30/30 normal workflows, 17/17 refusal/control assertions and 3/3 actual native
webserver stop/recoveries. DB/broker identities and data remained correct.
Lost completed reply and actual HTTP200 endpoint replacement retained truthful
uncertainty and required no extra stop dispatch.

All three paired blocks passed 360/360 reads plus 60/60 warm-ups per arm,
with p95 overhead 6.71%, 10.08%, 7.29%, 87/87 observer polls and 6,198 available
resource records across calibration/pairs. No timed error, late or missed
document slot occurred. All code/tool hashes matched, all grants retired and
all disposable fixtures cleaned. The public-only reader verified the native
export as historical with unseen sources UNKNOWN.

The initial private-ledger/text-oracle failure, 4/5 normal-workflow attempt
before calibration and pre-action maintenance setup failure remain retained.
Focused native diagnosis found the short PDF below the release's born-digital
threshold. A realistic 205-character fixture and supported auto input corrected
owner test preparation without app or production core changes. Full regression
passed 1,170/1,170 before that fixture correction; all production/shared files
are unchanged, and ten focused tests plus actual stock-parser/business proof
passed afterward. Final pushed-head independent review and merge are recorded
on [PR #132](https://github.com/AxeH666/Chakravyuha/pull/132).

This completes the six implementation packages at the documented MVP scope.
The original larger A–F app cohorts, person-signed approval, OS signer-domain
separation, standard Linux, independent custody and additional metric thresholds
remain NOT TESTED/BLOCKED; full planned qualification and locked acceptance
remain incomplete. The next functional objective is a genuine attributed
security event and verified response on an independent application.

[Results, effort and runbook](PAPERLESS_REUSE.md) · [Public native proof and all samples](../evidence/adapter-d6-paperless-reuse.json)
