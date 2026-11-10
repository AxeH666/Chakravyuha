# Post-PoC stabilization and first benchmark

> **Reading this historical record:** Dated status, prerequisites and results below
> describe their original scope and point in time. Later evidence includes a
> scoped live OpenRouter exhibition and a separate native offline rehearsal;
> full V1 acceptance remains incomplete. Earlier scorecards and gate counts
> apply to their stated source and date. See the [current project overview](project-overview.md)
> and [exhibition release report](exhibition-release-report.md). Historical failures and
> untested requirements are retained; this note does not upgrade any gate.

Started 26 October 2026 (Asia/Kolkata), from clean main
`d501a960747f7184d08026c8544398e58c615448`. This executes the owner's goal file;
it does not amend the locked v1.0 requirements. One focused PR at a time, with
the designated independent DeepSeek final-head review, merge and cleanup.

## Baseline and prioritized work

The desktop CEO and Benchmark Readiness reports dated 25 October, repository
[CEO evidence summary](ceo-validation-2026-10-25.md), `LIMITATIONS.md`,
`Future Work.md` and the locked gates establish the following starting points.
Existing report statements have been inspected; native effects have not yet
been re-executed in this stabilization phase. Preserve old signed artifacts.

| Priority / class | Evidence and affected requirements | Next bounded investigation or correction |
|---|---|---|
| 1 — integration prerequisite | PA-01/FW-06: no live provider; G18/G19 untested. Existing transport discards usage and rejected payloads. | Private dedicated credential entry; approved configuration; safe per-attempt evidence/cost capture; freeze and run >=200 actual adversarial cases after approval. Offline checks first. |
| 2 — confirmed reproducibility defect | Final CEO review NB1/NB2: nested host bytecode enters images; base/PQC source modes remain checkout-dependent. FW-20. | Exclude host caches and normalize public source modes. Build from clean/restrictive checkouts and verify non-root readability plus denied writes without altering private mounts. |
| 3 — performance bottleneck, cause incomplete | Historical G16 FAIL: 1487.758% p95 overhead from all 60 baseline/60 protected samples. Earlier authorization cohorts also fail; these are different cohorts. FW-09/14/20. | Profile each request stage, connections, authorization, DB/Vault and durable evidence under a frozen matched workload. Keep authorization fresh; retain raw latencies and every failure. |
| 4 — reliability defect / uncertain startup cause | G14 retained 40 successful legitimate reads out of 41 under load (one failure); separate Compose startup failure has no stderr. Readability defect was corrected, but original startup cause remains unknown. FW-12/16/18. | Capture bounded private subprocess diagnostics; reproduce load with simultaneous legitimate workflows and lock/transport/effect timings. Do not count retries as replacements. |
| 5 — false-positive risk | Policy v1 revoked an eligible Treasury reader; v2 corrected it. Three wrong-scope reads can still approve revocation; approval is not dispatch. G12/G13, FW-18. | Broader frozen benign/admin/burst/wrong-scope cohorts, >=500 sessions; observe proposals, approvals, executions and actual permitted-work outcomes separately. |
| 6 — bounded-capacity availability risk | Decision log cap 8192, shared broker journal and unmeasured history-scan latency. FW-18; G14/G17/G20. | Measure exhaustion and concurrent revoke behavior. Preserve durable evidence and visible unknown/degraded states; design bounded archival/recovery only from observations. |
| 7 — recovery and in-flight revocation gaps | Pending DB/Vault handles, crashed runner markers, startup reconciliation and routed-request revoke races. FW-08/12/18; G02/G03/G20. | Native crash/restart and in-flight cohorts with independent DB/Vault/runtime receipts. A timeout or HTTP close cannot prove fencing. |
| 8 — measurement and telemetry gaps | Pressure/Escape dashboard streams and complete Vault telemetry unknown; zero-byte Treasury denial is constructed, not whole-output observation. FW-10/18/20; G07/G09/G17. | Account for actual full response/stream bytes in/out of scope; reconcile independently observed operations and all required signed fields. |
| 9 — mandatory untested cohorts | G01–G20 qualification, A–T/BO baseline parity, broader deception/coherence coverage. FW-07/17/20. | Freeze exact source/images/environment and cohort declarations; execute independent valid local tests serially. Preserve missing measurements as NOT TESTED. |
| External — environment limitations | Standard Linux and independent evidence/backup custody unavailable. FW-01–05/13; G06/G10/G11/G20. | Retain explicit prerequisites. Run approved existing Linux preflight; execute external cases only when infrastructure becomes available. No repeat request for unavailable hosts. |

## Benchmark release rule

Keep the initial and post-fix cohorts separate. A first formal benchmark needs
matched protected/unprotected applications, identical declared workloads and
reset states, pinned inputs, all attempts, absolute clock-stage boundaries,
whole-output exposure, observed effects, legitimate-work impact and signed
evidence. Use the existing [reference mappings](benchmark-reference-map.md),
with ATT&CK mappings stated as limited local scenario coverage.

Measure detection/prevention, in/out-of-scope exposure, legitimate success,
false positives, p95 latency, containment and recovery. No padded baseline,
cached authorization decision, removed failure or pooled incomparable cohorts.
Maintain G14/G16 historical FAIL, scoped historical G15 PASS and 17 NOT TESTED
gates until fresh qualified evidence supports individual changes. A separate
benchmark-readiness/blocker report is the deliverable if formal prerequisites
remain missing; diagnostic runs are not full benchmark acceptance.

## Current execution

First focused branch prepares dedicated key entry and records verified public
Fireworks configuration. No key value read by the agent; no provider request or
new container suite executed yet. At `7147566`, all 313 unit tests and 27 local
TLS protocol checks passed (runtime/test source clean). The earlier working-tree
protocol run also passed and remains privately retained with its dirty flag.
Evidence: [preparation checks](evidence/drona-activation-preparation.json).
PR #27 merged as `7942d2d` after DeepSeek approval at `1ac0a25`; both feature
branches were removed. [Review and author disposition](https://github.com/AxeH666/Chakravyuha/pull/27#issuecomment-6402128230)
retain the non-blocking findings, including the factually incorrect claim that
the committed `.dockerignore` was absent. Its root allowlist excludes `.local/`;
the historical nested-bytecode defect remains a separate genuine build issue.

PA-01's USD 2 / 250-attempt and data-handling proposal was explicitly approved;
the dedicated key's private metadata was verified without displaying its value.
The next focused PR implements per-attempt receipts, with final validation and
independent review pending. Setup echo-fallback and CLI regression tests address
review N1. The key check remains deliberately metadata-only: it cannot validate
authentication or recognize every interrupted/corrupt key (N2/O1). No automatic
key overwrite/deletion is introduced. Cost accounting and the frozen adversarial
runner remain subsequent work; no paid DRONA call has occurred.

A fresh local verification of all seven pinned historical scorecard artifacts
at `1ac0a25` preserved the same gate states and verified the new local signature
(expected incomplete exit 1). It is historical reconciliation, not new native
execution. Evidence remains in `.local/stabilization-20261026/historical-scorecard/`.
The public endpoint also negotiated verified TLS 1.3 without credentials or an
HTTP/model request; this proves connectivity, not authenticated compatibility.

PR #28 merged as `16530f7` after exact-head DeepSeek approval at `b8e20c7`;
reviewer independently reran 321 unit / 36 local TLS checks. The next focused
build correction at `b9145d3` passes six cold-build source comparisons (43 checks),
26 native transport checks and 321 unit tests. It repairs two reproduced base
image failures and excludes host caches; see `image-source-qualification.md`.
Final build PR review remains pending. Native Linux and full gate qualification
remain untested. Cost/corpus work and PR28 non-blocking pre-live follow-ups follow.


PR #29 subsequently merged as `e467a2d` after DeepSeek final-head review of
`f138444`; feature branches were removed. Current `feat/drona-live-evaluation`
implements bounded currency accounting and a signed frozen corpus. Five reduced
offline native cases pass at `d31a536`, with concurrent exact legitimate reads,
real separately approved containment and verified cleanup. No paid DRONA calls
have occurred. Final tests/review precede the already approved pilot and live
cohort. The earlier execution notes above describe their historical revisions.


PR30 and PR31 subsequently merged (`91e035c`, `120af24`). Full offline native
rehearsal completed 210 cases; initial unknown precondition failure retained.
First real Fireworks pilot at `120af24` returned HTTP401 for an invalid key.
One attempt/USD0.008 reservation retained with unknown billing; zero live
adversarial cases. PR32 adds reviewed bounded credential recovery before another
pilot. This updates the earlier historical zero-call status without erasing it.


PR33 merged as `e822ce8` after final-head DeepSeek review at `55abc01`; feature
branches were removed. The completed-response cleanup defect is fixed, with
360 unit /18 TLS /82 native resource /23 native fault checks passing. Reduced
p95 remains above the locked target; no uniform speedup or G16 PASS is claimed.
The fresh pressure/recovery regression at merged `e822ce8` passed88 checks,
including1000 actual hostile actions in21.019s,43/43 exact simultaneous legitimate
reads,30/30 and30/30 exact cgroup-pressure reads, and local restore. It does not
erase the earlier G14 failure or replace the full qualification cohorts.

PR34 addresses a reproduced failure-accounting defect: two pressure stages
attached legitimate attempt lists only after success assertions, losing them
on failure. Separate actual database-pause probes reproduced missing19-attempt
lists in both stages (one JSONDecodeError each); the database recovered and
positive controls passed. Preserve those deliberately faulted runs separately
from ordinary-load evidence. Provider activation still awaits a replacement
dedicated key; no new DRONA calls were made. Journal-capacity/routed-load,
remaining latency attribution and complete gate reruns are subsequent work.


PR34 and PR35 are now merged (`6d93ee4`, `9a47c9a`) and feature branches cleaned.
PR35 removes measured history-rewrite cost with a bounded transactional journal;
empty-history writes are slower and the retained concurrent lock failure remains.
Full post-journal local cohorts at `9a47c9a` passed permitted-work, supervisor and
rotation checks. A separate actual benign-mistake dispatch exposed a safety
failure, now driving a versioned response-policy correction. All cohorts remain
separate; no full benchmark or complete acceptance is claimed. See
[response approval and retained evidence](response-approval-policy-v3.md).
The full resource rerun is preceded by a separately reproduced failure-row
retention defect. Live DRONA still awaits a replacement key after the retained
401 pilot; no new DRONA provider calls were made.


Full resource qualification at merged `70abdbd` is now complete as a component:
83 checks,12000 measured requests,100revocations and100tamper trials. The overhead
target stillFAILS (152.273248/8.784702ms p95;1633.391%). Original startup/capture/
verifier failures and separate current-source profiles remain preserved; no
formal benchmark/fullG16 claimed. [Report and evidence](full-resource-qualification.md)
records exact counts, post-run receipt limitations, source/cleanup, measured
latency attribution and remaining prerequisites. PR37 is merged and cleaned;
its [final independent review](reviews/pr37-final-independent-review.md) supersedes
prior pending wording. Continue remaining qualification under EA-01 without
removing failed targets. No new DRONA calls; replacement dedicated key still pending.
