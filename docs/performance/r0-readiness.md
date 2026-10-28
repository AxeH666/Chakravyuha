# R0 — current measurement and evidence contract

**Merged:** PR55 / `e2cc58518c9d0a0b2fff6eaa29224f9e96ca18aa`, after designated
READY review of `e430e7988b24a0516ecf36d44f81a2da4e7e1850`.
[Exact review and limitation disposition](https://github.com/AxeH666/Chakravyuha/pull/55#issuecomment-6466143341).
The pending-review wording below is the preserved pre-merge checkpoint.
All listed evidence gaps and failed gates remain; R1 is the next active component.

28 October 2026. **Evidence collected; independent review/merge pending. Acceptance unchanged.**
Approved roadmap: [V1 release readiness](../v1-release-readiness-plan.md), PA-11.
Base `bbc3e1cb62ccb4522c99d734bf210338ed3f6ae5`; branch
`readiness/r0-measurement-contract`. Product defaults and enforcement unchanged.

R0 will retain per-message diagnostics for persistent HTTP, identify pool
ownership/waits and current exclusive request costs, reproduce the cleanup and
inventory limits, and execute the matched 7,200-attempt credential comparison
plus lifecycle cohorts. Native observations, full counts, source/config hashes,
calibration and cleanup must precede conclusions. Historical diagnostic scripts
and captures remain immutable; new diagnostics receive new versioned files.

Priorities carried forward: R1 operation cleanup, R2 history exhaustion, R3
recovery/rollback, R4 measured capacity/pool correction, evidence-gated R5/R6,
then R7 full qualification including internal foothold and agent accountability.
Neither R0 nor a passing benchmark closes the full roadmap. Independent review
and merge are pending. Existing failed/untested gates remain unchanged.

## First native diagnostic smoke

Capture `compare-7c7c3f5a0be0411ba80e298ccba10e73`, frozen product `bbc3e1c`:
24/24 measured requests, 96/96 total first/warmup/measured observations, zero
failures; signed artifacts, unchanged source and exact fixture/image cleanup
verified. Per-message validation linked all 96 client identities with required
edge/execution/backend coverage; 594 total server message records were retained.
Pool identities distinguish session (8), resource (4), business (4) and evidence
(3) maximum connections. This count-2 traced/internal cohort is not performance
qualification, a capacity result or full comparison. The worker/wrapper hashes
in the signed capture identify its exact draft bytes. Subsequent changes add
explicit lifecycle cohorts and correct the OPA category/transport labels;
final-harness validation was still required at that checkpoint. **Early-smoke
test cohort:** 41 transport/tracing and 14 comparison accounting checks passed.
The final suite's distinct 45/34 counts are recorded below.

## Matched ordinary comparison

[Verified results](comparison/r0-credential-comparison.json) and
[baseline/source/allocation manifest](r0-baseline.json): all six alternating
blocks complete, **7,200/7,200 measured successes**, zero failures, plus 432
retained first/warmup observations with zero failures. Every signature/artifact,
planned step binding, source freeze and exact cleanup was rechecked. This is
author-run verifier consistency, not independent PR review or external custody.

The [expanded baseline](r0-baseline-manifest.json), hash-bound by the baseline
index, supplies all 13 services' immutable image IDs and native CPU/memory
allocations, source-bound pool/admission/transport limits, native DB settings,
timers, seed, first/warmup counts and machine/Docker details for each capture.
Each whole fixture allocates 7 CPU quota and 2,550,136,832 memory bytes across
both variants; these are configured totals, not measured consumption. Resource
topology uses business pools of four; Pressure's attribution/executor pools
are separately reported and must not be substituted into those six captures.
The extractor replays signed captures and reconciles the ordinary, calibration,
Pressure and lifecycle denominators against the public summaries.

**Data provenance limitation:** oracle/baseline data hashes were absent from
the original signed worker plans. The expanded baseline hashes the retained
files now and matches the signed, byte-verified post-run preservation archive.
This is retrospective evidence, not a contemporaneous pre-run data digest or
independent custody. R3/R7 must bind data hashes before new qualification runs.
Original signed artifacts remain unchanged.

| Block | One-use protected p95 | Reuse protected p95 | One-use baseline p95 | Reuse baseline p95 |
|---|---|---|---|---|
| 0 | 119.733 ms | 53.812 ms | 6.857 ms | 5.922 ms |
| 1 | 124.114 ms | 53.513 ms | 5.821 ms | 6.143 ms |
| 2 | 115.051 ms | 50.983 ms | 6.732 ms | 7.861 ms |

Both sources use the same declared 0.5-CPU authorizer and workload contract.
The native fixture metadata identifies legacy one-use versus family-transit-v1.
Fourteen product files differ: this demonstrates the integration's full-request
benefit, not an isolated token-only causal effect. Baseline variation is retained.
No blocks are pooled to manufacture a percentile; no G16 or 20–30-ms PASS follows.
The original 12,000-attempt final qualification remains R7 work. Tool revision
`e1bbb63` was frozen in a private hash-inventoried copy for all six steps; later
lifecycle-only changes do not alter those captures. The separate lifecycle
cohorts below supply first/refresh/low-rate/churn/concurrency/closure evidence.
Item 6 remains NOT COMPLETE for final adoption: R3 must refresh the comparison
after lifecycle corrections, and R7 must qualify the final executable source.

## Native defect reproduction

[Signed-capture summary](r0-defect-reproduction.json): final diagnostic cohort
`lp04-native-ffb6ffe946be4c8dba9f8a43a0865ef5` reproduced the two defects at
product `bbc3e1c`, with unchanged source and exact cleanup. A diagnostic PASS
means the defect was reproduced; it is not a product security PASS.

- A lost preparation reply after committed accessor acquisition produced HTTP
  503 and an open operation. Revoke returned `revoking`, one active operation;
  direct copied-leaf decrypt still succeeded. Existing operator reconciliation
  then closed the operation and actual copied-leaf access returned 403.
- Preloading 4,093 synthetic **closed** rows alongside three real rows reached
  the 4,096-history ceiling. One live handle and its warm family still worked;
  new-family issuance returned 503. This is a seeded native boundary experiment,
  not 4,096 genuine token issuances or a sustained-service qualification.
- The first attempt `lp04-native-c3a6e7e5695341d3b43e66481586b587` retained all
  reproduced findings but failed diagnostic seed cleanup: the session role
  correctly lacks DELETE. The corrected probe uses the fixture owner's existing
  bootstrap identity to remove only its explicit synthetic IDs. No product role
  grant changed; both attempts' owned fixture cleanup was independently checked
  by the harness and private artifact hashes/signatures verified by the author.

R1/R2 remain required and unimplemented. The initial run's cleanup defect was
in the diagnostic tool, not permission to grant DELETE to the session service.

## Five-lifetime comparison and verifier checks

[Lifecycle results](comparison/r0-lifecycle-comparison.json) bind the exact
one-use and reusable sources to identical worker/wrapper hashes. Each side
retains **444 successful client observations**: 48 C1/C2 measured smoke requests,
144 first/warmups and 252 lifecycle requests. Six cycles span five intervals
of at least 31 seconds **after the previous cycle ends**, with first/refresh,
warm, low-rate and 36 new-family requests. Each side verifies 36 fresh-family
closures and three terminal closures against actual registry, DB and Vault
controls; none substitutes an HTTP response for native closure.

Total closure time, including independent native verification, is 4,133.63 ms
one-use and 8,066.02 ms reuse. Allocated across each cohort's 144 protected
lifecycle requests, those are **28.706/56.014 ms means**, respectively. This
deliberately churn-heavy cohort closes 39 families; it is not the ordinary
request mix. Do not add those means to p95 or hide the reusable path's greater
verified-closure cost. Setup/login is preserved in private logs and cohort wall
time but lacks a separate duration measurement. C1/C2 count two is a concurrency
smoke, not offered-load capacity or all-principal fairness qualification.

The final verifier replays both originals and rejects [eight synthetic,
re-signed faults](r0-verifier-negative.json): missing/duplicate lifecycle rows,
shortened lifetime separation, failed native positive control, missing terminal
closure, wrong lifetime contract, unknown rows replacing measured requests and
false execution counts. Originals remain unchanged. These test accounting
beyond signature validity; self-signed local evidence is not independent custody.

## Observer calibration and current cost attribution

[Reproducible summary](r0-diagnostics.json): four fresh resource fixtures in
ordinary/traced/traced/ordinary order, **1,920 measured + 288 first/warmup**
requests, all successful, signed artifacts/source/cleanup verified. The full
observer bundle includes Python spans, PostgreSQL polling and Vault profiling.

| Mode, in execution order | Protected p50 / p95 | Baseline p95 |
|---|---|---|
| Ordinary 0 | 38.657 / 52.731 ms | 6.661 ms |
| Traced 1 | 42.249 / 59.571 ms | 7.021 ms |
| Traced 2 | 43.889 / 53.838 ms | 8.355 ms |
| Ordinary 3 | 39.174 / 53.347 ms | 6.508 ms |

Observer overhead and run variation are material. These two runs per mode do
not establish a correction factor or confidence interval. Headline figures
remain ordinary measurements. All 552 client IDs in each traced resource run
have required per-message coverage; exclusive intervals partition each measured
client interval once, with network/queue/unobserved residual retained.

Across the two traced runs, protected **mean** exclusive authorizer commit wait
is 14.61–14.77 ms and SQL execution 8.55–8.61 ms, OPA call 5.98–6.13 ms, Vault
Transit 1.91–1.95 ms. These are instrumented wall intervals, not operation CPU
times, components of the ordinary p95, or a security-preserving savings forecast.
The PostgreSQL sampler links 147/158 control-DB `WalSync` observations to request
commit spans and 15/17 `WALWrite` lock observations. Sampling is non-exhaustive;
it establishes real WAL waits but cannot quantify all WAL cost. Serial durable
transactions deserve R5 investigation after R1–R4; disabling durability is not
an allowed optimization. Absolute uninstrumented cost attribution remains
incomplete because of observer overhead and unobserved work.

## Pressure/pool diagnosis and bounded R0 disposition

Pressure capture `compare-5ca91e20c9744b6681ca01a2ce4876bd` retains **960 measured
attempts + 144 first/warmups**. C1 protected and both baseline cohorts are
240/240 successful each. C4 protected is **31/240 successful**, with 209 HTTP
429 refusals; all first/warmups succeed. No 503 or traced pool exception occurs.
Refusals are failures in the completion denominator, not a latency improvement.

The diagnostic distinguishes attribution pool (maximum one connection), session
registry (eight), resource (four), and per-application executor pools (two each).
At C4, attribution checkout p95/max is 5.05/67.28 ms, with at most two observed
waiters; session checkout max is 22.18 ms, with at most three observed waiters.
No timeout reproduces LP-02's historical 503. Refused paths lack downstream
messages, so the verifier correctly marks full-path coverage incomplete; their
partial partitions must not be used to claim successful-path cost attribution.
This short closed-loop same-principal diagnostic does not replace the exact
historical regression, offered-load capacity or mixed-principal tests. R4 still
must identify and correct the specific historical pool failure after R1/R2.

Source inspection confirms background audit delivery opens fresh HTTPS while
holding its delivery transaction (`runtime/session_server.py:230`), routing's
verified read walks global history (`chakravyuh/router.py:330`), and Treasury
holds the rotation lock across real/synthetic work (`chakravyuh/treasury.py:104`).
Resource/Pressure cohorts do not measure the aged routed/Treasury path or its
backlog. Their growth curves and integrated continuity remain R7 work; R6 may
select a change only if that evidence justifies it. They are not established
causes of the ordinary 48.96-ms LP-07 result.

R0's exit is a bounded measurement/evidence disposition, not resolution of the
product defects or all attribution gaps. Do not delay the proven R1/R2 repairs
to pursue perfect instrumentation. R3 retains recovery/rollback and final
item-6 validation; R4 retains the failed pool/capacity gates. R5/R6 are conditional.
G16, external custody/Linux, DRONA/provider and final integrated acceptance
remain unchanged. Public results are redacted; raw capture keys/witnesses stay
private. Current checks: **34 comparison tests, 45 diagnostic/transport tests,
eight evidence-fault cases pass**. Publication scan and designated independent
review of the final pushed head are required before merge.

The scan also found a historical retention gap: the three initial LP-04 fixture
directories named by the recorded short-path mapping are absent from both old
paths and retained directory/tar archives. Their signed smoke captures and the
mapping remain available; the `lp04i` tar archive contains five later fixtures.
Those three fixtures' original secret values cannot be reconstructed or claimed
scanned. No original manifest is rewritten, and every new R0 fixture remains
available. Keep this gap visible in R7's custody/evidence audit; it does not
invalidate current R0 captures, nor establish complete historical retention.

Reproduction uses pinned Python and the existing shared native-suite lease.
`r0_calibrate.py` runs the ABBA contract; `r0_diagnostic_summary.py` re-verifies
its captures and optional traced diagnostics without rerunning workloads.
`r0_lifecycle_verify.py --before CAPTURE --after CAPTURE --output NEW_JSON`
replays lifecycle evidence. `r0_verifier_faults.py CAPTURE --output NEW_JSON`
tests copied evidence and never rewrites an original. Output paths must be new.
Use the source/protocol/capture hashes in the linked summaries; historical
worker revisions and failed runs remain preserved.

The coordinator's absolute Python path is intentional: repository instructions
require `/home/axehe/chakravyuha/.venv/bin/python`. Invoke the calibration and
all other helpers through that same pinned interpreter; their `sys.executable`
then resolves to it. No portable interpreter or alternate dependency claim is
made. The original comparison worker is publicly recoverable at commit
`e1bbb63faa44b064170f5b29afe3296978072f0a`, path
`docs/performance/comparison/worker_v2.py`; its recorded hash must match before
reproduction. The final worker's ordinary request loop is unchanged, while its
added lifecycle mode and zero-lifecycle accounting fields are disclosed.

The designated review of `04682ad` was **BLOCKED** on the incomplete public
baseline. The expanded baseline and generator address that finding; changed-head
review is still required. Six additional focused tests pass for omitted/image
substitution, native allocation mismatch, captured-source substitution and
coordinator/calibration hash substitution. Existing 34/45 suites remain the
unchanged-tool validation; all eight copied lifecycle faults were rechecked
and rejected. `complete=False` explicitly means rejection in that fault cohort.
