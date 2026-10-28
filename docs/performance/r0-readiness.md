# R0 — current measurement and evidence contract

28 October 2026. **IN PROGRESS; diagnostic smoke only, acceptance unchanged.**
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
final-harness validation remains required. Local transport/tracing checks:
41 pass; comparison accounting checks: 14 pass.
