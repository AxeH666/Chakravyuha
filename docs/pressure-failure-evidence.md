# Pressure failure evidence and recovery regression

PR34 fixes a measured evidence defect, not a load limit or authorization rule.
`Probe.resources()` and `Probe.compromised_workload_pressure()` previously added
their legitimate-request lists to the report after asserting success. A failed
assertion or earlier worker error skipped that assignment. Ordinary successful
HTTP calls could still appear in the generic observations, but exception rows
and the complete stage denominator were lost.

The lists now attach before the benign thread starts. The same thread appends
the same rows; all checks, thresholds, request counts, native resource effects,
exception propagation and cleanup remain unchanged. An exception is retained
as its observed exception type, not an invented HTTP status or correlation ID.
This is not full transport-error telemetry or complete G17 evidence qualification.

## Separate cohorts

All native runs use WSL2 and the existing shared Docker Desktop engine. The CEO
demo remains running; these are serialized diagnostics, not a formal benchmark.
Only unique owned fixtures are stopped/removed. Immutable image IDs are observed
from those exact containers before cleanup. Local signatures bind the private
reports, source inputs, command diagnostics and image receipts; this is not
independently controlled evidence custody.

At merged `e822ce80705e1b777d7ebeb04c23d06d12ebf1de`, the ordinary pressure probe
passed **88/88 checks**, including:

- 1,000 actual hostile actions in **21.019003527 seconds**: 39 authorized in-scope
  successes, 472 scope denials, 489 rate-limit responses, zero observed out-of-scope
  bytes; the deliberately unprotected cross-scope positive control returned200.
- **43/43** exact simultaneous legitimate reads, **30/30** exact reads during
  sacrificial cgroup pressure, **30/30** during compromised-business pressure,
  and30 successful rapid administrative calls.
- Actual cgroup CPU/process/storage/memory effects, fresh-family survival during
  revoked-credential retries, signed response/DB-receipt reconciliation and local
  restore. The old source token failed on the restored service (403) while still
  working on the source (200).
- Verified cleanup of both source and recovered fixtures. Two worker exit137
  receipts are the intentional bounded OOM tests; they are retained.

The separate pre-fix diagnostic paused the exact owned protected database during
the first legitimate call of each pressure stage, then resumed it in `finally`.
Native paused/resumed states and successful HTTP positive controls before/after
were observed. Each stage completed19 actual attempts, including one
`JSONDecodeError` during the fault. Both original legitimate-success assertions
failed, as required, but both stage lists were absent. No HTTP status is inferred
from the parsing exception. Those faulted cohorts are not ordinary load samples.

The first attempt at this diagnostic stopped before any request because its
launcher omitted encrypted-fixture preparation. Its failure and exact cleanup
remain retained. The corrected launcher uses the normal probe's
`backup_lab.prepare()` / `artifact_lab.seed()` preparation. An initial direct
unit-test launch also failed import; the corrected launch separately reproduced
four actual regression failures. Neither harness error is a product load result.

At corrected source `ba136c2` (runtime/tests identical to `78cd9d3`), both stages
retained all20/20 observed attempts, including one actual parsing failure each.
The original availability checks still failed; the four diagnostic retention/
fault/recovery checks passed. Exact cleanup, source inputs, archived launcher
hash, native image receipts and local signatures verified. All361 unit tests
passed (72.434s); six focused tests include the four failure-retention subcases.
The normal baseline,19-attempt pre-fix fault cohorts and20-attempt corrected
fault cohorts remain separate. Their variable loop counts are not a throughput
improvement claim. Final pushed-head review follows. Full G14/G16 and
G01–G20/A–T/BO acceptance remain incomplete; the older failures are preserved.

## Reproduction and evidence boundaries

Run the ordinary probe from a clean checkout with pinned tooling and no other
native suite using shared image tags:

```bash
.venv/bin/python -m unittest tests.test_pressure tests.test_pressure_failure_evidence
.venv/bin/python -m chakravyuh.pressure_probe
```

The first command uses doubles to verify failure retention, not security
acceptance. The second creates real owned containers, runs actual hostile and
legitimate work, and restores a new local fixture. It does not run the full
matched latency cohort unless explicitly configured; this run used defaults.

The exact separate native fault instrumentation is archived as
[`pressure-failure-native-harness.py`](evidence/pressure-failure-native-harness.py).
It is an owner diagnostic, not a production entrypoint: execute serially from
the repository root, with a newly created ignored0700 output directory as its
single argument and restrictive0600 stdout/stderr capture. It creates its own
fixture, verifies ownership before pause/unpause/inspection, resumes paused owned
containers before cleanup, and makes no provider calls. Its output may contain
private diagnostic data and must remain under `.local/`. Retain failures; never
retry to replace a failed sample. A PASS from this diagnostic means both
deliberately failed availability assertions retained all actual rows. The
availability checks themselves remain false.

The [public qualification artifact](evidence/pressure-failure-evidence-qualification.json)
carries every selected cohort row and hashes
of the private originals. Native outcomes were executed by the author; the
independent reviewer may verify public arithmetic and source binding without
claiming to have rerun Docker. Standard Linux, independent custody, full benign
session/false-positive cohorts and live DRONA evaluation remain outstanding.
