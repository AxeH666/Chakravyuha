# Evidence guide

All measurements refer to product source `5e1822e36a76afd64a23b5e3c56ebfafec1796ae` on 26 October 2026. These are diagnostics, not replacement acceptance cohorts.

| File | Contents |
|---|---|
| `measurements.json` | Nine run attempts, exact source/harness/wrapper hashes, cohort statistics, failure ledger and original private artifact hashes |
| `request-timings.jsonl.gz` | All 8,260 diagnostic client observations, including first/warm/cold/calibration attempts and failures; no response bodies or credentials |
| `critical-path.jsonl.gz` | All 3,600 measured traced client partitions from T1/T2/P1, including failed attempts; both baseline and protected variants |
| `request-examples.json` | Correlated representative read/update spans and exclusive intervals; nested spans are explicitly inclusive |
| `vault-correlations.jsonl.gz` | Client/native-audit timing correlations, paths/statuses and diagnostic IDs; no raw Vault audit bodies |
| `pg-wait-correlations.jsonl.gz` |395 fully enclosed native activity samples linked to 237 P1 measured request traces by database/PID/time; sampling is not exhaustive |
| `native-summary.json` | Native WAL, database/cgroup/Vault counter deltas; linked OPA timing summaries; transport-reuse and lock-wait observations |
| `source-query-catalog.json` | Source SQL templates and hashes, with file/line references; no runtime parameters |
| `cleanup-verification.json` | Original signatures/artifact checks, source-freeze checks and final exact-instance cleanup results |
| `file-hashes.json` | SHA-256 inventory for the research extracts and diagnostic source copies |

## Raw custody and interpretation

Private raw base: `.local/deep-latency-20261026/`. Each run's exact directory is recorded in `measurements.json`. Its signed `plan.json` and `manifest.json`, `signing.pub`, source-input hashes, captured configuration, client rows, service spans, native Vault audit, PostgreSQL samples, metrics, CPU profiles, owned-container logs and failure output remain in restrictive local storage. Original fixture database/Vault state and credentials also remain private. Do not publish those directories wholesale.

The research extracts are selected derivations, not replicas of every private artifact. Their original manifest hashes and raw references support owner-side reconciliation. A public hash check proves extract consistency, not independent custody, native security acceptance, plaintext correctness from hashes, or execution by an independent reviewer. No independent reviewer or external storage destination is claimed.

The producer compared returned records to its synthetic oracle; response hashes alone cannot independently reconstruct exactness. All failed responses remain. Setup/library readiness traffic is separate from the 8,260-row diagnostic client ledger. Counters include warmups/background activity and, where enabled, observation queries. Read the methodology before interpreting totals.

## Retained failures

* H1 stopped before measurement because the harness supplied `connect_timeout` twice. Source/cleanup verified; no product failure inferred.
* S1 completed 108 exact client observations, but the initial metrics/profile token was revoked with bootstrap root. The403 and invalid-token results remain; no successful CPU-profile claim for that run.
* H2 stopped before measurement because Pressure bootstrap had already performed the port check and the harness tried to create its receipt again. The corrected version reused the original bootstrap qualification; it did not bypass it.
* T1 retained one measured 429 and 12 cold/second baseline 503s. Ten of the 12 baseline 503s have matching retained gateway UF entries; two have no matched captured gateway entry. T2 retained five measured 429s and had 24/24 successful readiness-qualified cold/second requests.
* P1 retained 108 measured 429s in the concurrency-four, same-principal cohort. Its C1/C2 protected cohorts succeeded; fast denials are not a speedup.
* C1 calibration completed 544 exact observations but did not establish a stable positive wall-time overhead estimate. Negative observed differences are not subtracted from request latency.

The historical 12,000-request 152.273248/8.784702 ms qualification, earlier availability failures and live-provider shortfall remain separate and unchanged. See [`docs/full-resource-qualification.md`](../../full-resource-qualification.md) and [`LIMITATIONS.md`](../../../LIMITATIONS.md).

## 26 October 2026 — LP-00 provenance clarification

`publication-checks.json` is the **historical investigation publication scan**
at base `5e1822e36a76afd64a23b5e3c56ebfafec1796ae`, before LP-00. Its 35-file
count and `no_pr_or_commit_created=true` describe that earlier task, **not the
LP-00 final scan or current repository state**. The original receipt is retained
unchanged. LP-00 publication checks and review disposition are recorded in
[the execution record](../execution.md) and PR45. This dated guide clarification
is included in the current file inventory; the original guide is privately
archived with its original hash. No historical measurement or failure changed.
