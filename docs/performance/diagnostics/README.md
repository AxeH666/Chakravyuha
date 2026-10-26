# Frozen diagnostic sources and reproduction

These scripts are research harnesses, not production modules or acceptance tests. Copies preserve the exact executed versions, including versions that failed. Do not rewrite an executed version to conceal a failure. They require the repository's existing pinned `.venv`, Docker Desktop environment and a clean checkout of product revision `5e1822e36a76afd64a23b5e3c56ebfafec1796ae`.

The current research documentation was written after native source freeze ended. Do not relax a harness's clean-tree/source checks merely to rerun it in a modified checkout. For a future authorized reproduction, use a clean checkout of the identified product source, copy these sources into its ignored `.local/deep-latency-20261026/` directory with directory 0700/files 0600, and run from that checkout's root. No installation, alternate Docker daemon or paid API is required.

The harness claims the shared native-suite lease, creates fresh uniquely identified synthetic fixtures, verifies exact ownership, preserves evidence and removes only its owned fixture. Read it before use; native reproduction has controlled Docker/filesystem effects and is not the read-only evidence verifier. Never run two suites sharing image tags/runtime state simultaneously.

## Executed native commands

Each command used `.venv/bin/python .local/deep-latency-20261026/` followed by the arguments below. Commands are documented, not automatically executed by reading these files.

| Run alias | Script and arguments |
|---|---|
| H1 | `run_v1.py --mode traced --count 2 --concurrency 1` |
| S1 | `run_v2.py --mode traced --count 3 --concurrency 1 --internal` |
| T1 | `run_v3.py --mode traced --count 40 --concurrency 1 2 4 --internal --cold-cycles 3` |
| U1 | `run_v3.py --mode ordinary --count 40 --concurrency 1 2 4` |
| T2 | `run_v4.py --mode traced --count 40 --concurrency 1 2 4 --cold-cycles 3` |
| U2 | `run_v4.py --mode ordinary --count 40 --concurrency 1 2 4` |
| H2 | `run_v4.py --mode traced --topology pressure --count 20 --concurrency 1 2 4 --internal` |
| P1 | `run_v5.py --mode traced --topology pressure --count 20 --concurrency 1 2 4 --internal` |
| C1 | `run_v6.py --mode traced --calibrate --count 12 --concurrency 1 4` |

V1 failed during the first snapshot; V2 corrected that and added native observations. V3 fixed the observer-token hierarchy and added counter phases/cold sampling. V4 added lock timing, explicit client timestamps and readiness-qualified cold observations. V5 corrected duplicate Pressure bootstrap qualification. V6 adds the within-fixture off/on/on/off calibration. These changes affect observation harnesses only. The per-run plan records exact hashes and selected wrapper version.

## Analysis

From the repository root, replace `RUN_DIRECTORY` with the exact private directory in the evidence index:

```sh
.venv/bin/python docs/performance/diagnostics/analyze_v1.py RUN_DIRECTORY
.venv/bin/python docs/performance/diagnostics/critical_path_v2.py RUN_DIRECTORY
.venv/bin/python docs/performance/diagnostics/native_summary_v1.py RUN_DIRECTORY
```

These analysis scripts write derived summaries beside the run directory and start no containers. `analyze_v1.py` verifies original signatures/hashes and nested span accounting; it expects a completed capture with native audit data. `critical_path_v2.py` additionally requires the captured common-clock proof and is for traced measured cohorts, not calibration/off runs. T1 was originally partitioned with v1 because its client boundary fields predate v2; T2/P1 use v2. Keep that small timestamp-method difference visible.

`parse_pprof_v1.py` parses standard pprof protobuf without a new dependency. Its CLI writes inside the supplied profile's directory; to keep completed raw capture directories immutable, import `parse()` and write subsequent derivatives beside the run directory instead. CPU samples and inclusive stacks are not additive wall-clock latency.

The PostgreSQL correlation can be reproduced without native execution:

```sh
.venv/bin/python docs/performance/diagnostics/link_pg_waits.py .local/deep-latency-20261026/run-9aae2ef67ab84204bcdb9bf9cce05cba --output .local/deep-latency-20261026/recomputed-pg-waits.jsonl.gz
```

The repository research verifier reads only the published extracts by default. `--private` additionally checks the original signatures, captured hashes, exact exported rows and unchanged product source using owner-side raw files:

```sh
.venv/bin/python docs/performance/verify_research.py
.venv/bin/python docs/performance/verify_research.py --private
```

Neither operation starts native workloads or constitutes native security acceptance, independent custody or independent review.
