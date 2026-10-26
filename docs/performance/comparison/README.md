# Versioned latency comparison contract

LP-00 introduces measurement tooling, not a speedup or acceptance result.
`worker_v1.py` is derived from frozen diagnostic `run_v5.py`, preserving the
ordinary observation configuration and all client failures. Historical scripts
remain unchanged. `compare_v1.py` schedules three alternating source pairs,
retains the complete plan before execution, and verifies signed captures.

Use the pinned `/home/axehe/chakravyuha/.venv/bin/python`. Both product checkouts
must be clean linked worktrees of this repository at exact commits. The driver
may live in the tooling checkout while measuring an earlier product checkout.
The worker derives the shared lease/marker from Git's common directory, rather
than accidentally giving each worktree its own lock. Never run native suites
outside that lease during measurements. Builds and suites are serialized;
buildable runtime images receive `lp-<source-prefix>` tags. Pinned upstream
image digests remain unchanged. Do not edit any source during a run.

Example (replace the two paths with the actual frozen source checkouts):

```sh
/home/axehe/chakravyuha/.venv/bin/python docs/performance/comparison/compare_v1.py plan --before /path/to/before --after /path/to/after --topology resource --output .local/comparison-plan
/home/axehe/chakravyuha/.venv/bin/python docs/performance/comparison/compare_v1.py run --before /path/to/before --after /path/to/after --topology resource --output .local/comparison-run
```

`plan` starts no native workload. `run` requires a new output directory and runs
all six steps sequentially, stopping on incomplete capture/cleanup. Default:
100 measured requests per six routes × two business variants × three blocks
× two source revisions = **7,200 measured attempts** at concurrency one.
Both before and after contain their own matched baseline; before/after source
and protected/baseline variant are different dimensions. Use concurrency two
and four only as separately labeled diagnostics. The fixed seed shuffles route
order identically in each paired block. Credentials and synthetic secret values
remain cryptographically random; the seed controls workload order only.

Each route/variant block retains one first-route observation and five warmups,
separately labeled. Every timed request establishes fresh external TLS and
validates the complete bounded response against that fixture's exact oracle.
Updates use the full expected record; no timed request replay. The inherited
timer ends after body read/hash, before JSON/oracle comparison and connection
close; response validation still determines success. Observation configuration
(Vault telemetry, PostgreSQL I/O counters, gateway diagnostic fields) matches
both sides. Ordinary means no detailed Python spans, not zero observer cost.
Resource and Pressure topologies must be reported separately.

The signed plan pins source inputs, driver/wrapper hashes, topology, counts and
seed. The signed manifest preserves request rows, runtime image IDs/limits,
counter snapshots, source-freeze result, failure diagnostics, artifact hashes
and exact owned container/network cleanup. Nonexecuted measured attempts stay
in the denominator; an incomplete step also leaves the remaining planned steps
unexecuted. Setup, login and readiness calls remain in private native logs and
are not included in the client measurement denominator. Raw state/logs may
contain synthetic secrets: keep all captures in ignored restrictive storage.
Export only scanned redacted summaries, never the whole raw directory.

```sh
/home/axehe/chakravyuha/.venv/bin/python docs/performance/comparison/compare_v1.py report .local/latency-program-20261026/compare-RUN_ID
/home/axehe/chakravyuha/.venv/bin/python -m unittest discover -s docs/performance/comparison -p 'test_*.py' -v
```

Report each block/route's p50/p95/p99/max, success/failure distributions and
planned completion denominator. Closed-loop throughput uses complete block
elapsed time and successful responses only; it is not offered-load capacity.
The mixed summary is equal-count routes only for complete captures. Publish
block dispersion before judging improvement. Fast denials cannot establish a
latency pass. No statistical significance or latency/security PASS is generated
by this tooling. Check runtime counters and failure samples before disposition.

This comparison is not LP-07 qualification: the original full 1,000-per-route
benchmark, offered-rate scheduling/drops, mixed-principal contention cohorts
and any LP-04 credential-lifecycle cohorts still require their planned runners.
`--cold-cycles` retains the original diagnostic restart/readiness protocol,
including its explicit six-second DNS recovery wait; these are separate cold
observations, never inserted into ordinary timed blocks to conceal failures.
Use the unchanged historical benchmark for full G16; its ≤20% target remains.

Rollback: stop the owned worker, preserve the marker and capture, inspect and
clean only its verified exact instance resources. Clear a marker only after
verified cleanup. Never erase a failed run to rerun a comparison.
