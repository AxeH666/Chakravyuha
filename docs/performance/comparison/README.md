# Versioned latency comparison contract

R0 adds `compare_v2.py` / `worker_v2.py` with the same ordinary matched contract
and per-message `trace_wrapper_v5.py`. Historical v1 files remain unchanged.
The optional worker `--lifecycle-cycles 5` runs six observations separated by
at least 31 seconds after each prior cycle ends: first/refresh, warm, one-second
low-rate, new-family and closure observations. Its 252 additional request rows
are separately labelled and never added to the 7,200 ordinary denominator.
Closure retains both RPC-only time and total time including the existing native
registry/DB/Vault verifier, with reachable positive controls. Neither timing
can substitute for the separate copied-live-token recovery proof.
The ordinary coordinator requires lifecycle mode off. Traced/internal and
lifecycle runs require their own captured source/protocol and evidence verdict;
none silently turns a reduced-count smoke into qualification.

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
buildable runtime images receive `lp-<source-prefix>-<run-id>` tags, removed
by their exact recorded image ID after runtime cleanup and rechecked absent. Pinned upstream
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
The coordinator rejects identical revisions/paths and different workload-contract
hashes. Both before and after contain their own matched baseline; before/after source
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

Each signed worker plan pins source inputs, worker/wrapper hashes, topology,
counts and seed. The separate coordinator plan records the driver hash but is
unsigned; it is not an independent custody receipt. The worker signature is
self-signed with a key created inside the same capture: it detects accidental or
unresigned modification, not an actor able to rewrite and re-sign the capture.
The coordinator's pinned `worker_sha256` recheck detects an honest worker/capture
mismatch; it cannot defeat a deliberate forger who also forges the recorded
harness hash. True custody requires custody transport outside the capture, which
this tooling does not claim. The signed manifest preserves request rows, runtime image IDs/limits,
counter snapshots, source-freeze result, failure diagnostics, artifact hashes
and exact owned container/network cleanup. Nonexecuted measured attempts stay
in the denominator; an incomplete step also leaves the remaining planned steps
unexecuted. After each step the coordinator verifies the signed capture against
its exact source, side, block, seed, contract and cohort dimensions, then writes
`comparison-aggregate.json`. Counts distinguish verified attempts, verified
unexecuted attempts, not-started steps and unknown attempts from started steps
without a verifiable capture; failures among retained first/warmup/cold
observations are reported separately as `failed_non_measured` and remain
unknown for unverified steps. A worker has a 1,800-second coordinator deadline;
timeout stops the comparison and leaves its marker/state for exact owned
recovery, without a cleanup claim or automatic retry. Setup, login and readiness calls remain in private native logs and
are not included in the client measurement denominator. Raw state/logs may
contain synthetic secrets: keep all captures in ignored restrictive storage.
Export only scanned redacted summaries, never the whole raw directory. Captures
live under the main checkout’s common Git-directory parent, regardless of which
worktree invoked the driver; use the absolute run path printed by the worker.

```sh
/home/axehe/chakravyuha/.venv/bin/python docs/performance/comparison/compare_v1.py report /home/axehe/chakravyuha/.local/latency-program-20261026/compare-RUN_ID
/home/axehe/chakravyuha/.venv/bin/python -m unittest discover -s docs/performance/comparison -p 'test_*.py' -v
```

Report each block/route's p50/p95/p99/max, success/failure distributions and
planned completion denominator. Closed-loop throughput uses complete block
elapsed time and successful responses only; it is not offered-load capacity.
The `report` command rechecks each measured identity against the capture's own
signed schedule (no out-of-range or duplicate attempts), but the coordinator
`verify_step` remains the authority for binding a capture to a planned side,
block, revision and workload contract; `report` alone is not step verification.
The mixed summary is equal-count routes only for complete captures; each group
includes explicit completeness and mixed-validity flags. Publish block dispersion
per measured cohort before judging improvement; a reduced-count harness smoke is
not a measured cohort. Fast denials cannot establish a latency pass. No
statistical significance or latency/security PASS is generated by this tooling.
Check runtime counters and failure samples before disposition.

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
