# Component 25 self-review

Adds a standard-Linux eligibility check and a fixed 19-probe profile using the
existing serialized native runner. Public HTTP scenario selection remains the
existing A–T/BO allowlist; the profile is an owner-only method with a fresh
preflight. Native commands/counts, timeout handling, signatures, failure retention
and exact newly created fixture cleanup are unchanged. No arbitrary executable,
argument, target, daemon restart or host firewall mutation is introduced.

At source `29a49b8`, all 298 unit tests pass (293 prior + five profile boundary
tests). Tests cover WSL/Desktop/nonlocal/dirty/missing capability refusal, fixed
counts, no blocked dispatch and separation of eligibility from qualification.
Three existing TemporaryDirectory ResourceWarnings remain in the transcript.

Actual available-host preflight and `run` return exit 2 / BLOCKED for WSL/Desktop,
with no fixture dispatch. Native standard-Linux controls were not executed.
Evidence retains the exact source and environment; it is refusal proof, never
portability proof. Standard Linux, independent custody, dedicated daemon restart,
PID-1 signal diagnostics and complete scorecard reconciliation remain untested.
EA-01 permits completing the profile component and continuing the local demo.

Reviewed package versions against uv.lock, Docker context precedence, scalar
runtime metadata, no unrelated workload/global firewall inspection, explicit
unknown LSM availability and honest external-prerequisite descriptions. The
unit/available-host evidence cannot prove a supported-host native collection;
that requires FW-01. DeepSeek review is required on the final pushed head.
