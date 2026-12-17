# Standard-Linux validation profile

The native development workstation uses Ubuntu 24.04.5 LTS, CPython 3.12
and uv 0.10.9. Use the dedicated resettable Ubuntu guest for qualification.
The guest has its own Docker daemon. The team has exercised offline package
installation, a scoped synthetic Twenty response and a separate managed handoff
rehearsal. The last case used a synthetic application. The [distribution guide](customer-distribution.md)
describes the installation scope.

Full PR25 platform qualification and independent evidence custody remain open.
Keep earlier WSL2 and Docker Desktop measurements attributed to their recorded
environments. A passing preflight establishes readiness to measure.

On a clean full clone (historical scorecard validation needs Git history), use the
same pinned tooling/images as the local PoC. Ordinary repository setup is in the
root README. Use a dedicated, owner-approved Linux Docker environment, cgroup v2
and seccomp. Do not install a second daemon, restart a shared daemon, alter global
firewall rules or inspect unrelated workloads. Before the profile, build the
supported-endpoint image using `runtime/PQC.Dockerfile` as documented in
[supported-endpoint-pqc.md](supported-endpoint-pqc.md). Other probes build their
existing pinned fixtures. Ensure sufficient disk/memory for the existing suite.

```sh
umask 077
mkdir -p .local/linux-preflight
.venv/bin/python -m chakravyuh.linux_profile plan > .local/linux-preflight/plan.json
.venv/bin/python -m chakravyuh.linux_profile preflight > .local/linux-preflight/environment.json
# Only on an eligible standard Linux host:
.venv/bin/python -m chakravyuh.linux_profile run > .local/linux-preflight/run.jsonl
```

Preflight reads host/daemon kernel, runtime/security options, Docker endpoint
kind, available host LSM names, source revision/cleanliness and installed runtime
package versions against uv.lock. It rejects WSL/Desktop, non-Linux, nonlocal
Docker endpoints, differing host/daemon kernels, missing cgroup/seccomp, dirty
source, unavailable pinned tooling and an unreconciled native-suite marker.
Unreadable LSM details remain UNKNOWN; preflight does not infer effective LSM or
firewall enforcement. Native escape probes inspect only their owned namespaces.
Exit 2 means blocked. READY_TO_MEASURE means environment eligibility, not security
acceptance. The profile cannot be launched through arbitrary HTTP scenario IDs.

The fixed 19-probe sequence covers resource/filesystem/UID limits; pressure;
DNS/IPv4/IPv6/lateral egress and faults; trap and world isolation/faults; sessions,
credential races, routing and Treasury; 100 local stops/100 remote revocations/500
benign supervisor trials; backup recovery/artifact integrity; DRONA offline;
500 mixed benign workflows; paired adaptive baseline/protected exploration;
1,000-request rotation; and standardized supported-endpoint PQC. Existing counts
and assertions are unchanged. No user-selected module, arguments, target or shell
can be supplied. The existing runner holds its global lease, records every
attempt, and stops the sequence when native cleanup is unknown. No failed attempt
is retried automatically. Raw evidence and signing keys stay under `.local/`.

A completed collection still exits 1: platform qualification remains incomplete.
The signed manifest embeds the platform preflight, source hashes, child results,
artifact hashes and exact cleanup observations. Verify producer signatures with
the existing component verifiers, retain failures, and review every platform
 discrepancy before creating a new scorecard catalogue. The current scorecard is
historical WSL/Desktop evidence; do not label it a Linux scorecard or pool timing
samples across environments. Runner signatures establish collection provenance,
not independent custody or correctness of child assertions.

The profile explicitly leaves external/manual requirements NOT TESTED: independent
backup/evidence custody, approved dedicated-daemon restart/no-unfiltered-window
verification, PR14 bare-container PID-1 signal revalidation, PR12 retained-socket
native destruction/readback and full reviewed platform scorecard reconciliation.
Repeat the exact PR14 diagnostic on an owned bare pinned Python container, retain
kill result and `/proc/1/status`, compare a non-init positive control and daemon
stop, then remove only its verified exact ID. A successful kill syscall is not a
stopped process. The profile does not automate that unresolved diagnostic or a
daemon-wide restart. Actual provider calls remain blocked by PA-01.

The available-host preflight and unit tests validate refusal/selection logic only.
They cannot replace executing this profile on standard Linux. FW-01, FW-05,
FW-13 and FW-20 remain open, now including component 24's PQC endpoints.
