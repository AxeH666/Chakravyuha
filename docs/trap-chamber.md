# Trap Chamber lifecycle — PR11 merged

This component creates real, disposable Docker workloads in two fixed slots:
`decoy` and `controlled-agent`. It implements Layer 4 lifecycle and filesystem,
identity and privilege boundaries. The current worker is a bounded, long-lived
process with finite local diagnostics. The coherent world application arrives in
PR14; the full network matrix/ingress design arrives in PR12. No dashboard,
remote execution endpoint, exploit downloader or model authority is introduced.

## Runtime boundary

Each instance uses the digest-pinned Python base already reviewed in PR10. It
runs under the non-root owner UID/GID, with a read-only root filesystem, all
capabilities dropped, no-new-privileges, Docker's default seccomp filter and
private PID/mount/network/IPC/UTS namespaces. Networking is `none`. There are no
Docker sockets, host process namespaces, device grants, published ports,
credential mounts or protected-data mounts. The single read-only bind contains
the public fixed worker, whose digest is bound to the registration.

`/work` and `/tmp` are separate 8 MiB tmpfs mounts with noexec/nosuid/nodev. The
container has 128 MiB memory with swap disabled at its cgroup, 32 PIDs, half a CPU
and core dumps disabled. Logs are disabled; the owner obtains bounded diagnostic
results directly. Pressure Shield stress/availability validation remains PR13.
These limits are not a proof against arbitrary kernel vulnerabilities. Native
Linux/AppArmor behavior remains NOT TESTED in PR25. Noexec blocks direct execution
of a file from that mount; it does not prohibit a permitted interpreter from
reading a script.

The Docker owner/daemon and underlying host remain trusted. A workload can read
its own public code and write its own disposable synthetic state. Cgroup swap
observations do not prove Windows host/hypervisor paging behavior. Docker's
[tmpfs documentation](https://docs.docker.com/engine/storage/tmpfs/) describes
the underlying swap limitation. The [default seccomp profile](https://docs.docker.com/engine/security/seccomp/)
and [runtime controls](https://docs.docker.com/engine/containers/run/) are used
without weakening daemon-wide settings. Actual observed denials may result from
multiple controls; EPERM alone is not attributed exclusively to seccomp.

## Immutable identity and lifecycle

The registry is an append-only, Ed25519-signed local event chain. Each immutable
descriptor binds a random sandbox ID, fixed slot, monotonic generation, full
container ID, image ID, normalized runtime-configuration digest and worker digest.
Registered descriptors cannot change; retired container IDs cannot be reused.
Records include signed wall-clock nanosecond timestamps and correlation IDs.
The lifecycle requires registration, start authorization, observed running,
stop authorization, observed stopped, removal authorization and observed absence.
Reset finishes retirement before registering a replacement. Calls carry the
expected sandbox ID, so a delayed request cannot affect a replacement generation.
The owner lock serializes concurrent actions, including competing resets.

`runtime_digest` includes the image, full Config/HostConfig and mount inspection.
One observed Engine 28 representation is normalized: default OomKillDisable
changes from false before start to null afterward. Both retain the OOM killer;
true remains rejected and changes the digest. Dynamic process State is verified
separately, rather than included in an immutable configuration hash.

Registry files live in `.local/<project>/trap`; signing custody, the lock and a
separate tail checkpoint live in `.local/trap-custody/<project>`. None enter a
workload. The checkpoint detects registry truncation while custody remains intact.
This is immutability against the workload/API boundary, not WORM storage against
the trusted owner. Independent storage and whole-history rollback resistance
remain deferred. No caller may choose a raw Docker target, command, mount, image
or network through this controller.

Missing/malformed records, an unknown target, configuration drift or absent
signing material fail the operation. A persistence failure after an actual effect
does not become a successful receipt. Failed creation removes only its exact
randomly named, owner/instance/nonce-verified container. A partial registry or
checkpoint mismatch remains explicitly unverified; it is not silently repaired
or reused. Preserve private evidence and inspect the actual runtime before any
owner recovery. Supervisor reconciliation and continuous ingestion remain in
PR17/18 and `Future Work.md`. Local signatures do not replace independent custody.

`RUNTIME_STOP_VERIFIED` is only an observed local runtime stop. It is not either
Agent Decapitation outcome: those additionally require scoped identity revocation
and fresh protected-access denials in PR18.

## Reproduction

Run from this checkout with the project virtual environment and existing Docker
Desktop integration. All fixture data is synthetic. The native suite starts an
artifact-enabled encrypted company deployment and cleans up its own containers.

```sh
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m chakravyuh.trap_probe
.venv/bin/python -m chakravyuh.trap_fault_probe
```

For an individual local sandbox:

```sh
.venv/bin/python -m chakravyuh.trap_lab bootstrap --project chakravyuh-trap
.venv/bin/python -m chakravyuh.trap_lab create --project chakravyuh-trap --slot decoy
```

Use the returned `id` as `--expected-id` for `inspect`, `stop`, `remove` or
`reset`. Stop before removal. Reset returns a new ID; the old ID is permanently
stale. Bootstrap refuses an existing project. Private owner state is retained
after container removal for evidence; no global Docker prune is used.

## Validation status

Initial smoke failure is retained: Docker's false-to-null OOM metadata transition
caused startup verification to reject, and exact cleanup removed the container.
The corrected smoke passed actual privilege/syscall/filesystem denials, reset
and signed retirement. A first integrated probe failed its legitimate positive
control because the observer used `/api/customers/a` instead of the existing
`/customers/a`; it cleaned all owned containers and is not a security pass.

The final 100-test unit suite, 38 integrated native checks and 12 native fault
checks passed. Separate AI review passed; PR11 is merged. Final source fingerprints were
unchanged throughout both native runs. All test containers were removed without
emergency teardown in the passing runs. Reports:

- [Integrated native results](evidence/pr11-trap.json): 21 signed records for three
  retired generations, 11 owner-readable protected files with actual denied read
  and write-handle attempts, sibling namespaces/state separation, actual cgroup
  and mount flags, and a reachable native Vault TCP endpoint denied from the
  sandbox with ENETUNREACH. Both pre/post-reset legitimate reads returned 200 with
  matching private-oracle hashes; cross-scope requests returned 403. Those two
  calls took 152.13/145.47 ms; this is not a cohort or a latency-gate pass.
- [Native faults](evidence/pr11-faults.json): missing signing key, actual runtime
  pids-limit drift, two competing resets, and real checkpoint-path failure after
  an independently observed running PID. Failure cleanup removed the exact
  workload and retained the incomplete generation as unverified.
- [Unit results](evidence/pr11-unit.txt): real signatures, schemas, transitions,
  immutable identities, rollback detection and OOM representation handling.

The integrated run reset a sandbox in 3100.31 ms. Reset includes retirement and
creation; it is not a termination-latency result or a 100-trial acceptance test.
The native suites overlapped and all timings are local observations.

A second integrated observer failure compared plaintext responses to the
ciphertext storage file; the corrected probe uses `plaintext-oracle.json`, keeps
only response/oracle hashes in public evidence and measures elapsed time directly.
Both observer failures and the initial metadata refusal remain in `evidence/`.
Earlier smoke/fault reports predate the final timestamped registry schema and
additional native-start observation; they are historical, not current evidence. Full product acceptance, full network matrix,
standard Linux, off-system custody and both decapitation outcomes are NOT TESTED.
The existing G16 latency failure remains unresolved.

Independent PR11 review reran 100 unit, 38 integrated and 12 fault checks, then passed 13 additional target-substitution and post-stop/removal persistence checks. It verified 47 signatures and all 67 source hashes. Three deployments were cleaned; one extra-fault teardown used an explicitly recorded exact-owned emergency removal. See [review](reviews/pr11-independent-review.md) and `evidence/pr11-independent-*.json`.
