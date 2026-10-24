# PR13 author self-review — in progress

Base: approved PR12 merge `f513eaab087cf77def1693ae0cdb7bae439ad942`.
Branch: `feat/13-pressure-shield`. No independent approval or merge yet.

The pre-change native memory-allocation test produced a real database cgroup OOM
kill and one sibling503/20. Arbitrary SQL access is therefore being removed from
untrusted applications, with a finite authenticated interface in the trusted
executor. Native role/resource/capability checks, receipts and independent Vault
fences remain required. This changes where database login credentials live; no
mock database or simulated success is introduced.

Findings and current disposition:

1. Client-selected PostgreSQL timeouts were not an adversarial resource boundary.
   The finite RPC correction has passed actual encrypted read/update, 30-entry
   scope-matrix, malformed/forged request, wrong-service genuine capability,
   one-use/replay, native lock cancellation/rollback and post-revocation checks.
   The corrected integrated run also passed resource pressure and recovery.
2. A whole-request deadline exposed Python's attempt to use IPv6 for actual
   IPv4-only local upstreams. Both matched Envoy listeners already use V4_ONLY;
   Python internal clients now select AF_INET while preserving tested IPv6
   firewall denial. The initial503 and corrected200 diagnostics are retained.
3. Added bounded HTTP status/request-line and header parsing in both directions,
   asynchronous bounded TLS acceptance, and absolute socket deadlines. Real
   local TLS tests cover stalled handshakes, dripped headers/body, oversized
   headers and finite DNS admission. The DNS test also checks for late HTTP
   effects after releasing the deliberately stalled resolver.
4. HTTP/1.0 internally detaches a connection before response-body completion;
   preserve its deadline through body reads. Keep the genuine five-second
   revocable stream and bounded authenticated evidence export operational.
5. An observer used the request helper's third return value as latency, although
   it is headers. Corrected explicit monotonic timing; original failure retained.
6. The combined fixture initially omitted Trap Chamber registry initialization.
   Add fresh registry creation before resource/lifecycle tests and on fresh
   recovery; never adopt old live sandbox instances.
7. The initial RPC listener shared
   workers between scopes. Each application now mounts only its own socket; two
   workers per listener and exact mTLS scope checks reserve B capacity while A
   is occupied. The occupied-A/legitimate-B test passed.
8. Budget attribution now filters invalid/revoked/expired/disabled native rows
   before spending principal quota, then always reauthorizes under live locks.
   Native revoked-token retry versus fresh-family continuity passed.
9. Native BuildKit history confirms missing parent extraction snapshots. Build
   each unique image once instead of duplicate concurrent evidence/session
   builds. An actual unique-image build succeeded; no broad cache prune.
10. Failure to persist a denial returns503/unknown rather than claiming a durable
    correlated429. All observed protected response correlations reconcile with
    the actual signed bundle and native receipts in the successful self-run.

127 current unit/local TLS and build-orchestration checks have passed, along with
88 integrated native checks. Shared-component regressions remain in validation.
G16 remains an open measured failure, and
standard Linux, independent storage, complete crash reconciliation and full
product cohorts are not claimed as passed.

Additional native findings retained before push:

- The exploratory paired run completed all 1,200 measured requests and retained
  p95 155.165 ms protected versus10.197 ms baseline (1,421.617% overhead): FAIL.
  Native Vault audit profiling recorded six matched calls per sampled read;
  their summed native pair durations were23.816–28.400 ms within total HTTP
  times127.888–135.756 ms. This is explanatory evidence, not a complete phase
  decomposition or a passing full G16 cohort.
- A complete pressure run passed85 checks and5,214 signed-record reconciliation,
  then recovery failed when the temporary16MiB host-port probe was OOM-killed
  during OCI initialization. Raising only that disposable startup probe to32MiB
  produced real running state and13 published ports. Workload quotas and benchmark
  resources are unchanged. Failed and positive native reports are retained.
- A later 1,000-action run completed in23.096s with506 budget refusals,453 policy
  denials and41 permitted reads, but one of41 legitimate reads received429.
  This is a failed continuity check. Review found preliminary edge success was
  emitted while its global admission lease was still held, allowing Envoy's
  immediate execution handoff to overlap it. The preliminary response is now
  sent only after the admission contexts commit/exit; execution still holds its
  own live fence through output. Global capacity remains3 with a bounded200ms
  wait for short handoffs. Fresh native verification passed38/38 legitimate reads.

The corrected integrated self-run now passes88 checks at85 unchanged source
fingerprints. Actual1,000-action duration21.485s with529 budget refusals,438 policy
denials and33 permitted reads; legitimate parallel38/38 exact. The revised
32MiB port probe also succeeded in actual fresh recovery. Customer_a restored
exactly, with source200/restored403 for one still-valid old token. Both deployments
were removed. `docs/evidence/pr13-pressure-self.json` and the127-test output retain
this scoped proof. Shared-component regressions and independent review remain
pending; earlier failures and G16 are not erased.

Shared regressions passed36 session,23 hostile database,76 reduced-count resource
and110 native network checks. All recorded source hashes match their files; legacy
harnesses intentionally enumerate81 inputs versus the integrated85. Network
cleanup verified. The resource regression logged a transient trusted-controller
connection-limit refusal and recovered; the future simultaneous broker/supervisor/
owner topology remains FW-12/14, not a claimed capacity guarantee.

Review also identified an existing backup-observer issue: business_lab.call returns
headers as its third value, while backup_probe labels it latency_ms. Backup
capture/recovery durations come from separate real timers and are unaffected.
Correct the per-response observer after the current frozen regression finishes;
retain original evidence and attribute any source-only observer change explicitly.
