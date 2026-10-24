# PR13 author self-review — R1 correction in progress

Base: approved PR12 merge `f513eaab087cf77def1693ae0cdb7bae439ad942`.
Branch: `feat/13-pressure-shield`. No independent approval or merge yet.

The pre-change native memory-allocation test produced a real database cgroup OOM
kill and one sibling503/20. Arbitrary SQL access was therefore removed from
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
91 integrated native checks. Shared-component regressions passed.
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

All69 legacy-backup checks passed at frozen source revision
`e271dc5581374ebf296c21d2c90837eb46310e6e`, including exact6/6/5 restores in
35.443/34.054/35.055 seconds and six-deployment cleanup. All six primary/regression
source maps match that Git revision. Verified21 backup audit signatures and the
network registry's12 signatures against actual custody/checkpoints.

The subsequent source change is only backup_probe's per-response timing observer:
measure monotonic elapsed milliseconds instead of labeling returned headers as
latency. Recovery and enforcement code are unchanged. The original report remains
`pr13-backup-pre-observer-correction.json`; its per-response latency field is invalid
and is not used for quantitative proof. Full native Pressure Shield plus three real
backup-observer requests were then run at the corrected source; their passing
results are recorded below. Unit127 passed again.
See `pr13-self-source-provenance.json` for explicit old-source attribution.

Final self-review: PASS after measurement-only correction. All127 unit/local TLS
and91 native checks passed at85 unchanged current source hashes. The final drill
took26.544s with500 budget refusals/462 policy denials/38 permitted reads and43/43
exact legitimate responses. Native pressure preserved30/30 Trap-sibling and29/29
compromised-service sibling reads. The actual2,566-record bundle, checkpoint,
public key, all three corrected observer correlations and source/fresh registry
custody verify. Recovery returned source200/restored403 for the same old token;
both deployments cleaned. No blocking author finding remains for the scoped
component. Separate review is required before merge. Full G16 remains FAIL;
complete product cohorts, continuous ingestion/crash reconciliation, native Linux
and independent custody are not claimed.

Independent review at e7c4db3 returned REQUEST CHANGES (R1/P1). Its127 unit and91
native checks passed, but two actual session-saturation probes admitted eight
streams from one stolen credential and blocked operator revoke/health, sibling
whoami and login with SSLEOFError. Native family remained active; after stream
expiry, revoke200/zero operations and sibling200 recovered. This current local
failure is not covered by an external deferral. Initial review/failure retained.

Correction now bounds long streams to two per native principal and three globally,
retaining the eight-worker listener. Attribution uses a short live guard; operation
creation and every emitted frame recheck fences. Leases release after actual
transport close, including exceptions. Budget rejection is durably correlated429
or503/unknown if its audit cannot commit. Extend-stream errors now enter transport
cleanup before acknowledging the registered operation. The pre-output commit-fault
test accepts only the existing disconnect or an exact503 registry-unknown response.
127 unit checks pass; comprehensive native admission/revocation/continuity proof
and independent re-review are pending. Do not merge yet.

First R1 correction native run: original eight-stream case now yields two active
streams/six correlated429 responses, and real operator revoke succeeds in130.661ms
with unrelated work continuing. This is one observation, not a gate PASS. The
full regression FAILED later: eight racing admissions produced two real streams,
five429 and one503/unknown. Preserve this failure and investigate the pre-budget
registry guard/audit workload; do not call the whole correction accepted yet.

After the initial racing503 failure, quota attribution was separated from output
admission: Registry.budget_principal uses fresh native locked identity checks
without a redundant pre-budget admission audit. begin_operation and every stream
frame still reauthorize; no cached identity grants work. The refined native
stream-capacity run passes44 checks, including races, actual revocation/legitimate
continuity, error/EOF/expiry release, aggregate capacity, audit failure and signed
denials; owned cleanup is empty. Report pr13-r1-stream-capacity-self.json.
Current-head unit/shared integration checks and independent re-review remain
pending; R1 is not yet marked independently closed. No merge or push of this fix.
The owner also supplied an app cybersecurity restriction notice; PA-02/FW-15
records the separate platform follow-up. No bypass or access application attempted.

Resumed PR13 closure checks: all36 session regression checks pass, including100
real active-stream closures. The44 stream-capacity and36 session source maps
match Git revision3490d14 exactly; their actual retained bundles verify221 and
additional observed session records against real keys/checkpoints. No enforcement
code changed after those tests. Only the owner-authorized AGENTS.md expansion
required an acceptance metadata update: its source hash and the enclosing contract
pin changed; every other contract field, both locked specification digests and all
20 target thresholds remain identical. The original29 digest-related unit errors
are retained; after the pin update all127 unit tests pass, including source/contract
tamper rejection. Native full Pressure Shield/recovery is running at the final
source. An unrelated pre-existing .gitignore addition for .openforge is preserved
and will not be staged, committed, inspected or used to bypass platform controls.

Final observed full pressure/recovery rerun (completed at the checkpoint): PASS,
88/88 native checks at current source,1,000 actions in23.879s with40/40 exact
legitimate parallel reads and real correlated429 refusals,2,523 signed records and215
native receipts,86 source hashes,customer_a source200/restored403 for one still-valid
old token,both deployments cleaned (project chakravyuh-pressure-79f3c338,
17:49:56Z-17:56:24Z,EXIT=0; evidence /tmp/chakravyuh-pr13-final-rerun.json). The
earlier run (project chakravyuh-pressure-6495b16e; /tmp/chakravyuh-pr13-r1-final-pressure.json,
component_result FAIL) failed only machine_speed_legitimate_parallel_work_exact: one of41
legitimate reads returned503 on the trusted independent-fence path
(authorization_server.py:106, "backend result disagrees with independent effect proof"),
with native protected-DB lock-timeout and capability-denied events in the same window and
the response failing closed (0 out-of-scope bytes). This is a CONFIRMED low-frequency,
load-dependent availability ceiling, NOT a merely cosmetic flake and NOT a proven single-cause
anomaly; the exact causal chain is UNRESOLVED. CONFIRMED observations are kept separate from
HYPOTHESES in LIMITATIONS.md (a tracked root document); the failed run is retained and NOT
marked passing. We do NOT claim the OOMKilled:true business-a state flag caused this503
(no evidence ties them together). 127 unit tests pass at this source. R1 is corrected in code
and verified by the native stream/session regressions plus this observed full run, but R1 stays
open until a genuinely separate qualified reviewer signs off the exact pushed head. G16 full
overhead remains NOT TESTED (deferred PR22/23); product acceptance, native Linux and
independent custody are not claimed. On owner instruction the closure work is now committed
and pushed for independent review; merge is performed only if that review of the exact pushed
head is clean. No PR14 in this pass.
