# CHAKRAVYUH latency investigation — 26 October 2026

**Status: investigation complete; engineering direction awaiting owner review. Product acceptance remains INCOMPLETE.**

Product source was frozen at `5e1822e36a76afd64a23b5e3c56ebfafec1796ae`. This report builds on the completed technical inspection and does not repeat the repository review. Production source, policies, resource limits, cryptographic mechanisms and acceptance thresholds were not changed. Observation scripts and temporary fixture configuration were used; no paid/model calls, dependency installations, PRs or live deployments were made.

## Executive findings

**CONFIRMED:** The ordinary encrypted-resource path is expensive because it performs many sequential authorization, credential-lifecycle and durable database operations. Encryption arithmetic and policy evaluation are comparatively small. There is no single 150 ms computation to replace.

Two runs without detailed span tracing measured protected single-request p95 of **189.631 ms and 170.202 ms**, versus baseline **9.610 ms and 9.760 ms**, respectively. Each value covers 240 measured requests: 40 on each of six equally weighted read/update routes. These smaller diagnostic cohorts do not replace the retained 12,000-request qualification, whose protected/baseline p95 remains **152.273248/8.784702 ms** and whose **G16 result remains FAIL**.

A separate, correlated instrumented run partitions the mean protected request of **131.175 ms** into approximately **54.865 ms of Vault calls**, **35.552 ms of authorizer database calls/pool acquisition**, **15.431 ms of policy calls**, and the remaining transport, business execution and Python work. These are exclusive client-timeline allocations. They are not component p95s added together.

**UNKNOWN:** The old 152.273 ms percentile cannot be retrospectively assigned an exact component breakdown: that historical cohort lacks these request-linked spans. The new observations explain the current path and its dominant costs; they do not manufacture an exact explanation of a particular historical sample.

The 20% overhead target is **not demonstrated and is not plausibly reached by transport tuning alone on this environment**. Whether a substantially different, equally secure protocol can meet it remains **UNKNOWN**. This investigation supplies evidence for comparing designs, not permission to relax controls.

## Five findings ranked by impact

| Rank | Finding and confidence | Evidence and implication |
|---|---|---|
| 1 | **CONFIRMED — one-use Vault credential lifecycle is the largest ordinary-request category.** | T2 single-request mean: grant creation 22.639 ms, Transit call 15.780 ms, revocation/verification calls 16.447 ms. Native T1 Transit backend processing averaged only 0.070 ms. Token storage, consumption and verified closure matter more than encryption arithmetic. |
| 2 | **CONFIRMED — numerous database transaction boundaries impose a substantial serial cost.** | Authorizer: 36 SQL executions/18 commit calls per read; 37/19 per update, plus one business execution/commit. One final guard commit follows response output. T2 pre-output authorizer commit time averages 20.981 ms; SQL-call time 14.271 ms. Native samples link commit waits to WAL synchronization. |
| 3 | **CONFIRMED — higher concurrency introduces quota throttling and admission queues.** | In T2 at concurrency four, admission waiting averages 65.201 ms per attempted request; the authorizer accumulated 13.976 seconds of cgroup throttling over the phase. Five requests returned 429. U2 also throttled without detailed tracing, so this is not solely an instrumentation artifact. Aggregate throttle time is not additive request latency. |
| 4 | **CONFIRMED — policy transport costs far more than policy evaluation; Vault pooling already works.** | T1: 720 linked policy calls at concurrency one averaged 5.289 ms each; OPA's handler averaged 0.148 ms and query evaluation 0.107 ms. Vault reused an existing socket on 1,519/1,543 measured calls. “Pool Vault connections” is largely already implemented. |
| 5 | **CONFIRMED — topology, readiness and observation overhead materially affect interpretation.** | Pressure-enabled requests add guarded networking and a finite TLS database executor. A four-request same-principal burst exceeds its two-request budget. Cold requests sent after container-running observation but before path readiness produced 12 baseline 503s; a separate readiness-qualified cold run had 24/24 exact responses. Neither fast denials nor corrected trials erase failures. |

## Measurement contract and provenance

Nine native run attempts retained **8,260 client observations**, including warmups, first-route observations, cold/second requests and calibration. There are **114 HTTP 429 responses and 12 HTTP 503 responses**, all retained. The other **8,134 observations were 200, exact and complete**. Two of these attempts stopped before business-request measurement; their exceptions, artifacts and cleanup remain recorded.

The 8,260 count is the diagnostic client's ledger, not a claim to enumerate every bootstrap/login/health/telemetry call made by fixture libraries. Setup/native logs are retained separately. No benchmark samples were retried or removed. The original failed qualification and live-model evidence were preserved.

All runs used pinned repository tooling and images, the existing Docker Desktop engine, unique projects/instance labels and exact owned resources. Native suites were serialized under the shared lease. Every run's original plan/run signatures and captured artifact hashes were checked. Exact instance container/network absence was rechecked after all runs. Source remained unchanged and Git was clean through the last native run; only this requested documentation was written afterward.

The environment reports WSL2 Linux `6.6.87.2-microsoft-standard-WSL2`, Docker Engine 28.4.0 and cgroup v2. Image versions include PostgreSQL 17, Vault 2.2.1, OPA 1.21.4 and Envoy 1.40.1, pinned by digest in the source. Actual image IDs are retained in private run manifests. Standard Linux and independently controlled evidence storage remain unavailable.

The client uses fresh TLS connections for both variants, a preconstructed TLS context, the same six workload definitions, the same record schema and matching business fields. Its latency timer covers connection establishment through bounded response-body read and byte hashing; TLS-context construction, request JSON encoding, response JSON/oracle comparison, connection close and trace spooling are outside that timer. Baseline private-note values are distinct by design. Updates repeat the same complete synthetic record in both variants. Variant order alternates by route. Five warmups and one first-route observation are retained separately for each block. Concurrency1,2,4 uses bounded closed-loop workers; homogeneous route blocks intentionally expose per-principal contention. This is not a production-population traffic model or a throughput/saturation certification.

Temporary observations included PostgreSQL I/O timing, Vault telemetry, diagnostic correlation headers, Envoy log fields, optional OPA console decision logs, Python span wrappers and private trace-output mounts. These mounts contain diagnostic metadata, not keys or business payloads; this instrumented deployment is not an isolation acceptance test. No durability setting, admission limit, role, native capability check or revocation condition was bypassed. The observer token has only metrics/profile access; the first child-token attempt was revoked with bootstrap root and failed, and the corrected observer is a narrowly scoped orphan token. No application received that token.

See [evidence/measurements.json](evidence/measurements.json) for exact run IDs, source/configuration/harness hashes, all cohort statistics, all failures and private raw references. [The evidence guide](evidence/README.md) defines what is and is not independently verifiable from this repository extract.

## Headline results without detailed tracing

| Run | Concurrent requests | Protected mean / p95 ms | Baseline mean / p95 ms | Exact complete responses |
|---|---:|---:|---:|---:|
| U1 | 1 | 132.530 / 189.631 | 7.569 / 9.610 | 480/480 |
| U1 | 2 | 140.143 / 188.163 | 13.300 / 49.317 | 480/480 |
| U1 | 4 | 278.131 / 379.078 | 30.933 / 84.817 | 480/480 |
| U2 | 1 | 121.690 / 170.202 | 7.253 / 9.760 | 480/480 |
| U2 | 2 | 139.212 / 175.033 | 13.743 / 45.988 | 480/480 |
| U2 | 4 | 344.448 / 462.091 | 36.207 / 85.771 | 480/480 |

Every listed U1/U2 measured request was 200/exact/complete. Each cell covers 240 observations per variant/concurrency. “Without detailed tracing” still includes common counter/log configuration: PostgreSQL I/O timing, Vault telemetry and Envoy diagnostic log fields. Its overhead relative to completely stock configuration was not isolated.

Do not pool these cohorts with the original 1,000-per-route qualification or report their larger-concurrency percentage overhead as an improvement. The baseline also becomes slower under CPU quota and same-row update contention. A slower baseline does not make protected work faster.

## Non-overlapping critical path

T2, concurrency one,240 protected requests; all succeeded. Every client interval is partitioned exactly once, with nested downstream service work replacing its parent transport interval. Durations are clipped at response output so cleanup after output is not charged as pre-response work. Shared kernel boot IDs and monotonic-clock anchors were verified. Unattributed transport/Envoy/client time remains a residual; it is not silently called Envoy CPU.

| Exclusive category | Mean ms per request |
|---|---:|
| Vault: create scoped grant | 22.639 |
| Authorizer: commit calls | 20.981 |
| Vault: revoke/verify calls | 16.447 |
| Vault: full Transit call | 15.780 |
| Three OPA calls, including their transport | 15.431 |
| Authorizer: SQL calls | 14.271 |
| Other authorizer work | 7.414 |
| Observed inbound TLS | 6.386 |
| Remaining Envoy/client/network interval | 3.520 |
| Remaining business transport | 2.204 |
| Client TCP/TLS connect | 2.089 |
| Business: commit | 1.521 |
| Other business work | 1.234 |
| Business: SQL | 0.924 |
| Authorizer: DB pool acquisition | 0.301 |
| Business: pool acquisition | 0.021 |
| Admission-slot waiting | 0.013 |
| **Total** | **131.175** |

The table sums to 131.175 ms before rounding. Policy-call time includes its TLS/transport; Vault-call time includes its transport. Business work observed inside an outbound call is charged to business, not counted again under the caller. Native Vault internals, SQL waits, CPU profiles and operation-level inclusive spans are drill-down evidence, not extra rows to add to this table.

[Request timelines](request-timelines.md) contain actual individual read/update examples, absolute ordering relative to client start, nested intervals and the full exclusive timeline. The selected requests are near each route's median; they are illustrations, not replacement samples. All 3,600 instrumented measured request partitions are retained in the compressed research extract, including failed attempts.

## What the synchronous work does and why it exists

| Operation | Necessity in the current protocol | Measured cost / frequency | Change risk |
|---|---|---|---|
| Client and service TLS | Authenticate peers and protect transport | Normally seven fresh TLS connections across client, gateway, two authorizer stages, business and three policy calls; Vault is mostly reused. T2 visible inbound TLS6.386 ms and client connect/TLS2.089 ms, with other TLS inside policy/business/Vault calls. | Reuse must preserve certificate/endpoint identity, deadlines, complete-response checks and failure handling. |
| Edge live session guard | Check current principal/family/credential state and hold revocation fences | Five live SQL queries inside the guard; edge totals 8 SQL/3 commits, including durable admission and policy evidence. | Cached permission or released fences can permit access after revocation. |
| Execution live guard | Recheck independently after gateway admission and hold the fence through output | Another live guard; admission waiting is near zero at concurrency one but material at four. | An earlier edge result cannot authorize a later effect by itself. |
| Three OPA decisions | Verify finite permission at edge, executor and business boundary | T1 query evaluation 0.107 ms/call; entire call 5.289 ms/call. | Removing a decision changes a boundary; prepared-query/transport reuse is distinct from caching authorization results. |
| Durable admission/policy outbox | Record permission to attempt work before output | Four audit rows per normal request, in separate guarded/admission and policy transactions; included in SQL/commit costs. | A memory-only queue can lose acknowledged security evidence on crash. |
| Register operation and recovery journal | Associate live session lineage with resources; make partially issued authority recoverable | `begin_operation`;5 journal updates/read or6/update; `finish_operation`. Journals contribute repeated control-DB commits. | Combining boundaries can create a grant that recovery cannot discover or close. |
| Native DB capability preparation | Bind one effect to role, resource, action, payload and live operation; serialize with cancellation | Durable capability insert, locked preparation and payload binding. | Releasing the preparation lock too early permits containment/issuance races. |
| One-use Vault grant | Scope encryption/decryption to this resource and operation | One create call, mean 22.639 ms in T2. Native service-token/storage costs explain much of the wait. | Reusable broad decrypt credentials increase authority and change compromise consequences. |
| Actual business effect and receipt | Execute real SQL and commit an independent receipt with the effect | One function execution and commit; T2 business SQL0.924 ms/commit 1.521 ms averages. Pressure mode moves this into the trusted finite executor. | Application assertions alone cannot establish completion or fencing. |
| Fence and verify receipt | Close native capability authority and match result/action/resource/digest | `fence` runs twice in the normal path, including idempotent cleanup; included in authorizer SQL/commit costs. | HTTP closure or reusing an unverified old result does not prove native authority closed. |
| Transit operation | Encrypt updates before execution; decrypt reads only after receipt validation | Entire call 15.780 ms in T2; actual Transit backend mean 0.070 ms in T1. | Key/plaintext caching or local decryption moves the confidentiality boundary. |
| Verified Vault revocation | Prove administrative lookup authority, revoke target, verify absence, prove authority again | Normally four calls; additional lookup after observed tainted-entry state can add a5 ms poll delay. T2 call category 16.447 ms. | Accepting any 403 as successful revocation can confuse lost verifier authority with target invalidity. |
| Finish, output, release guard | Persist closure, emit only verified fields, retain shared fence through output | Remaining journal/operation commit before response; final read-guard transaction ends after output. | Responding before durable closure changes the guarantee the caller receives. |

These costs overlap at the operation level. For example, `ResourceAccess.prepare` contains journal commits and Vault calls; its inclusive duration must not be added to them.

## Vault: persistence and credential lifecycle, not expensive cipher arithmetic

**CONFIRMED:** Native audit request/response pairs are linked to client Vault spans using a random diagnostic header and native request UUIDs. The raw logs remain private because Vault audit material may contain sensitive metadata. The research extract includes durations and non-secret links only.

In T1's concurrency-one phase, native telemetry recorded 278 token creations (276 protected first/warm/measured requests plus two controller logins),3,369 Raft log-store operations and 3,370 commits. Average token-create metric:13.359 ms; storage put 5.392 ms; delete 4.790 ms; Raft log store 2.784 ms; audit request/response logging 0.254/0.284 ms. These timers nest and include asynchronous cleanup: **they must not be summed into a per-request total**. Nor does every storage operation map exclusively to a single synchronous call.

The Transit route metric averaged 0.070 ms across 276 calls. Its much larger client span also includes token checks/consumption, auditing, transport and scheduling. A10-second Vault CPU profile collected 1,090 ms of CPU samples, including Raft/Bolt persistence, audit processing and runtime work; it does not measure blocked wall time. Vault had no measured cgroup throttling in these phases. The observed result is inconsistent with cipher CPU being the principal single-request bottleneck.

HashiCorp documents token-create/store timers in milliseconds and service tokens as carrying storage/lifecycle costs; these are vendor semantics, not promises about this deployment's speed. [Authentication metrics](https://developer.hashicorp.com/vault/docs/internals/telemetry/metrics/authn), [storage metrics](https://developer.hashicorp.com/vault/docs/internals/telemetry/metrics/storage), [audit metrics](https://developer.hashicorp.com/vault/docs/internals/telemetry/metrics/audit).

## PostgreSQL, locks and evidence

**CONFIRMED:** `fsync`, `synchronous_commit` and `full_page_writes` remained on. Native control/protected DB observations show WAL synchronization, not large business-data reads, as the important observed storage wait. T1's concurrency-one control DB accumulated 5,927.722 ms across 5,868 WAL syncs; protected DB1,416.546 ms across 1,367 syncs. These totals include background evidence work, warmups and other phase activity. They are not separate costs to add to request spans.

In P1,395 fully enclosed native activity samples were linked by database, backend PID and polling interval to 237 measured request traces. Of these,321 showed `WalSync` inside client commit spans,35 `WALWrite` lock waits inside commit spans, seven `WalWrite`, and five baseline transaction-ID waits inside SQL spans. A10 ms polling cadence misses many short waits: sample counts are **not percentages of wall time**. Query/commit client spans also include driver work and scheduling; at high concurrency, a slow client span does not prove equally slow SQL execution.

The collector signs and stores evidence asynchronously after durable outbox admission. It shares the control database and disk activity with authorization. There are four normal audit events per protected request, in addition to resource journals. **HYPOTHESIS:** collector/outbox contention contributes to some tails. Its exact marginal cost was not isolated by disabling evidence, because doing so would change the workload and evidence guarantees.

Native sampling itself adds read-only transactions to `pg_stat_database`. Those transaction counters must not be interpreted as product-only transaction counts. PostgreSQL statistics can also lag; the source/trace counts establish the 18/19 authorizer commit calls, not a claim that every call independently flushes WAL. PostgreSQL documents the relevant wait/statistics semantics and the distinction between synchronous durability and asynchronous commit. [PostgreSQL 17 statistics](https://www.postgresql.org/docs/17/monitoring-stats.html), [WAL settings](https://www.postgresql.org/docs/17/runtime-config-wal.html).

## OPA, TLS and connection reuse

**CONFIRMED:** T1 has 2,157 measured OPA decisions linked to their native metrics; none is missing. At concurrency one the mean server handler/evaluation are 0.148/0.107 ms, while its caller waits 5.289 ms. At concurrency four the mean caller waits 9.954 ms while the handler remains 0.147 ms. Transport, handshake and caller scheduling dominate this gap; it cannot all be assigned to network propagation.

OPA console decision logs were enabled only in traced configurations, allowing response decision IDs to link native timers without adding forbidden query parameters. The deployed API authorization policy requires no query parameters. It was not weakened to request `metrics=true`. [OPA decision logging](https://www.openpolicyagent.org/docs/management-decision-logs) and [timer definitions](https://www.openpolicyagent.org/docs/rest-api) document the mechanism; the durations above are CHAKRAVYUH observations.

Vault transport reuse was 98.44% at concurrency one in T1. Its pool intentionally expires connections after 30 seconds of life,2 seconds idle or64 uses, and checks response completeness. T2 issuer-lock and pool-slot waiting average only a few microseconds at concurrency one. These locks are not the observed baseline 150 ms cause. Policy/business HTTP paths still use fresh connections. Improving those transports is a credible candidate, but its speedup and failure safety remain untested.

## Concurrency, cold behavior and environment

**CONFIRMED:** U2's authorizer has no cgroup throttling in the concurrency-one phase,0.764 seconds at two, and 11.825 seconds at four. T2 has 0,3.185 and 13.976 seconds respectively. These are aggregate quota counters, not time lost by every request. The authorizer's configured 0.5 CPU allowance is a repository deployment choice; it is not inherently a WSL2 defect. Kernel documentation defines CPU quota and throttle counters. [Linux6.6 cgroup v2](https://www.kernel.org/doc/html/v6.6/admin-guide/cgroup-v2.html).

Pressure mode kept the application's database credentials/mounts absent and used the finite Unix TLS executor. P1's120 protected requests at concurrency one averaged 142.414 ms, p95179.748 ms;120 at concurrency two averaged 178.031 ms, p95216.909 ms. All 240 succeeded. At concurrency four,108/120 returned 429 under the same-principal limit. The all-attempt mean 86.572 ms is **not an improvement**: most work was refused. These separate topologies/cohorts do not establish a causal 10 ms Pressure Shield overhead.

The first cold probe tested “container running plus 0.5 seconds,” producing 12 baseline 503s with Envoy upstream-connection-failure flags. Ten of the 12 baseline 503s have matching retained Envoy UF entries; two have no matched captured gateway entry. All 12 client observations remain. Its six protected process-first requests succeeded. A separate probe verified TLS listeners, waited 6 seconds for route/DNS recovery, and observed changed native PIDs with unchanged IPs. All 24 first/second requests succeeded. Protected process-first mean 165.554 ms versus second 128.825 ms; baseline 11.856 versus 8.369 ms, six observations per cell. **UNKNOWN:** the precise split between listener startup, gateway connection recovery and DNS behavior in the original failure. These are warm-disk, restarted-process observations, not machine-cold storage measurements.

**UNKNOWN:** no standard-Linux counterfactual or Windows host/storage tracing exists to quantify a WSL2/Docker Desktop penalty. Measured roughly 1 ms PostgreSQL syncs and multi-ms Vault storage operations are costs on this environment. They do not prove how much another host would save. Host pressure/disk counters and owned-container CPU/I/O/memory snapshots are retained; unrelated workloads were not inspected or disturbed. OPA's minimal image lacked the shell used for cgroup capture, so its corresponding container counters are missing, not assumed zero.

## Instrumentation uncertainty

U1/U2 protected concurrency-one means are 132.530/121.690 ms; T1/T2 means 132.024/131.175 ms. Tracing cannot be assigned a fixed overhead from these separate runs. At higher concurrency both CPU quota effects and observer cost matter, and traced runs produced six 429s absent from the two untraced cohorts.

A same-fixture off/on/on/off calibration retained 544 observations,384 measured, all 200/exact. Two representative routes used 12 samples per block/variant at concurrency one and four. Protected means were 137.505 ms off versus 124.290 ms on at concurrency one, and 324.216 versus 313.787 ms at four. Baseline means were 9.240/9.885 ms and 15.332/25.131 ms respectively. The negative protected wall-time difference is **not a tracing speedup**; this bounded calibration does not resolve a stable wall-time overhead amid temporal variation. Wrappers, OPA decision logging and common counters remain present in its off state, so it measures only incremental span recording.

Use U1/U2 for headline latency and traced runs for supported attribution/ranking. Do not subtract a negative calibration difference, claim zero observer overhead, or treat an instrumented p95 as the original qualification p95. **UNKNOWN:** a precise correction factor, especially near quota saturation.

## Target and benchmark readiness

The historical 8.784702 ms baseline permits only 10.5416424 ms protected p95 at 20% overhead. Moving152.273248 to that value requires about 93.08% reduction. Current evidence does not support such a reduction from small changes. Even a hypothetical removal of all 54.865 ms of T2's mean Vault-call time leaves about 76.310 ms of mean work; that is an illustrative bound, not a permissible design or a predicted p95.

**CONFIRMED:** the framework can measure matched finite business latency, exact response checks, native outcomes, fault scenarios and source-linked evidence. **UNKNOWN/NOT TESTED:** a complete first product benchmark satisfying every locked cohort and platform/custody requirement. These diagnostics are reduced-count, component-specific, closed-loop runs with observation configuration. They do not constitute all-seven-layer integrated acceptance, a throughput benchmark, a production failure rate or a NIST/MITRE/OWASP certification.

Credible benchmark reporting must name topology, concurrency/population, quotas, warm/cold state, observer configuration, sample counts, status denominators and exact source. Keep the existing G16 failure and other open gates visible. The remaining live-provider confirmed-response shortfall, unavailable standard-Linux/independent-custody checks and unexecuted regression inventory are not closed by this investigation. No new provider evaluation was attempted.

Candidate approaches and the evidence required before choosing one are recorded in [research-and-options.md](research-and-options.md). No optimization, architecture selection or threshold change is approved by this report.
