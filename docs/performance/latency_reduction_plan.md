# CHAKRAVYUH latency reduction plan

**27 October 2026 — LP-00–03, LP-04 research and LP-05 merged. The owner reversed
PA-07 rejection and authorized pursuing 30-second scoped Vault token reuse.
The [v1.2 amendment](../../CHAKRAVYUH_Credential_Reuse_Amendment_v1.2.md) records
the specific risk exception; scope review and LP-04 integration are merged
(PR51/PR52). LP-06's finite quota comparison is complete; LP-07 continues.**

Owner approval supersedes the draft's general planning-only/stop language.
At this draft stage LP-04's changed protocol still required the amendment's
explicit evidence and review gates. It was later reviewed and merged (PR51/PR52)
under the owner's PA-10(a) decision; the original proposal below remains the
decision basis. Full acceptance and LP-07 qualification remain incomplete. See
the [execution record](execution.md).

Source inspected: `5e1822e36a76afd64a23b5e3c56ebfafec1796ae` on `main`. There is one worktree and no active feature branch. Existing performance research and the documentation-map edit remain uncommitted. This planning task writes only this document; it does not alter the historical reports, exported ZIP, source, tests, configuration or acceptance criteria.

## 1. Lead-engineer recommendation

Pursue three changes together: reuse authenticated connections, remove redundant database round trips and durable transitions, and evaluate moving Vault credential creation/closure from every operation to a tightly bounded session-family lifecycle. Keep Vault encryption/decryption, current authorization checks and native database enforcement on every sensitive request.

The existing trusted executor already performs cryptography. **Do not add another crypto service, Redis authorization cache, message broker or custom Vault plugin as the first solution.** Improve the existing boundary. A service rewrite or another framework does not remove the measured persistence costs.

The first changes preserve the current security protocol. Credential reuse is different: it changes what a stolen internal token can do. It must receive a concrete security decision and native proof before adoption. The phrase “do not compromise security too much” is not treated as authorization to choose an undisclosed weakening.

**Goal:** 10–20 ms end-to-end protected p95, with 30 ms as the proposed fallback p95 ceiling for the agreed normal workload. These numbers are engineering targets, not forecasts. A hard maximum of 30 ms for every request, including restarts, unavailable dependencies and overload, is not established or promised. Report maximum latency separately; do not silently interpret “worst case” as a guaranteed maximum.

**Recommendation for approval:** authorize the sequential work below, with LP-04 adopting a new credential protocol only after its explicit risk decision. If that decision is not accepted, continue the protocol-preserving improvements, but do not promise they will reach 30 ms. No implementation is authorized by this draft alone.

## 2. Evidence and what it actually supports

Read the [investigation](latency-investigation-2026-10-26.md), [timelines](request-timelines.md), [measurement ledger](evidence/measurements.json) and [research options](research-and-options.md) with this plan. CONFIRMED means measured or directly observed in source; HYPOTHESIS means a proposed mechanism or untested improvement; UNKNOWN means evidence is missing.

| Finding | Evidence | Engineering implication |
|---|---|---|
| **CONFIRMED:** Vault calls dominate the traced ordinary path | T2/C1 mean: 22.639 ms grant creation + 15.780 ms Transit + 16.447 ms revoke/verification = 54.865 ms | Changing only HTTP transport cannot remove credential persistence/consumption work. |
| **CONFIRMED:** authorizer DB work is another large serial category | T2/C1: 14.271 ms SQL + 20.981 ms commits + 0.301 ms pool acquisition | Fewer statements and compatible transaction boundaries deserve attention; a bigger connection pool alone does not. |
| **CONFIRMED:** policy execution is inexpensive relative to its call | T1/C1 caller 5.289 ms versus OPA handler 0.148 ms per decision | Reuse transport first; keep all three fresh decisions. |
| **CONFIRMED:** Vault sockets already reuse effectively | 1,519/1,543 calls reused in T1/C1 | Do not spend another PR implementing Vault pooling again. |
| **CONFIRMED:** concurrent requests encounter CPU throttling | U2/C4 authorizer throttle counter increased 11.825 s; p95 462.091 ms | Evaluate trusted-service capacity after reducing work; aggregate throttling is not a per-request cost. |
| **UNKNOWN:** exact WSL2 penalty, reusable-token Transit latency, achievable optimized p95 | No platform counterfactual or equivalent optimized prototype exists | Do not invent a 10–20 ms prediction or promise that Linux alone fixes it. |

The 131.175 ms T2 number is a mean whose exclusive categories sum once. The historical 152.273 ms and U1/U2 170.202–189.631 ms values are p95s from different cohorts. Do not subtract mean categories from a p95 or add component p95s.

Even removing the entire measured Vault category would leave approximately 76.310 ms of T2 mean time. Removing all authorizer DB time as well would leave approximately 40.758 ms. Neither removal is permissible; these illustrations show why the plan must address multiple categories. Required reduction from the historical p95 is approximately 80.3% to reach 30 ms, 86.9% to reach 20 ms and 93.4% to reach 10 ms.

The original G16 threshold remains **≤20% overhead over the matched baseline**. With the historical 8.784702 ms baseline its ceiling is 10.5416424 ms. Reaching 20 or 30 ms is not G16 PASS. A faster baseline after shared transport improvements must also be measured; it can make the relative target more demanding.

## 3. Security obligations and removable implementation choices

The locked specification and decision register were read in full. Sections 7, 17 and 22 require independent scoped key access, live authorization, revocation, isolation and reliable evidence. They do not prescribe a Vault child token per HTTP request, 18–19 authorizer commits, or HTTP/1.0 connections. This permits evaluation of simpler implementations; it does not prove alternatives preserve the same protection.

| Preserve | Candidate work to reduce | What must establish equivalence |
|---|---|---|
| Fresh identity, family epoch and credential validity at each sensitive boundary | Repeated client/server round trips for those checks | Same lock order, post-lock expiry checks and revocation races; no permission-result cache |
| Durable evidence of admission and policy decisions before protected output | Insert-then-update of the same audit row | Same fields, correlations, failure coverage and committed outbox semantics |
| Native effect capability and independent receipt | Repeating an already committed fence on the normal path | An internal committed proof, monotonic closure, no reopening, unchanged failure/recovery fencing |
| Discoverability of issued authority after any crash | Repeated journal transactions with no new external effect between them | Crash/recovery table proving no invisible grant, late issuance or premature closure |
| Vault ACLs, key isolation, encrypted storage and TLS | Per-operation token creation/destruction, if LP-04 is accepted | Explicit changed-token risk disposition, family revocation, denied direct/cross-scope access and native handle verification |
| Finite workload limits and legitimate-user isolation | Accidental throttling of trusted enforcement work | Matched capacity tests, abuse tests and declared total resource cost |

**Keep:** both edge and execution guards; the business policy boundary; principal→family lock order; output held behind the execution fence; one-use native DB capabilities; business effect and receipt in one transaction; vault availability fail-closed behavior; all seven functional layers; externally verified containment; durable outbox and signed evidence.

**Do not select:** cached authorization, plaintext/key caches in apps, broad reusable decrypt credentials, disabled `fsync`/synchronous commit, successful output before required closure, deleting failure samples, treating 429s as fast successes, blindly parallelizing dependent security steps, or replacing the baseline with a deliberately slower workload.

## 4. Code-level work identified

These references point to the inspected revision, not a hypothetical rewrite.

| Source | Current behavior | Concrete candidate |
|---|---|---|
| [`authorization.py`](../../chakravyuh/authorization.py), `request`, line 52; `Policy.decide`, line 80 | Creates and closes HTTPS for every policy/business request | Opt-in bounded transport leases; first apply only to OPA. |
| [`transport_budget.py`](../../chakravyuh/transport_budget.py), `HTTPSPool`, line 205 | Existing certificate/endpoint-bound Vault pool, finite waiters and deadlines | Reuse the established abstraction where compatible; do not build a second pool. |
| [`runtime/transport.py`](../../runtime/transport.py), `TLSServer`, line 31 | Worker and absolute deadline span an entire connection | Persistence requires per-request deadlines, bounded idle lifetime and connection/active-work accounting. |
| [`runtime/business_server.py`](../../runtime/business_server.py), `Handler`, line 21; [`runtime/authorization_server.py`](../../runtime/authorization_server.py), line 30 | Inherit default HTTP/1.0 behavior | Enable bounded HTTP/1.1 only after framing, deadline and worker-starvation tests. |
| [`sessions.py`](../../chakravyuh/sessions.py), `_locked`, line 80 | Five SQL calls; final call checks family expiry after credential lookup | Combine the final expiry evaluation with the final credential query, retaining database time and post-lock ordering. |
| `sessions.py`, `begin_operation`, line 131 | Repeats `_locked` while execution already holds a guard | Prefer a server-side registration function preserving checks; do not accept an arbitrary Python identity dict as authority. |
| `authorization_server.py`, `record`, line 44 | Audit INSERT immediately followed by context UPDATE in one transaction | One INSERT with complete context, preserving generic callers and older fixture schema support. |
| [`resource_access.py`](../../chakravyuh/resource_access.py), `prepare`, line 30 | Operation registration, then a separate `preparing` journal update | Insert initial operation context atomically with registration, before issuing downstream authority. |
| `authorization_server.py`, `handle_call`; `resource_access.py`, `close`, line 88 | `fence` runs after the business response, then again in `close` | Reuse only a successfully committed, executor-internal fence result on that same operation; errors still perform native fencing. |
| `resource_access.py`, `close`; `sessions.py`, `finish_operation` | Journal `closed` and `closed_at` are separate transactions | One checked terminal update after all required native closure succeeds. Recovery must use the same terminal transition. |
| [`resource_vault.py`](../../chakravyuh/resource_vault.py), `Issuer.issue` / `revoke`, lines 94/119 | Exact-resource, one-use grant; normally four closure calls | LP-04 evaluates family/resource/action-bound credential reuse inside the existing trusted executor. |
| [`runtime/resource-init.sql`](../../runtime/resource-init.sql), `business.perform` | Actual effect, one-use check and receipt are already one native transaction | Preserve this boundary; no need to replace it with application assertions. |
| [`runtime/session_server.py`](../../runtime/session_server.py), `deliver`, line 227 | Collector holds delivery transaction while communicating with evidence service | Measure contention before changing it. Async signing is already implemented; “make logging async” is not a new fix. |

The duplicate successful-path fence, separate terminal writes and initial-context write are candidates for **up to three fewer commit calls** in the present protocol. They are not three proven fsync savings. Audit-row fusion saves SQL round trips, not a commit by itself. Their individual latency benefits remain UNKNOWN until measured.

## 5. Sequential PR plan

`LP-*` identifies a planned component, not a reserved GitHub PR number. Each starts from the latest merged `main` only after its predecessor is merged and cleaned. No stacked branches, parallel implementations or unpaid substitute reviewer assumptions.

### LP-00 — Preserve the research and establish the comparison contract

**Component:** performance evidence and reproducible comparison harness. Publish the existing publication-checked extracts, this approved plan and a versioned measurement driver after independent review. The prior local consistency/secret scans were not an independent review. Preserve original harnesses and signed evidence. Do not rerun the general repository inspection or all unrelated acceptance backlog.

Use existing fixtures and pinned tooling. Add only the comparison support needed for per-PR before/after measurements, declared topology, fixed seeds, warm/cold separation and complete failure accounting. Archive the current uncommitted documents before moving them into the worktree; do not discard them to make `main` clean.

**Done when:** the public verifier passes, raw references remain valid, known-secret scan passes, and the comparison protocol below is independently reviewed. This is evidence infrastructure, not a latency improvement.

### LP-01 — Reuse OPA connections while preserving fresh decisions

**Component:** policy-client transport in `authorization.py`, using `HTTPSPool` and its existing tests. Give each policy client an endpoint/certificate-bound pool with explicit shutdown. Continue sending and validating each complete input and exact policy revision. No OPA decision caching, no `metrics=true` exception, no automatic replay.

**Security tests:** stale and half-closed sockets; extra bytes; truncated JSON; oversized headers/bodies; certificate mismatch; policy revision change; policy outage; absolute timeout including pool wait; cross-request header/state leakage; concurrent current versus revoked credentials. Use existing `test_vault_transport.py` behavior as coverage guidance, not a claim that Vault tests alone prove OPA correctness.

**Native regressions:** authorization probe and focused encrypted read/update paths, with DRONA unused/offline. Confirm fresh native OPA decisions per operation and new TCP/TLS connection counts.

**Evidence envelope:** approximately 15–16 ms mean spent in three policy calls, of which native evaluation is small. Only part is recoverable. **No end-to-end saving is promised.** Reject a pool that creates more waiting or new availability failures.

### LP-02 — Simplify the operation lifecycle without changing credential semantics

**Component:** `ResourceAccess`/registry operation lifecycle and its recovery adapter.

Implement the three specific candidates in section 4: initial context with registration; successful committed fence reused by close; atomic terminal journal/closed-at update. Keep one-use Vault tokens and their verified closure unchanged in this PR. A fence result is an internal immutable operation-bound object created only after commit, never an HTTP field or caller-supplied boolean. Recovery after process restart always reads/fences native state again.

Build the before/after crash table before edits: before registration; after registration; after capability insert; while preparation holds its lock; after parent journal; issuance with lost reply; after child journal; after business commit with lost response; after fence commit; after Vault closure; before/after terminal update; before output. Each point identifies durable rows, possible live authority, recovery action and externally permitted outcome.

**Native regressions:** resource, resource-fault, session and response verification; forged result, ciphertext substitution, held effect transaction, parent/child issuance ambiguity, double reconciliation, concurrent revocation and restart. Keep reachable positive controls. An unknown result must remain unknown.

**Done when:** normal request commit count decreases as intended, crash/revocation obligations remain true, and repeated matched runs support a useful improvement. If one candidate fails its proof, exclude it explicitly rather than removing its test or expanding the PR indefinitely.

### LP-03 — Reduce SQL round trips while retaining live lock semantics

**Component:** registry/query execution, including complete audit insertion.

First combine audit INSERT/context UPDATE and the final credential/family expiry query. Then implement finite server-side functions for live locking/registration if measurements justify the remaining round trips. Keep principal→family acquisition order and re-evaluate expiry after waiting for locks; do not rely on a statement-start timestamp before a long lock wait. Prefer `SECURITY INVOKER` where existing privileges suffice. If a definer function is necessary, use an unprivileged owner, qualified object names, safe `search_path`, explicit grants and no PUBLIC execute.

Do not combine the long-lived output guard and the separately committed admission outbox: committing that guard to make evidence durable would release the revocation fence too early. Do not merge control and protected databases or introduce distributed transactions as an incidental optimization.

Psycopg pipeline mode is a secondary option for genuinely independent known-input statements. It preserves server order but does not make dependent authorization results available sooner; do not blindly pipeline guarded effects before checking permission.

**Native regressions:** session renew/revoke/disable; credential expiry while blocked; principal/family concurrency; CSRF; SQL function privilege escape; audit disk/DB failure; current resource-fault controls. Compare client SQL time, native waits, calls, locks and commit count separately.

**Done when:** fewer round trips are observed without altered permission/expiry/recovery results. The 14.271 ms SQL category is an opportunity envelope, not an expected reduction of that amount.

### LP-04 — Decide and implement the bounded Vault credential lifecycle, only if approved

**Component:** cryptographic authority lifecycle inside the existing trusted executor, including its inventory and independent verifier. This is the principal architectural change; it is not an HTTP optimization.

**Preferred candidate to prototype:** a revocable service credential scoped to one `(family, epoch, resource, encrypt-or-decrypt)` use context, stored only in trusted-executor memory, with a proposed hard maximum lifetime of 30 seconds and no renewal beyond that lifetime. A fresh token is needed on expiry or family/epoch change. Vault enforces the exact path/action; the live registry and executor enforce the family/epoch. Vault metadata containing a family ID is correlation metadata, **not** a native family authorization rule.

On a warm request, use the existing TLS pool for one Vault Transit operation. Retain all per-request live guards, one-use DB capabilities, policy decisions, effect receipts and durable operation closure. Applications, DRONA and decoys receive neither the reusable token nor an encryption key. Reads still validate the independently recorded ciphertext digest before decrypting; updates still bind the encrypted payload to the actual native effect.

Provision separate versioned roles with exact paths and no wildcard, default policy, export, key administration or child-minting permission on these reusable leaf tokens. Do not silently change the existing one-use roles. Keep the existing service A/B issuer separation. Evaluate issuer-address binding as an additional restriction only if the pinned Vault supports it and the exact actual address path is verified. An IP range or mTLS transport certificate alone is not proof that a bearer token cannot be stolen or reused.

**Required lifecycle implementation:**

1. Persist an issuance intent and recovery parent reference before requesting a token. Serialize issuance with family revocation. Persist the returned accessor before making the token eligible for use. A lost issuance reply is unresolved authority, not permission to retry blindly.
2. Maintain a bounded inventory of current and retiring handles per family/epoch/resource/action. Cap active families, slots, issuance concurrency and waiters. Never evict an unverified live handle merely to free memory. Do not pre-mint for every possible identity.
3. Keep the execution guard through the last protected output byte. User/session revocation fences new work, drains existing native operations, revokes all affected handles and verifies closure with live positive controls before reporting complete containment. Do not wait for TTL as the revocation mechanism.
4. Treat renewal/rotation, timeout, controller refresh, restart and crash reconciliation as first-class paths. A restart loses in-memory tokens but must still find and revoke their durable accessor inventory. Ambiguous issuance may require revoking a known parent and its descendants; record collateral availability effects and verify recovery.
5. Do not silently move unlimited work into background refresh. Measure issuance, refresh, expiry and retirement traffic and their resource cost throughout long-running tests. Retain all requests that encounter them. Initial authorization/first use remains measured separately and also in session-weighted results.
6. Update `resource_lab.reconcile`, `response_lab.RevocationVerifier`, resource validation, recovery/backup paths and broker evidence consumers to distinguish operation completion from family credential closure. Do not make the old `vault_closed=true` assertion mean “still open but probably safe.” Version the internal evidence schema and retain support for interpreting historical records.

**Explicit risk decision:** a stolen one-use leaf presently permits at most its remaining permitted use, whereas a reusable leaf could permit repeated operations within its exact resource/action and lifetime until revoked. A token bypassing the executor does not automatically consult the session registry. This residual risk must be documented with reachable-path tests; TTL and network isolation reduce exposure but do not restore one-use semantics. A compromise of the complete trusted executor is already a trust-boundary compromise, but selective token theft remains a meaningful difference.

**Decision gate:** before enabling this protocol or merging it as the normal path, the owner and designated independent reviewer must approve the concrete threat delta, recovery protocol and evidence changes. Ordinary approval of safe transport/SQL work does not silently approve this delta. If it conflicts with a locked outcome, obtain a versioned scope decision or reject it; never edit acceptance criteria to fit the implementation.

**Prototype proof:** compare current one-use and candidate reusable tokens under the same Vault configuration, full audit logging and synchronous storage. Test reachable cross-resource/action decrypt rejection, app/decoy credential theft, permitted versus forbidden replay, direct-core access, family revocation during issuance and Transit, expired/revoked tokens, controller loss, restart, unavailable Vault and concurrent legitimate families. Run for at least five 30-second credential lifetimes, including low-rate traffic and new-family churn. Record first-use and refresh spikes as well as warm service time.

**Adoption gate:** the candidate must materially reduce the Vault category in repeated matched runs and satisfy the approved security contract. Prefer a relative research criterion—at least halve the approximately 55 ms mean Vault category—over an invented claim of 1 ms Transit. This is a proposed experiment criterion, not evidence or a substitute for end-to-end p95.

If accepted, remove only journal phases and per-operation revoke calls made unnecessary by the new protocol; keep durable operation intent, effect/receipt, terminal evidence and family inventory. Target fewer essential durable barriers, not a magic number of commits. Retire the old default only after reconciliation/migration tests; keep historical fixtures source-pinned rather than accumulating permanent live feature modes.

**Rejected shortcuts:** a global reusable token for all resources, giving app processes tokens, using batch tokens as an equivalent replacement, treating arbitrary 403 as revocation proof, or relying on token expiry to claim immediate containment. Pre-issued one-use-token pools preserve more semantics but retain consumption/closure costs and add orphan-inventory complexity; they are a fallback experiment, not a credible standalone 10–20 ms plan. Custom Vault plugins and local plaintext-key caches are outside this plan.

### LP-05 — Reuse business/executor TLS connections with bounded server behavior

**Component:** bounded persistent internal HTTP in the existing runtime transport and its explicit opt-in handlers. Keep TLS 1.3/mTLS. Extend endpoint identity to include Unix socket path where relevant; the present pool is host/port/context-bound and cannot blindly pool different Unix endpoints.

Changing `protocol_version` alone is insufficient. `TLSServer` currently gives a connection one deadline and worker slot; `HeaderReader.total` counts bytes for its lifetime. Add per-request header accounting/deadlines, maximum connection age/use count, short idle limits and bounded connection capacity. Keep connection resource limits separate from per-request principal admission. Ensure idle pooled sockets cannot occupy all data-executor workers (currently only two) and starve another principal or operator.

Every message must be fully framed; reject ambiguous lengths, unsupported transfer encodings and unsafe body leftovers. Close on early denial if the body was not consumed. Re-evaluate identity and authorization for every request, clear per-request state, and never replay an update automatically after a lost response. Pool only authenticated intended endpoints; no new public general-purpose proxy.

**Native regressions:** malformed framing/smuggling attempts, consecutive requests with different tokens, credential revoked on the same connection, idle starvation, slow headers/body, stale cert/endpoint, abrupt restart, forged business reply, Unix executor isolation, permitted parallel work and Pressure Shield limits. Shared business transport improvements apply to the baseline too.

**Done when:** measured handshakes decrease without leaking worker capacity or relaxing deadlines. If the existing server cannot meet this contract simply, propose a narrowly scoped replacement using a mature server before adding a large custom connection scheduler. Do not bundle an unmeasured framework rewrite into this PR.

### LP-06 — Size trusted enforcement capacity against the declared workload

**Component:** deployment budgets, only if the revised path still throttles. Compare authorizer CPU limits of 0.5, 1 and 2 CPUs in separate frozen synthetic cohorts; retain finite limits. Choose the smallest supported allocation meeting the legitimate workload rather than removing quotas. Do not raise attacker/application budgets or the per-principal limit to make an overload test pass.

Measure both variants on the same host with declared business-service allocations and report the additional total CPU/memory cost of protection. A faster system bought with more trusted CPU is valid to evaluate but is not an equal-resource software-only speedup.

**Native regressions:** pressure, session-pressure, escape/recovery and legitimate-work-under-abuse controls. Existing same-principal C4 should still show correct bounded behavior under the two-request policy. Mixed-principal load determines legitimate capacity.

**Done when:** chosen quotas reduce measured throttling/tails with finite abuse containment and no unowned workload disturbance. A platform/storage comparison is optional when available, not a prerequisite chain or a claimed WSL fix.

### LP-07 — Qualify latency and publish the actual result

**Component:** final qualification/evidence. Freeze the merged candidate, run the original full six-route matched benchmark at its locked counts, then the additional workload cohorts below. Run relevant integrated security regressions and reconcile actual native effects, revoked handles and cleanup.

Publish per-route and equal-weight mixed p50/p95/p99/max, failures, successful throughput, first-use/renewal behavior, resource cost and current G16. Mark each route meeting 20 ms, meeting only the proposed 30 ms fallback, or still failing. The failure of one route cannot disappear in the mixed percentile.

If the protected path remains above 30 ms, publish its new exclusive critical path and name the remaining limiting component. Do not start unrelated feature work or describe latency as solved. Propose the next focused decision from that evidence; do not spend a long sequence polishing marginal savings or relaxing the target.

## 6. Candidate request flow after the substantive changes

This is the LP-04 candidate, not current behavior or an approved design. It reuses the existing trust boundaries. SQL simplification changes round trips and compatible transitions, not the requirement for current authorization.

```mermaid
sequenceDiagram
    participant C as Client
    participant E as Envoy
    participant A as Existing trusted executor
    participant R as Live registry and durable outbox
    participant P as OPA
    participant V as Independent Vault
    participant B as Business service and finite DB executor
    participant D as Protected PostgreSQL
    C->>E: Authenticated request
    E->>A: Edge authorization
    A->>R: Live guard and durable admission
    A->>P: Fresh scoped policy decision
    A->>R: Durable policy evidence
    A-->>E: Preliminary verdict after edge lease release
    E->>A: Execution request
    A->>R: Independent live guard held through output
    A->>P: Fresh execution policy decision
    A->>R: Durable evidence and operation intent
    opt New family/resource/action credential or expiry
        A->>R: Durable issuance intent
        A->>V: Create narrowly scoped revocable credential
        A->>R: Durable accessor inventory before use
    end
    opt Update
        A->>V: Encrypt exact permitted resource
    end
    A->>D: Prepare one-use native effect capability
    A->>B: Perform bounded operation over reusable mTLS
    B->>P: Fresh business policy decision
    B->>D: Native one-use check, effect and receipt commit
    B-->>A: Bounded result
    A->>D: Fence and verify native effect/receipt
    opt Read
        A->>V: Decrypt receipt-bound ciphertext
    end
    A->>R: Durable operation completion
    A-->>E: Verified result while guard remains held
    E-->>C: Response
    Note over A,V: Family revocation must drain work and verify all family handles closed
```

Keeping four durable audit events does not require four different network conversations forever, but their timing obligations must be preserved. The diagram groups explanatory steps; it is not proof that separate databases can commit atomically or that every arrow can be combined.

## 7. Measurement and stop/go contract

### Primary target and representative workload

Use the current six read/update routes, exact record oracles and complete response checks. The headline comparison retains a fresh external client TLS connection for both variants, so internal reuse is not confused with changing the client workload. Report external keep-alive separately if explored. Keep direct-resource historical comparisons and the Pressure-enabled intended deployment separate; a direct-resource result cannot stand in for all-layer product latency.

For each implementation PR, propose three alternating before/after blocks of 100 measured requests per route/variant at concurrency one, plus bounded concurrency-two/four diagnostics where the component affects contention. Warmups are separate, recorded and fixed. Use distinct frozen image tags/worktrees and serialized native execution. Do not run competing baseline/candidate workloads simultaneously. Retain every failure and scheduled-but-unexecuted attempt. Use per-block/route confidence intervals or dispersion to avoid declaring a 1 ms difference meaningful amid run-to-run variation. Reject added complexity without a repeatable benefit or a necessary correctness improvement.

For final qualification, retain the original 1,000 measured requests × six routes × two variants. Additionally test a declared mixed-principal workload within current budgets: offered rates 10, 25 and 50 requests/second for 60 seconds each, at most eight outstanding requests, evenly split reads/updates and alternating the two service principals within their scopes. Record schedule delay from intended arrival, admission refusals and backlog-limit drops; do not hide saturation by starting the timer only after a worker becomes free. These are proposed finite engineering cohorts, not an invented production traffic model. Use separate same-record update contention and independent-resource cohorts.

First qualify 30 ms p95 at concurrency one; then require the selected normal-load profile and all six routes to meet the declared ceiling. Aim for 20 ms and retain 10 ms as the stretch objective. Also report p99 and maximum; no finite cohort establishes an all-time maximum. At least 99% legitimate completion remains required, and any new unexplained failure blocks claiming an improvement. Failure latencies, success latencies and planned denominators must all be visible so cheap denials cannot lower a reported latency into PASS.

### Credential and cold-path accounting

LP-04 changes where lifecycle work occurs. Measure first request of a new family, first access to each resource/action, every refresh boundary, low request rates, concurrent refresh, token expiry and restart. A warm-only result must be labeled warm-only. To claim general ordinary-request latency, include a declared mix of new and existing sessions; propose a separate 20% new-family cohort as a stress case, with login time reported independently and first protected-request time fully included. Do not prewarm all needed credentials before the timed run and claim the cost vanished.

Cold and outage tests have a separate availability report with exact readiness definition and all 503s retained. Readiness delay is reported, never silently inserted to erase startup failures.

### Security tests that follow the changed component

| Change | Required native proofs before merge |
|---|---|
| Policy/transport | Fresh decisions, denied revoked credentials on reused sockets, cert identity, outage, deadlines and no replay |
| Registry/lifecycle SQL | Live lock/epoch/expiry semantics, forged receipts, held transactions, cancellation, crash recovery and durable evidence |
| Vault lifecycle | Exact ACL scope, stolen-token delta, issuance/revoke races, native accessor inventory, expiry/restart, key/tamper failures, no secrets in telemetry, broker containment with real positive controls |
| Internal HTTP persistence | Framing attacks, bounded idle/worker counts, per-request state isolation, finite Unix executor and compromised app behavior |
| Quotas | Abuse containment, legitimate parallel work, bounded queues, exact runtime limits and cleanup |

Use the existing `authorization_probe`, `resource_probe`, `resource_fault_probe`, `session_probe`, `session_pressure_probe`, `pressure_probe`, `response_probe`, `vault_probe`, `treasury_probe` and relevant escape/recovery probes according to the change. These are requirements to execute after approval, not claims they were rerun during planning. Unit tests supplement native enforcement; they do not replace it. Run the full inexpensive unit suite before each merge; avoid repeating unrelated lengthy native suites without a change-based reason.

Final changed revocation behavior must satisfy the original 100-trial revocation requirements; changed native containment paths require their locked local/remote trial counts. DRONA stays offline for performance work and the applicable independence checks; no paid model cohort is needed to measure HTTP latency. Other mandatory unexecuted gates stay visible without becoming prerequisites to starting LP-01.

### Recovery and rollback

Each PR retains a deployable previous source revision and an exact rollback procedure. Schema changes are additive until the old operations and tokens have been reconciled. Before reverting LP-04, stop admitting new candidate work, drain/fence registered operations, revoke and independently verify inventoried handles, then switch source/configuration. Do not erase journal tables or rely on a Git revert to revoke credentials. If any closure is unknown, keep that fixture unavailable and preserve evidence; do not claim rollback completed safely.

## 8. PR hygiene and authority

After approval: one component → one branch/worktree → one PR. Self-review and focused tests precede push; designated Fireworks DeepSeek through OpenCode independently reviews the final pushed head under the existing PA-04/PA-05 arrangement. Preserve its read-only permissions, record exact model/head/verdict, audit the export, publish only redacted review evidence, and do not substitute another reviewer or describe the shared publishing account as a human review. No reviewer or provider call occurred in this planning task.

Freeze source during native runs and independent review. Resolve blocking security/correctness findings, rerun affected checks and obtain a new final-head review after changes. Verify the live remote head equals the reviewed commit, merge, verify `main`, then archive required private evidence and remove the merged branch/worktree before starting the next component. Preserve unmerged work. No stacking or coding subagents.

Use the pinned `.venv/bin/python`, existing Docker Desktop, shared native-suite lease and marker, exact instance/container/network ownership checks, restrictive private storage and known-secret scans. Do not install dependencies, change global host settings, prune unrelated resources or make paid DRONA calls. Existing authorization for designated reviews remains separate from provider-evaluation spending.

Record actual results and bounded limitations in their existing owning files during implementation: `IMPLEMENTATION_PLAN.md`, `LIMITATIONS.md`, `Future Work.md`, `pending_answers.md`, and dated performance decisions. The unavailable standard-Linux host and independent custody remain documented gaps. Do not reopen completed PR42/43 follow-ups solely to tidy them before latency work.

## 9. Industry sources and applicability

Primary sources checked on 26 October 2026. They support the mechanisms below, not a vendor promise that CHAKRAVYUH will achieve 20 ms. Pinned source and native experiments decide compatibility. Psycopg's online page currently describes a development release; this repository pins 3.3.6, so verify exact API behavior locally before use. Python 3.12 documentation describes the relevant inherited server behavior; use the actual pinned runtime for testing.

| Source | Supported method and limitation |
|---|---|
| [IETF RFC 9112, HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112.html#section-9.3) | Persistent connections require complete message framing/body handling. Reuse is a standard transport optimization, not permission to reuse authorization. |
| [Python HTTP server protocol behavior](https://docs.python.org/3.12/library/http.server.html#http.server.BaseHTTPRequestHandler.protocol_version) | Default HTTP/1.0; HTTP/1.1 requires correct content lengths. This does not supply our worker/deadline guarantees. |
| [PostgreSQL 17 explicit locking](https://www.postgresql.org/docs/17/explicit-locking.html) | Locks establish concurrency ordering and persist through their transaction. Consistent lock order matters. Fewer client calls must preserve these semantics. |
| [PostgreSQL 17 function security](https://www.postgresql.org/docs/17/sql-createfunction.html#SQL-CREATEFUNCTION-SECURITY) | Server-side functions need constrained privileges and safe name resolution; default PUBLIC execution requires attention. |
| [Psycopg pipeline mode](https://www.psycopg.org/psycopg3/docs/advanced/pipeline.html) | Reduces waiting for sequential round trips; the server still executes in order. Benefits on local Unix sockets must be measured. |
| [PostgreSQL 17 WAL settings](https://www.postgresql.org/docs/17/runtime-config-wal.html) | Synchronous commit and fsync establish durability behavior. Removing flush guarantees is not an equivalent latency optimization. |
| [Vault token semantics](https://developer.hashicorp.com/vault/docs/concepts/tokens) | Service tokens have persistence/lifecycle cost and manual revocation; batch tokens differ. Reuse is possible but changes theft/replay consequences. |
| [Vault token-role API](https://developer.hashicorp.com/vault/api-docs/auth/token#create-update-token-role) | Defines policy restrictions, lifetime/use controls and address binding. These must be tested on the pinned deployment. |
| [Vault ACL policies](https://developer.hashicorp.com/vault/docs/concepts/policies) | Exact path/action restrictions and default denial support narrow crypto authority. An operation's metadata does not independently enforce a session fence. |
| [Vault Transit](https://developer.hashicorp.com/vault/docs/secrets/transit) | Keeps cryptographic operations in a separate key service; it does not validate this proposed credential lifecycle or predict its latency. |
| [Linux 6.6 cgroup v2](https://www.kernel.org/doc/html/v6.6/admin-guide/cgroup-v2.html) | Explains finite CPU quotas and throttling counters; increasing allocation trades resource consumption for capacity. |

## 10. Decision presented to the owner

Approve LP-00 through LP-03 and the protocol-preserving LP-05/LP-06 work as a sequential, measured implementation program; LP-07 reports the achieved result. LP-04 is the largest potential reduction and must have an explicit reviewed credential-risk decision before adoption. It may be rejected without undoing useful safe improvements.

The plan is deliberately specific about what can be removed and what must survive. **It does not guarantee 10–20 ms, and it does not accept a hidden security downgrade to reach it.** The next action after approval is LP-00, followed by the first code PR for OPA connection reuse. Until approval, stop here.
