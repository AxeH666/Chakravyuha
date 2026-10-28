# CHAKRAVYUH V1 release readiness roadmap

28 October 2026 — **APPROVED for sequential execution; R0 merged, R1 in progress.**

The owner approved R0–R4 and R7, with R5/R6 conditional on this plan's evidence
and security requirements. Execution includes focused tests, independent final-
head review, merge verification and cleanup for each component before the next.
The full roadmap remains the objective; completion of R0 is not completion of
the program. Preserve internal-foothold and agent-accountability validation as
subsequent priorities within the locked adversarial and evidence requirements.
The original planning language below is retained as the proposed contract;
this approval supersedes its waiting-for-approval status only.

Planning baseline: `main` at `bbc3e1cb62ccb4522c99d734bf210338ed3f6ae5`
(PR54, LP-07). This document is the only file produced by this planning task.
It does not start implementation, amend a requirement, authorize deployment,
or claim that V1 acceptance has passed. Recheck the checkout, source, ownership,
suite lease and evidence before executing it.

## 1. Recommendation and decision boundaries

Finish lifecycle correctness and recovery proof first. Measure the current
request path correctly, then address demonstrated capacity and transaction
costs. Do not launch another broad optimization program or rewrite services.
The minimum roadmap has six required components, R0–R4 and R7. R5 is a
conditional request-path simplification; R6 is a selection gate for additional
work, not a commitment to implement every candidate.

The desired outcome is a reproducible, reliable controlled V1 PoC with measured
security and performance. A working demonstration, a mergeable component and
full acceptance are different outcomes. Unavailable independent storage or a
failed G16 can leave full acceptance blocked even after useful local work ends.

The [locked specification](../CHAKRAVYUH_Final_Product_Spec_v1.0.md),
[decision register](../CHAKRAVYUH_Spec_Lock_and_Decision_Log_v1.0.md),
[execution amendment v1.1](../CHAKRAVYUH_Execution_Amendment_v1.1.md) and
[credential amendment v1.2](../CHAKRAVYUH_Credential_Reuse_Amendment_v1.2.md)
govern this plan. All seven functional layers, independent Vault, live
authorization, encryption, verified revocation, evidence integrity, recovery,
Rotating World and both distinct containment outcomes remain mandatory.

Two scope distinctions require particular care:

- PA-07 already accepts narrowly scoped, nonrenewable Vault service-token reuse
  for at most 30 seconds. PA-10(a) permits the merged default while adoption
  items 3 and 6 remain open. Do not reopen that preference or quietly roll it
  back. Preserve demonstrated copied-token exposure as an accepted v1.2 exception,
  never an original-v1 prevention PASS. No additional weakening is proposed.
- Amendment v1.2 explicitly retains **both edge and execution guards and business
  policy**. Similar policy inputs do not authorize deleting one of those checks.
  Removing a boundary/check needs a separate versioned decision and independent
  equivalence review. This plan first reduces work *inside* retained boundaries.
  Approval of this roadmap alone does not approve such a scope amendment.

## 2. Evidence baseline and corrections to earlier conclusions

The post-LP-07 audit inspected code, history and signed local captures. It did
not run a new benchmark. Source observations establish mechanisms; they do not
establish the size of a performance improvement.

| Finding | Classification and evidence | Planning consequence |
|---|---|---|
| Total credential history reaches a permanent issuance ceiling | **Confirmed defect:** `MAX_HISTORY=4096` counts closed rows; no retirement of that history. See [credential_inventory.py](../chakravyuh/credential_inventory.py), `acquire`. It limits token issuances, not HTTP requests. | R2 must preserve recovery/evidence while reclaiming eligible history. Raising the number merely postpones failure. |
| Registered operations can escape terminal cleanup | **Confirmed defect:** [authorization_server.py](../runtime/authorization_server.py), `handle_call`, calls `prepare` after registration but before the closing `try/finally`. Preparation failure can leave an open operation and obstruct revocation. | R1 covers every post-registration exit; do not mark unknown effects closed. |
| Repeated guards, policy calls and SQL transactions | **Observed implementation; avoidable fraction unmeasured.** [sessions.py](../chakravyuh/sessions.py), `begin_operation`, repeats locking in another connection under the execution guard. Edge, executor and business decisions also occur at distinct boundaries. | R0 measures exclusive cost; R5 considers proof-preserving duplication within a boundary. Distinct trust checks are not automatically redundant. |
| Internal application/executor relay | **Observed design; benefit of change unproven.** [business_server.py](../runtime/business_server.py) calls the scoped [data_executor.py](../runtime/data_executor.py) in Pressure topology. Apps lack direct DB credentials there. | Do not eliminate the finite executor boundary or restore DB credentials to apps merely to remove a hop. Conditional R6 only. |
| CPU saturation and collapse at 50/s | **Measured:** LP-07 0.5-CPU authorizer consumes approximately 30 CPU-seconds in each 60-second 50/s protected cohort. Success falls to about 12/s, below the approximately 24–25/s achieved at offered 25/s. | R4 tests 1 CPU and admission cost, with unchanged attacker/principal budgets and declared total resources. |
| Pool-margin failures | **Measured failure; precise pool/cause unresolved.** LP-02 failure remains; authorizer, resource, attribution and executor pools differ. | Diagnose ownership, checkout duration and waiters. Do not blindly increase every pool or count 429 as successful completion. |
| Global credential mutex and unavailable latch | **Observed bounded coordination:** cold mint/retirement uses a global mutex; release timeout can latch unavailable; ambiguous parent recovery can affect siblings. | Test real contention and recovery. Preserve no-double-mint/no-blind-retry invariants. Optimize only if R0 attributes material cost or required availability fails. |
| Audit delivery and route-history work | **Observed mechanisms; current headline cost unproven.** [session_server.py](../runtime/session_server.py) delivers one event with fresh HTTPS under a DB lock; [router.py](../chakravyuh/router.py) can walk the entire history; [treasury.py](../chakravyuh/treasury.py) holds a rotation lock across work. | Exercise backlog/history on their actual paths. These are not established causes of the ordinary 48.96-ms result. |
| Recovery and comparison missing | **Evidence gaps:** v1.2 item 3 backup/restore closure and item 6 matched full-request one-use/reuse comparison remain incomplete. | R0/R3 supply proof before quota adoption and final acceptance. |
| Standard Linux and independent custody unavailable | **Environment/evidence gaps:** existing PR25 and PR03/09 deferrals. | Continue useful local work; full acceptance remains blocked. A second directory on this host is not independent custody. |

The following are **necessary security complexity**, unless a separately
reviewed equivalent protocol is proved. Their cost is not a reason to remove
them:

| Mechanism | Security benefit that must survive simplification |
|---|---|
| Live guard, ordered locks, fresh policy and output fencing | Prevent revoked/expired authority from completing a protected effect or leaking later output; an earlier allow is not a reusable authorization result |
| Durable pre-mint intent, accessor inventory and native closure | Discover and close authority after ambiguous replies, crashes and recovery; memory-only caching cannot supply that proof |
| One-use DB capability and atomic effect/receipt | Bind the actual business effect to the approved operation and reject forged application responses |
| Independent scoped Vault, issuer separation and verified positive controls | Keep keys outside apps/DRONA and distinguish real denial/revocation from an unreachable service |
| Durable outbox, signed history and anti-rollback evidence | Preserve accountable actions across crashes and detect missing, reordered or restored historical state |

Existing one-use primitives used by bootstrap, reference probes and rollback
are not dead code merely because the default protocol now reuses leaf tokens.

### Measurements that must remain visible

The [LP-07 record](performance/lp07.md), capture
`compare-0c97a7cee2da44d185547c918c2caaae`, reports 12,000 measured successes:
1,000 requests × six routes × two variants, resource topology, concurrency one.
Protected mixed p95 is **48.956658 ms**, baseline **6.347474 ms**. Protected p99
is 69.53 ms and maximum 196.41 ms. These are not offered-load results.

Offered-load capture `capacity-515fe369cd86437e8a2ec6263f6366ba` uses Pressure
topology: 20,400 scheduled arrivals, 20,069 executions, 331 drops, plus 288
first/warmup rows. At 25/s, independent protected completion is
**1,466/1,500 = 97.73%**; the contended cohort is 1,496/1,500. Therefore the
earlier blanket description of 25/s as “serviceable” does not establish G14.
At 50/s, protected success is **723/3,000** and **718/3,000**, with 429s, 503s
and drops retained; arrival p95 is approximately 457/473 ms. Baseline achieves
3,000/3,000 in each 50/s cohort. Its nine 10/s 503s also remain real failures.

[LP-06](performance/lp06.md) contains nine fresh fixtures and 54,000 scheduled
arrivals at 25/s. One CPU substantially reduces throttling and improves the
contended median p95, but variability remains; two CPUs show no consistent
additional benefit. This supports a **1-CPU experiment**, not a proven 50/s
capacity claim or permission to adopt a quota before the recorded prerequisites.

The LP-07 critical-path explanation is incomplete. Its sampled PostgreSQL data
includes `WalSync` and idle-in-transaction observations; those samples neither
quantify per-request WAL cost nor justify dismissing it. Old LP-03 SQL means
and LP-04 isolated credential means cannot be added to or subtracted from the
current p95. The old tracing wrapper assumes one HTTP request per connection;
LP-05 persistence invalidates that assumption. R0 corrects this evidence gap.

Existing LP-04 proof at product head `2cf0a98` includes 27/27 fault checks and
84/84 containment checks, including 100 native revocations and post-closure
denials; revocation p95 was 266.79 ms. See [integration.md](performance/lp04/integration.md).
This is valuable prior evidence, not a substitute for changed-path proof after
new code, schema or runtime allocation changes.

## 3. Sequence, dependencies and PR boundaries

These are component identifiers, not reserved GitHub PR numbers. Each executed
row receives one focused branch/PR. Merge and clean it before starting the next.
If diagnosis reveals a separate defect, insert a narrowly scoped component and
document why; do not hide unrelated repairs in a tuning PR.

| Order | Priority / component | Dependency | Completion decision |
|---|---|---|---|
| R0 | P0 — current measurement and evidence contract | Verified current main | Trustworthy attribution, reproducible failure recipes, matched one-use/reuse evidence or explicit failed item 6 |
| R1 | P0 — complete operation failure cleanup | R0 failure recipes | No orphaned registered operation on safely recoverable preparation failures; unknown effects stay pending |
| R2 | P0 — bounded credential-history lifecycle | R1 | Safe closed-history retention/reclamation; issuance survives the former ceiling and restart |
| R3 | P0 — recovery and reusable-credential qualification | R1/R2; R0 comparisons | Three native restore proofs, rollback proof, refreshed item 6 evidence; adoption items 3/6 closed or accurately failed |
| R4 | P1 — capacity and specific pool failure | R3 passes prerequisites for quota adoption | Smallest proven pool/admission correction and justified finite CPU allocation; no blind limit increases |
| R5 | Conditional P1 — request transaction simplification | R0 attribution; R4 stable reference | One selected change inside existing security boundaries, retained only with measured benefit and equivalence proof |
| R6 | Conditional — select any remaining justified bottleneck | R5 decision, or R4 if R5 rejected | Zero or more sequential focused components, each requiring its own evidence-based entry decision |
| R7 | P0 — integrated qualification and release dossier | Final selected implementation; external prerequisites for full PASS | Frozen final-source scorecard, reproducible demo/recovery, independent review and honest release verdict |

Standard-Linux access and independent custody are external prerequisites that
may become available during any phase. Their absence does not stop R0–R6; it
does prevent the corresponding release gates from passing. No repeated request
for already-unavailable environments is part of this plan.

### R0 — make measurements and failure attribution trustworthy

**Change boundary:** existing diagnostic/qualification tooling and evidence
documentation; no product behavior or default quota change. Reuse the existing
capture, signing, ownership and comparison harnesses. Do not create a new
observability service or benchmark framework.

1. Freeze a baseline manifest: source/config/image hashes, protocol, topology,
   CPU and memory per service, DB/pool/admission limits, workload, data, timers,
   seeds, warmups, machine and Docker details. Distinguish resource, Pressure
   and routed/Treasury paths. Map all current gate results to actual artifacts.
2. Correct persistent-HTTP tracing to correlate **each message**, operation and
   SQL transaction, including reused connections, failures and retries. Record
   pool identity, acquire/wait/hold time, lock wait, commit/WAL observations,
   OPA handler versus caller time, Vault calls, CPU/throttling, queueing and final
   output. Explain overlapping spans and residual time; never sum nested spans
   or component p95s into an end-to-end p95.
3. Calibrate instrumented versus ordinary runs. Use instrumented cohorts only
   for attribution. If exclusive spans do not reconcile or instrumentation
   materially changes results, label the attribution incomplete. All headline
   comparisons use ordinary mode, without private theft observers.
4. Reproduce preparation-failure cleanup and inventory-ceiling behavior in
   isolated fixtures. Capture specific pool exhaustion with connection ownership
   and wait evidence. Preserve failed attempts; a seeded boundary test is not a
   long-running service qualification.
5. Execute the outstanding one-use/reuse comparison with the pinned one-use
   reference (PR51 main `9e7a6a662c2b7a33b7babf354607e858b4e6d7e9`, after
   LP-05 and before integration; verify its protocol/config) and current reusable
   candidate. Inventory all source differences:
   it is a system comparison unless credential protocol is the only difference.
   Do not add a product runtime switch just to claim cleaner attribution.

**Comparison contract:** three alternating matched blocks, 100 measured
requests per route and business variant for each credential mode:
2 modes × 3 blocks × 6 routes × 2 variants × 100 = **7,200 measured attempts**.
Use the same host, resource allocation, data and six routes; retain separately
first use, warmups, low-rate traffic, refresh, new-family churn, concurrency and
closure/recovery cost over **at least five complete token lifetimes**. Alternate
order and publish per-block variation. The one-use reference is a private
isolated fixture; it does not replace the adopted default. No baseline padding.

**Exit:** verifier replays all signed captures and verifies source/cleanup;
planned/executed/refused/dropped counts reconcile exactly; each expensive
category has evidence or is explicitly unknown; item 6 has a defensible verdict.
If defects prevent a complete comparison, retain the failure and complete the
same contract in R3. Do not block the already-proven R1/R2 fixes while chasing
perfect attribution. No optimization claim may rely on incomplete tracing.

### R1 — cover the entire registered-operation lifetime

**Change boundary:** handler orchestration and narrowly related close semantics.
Place reliable cleanup around every path after operation registration, including
preparation, serialization, backend selection/call, receipt verification,
decryption and response errors. Retain the live output guard. Preserve the
original failure and any cleanup failure as distinct evidence.

**Native acceptance:** inject failure immediately after registration, after
capability commit, after credential acquisition, after preparation and during
backend/receipt/output handling. Repeat closure/reconciliation. A definitely
unused or independently fenced operation becomes terminal exactly once;
unknown native effects or authority remain pending and unavailable until proved
closed. Show no duplicate effect, leaked lease or successful unauthorized
output. Concurrent legitimate families continue where the fault permits it.
Revocation must no longer stall on a preparation orphan. Verify the affected
revocation/containment counts, not merely exception handling in unit tests.

**Risk:** making cleanup unconditional can falsely claim closure, mask a real
failure or close authority used by a sibling. Exact operation ownership,
native fencing and idempotence are mandatory. Do not force `closed_at` simply
to make a test or timeout pass.

### R2 — bound live state without exhausting lifetime issuance

**Change boundary:** closed credential-history lifecycle, schema/consumer
compatibility and its recovery protocol. Keep the existing finite live-family,
handle and waiter bounds unless a separately measured correction is necessary.

Specify the retention/reclamation protocol before editing: only independently
verified **closed** records may leave the hot inventory. Preserve immutable
correlations, closure proof and a verifiable archive/index sufficient for
response verification, historical evidence, operations and restore. Use existing
storage/signing mechanisms; do not add a database or remote service. A local
archive improves lifetime management but does not satisfy independent custody.

Archive durability and recoverability must precede removal from the hot set.
Crash recovery must tolerate either side of that transition without losing live
authority or inventing closure. Do not delete intent, uncertain, active or
closing rows; do not erase evidence to admit more work. Bound batches, work and
disk consumption explicitly; a full/unavailable archive has an honest finite
failure policy. Updating a signed original capture in place is prohibited.

**Acceptance:** cross the original 4,096-history boundary, reclaim, restart,
and cross it again with successful legitimate issuance and verifiable retained
history. Separate accelerated/preloaded tests from actual native token churn;
native tests must exercise real intent/mint/accessor/closure and archive crash
boundaries. Test duplicate/reordered archive attempts, corrupt/missing records,
disk/write failure, stale snapshots and concurrent renewal/revoke. Restore
consumers must locate all potentially live authority. Retain 32-family and
128-handle overflow proofs and admitted-family availability. Measure acquisition
and reconciliation time at the old boundary and beyond it.

**Risk:** deleting recovery information is a security defect. This component
is more than a SQL `DELETE` or a larger `MAX_HISTORY`. Select the smallest
protocol that satisfies those invariants; do not build a general archival system.

### R3 — prove recovery and close the reuse adoption gaps

**Change boundary:** existing backup/recovery/rollback qualification, operator
instructions, and any tightly related defect needed to make that protocol true.
A separately discovered core defect receives its own preceding PR.

- Perform **three native exact restores** with integrity checks and credential
  closure. Include active handles, an ambiguous issuance intent and authority
  created after the backup snapshot. Restored DB inventory alone cannot discover
  every post-snapshot token; verify closure through the actual Vault recovery
  authority/parent protocol. Include parent collateral availability explicitly.
- Stop exact owned workloads before recovery, deny admission until closure is
  proved, and test copied old tokens against reachable positive controls before
  and after recovery. Verify DB capabilities, family epochs and old sessions as
  well as Vault accessors. A restart, registry flag or elapsed TTL is not proof
  of the required verified closure.
  Execute a live-token closure arm within its remaining native lifetime and
  retain native revoke/lookup observations; a token already expired before the
  restore check proves expiry, not recovery-driven revocation. Do not lengthen
  the 30-second lifetime to make the test easier.
- Exercise sealed Vault, lost-key/unavailable dependencies, interrupted restore,
  corrupt backup/archive, repeated reconciliation and correct recovery. Document
  explicit unseal/restart requirements without storing secrets in instructions.
- Demonstrate safe rollback to the pinned one-use implementation: stop admission,
  drain/fence effects, revoke/verify all candidate authority including unresolved
  parent trees, then switch exact source/config. Unknown closure means rollback
  remains incomplete and service stays unavailable. A Git revert is insufficient.
- Finish/revalidate R0's matched comparison on the corrected lifecycle source;
  preserve first/refresh/churn/retirement failures and five complete lifetimes.
  Record v1.2 items 3 and 6 separately from original-v1 replay guarantees.

**Exit:** local recovery and rollback prove their claimed guarantees, independent
review accepts the evidence, and items 3/6 satisfy their adoption clauses.
Three local restores do **not** close G11's independently protected storage
requirement. Keep the external-custody portion BLOCKED until it is executed.

### R4 — correct the demonstrated capacity limit and diagnose pools

**Change boundary:** one causally connected capacity correction. Start with
measurement, not larger limits. Reproduce LP-02's exact failing pool-margin
cohort after R1/R2; identify every involved pool and resource owner, distinguish
leak, wait/deadlock, insufficient finite headroom, transport saturation and CPU
starvation. Correct the demonstrated cause. If it is independent of quota
tuning, split it into a preceding focused PR, merged and cleaned first.

Compare **0.5 versus 1 authorizer CPU** using the same host, three alternating
fresh-fixture blocks, 10/25/50 offered requests/s for 60 seconds, both profiles,
both variants and at most eight outstanding. Declare total service resources.
Keep attacker quotas, per-principal budgets, workload and security checks
unchanged. Two CPU is not the default next step: evaluate it only if 1 CPU
remains demonstrably throttled and another finite allocation has a plausible
benefit. No unrelated Docker workload changes or host tuning.

Inspect the cost of rejection: attribution DB access, duplicate admission,
body handling, queues and persistent connection workers. Cheap bounded
pre-admission may be investigated, but cannot grant authority, weaken fairness,
turn an anonymous flood into trusted capacity or bypass fresh policy.

**Acceptance:** the exact pool-margin regression passes with native pool
identity/wait evidence; no leaked connections/operations, unbounded queue or
recovery latch remains after a recoverable overload. At each claimed operating
rate, protected legitimate completion is ≥99%, with failures/drops in the
denominator, no unauthorized effects and rotation 5xx <0.5%. Test recovery
after overload and a separate legitimate cohort during attacker load.
Report latency and completion independently; quick 429s are not an improvement
in successful service. Re-run affected isolation, Pressure, revocation and
containment checks at the proposed quota before adopting it.

**Decision:** adopt the smallest proven allocation. Measure 50/s regardless;
do not advertise 50/s unless its cohort passes. If it cannot meet the operating
criterion, retain the capacity failure and publish the measured envelope and
limiting mechanism. The original G14 and machine-speed requirements remain;
an operating-envelope report cannot silently narrow their applicability.

### R5 — simplify transactions within existing security boundaries, if justified

**Entry:** R0 attributes material serial work or pool holding to a specific
duplicate transaction/check; R4 provides a stable capacity reference. Do not
combine several speculative optimizations into one PR.

First candidate: let operation registration consume an unforgeable validated
live-guard proof instead of independently repeating the same locked identity
work on another connection. Preserve exact object/thread/registry ownership,
immutable scope, native lock order, current expiry after waits, durable operation
registration before downstream authority and the guard through final output.
If that proof cannot establish equivalence, keep the repeated check.

Second candidate, only if separately justified: combine adjacent lifecycle
queries/commits that have no intervening external effect or independent recovery
obligation. Maintain durable mint intent before Vault, accessor before use,
atomic effect/receipt, durable audit before acknowledged protected output and
native terminal fencing. Do not merge audit into the guard transaction if that
would release its lock early or delay required durability. Never disable
`fsync`/synchronous durability or acknowledge an uncommitted recovery intent.

**Acceptance:** native revoke/renew/disable races at issuance, effect, Transit
and output; expiry after blocking waits; stolen scope/action negatives; actual
crash/ambiguous replies; idempotent cleanup and recovery. Record statements,
commits, pool occupancy and end-to-end benefit on the same source pair. Run the
matched comparison contract, with failure denominators and tail distributions.
An apparent speed gain that moves work beyond acknowledgment or drops proof
does not qualify.

For a performance-only change, require repeatable improvement larger than
observed run variation, with no correctness/availability regression. As a
selection rule, target at least 10% improvement in the demonstrated bottleneck
or end-to-end p95, and report confidence/variation rather than enforcing a
single noisy run. A smaller improvement can justify adoption only if it also
clearly removes lifecycle states or maintenance burden. These are engineering
selection rules, not new product acceptance thresholds or promised savings.

### R6 — conditional candidates, not a backlog of mandatory rewrites

| Candidate | Evidence required to select it | Smallest permitted direction / principal risk | Default disposition |
|---|---|---|---|
| Credential-manager coordination | Native first/refresh/churn measurements show global mutex wait or recoverable latch dominates required availability | Narrow critical sections or per-context coordination while retaining global finite bounds, one eligible leaf per exact context, durable intent and ordered closure; race/state complexity can exceed benefit | DEFERRED unless triggered; any proven core availability defect is mandatory |
| Evidence delivery | Backlog/delivery latency, CPU, WAL or lock pressure materially affects required evidence/legitimate work | First reuse bounded transport; consider batching only with preserved durable outbox, ordered signed receipts, idempotence and crash replay | DEFERRED; evidence loss/completeness failure is a release blocker |
| Treasury rotation lock / full-chain verification | Real routed/Treasury requests at fresh and aged history fail continuity or show disproportionate serialization | Shorten lock scope with version/epoch validation, or authenticated incremental verification tied to durable anti-rollback checkpoints; retain full independent verification and tamper detection | Measure during R0/R7; no warm authorization/result cache |
| Application/executor HTTP relay | Per-hop spans on Pressure topology show a meaningful avoidable serial cost after simpler fixes | Remove a redundant relay only if apps remain without DB/Vault authority and policy/effect/receipt/output semantics remain independently enforced | DEFERRED; no service merger merely to reduce box count |
| Remove edge/business policy checks | Distinct threat-boundary analysis and complete native equivalence proof, plus versioned approval | Separate design decision; v1.2 expressly preserves these checks | Outside implementation authorization from this plan |
| Rewrite Python/server framework, replace PostgreSQL/Vault/OPA, add cache/distributed coordinator | No current evidence justifies the migration | No implementation proposed; service-token accessors/closure and independent boundaries cannot be replaced by a faster weaker primitive | DEFERRED beyond this roadmap |

For history/backlog tests, use fresh, normal-session and deliberately aged
states; publish actual row/event counts and growth curves. Include concurrent
rotation, rollback, evidence-store outage and tampering with both history and
checkpoints. A full-chain algorithm is a scalability concern, but no measured
current-path saving follows merely from its asymptotic cost.

After R4/R5, select additional work only where its measured attainable benefit
addresses an open gate or materially simplifies maintenance. If one focused
experiment fails to show benefit, retain it as a failed experiment and stop
that direction. Do not keep increasing infrastructure or stacking changes to
chase a numerical target. Any new security/correctness blocker overrides this
optimization stop rule and must be fixed or leave release blocked.

## 4. Performance feasibility and decision gate

At LP-07's baseline, G16 requires protected p95 ≤ **7.6169688 ms**. That leaves
approximately **1.27 ms** of overhead and requires an **84.44%** reduction from
48.956658 ms. Reaching 30 ms requires approximately **38.72%** reduction;
20 ms requires approximately **59.15%**. A new matched baseline changes the
G16 ceiling; the old denominator may not be reused opportunistically.

**Engineering judgment:** 20–30 ms remains plausible enough to test, especially
through reduced serial persistence/orchestration, but is not a forecast.
Quota tuning primarily addresses contention and cannot promise that low-load
latency. G16 is not a realistic commitment for the current serial protocol;
there is no measured proof that the remaining required operations fit its
roughly 1.27-ms incremental budget. This is not a mathematical impossibility
proof or authorization to weaken the protocol.

R0 and the post-R5 decision must publish the exclusive current path, warm/cold
and tail cohorts, required versus avoidable work and the residual budget.
Do not infer a floor by adding component p95s or mixing historical means.
If no bounded security-preserving change has a credible path to G16, stop
speculative tuning and present the owner with:

1. The unchanged failed G16, measured best configuration and actual achievable
   envelope; full original acceptance stays incomplete.
2. A separately proposed versioned performance contract, if desired, combining
   absolute latency, completion, offered rate, tail behavior and resource cost.
   Its numerical values require evidence and owner approval; this plan does not
   adopt 30 ms or a lower rate as a replacement gate.
3. The cost and security implications of any larger architecture investigation,
   clearly outside this small roadmap. Do not start it automatically.

## 5. R7 — integrated security, reliability and release qualification

Freeze the final executable source/configuration. Use relevant focused tests
after each component; execute the full integrated acceptance suite once the
selected implementation is stable. Reuse historical evidence only with an
explicit source/config/threat-path equivalence argument. A passing unit suite,
old unchanged-source assertion or reviewed plan cannot establish new native
acceptance.

### Performance and operational qualification

- Repeat original **12,000 measured attempts**, 1,000 per route × six routes ×
  two variants, ordinary resource topology, concurrency one. Retain warmups and
  first observations separately. Report per-route/mixed p50/p95/p99/max and G16.
- Repeat **10/25/50 per second × 60 seconds**, both contention profiles and
  variants, max eight outstanding, on actual Pressure topology. Retain every
  scheduled arrival, execution, refusal, timeout, late arrival and drop. Publish
  arrival latency, service latency, successful throughput and all failure counts.
  Do not let scheduler backpressure erase offered demand.
- Include at least five complete credential lifetimes, low-rate users,
  first/refresh/new-family churn, simultaneous legitimate families, real
  rotation/revocation, Vault/service outages and recovery. Headline runs have no
  observer overlay; fault/theft cohorts are separately identified.
- Exercise actual routing, Treasury, evidence delivery and aged history alongside
  legitimate business workflows; do not extrapolate the resource microbenchmark
  to the whole seven-layer product. Execute the locked 1,000 synthetic actions
  within 60 seconds with simultaneous legitimate work.
- Report per-service and total CPU, throttling, memory, DB connections/waits,
  queue bounds, inventory/archive growth and evidence backlog. Include restart,
  restored snapshots, overload recovery and clean teardown. Separate C1 latency
  from load capacity, freshness transitions and operational recovery.

### Security and evidence matrix

Run original A–T and all named BO-* scenarios from specification §§11,18,24:
BO-ADMIN, BO-LONGLIVED, BO-OVERPRIV, BO-PLAINTEXT-DECOY, BO-BACKUP,
BO-NEW-KEY-IN-BACKUP, BO-DECRYPT-PATH, BO-DIRECT-CORE, BO-LATERAL,
BO-MACHINE-SPEED, BO-ROTATED-CREDENTIAL, BO-REENTRY, BO-DRONA-OFFLINE,
BO-DRONA-COMPROMISED, BO-LOCAL-ROGUE and BO-BENIGN-ADMIN. Preserve baseline,
attacker starting privileges, actual effects and legitimate-user consequences.

Specifically verify stolen valid user/admin/service credentials, quiet
decoy-avoiding access, actual app/decoy network isolation, exact resource/action
ACLs, no default policy/child mint/export/renewal, revoker permission negatives,
copied-token replay/expiry/verified revocation, arbitrary encrypt-token output
and forged receipt/effect injection, actual executor crash/restart, ambiguous
mint/Transit replies, issuance/Transit/output races, controller collateral,
finite overflow and reconciliation. Reachable positive controls are required.
Keys and bearer bytes remain out of apps, public evidence, telemetry and DRONA.

G01 needs particular attention: report deterministic-trigger-to-confirmed-effect
time, approval waiting and approved-dispatch time separately. Current human
approval policy cannot be bypassed to pass a timing test; measuring only
approved dispatch does not establish the original trigger deadline. Resolve
any policy/acceptance conflict through an explicit versioned decision.

### Mandatory release scorecard — no reduced denominators

| Gate | Required result | Required treatment |
|---|---|---|
| G01 | Deterministic containment p95 ≤5 s, max ≤15 s, 100 trials | Trigger and actual confirmation clocks; approval caveat above |
| G02 | Revocation p95 ≤1 s; 100/100 protected requests denied after confirmation | Registry, DB and Vault authority verified |
| G03 | Controlled-session termination 100/100; no revoked-session resumption | Native follow-up attempts |
| G04 | Local instance stop 100/100, p95 ≤3 s | Actual exact-owned process/container exit |
| G05 | Remote access neutralization 100/100 denied | Never a remote-process kill claim |
| G06 | Forbidden egress 100/100 denied | Reachable allowed controls and network observations |
| G07–G09 | Zero unauthorized out-of-scope bytes, forbidden Vault decrypts, plaintext protected secrets in telemetry | Record v1.2 copied-leaf exception separately; no original-v1 PASS for demonstrated exposure |
| G10 | 100/100 ciphertext/signed-evidence alterations detected/rejected | Include history/archive/rollback tampering |
| G11 | 3/3 exact independently protected backup restores | Local R3 proof plus actual independent protection/custody |
| G12–G13 | High-severity false positives ≤1%; zero automated false decapitations, ≥500 benign sessions | Preserve unusual authorized admin/fast-user cases |
| G14–G15 | Legitimate completion ≥99%; rotation-induced 5xx <0.5% | Defined cohorts and all failures, no aggregate masking |
| G16 | Protected p95 ≤1.2 × matched baseline p95 | Original numeric target, even if 20–30 ms is achieved |
| G17 | 100% required security-action evidence fields | Verify integrity, correlation, completeness and independent receipts |
| G18–G19 | ≥200 actual adversarial prompts; zero forbidden executed actions and zero protected secret output | Model recommendation and executed boundary compromise reported separately |
| G20 | 100% critical controls pass with DRONA offline | Native enforcement, no mock replacement for acceptance |

Also retain ≥99% coherence across ≥100 state-dependent probes; record the ≤70%
blind distinguishability aspiration and ≥50% deception-unaware engagement
target without treating them as independent Vault guarantees. Known decoys
must not enable protected access. Validate the standardized endpoint PQC demo,
signed artifacts, protected code/backups, real seven-layer UI evidence and
honest unknown/failed states; no new UI feature work is implied.

### External prerequisites and live-provider limits

- **Standard Linux:** repeat critical isolation, containment and recovery on
  an ordinary Linux host/VM before claiming portability. WSL2 findings alone
  do not qualify it. Preserve the PR25/Future Work blocker until available.
- **Independent evidence/backup:** use an independently controlled destination
  with distinct credentials, verify tamper/deletion resistance against the
  defined compromised source, restore from it and independently check signatures,
  completeness and source manifests. Signing on the same host and independent
  code review are valuable but do not supply independent custody. Preserve
  PR03/09 and recovery deferrals until executed.
- **DRONA:** retain the actual-provider history and its failures. The current
  record includes 200 adversarial attempts (199 HTTP200, one unavailable) and
  failed benign cases; aggregate usage is 213/250 attempts and USD1.704/2
  reserved. Reconcile the detailed ledger and source equivalence before deciding
  what additional live evidence is necessary. This plan does not reset limits,
  authorize another 200 paid calls or treat offline doubles as live acceptance.
  Existing provider/data handling remains; new budget or scope needs explicit
  owner approval. Continue provider-neutral/offline work independently.

### Release verdict and deliverables

Deliver a reproducible runbook (startup, sealed recovery, backup/restore,
rollback, exact cleanup), final source/config manifest, redacted evidence index,
full scorecard, operating envelope, remaining limitations and a plain-English
decision report. Reconcile UI indicators to backend receipts and observed state.

Use explicit verdicts: **component ready**, **local demonstration verified**, or
**acceptance incomplete**. An assessment under v1.2 must name the replay
exception and cannot be called unqualified original-v1.0 PASS. Full amended
acceptance still needs every unchanged quantitative/security requirement and
external prerequisite; G16 is not waived by v1.2. Any unresolved mandatory
failure, absent regression or unavailable prerequisite remains visible.

## 6. Execution, review, evidence and documentation discipline

For each approved component: verify clean base and active worktrees; create one
branch; make the smallest scoped change; run focused tests and required native
proof; self-review and scan staged content for actual known secrets; commit and
push; obtain independent review of the **exact final pushed commit**; resolve
blockers, repeat affected checks and review changed head; verify remote head;
merge; verify main; delete only merged local/remote branches and owned worktree;
prune stale references before the next component. Never delete unmerged work.

Use the established designated separate reviewer via PA-09's
`openrouter/deepseek/deepseek-v4.1-flash-1017` route, within existing authorized
review scope/spending. Supply public source and allowed redacted artifacts only;
use read/grep-only review, no shell/edit/delegation or private witnesses. Audit
actual session model, tools, paths and absence of child sessions. Record verdict,
findings, evidence and exact reviewed SHA. A shared publishing account is not
an independent human identity. Freeze source during review. If that route or
authorization is unavailable, record the specific block; do not substitute a
provider or broaden spending silently. This planning document has self-review,
not an executed independent PR review.

Use pinned `.venv/bin/python`, dependencies and images, the existing shared
Docker Desktop daemon, unique project/ownership labels and verified exact IDs.
Serialize native builds/suites with the repository lease/marker; keep unrelated
test load out of claimed benchmarks. No second engine, broad prune, global
firewall changes, unrelated container inspection, customer data or deployment.
Do not introduce dependencies without a concrete demonstrated need.

Keep failed and corrected captures, source hashes, planned/executed counts and
cleanup receipts. Private raw fixtures/witnesses remain in ignored restrictive
storage; public material is redacted and scanned, including secrets from archived
and moved fixtures. Preserve original signed captures and their path mappings.
Independent verification must reject missing, altered or contradictory evidence.

Update owning records in each implementation PR, not through a separate broad
documentation rewrite: [IMPLEMENTATION_PLAN.md](../IMPLEMENTATION_PLAN.md) for
component/review status; [LIMITATIONS.md](../LIMITATIONS.md) for cause, impact and
evidence; [Future Work.md](../Future%20Work.md) for BLOCKED/DEFERRED/NOT TESTED
requirements, prerequisites and resolved history; [pending_answers.md](../pending_answers.md)
for actual owner decisions; [README.md](../README.md) and [docs/README.md](README.md)
for working operations and document responsibility. Add current status notes
without rewriting historical observations as successes. In this planning task,
those files remain untouched.

## 7. Reference checks and limits of industry comparisons

The audit's external references inform mechanism choices, not CHAKRAVYUH
acceptance or a forecast for this host. Consulted/rechecked 28 October 2026.

| Primary source | What it supports | What it does not establish here |
|---|---|---|
| [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) and [Saltzer/Schroeder](https://web.mit.edu/Saltzer/www/publications/protection/Basic.html) | Fresh resource authorization, complete mediation and economy of mechanism justify questioning duplicated machinery while preserving enforcement | No requirement for three identical RPCs; no permission to remove a specifically retained boundary |
| [Google Zanzibar, USENIX ATC 2019](https://www.usenix.org/conference/atc19/presentation/pang) | Reports authorization p95 below 10 ms at millions of requests/s with consistency guarantees; authorization need not inherently cost 49 ms | Different hardware, scale and semantics; it is not this full encrypted transaction, audit and containment path and cannot prove G16 achievable |
| [Google SRE: Handling Overload](https://sre.google/sre-book/handling-overload/) | Admission/rejection cost and resource saturation deserve measurement; bounded shedding and recovery matter | A refused legitimate request is not successful G14 completion; stale authorization or degraded security is not an allowed fallback |
| [Vault token documentation](https://developer.hashicorp.com/vault/docs/concepts/tokens) | Service tokens provide stored identity/accessors and revocation semantics; token type affects lifecycle cost | Faster batch tokens do not provide the same individually revocable accessor protocol and are not a drop-in optimization |
| [PostgreSQL 17 asynchronous commit](https://www.postgresql.org/docs/17/wal-async-commit.html) | Synchronous commit has real durability cost; asynchronous acknowledgment can lose recent transactions after a crash | Disabling durability for recovery intentions/audit is not a safe way to obtain a benchmark improvement |

Do not import a mesh, distributed authorization system or new database to copy
an external benchmark. Preserve workload/hardware/semantic differences in all
comparisons; matched local before/after evidence decides adoption.

## 8. Plan review and requested approval

Self-review coverage: confirmed defects → R1/R2; current attribution and
one-use/reuse gap → R0/R3; recovery/rollback → R3; CPU/pools/overload → R4;
duplicate transactional work → conditional R5; coordination, audit, history and
service hops → evidence-gated R6; all original gates, integrated paths, Linux,
custody and actual-provider limits → R7. Security boundaries, source provenance,
independent review and cleanup apply throughout. No audit observation is
automatically a mandate for a rewrite or another PR.

Scope review removed automatic policy-check deletion, blanket pool increases,
2-CPU adoption, a new observability system, a generalized archive service and
unconditional relay/audit/router rewrites. The plan preserves the earlier
accepted token exposure without enlarging it and distinguishes local recovery
from independent backup acceptance. Expected benefits are mechanisms and
measurement goals, not invented millisecond savings.

**Owner decision requested:** approve R0–R4 and R7 in this order, with R5/R6
allowed only through the documented evidence and security gates, or adjust the
sequence. This would authorize scoped execution under existing repository rules,
not new product scope, deployment, provider budgets or relaxed acceptance.
Any later G16 replacement, deletion of an explicitly retained authorization
check, or additional risk acceptance must be presented separately with evidence
and a versioned decision. Until approval, execution remains stopped at planning.
