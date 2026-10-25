# Bounded Vault transport reuse

The reduced diagnostic at `b950fdd` retained 180 baseline and 180 protected exact
responses, p95 8.995672 ms / 184.926745 ms, plus 36 separate warmups. The existing
CEO demo remained active: this is an exploratory cohort, not a formal benchmark.
A separate corrected profile completed 18 exact requests; its 11 captured
execution paths spent 247.918285 ms across 112 TLS handshakes. Function timings
include instrumentation overhead and cannot be pooled with ordinary latencies.
Database waits and Vault processing remain substantial costs.

Two earlier instrumented attempts are retained. The first failed 20 readiness
requests after an instrumented restart and lost failure logs before cleanup.
The second retained logs showing concurrent cProfile enable failures before some
original request handlers could run. The single-active TCP profiler correction
allowed all 18 requests to complete, leaving concurrent/Unix handlers unchanged.
That supports the second failure diagnosis; the first exact cause remains unknown.
All three isolated fixture cleanups were independently observed.

The implementation reuses at most three connections per issuer certificate in
the long-lived authorization server. Other owner/client tools retain fresh
connections by default. Endpoint and SSL-context identity are fixed per pool.
Each request uses its current token and unchanged native ACL/grant checks; no
authorization decision or decrypt grant is cached. Revocation lookups, both
positive authority controls, database fences and journal writes remain intact.

At most eight additional borrowers may wait. Waiting, DNS, connect, TLS and body
I/O consume one fresh absolute deadline, including reused sockets. A completed
response detaches its old deadline. Incomplete/malformed/oversized responses and
errors discard the connection. There is no automatic replay after a request may
have been sent. Ready/unexpected bytes on an idle socket cause disposal before
sending a new request. Eligible reuse ends at 64 requests, 30 seconds total age
or two seconds idle; idle sockets remain bounded until the next borrow or pool
shutdown. A stale socket race may still fail one call; no speculative retry masks
that failure. Pool shutdown closes idle sockets and active borrowers close on
return within their existing deadlines.

Fresh external client connections in the matched workload remain unchanged.
Local TLS regression and real Vault audit receipts must establish reuse and
current-token revocation behavior before merge. Native revocation, forged-reply,
held-transaction and legitimate-work tests remain necessary. Full G16 and product
acceptance remain incomplete unless the original gates are actually satisfied.

Validation at `58cde5fa3dbf92e19eaaa8b87edbe63bf3be30a7` completed 82/82 native
resource checks and 23/23 forged-reply, substituted-data and held-transaction
checks. The resource suite includes 100 in-flight revocations (p95 116.524665 ms,
maximum 214.567897 ms), 100 ciphertext tamper attempts, outages/recovery and a
complete deployment restart. Vault's own audit request/response IDs and remote
port establish five decrypt attempts on one connection: authorized success,
spent-token denial, revoked-unused-token denial, wrong-resource denial, then a
fresh authorized success. These are scoped native observations, not full G02/G08
acceptance. All 355 unit tests passed, including seven new actual local TLS tests;
the focused TLS run passed 13 tests. Runtime/test bytes match this commit.

The first native attempt at the same commit failed during startup with Docker
exit 1, before the trial cohort. Private runtime logs were retained, but the
failing command's stderr was not; its exact cause remains UNKNOWN. A second run
added private failed-subprocess capture without changing return values or tested
source and passed. Both runs and both exact owned fixture cleanups are retained.
The later pass does not resolve or remove the startup failure.

The separate post-change matched cohort retained all 180 baseline and 180
protected attempts, all exact, plus 36 separate warmups. Its p95 values were
10.135789 ms baseline and 163.637712 ms protected. The earlier protected p95 was
184.926745 ms. Different wall times/generated fixtures and the still-running CEO
demo prevent a controlled causal estimate. The post-change overhead still exceeds
the unchanged 20% target by a wide margin: **G16 remains FAIL**. Further work must
measure database/Vault/evidence costs and load effects without caching permission
decisions or removing native revocation checks.

[Qualification evidence](evidence/vault-transport-reuse-qualification.json)
contains exact source hashes, every reduced timing sample including warmups,
native check results, retained-failure hashes and private signed artifact
references. Local signatures do not establish independent custody. Full
G01–G20/A–T/BO reruns, standard Linux and independent storage remain incomplete.
No external DRONA calls were made for this change.

Reproduce the security regressions sequentially from a clean checkout using the
existing pinned environment and Docker engine:

```bash
.venv/bin/python -m unittest tests.test_vault_transport tests.test_transport_budget
.venv/bin/python -m chakravyuh.resource_probe --samples 30 --trials 100
.venv/bin/python -m chakravyuh.resource_fault_probe
```

These native commands create and remove uniquely owned synthetic fixtures;
private failure evidence remains under `.local/`. Do not overlap native suites
or shared image builds. Thirty samples per workload is explicitly diagnostic.
The exact pre/post timing and profiling harnesses are retained beside their
private artifacts with their SHA-256 values; they are not a formal benchmark.
