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
