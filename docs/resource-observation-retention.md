# Resource failure observations — stabilization component

Status: first independent review BLOCKED at `b49647d`; remediation and fresh
scoped native qualification are complete at `470d40e`. Final pushed-head
independent reassessment and merge are pending. This corrects measurement, not request
availability or the complete exposure/performance gates.

The original owned paused-edge diagnostic at `9a47c9a` retained three outer
attempts but only two resource observations: the actual timeout disappeared.
Its earlier Compose startup failure is also retained. The benchmark similarly
lost a measured sample whenever its request raised before returning.

`Probe.call` now reserves a uniquely identified observation before request work,
retains status when available, elapsed time, exception type, and bounded partial
body/header counts and hashes, and re-raises failures. No raw response, request
credential or exception message is added to the observation. A failed or
unparseable response has unknown record-byte exposure (`null`), never fabricated
zero. A measured benchmark sample is reserved before invocation, links to the
same observation ID, and survives exceptions with its original per-variant index.
The full planned denominator remains present when the run stops early. There
are no added retries, discarded samples or changed workload order/thresholds.

Response bodies retain the existing 16 KiB bound plus one oversize sentinel byte.
The parsed initial-header/status representation has the same bound. Marker
counts cover literal, base64 and hex forms of out-of-scope fixture private notes;
complete JSON values are also checked after escape decoding. These are bounded
marker observations, not exact wire bytes or general information-flow proof.
Chunk trailers discarded by Python's HTTP parser, close-delimited replies without
a declared body length, and encoded bodies cannot
satisfy a complete marker-scan assertion. Truncated/oversized responses retain
observed lower bounds while total exposure remains unknown. A complete non-JSON
body can have a complete literal marker scan but cannot prove zero record bytes.

Both variants use the same request timer, beginning before observation reservation
and ending after bounded body reading and connection close. SSL contexts remain
prepared outside it; post-read classification/hashing remains outside it. The
expanded timed work changes the measurement boundary slightly, so old/new latency
comparisons alone cannot establish a product-performance improvement.

Thirteen focused tests exercise the actual standard-library HTTP parser over
controlled socket pairs: missing/partial replies, malformed chunks, declared-length
truncation, oversized bodies/headers, close failures, exact JSON, hidden markers,
incomplete marker coverage, and benchmark failure retention. They do not establish
TLS or container enforcement. Against the prior merged source `211f544a`, the same
timeout produced zero observations (corrected: one); two benchmark attempts
produced one measured row (corrected: two). An initial test incorrectly assumed
protected-first order; its failure is retained and the assertion corrected to the
unchanged baseline-first schedule.

Full pinned unit suite: 395 tests PASS in76.200s before native qualification.

Native qualification at `a77ea4f0e68d01aa82c23c68123ae2b49390c6f6` passed15 checks:
exactly three reads around one actual owned-edge pause, signed collector and
native business receipts for both positive controls, retained timeout/unknown
exposure, and verified owned cleanup. Signatures, raw hashes and174 source-file
hashes verified against Git. The original startup failure and timeout-omission
reproduction are published separately with their original results.
[Evidence index](evidence/resource-observation-retention/index.json) contains
three runs and41 indexed files (33 native-run artifacts, six unit-development
records and two author-verifier files), including exact instrumentation snapshots. Old
child-instrumentation hashes are supplemental unsigned observations; the new
signed plan binds both instrumentation scripts. These local signatures do not
establish independent custody. The author verifier is not independent reproduction. The full six-workload
1,000-pairs-per-route resource suite, 100 in-flight trials, G02/G16, telemetry and
remaining acceptance cohorts stay NOT TESTED at this new revision until executed.
Original G16's <=20% p95 target and all original failures remain binding. Protected
exports/final workload, standard Linux and independent custody gaps remain open.


## Readiness and unknown exposure — review disposition

The two existing restart-readiness loops intentionally tolerate transport errors
while waiting for recovery. Their failed `Probe.call` attempts must still count
in **all-protected** exposure/completeness checks. A later exact successful reply
does not establish what an earlier incomplete response contained. Consequently,
a successful recovery check can coexist with failed full exposure checks and a
FAIL component result. The run remains incomplete for acceptance, even when the
availability recovery behavior works as designed. Complete non-JSON gateway
responses likewise retain unknown record-byte exposure and fail that gate.

PR37 review B1 identified this interaction and proposed filtering readiness/setup
rows. That proposal is not adopted: it would narrow the original all-protected
exposure denominator and could conceal a partial response. The exact four
aggregation predicates now live in a shared helper without exclusions or changed
check names. Direct regression uses the real readiness helper: a parser timeout
then recovery retains both observations and still fails all three exposure/
completeness gates. A measured timeout propagates without retry and also fails.
This is an explicit bounded evidence/recovery limitation for independent review,
not a waiver of G02 or a claim that the full suite will pass.

The framing correction treats close-delimited EOF as HTTP completion while
leaving whole-marker coverage unknown; it cannot satisfy the whole-response
marker gate. The complete Content-Length success path remains a positive control.
The controlled socket timeout is now150ms. Sixteen focused tests and398 full unit tests pass (77.468s unittest time);
fresh native qualification also passes15 checks at `470d40e`; final-head review
remains pending. The first review and unchanged
200-check primary-executed verifier result remain separate from final approval:
[retained first review](reviews/pr37-first-independent-review.md).

The original first failing unit output was visible in the execution transcript
but was not captured as a standalone raw artifact. Its committed summary is not
claimed to be that raw trace. A fresh archived differential is supplemental.
The 41-file original package includes a snapshot of the author's verifier that
requires its original private directory layout; it is not a public-tree runner.


## Fresh source-bound qualification

At `470d40e3d518a1c4ea4824d0522e34190e29dacd`, the rerun retained all three actual
requests and passed15 scoped checks, with exact positive controls, signed collector
and native business receipts, source stability and verified owned cleanup. The
artifact verifier additionally confirms declared Content-Length framing and
complete marker coverage for both successful responses, and unknown total exposure
for the timeout. All174 source-input hashes match that Git revision. The earlier
`a77ea4f` run is preserved, not relabeled as validation of changed source.

[Fresh evidence](evidence/resource-observation-retention-v2/index.json) indexes20
files:13 native-run artifacts plus seven supplemental verification/scan/differential
files. The archived differential is a new complete execution at `470d40e`, showing
old/current timeout observations0/1 and retained benchmark rows1/2 for two attempts.
It is not the missing original raw test failure. Known-value scanner metadata and
program snapshots are published without private inputs; their producer-side,
bounded nature remains explicit. Full cohorts and final review remain outstanding.
