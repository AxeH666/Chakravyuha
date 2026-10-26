# Resource failure observations — stabilization component

Status: implementation, fault-isolation checks and scoped native qualification
complete; independent review and merge pending. This corrects measurement, not request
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
Chunk trailers discarded by Python's HTTP parser and encoded bodies cannot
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
three runs and41 payload files, including exact instrumentation snapshots. Old
child-instrumentation hashes are supplemental unsigned observations; the new
signed plan binds both instrumentation scripts. These local signatures do not
establish independent custody. The author verifier is not independent reproduction. The full six-workload
1,000-pairs-per-route resource suite, 100 in-flight trials, G02/G16, telemetry and
remaining acceptance cohorts stay NOT TESTED at this new revision until executed.
Original G16's <=20% p95 target and all original failures remain binding. Protected
exports/final workload, standard Linux and independent custody gaps remain open.
