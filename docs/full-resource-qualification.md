# Full resource qualification and remaining latency failure

At merged revision `70abdbd0da04df3151273915ed63a7542c2ba8ca`, the original
resource component completed all 12,000 measured requests, 100 in-flight
revocation trials and 100 ciphertext-tamper trials. Its 83 component checks pass.
The measured request-overhead target **FAILS**. This is component qualification,
not a formal benchmark, full G02/G16, portable Linux proof or complete acceptance.

The [evidence index](evidence/full-resource-qualification/index.json) retains
five separate runs: the original startup failure, completed full resource run,
post-run receipt recovery, failed profiling startup and completed profile.
Public payloads retain their original bytes (gzip where large); index entries
give compressed and uncompressed hashes. Run
`.venv/bin/python tools/verify_resource_qualification.py` from the repository to
verify published signatures, original Git source hashes, all measured metrics,
sample/receipt/collector links and preserved failures. It starts no containers
and reads no private fixtures. Its PASS means evidence consistency; it still
reports latency FAIL and explicitly excludes private raw-audit/database proof.
Use the repository's pinned `.venv` with its application dependencies; this is
not a dependency-free standalone program. Raw Vault audit, database files, host
observations, credentials and private diagnostic logs remain in restrictive
ignored storage. The index explicitly identifies this publication boundary.

## Complete original CRUD cohort

The unchanged `contracts/business-baseline-v1.json` supplies six equally weighted
routes, 1,000 measured requests per route per variant, ten separate warmups,
alternating variant order in 100-request blocks, concurrency one, fresh client
TLS connections and nearest-rank p95. All 12,000 measured rows remain. There were
no measured request retries or filtered failures. Readiness/setup attempts remain
in the exposure denominator. Original bounded readiness loops are not counted
as replacement benchmark samples.

| Route | Protected p95 ms | Baseline p95 ms | Overhead | ≤20% target |
|---|---:|---:|---:|---|
| Customer read | 141.225926 | 7.043063 | 1905.178% | FAIL |
| Billing read | 144.745863 | 7.700232 | 1779.760% | FAIL |
| Configuration read | 137.551245 | 7.259777 | 1794.703% | FAIL |
| Customer update | 139.177905 | 9.009279 | 1444.828% | FAIL |
| Billing update | 169.798256 | 9.513420 | 1684.829% | FAIL |
| Configuration update | 167.067754 | 9.445043 | 1668.841% | FAIL |
| Equal-weight mix | **152.273248** | **8.784702** | **1633.391%** | **FAIL** |

All measured responses were HTTP200 and the producer compared each returned
record with its private fixture oracle. The later author verifier independently
reconciles every unique sample ID, index, status, complete-response flag and raw
latency with the saved observations, and recomputes every metric. It does not
reconstruct plaintext exactness from response hashes. All 12,469 observations,
including setup and adversarial work, remain separate from the measured 12,000.
No protected response in this particular run had incomplete/unknown marker
coverage. Earlier PR37 timeout exposure remains unknown; this run does not erase it.

The full resource run records 100/100 actual in-flight effect/revoke barriers,
native capability use/closure, journal/Vault closure, post-revocation403 and exact
benign200 responses. Its component revoke clock gives p95 **102.986037ms** and
maximum **154.634342ms**. This clock does not establish the whole G02 lifecycle.
All 100 tamper trials returned400 with no plaintext, with the original positive
controls retained in the component report.

## Receipt and telemetry provenance

All 6,408 observed response correlations match the signed collector's recorded
status. The original producer verified native business receipts. However, two
supplemental snapshot attempts failed with `TypeError`: the private launcher
passed `connect_timeout` twice. Both failures remain in their signed run. A new
launcher snapshot fixes keyword construction but has only been compiled; no new
full cohort is claimed for it.

After the suite had stopped, a separate owned container opened a private copy of
the retained PostgreSQL data. It used the same pinned database image, network
`none`, no published ports and read-only transactions. The original database was
never mounted; before/after file inventories match. The clone yielded 6,288
native receipts and was removed. These are **post-run supplemental observations**,
not replacement in-run snapshots or independently controlled custody.

The recovery verifier initially reported FAIL for 3,082 operations because it
mapped PUT to `write`; the actual application vocabulary is `update`. The initial
signed FAIL remains. The corrected read-only verifier imports `business.ACTIONS`
and matches all 6,284 successful protected observations to operation/resource/
action/status receipts. Every original mismatch is explained by that vocabulary
error. Ciphertext payload digests remain available, but a plaintext response hash
is not a comparable digest; no independent ciphertext reconstruction is claimed.

The author verifier also checked 41,184 Vault request/response pairs against the
retained raw audit, including per-line hashes, unique IDs, paths, operations,
native errors and aggregate counts. The unpaired `sys/audit/test` request and
`sys/audit/file` response remain visible. The former is the identified device
self-test; the latter is the device-enablement response, with no corresponding
request in this device's retained log. Native Vault audit does not provide HTTP
status, and continuous signed ingestion remains NOT TESTED (FW-10). Public pair
hashes cannot independently reproduce private raw-audit contents.

The retained verifier reports 53,422 successful predicates, mostly individual
sample and audit-pair checks. This is one author verification program, not 53,422
independent security tests. Its exact snapshot requires the private historical
directory layout. All signatures are same-host signatures, not independent custody.

The collector verification uses the checkpoint supplied by the same bundle.
Together with its Git-bound hash this establishes internal artifact consistency,
not independent authorship or resistance to coordinated whole-tail rollback.

The historical payload scan and final staged-diff scan cover different bytes.
`scan-invocations.json` retains exact commands, input order, both hashes and their
limits. The initial payload scan includes 47 raw inputs and an earlier staging
diff that was not separately retained; it is not claimed to bind a committed
head. The separate final-diff hash matches committed head `470723a` exactly,
as recomputed by the reviewer's unchanged program. Both producer scans found
zero matches among 2,163 known values. A new head needs its own final scan;
these records do not claim universal secret absence or independent execution.

## Startup failures and separate profiling

The first full attempt failed before application requests: Docker Desktop could
not publish the sessions port50203 selected in WSL. Subsequent targeted checks
found that Windows considered that port bound/established while WSL could bind
it. That establishes a cross-host availability mismatch, not the exact owner or
cause at failure time. Its zero-request failure remains separate from the later
full-count run; no samples were pooled.

The first current-source profiling attempt likewise failed before application
requests when Desktop rejected Vault port57169. Cleanup verified. A separate
profiling attempt used the existing `backup_lab.choose_desktop_ports` helper,
which briefly publishes loopback ports through an exact-owned, pinned container
and verifies them through the daemon. Its first preflight succeeded, the helper
container was removed, and all 18 subsequent diagnostic requests were exact.
This is an explicit diagnostic configuration difference. The helper offers no
permanent reservation and a later bind race can still fail. Normal resource
bootstrap still uses WSL-selected ports; general startup reliability is deferred.

The completed profile uses the same resource topology as the full component,
with only the authorizer command changed to a bounded single-active TCP-handler
profiler. It retained 38 profiles; 19 contain resource preparation, covering the
18 declared requests plus one readiness execution. Top120 cumulative function
entries are retained per profile, so inventories can be truncated. These
instrumented timings include profiler overhead, overlap and some handler work;
they are not additive costs or acceptance latency.

Within those 19 profiles, retained cumulative Vault call time totals1008.246ms,
database wait time539.763ms, and native TLS handshake time112.895ms (61 calls).
Resource preparation totals978.392ms and is nested within those costs. These
observations support further investigation of Vault and durable database paths;
they do not demonstrate a causal speedup or authorize removing grant revocation,
positive authority controls, transaction fences or durable audit/journal writes.
Prior pressure-topology profiles and reduced cohorts remain separate.

The public verifier reproduces each reported total from the retained function
entries, selects execution profiles by `resource_access.prepare`, and prints
the totals and native handshake count. It checks the exact reported values;
it does not sum nested costs into an invented request latency.

## Disposition and remaining work

PR37 is merged and cleaned after final-head DeepSeek approval; the
[complete review and closure](reviews/pr37-final-independent-review.md) supersede
earlier pending-review wording. This evidence/report component has no production,
test, threshold, workload-contract or enforcement change. Independent review of
its publication and bounded dispositions remains pending.

The [first PR38 review](reviews/pr38-first-independent-review.md) requested
additional verification. The unchanged reviewer program passed272/274 predicates;
only its two scan-equality checks failed because their byte scopes differ.
That original result remains. The invocation records, executable profile
derivation and checkpoint clarification are remediation, awaiting fresh review.

Under EA-01, continue independently valid acceptance and recovery work while
retaining FW-09/G16 latency FAIL, FW-12 startup reliability, FW-10 telemetry
ingestion and the post-run receipt provenance limit. Full G16 still requires
protected exports and a frozen final workload contract; this legacy CRUD
contract is not silently relabeled as that deliverable. WSL2/shared Desktop and
unchanged existing demo load also prevent portable-Linux or isolated formal
benchmark claims. No standard Linux host or independent custody is available.
The live DRONA pilot remains HTTP401/invalid key, zero adversarial cases; no
additional DRONA provider calls were made for these runs. The full G01–G20/A–T/BO
scorecard, live evaluation and final CEO/benchmark-readiness reports remain open.
