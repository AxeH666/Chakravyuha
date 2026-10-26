# Transactional decision journal (PR35, in validation)

The router and Treasury shared a JSON-array log implementation. Every append
read, parsed and rewrote the complete history. Native real-branch observations
at merged `6d93ee4` measured append times0.7–3.5ms at empty history,54–97ms near
4096 rows and126–142ms for the last two entries before the8192-row ceiling.
Eight subsequent requests lacked router audit entries and visibly degraded.
All13 authorized responses were exact and matched native DB receipts;13 invalid
or revoked requests were denied. Quiescent native revocation took96.235ms.
This is26 actual TLS/mTLS requests over explicitly owner-seeded histories,
not8192 observed requests, sustained-load qualification or a formal benchmark.

A separate native Treasury diagnostic isolated the availability consequence:
with8190 seeded rows, a real permitted read and synthetic-token reuse filled
the last two slots. A further permitted read returned503 without a projection;
direct protected access remained200/exact. Explicit owner replacement with a
fresh test log restored delivery. All old files remained intact. This is fault
isolation, not implemented recovery or permission to discard audit history.
Seven actual Treasury method calls exercised real HTTP authorization/DB/Vault
and native worlds; one direct protected request was the positive control.
Both diagnostics verified exact owned cleanup, signatures and unchanged source.

## Correction

`decision_log.DecisionLog` writes one SQLite transaction containing the original
signed entry and a separately signed tip. The entry's domain, sequence, previous
digest and decision format are unchanged; Treasury retains its distinct domain
and signing key. No policy, scope, permission, credential or grant is cached.
The signed tip binds the store domain, public key, sequence, cumulative canonical
bytes, last-entry digest and any legacy-source digest. Concurrent writers use
SQLite's transaction lock, not a per-object lock that can lose another writer.

Broker consumers use `latest()` for the signed tip entry and still independently
verify its signature, target, epoch and freshness. Reports use `entries()` to
verify every entry and the complete chain in one read snapshot. `latest()` does
not purport to verify earlier history; damaged prior rows are rejected by full
snapshot/export verification. Returned records are evidence, never authority.

Limits are now based on storage use: **8MiB of canonical signed entries**, **8KiB
per signed entry**, and **32MiB of SQLite database pages**. The previous8192-row
limit was an implementation quota, not a locked acceptance threshold. No locked
quantitative target changes. The byte quota may admit more small entries and
fewer large entries. No old row is evicted, coalesced or silently skipped. Full
storage still refuses writes; the router preserves its visible degraded flag,
and Treasury continues withholding the entire projection when audit commit
fails. This is finite storage, not an unlimited retention guarantee.

Connections use rollback-journal DELETE mode and synchronous EXTRA. SQLite
documents the additional directory synchronization provided by EXTRA in DELETE
mode. The implementation checks journal mode, synchronous level and the
returned maximum page count. `trusted_schema` and `temp_store` are set without
readback. [SQLite synchronous documentation](https://www.sqlite.org/pragma.html#pragma_synchronous)
The database-page cap is a second bound; a rollback journal and preserved legacy
file also occupy storage. A one-second SQLite busy timeout bounds lock waiting,
not every possible filesystem stall. No performance claim relies on disabling
durability or changing existing authorization/transport deadlines.

## Legacy history and failures

Fresh journals use a `.sqlite` sibling of the supplied historical JSON filename.
An existing JSON history is never overwritten or automatically imported. An
owner holding the original signing key may stop its old writer and invoke
`DecisionLog.import_legacy(path, key)` (or `TreasuryEvents.import_legacy`). Import
validates every signature, sequence, domain and size, builds a private temporary
database, then publishes without replacing an existing destination. The history must fit the 8MiB logical budget; 64MiB is only
the input-read bound, not an import allowance. The original
JSON bytes remain; their digest is signed into the tip. Reopening through the
original path rejects a changed preserved source. There is no live dual-writer
migration or automatic key substitution. Lost signing keys remain an explicit
recovery prerequisite.

Appends do not recreate a deleted store. Reopening an existing empty/truncated
store fails rather than silently initializing new history. Capacity, lock,
filesystem and integrity failures propagate as `RouterFailure`, preserving the
router/Treasury failure contracts. An uncertain commit is not automatically
retried. Full local state rollback together with a previous valid signed tip
still requires an independently controlled checkpoint to detect; local signing
does not satisfy independent custody.

Constructing a journal at a wholly absent path still initializes a new chain.
Without an independently retained checkpoint, this cannot distinguish first use
from deletion of all local journal state. This existing custody limitation is
not resolved by a transactional file format.

## Native qualification

Runtime and test source is frozen at `f854946`. The first three router phases
repeat the same owner-seeded depths and eight alternating valid/invalid mTLS
requests per depth. The separate final phases exercise each implementation's
actual capacity; their different quotas and denominators are not pooled.

| Router phase | Previous JSON append times | Transactional append times | Retained rows before / after |
| --- | --- | --- | --- |
| Empty seed | 0.713–3.473 ms | 6.749–11.082 ms | 8 / 8 |
| 4096 seeded rows | 54.290–97.425 ms | 7.292–25.569 ms | 4104 / 4104 |
| 8190 seeded rows | 126.449–142.105 ms for two successful appends; six refusals | 5.872–12.181 ms for all eight | 8192 / 8198 |

Empty-history writes are slower with the synchronous transactional implementation.
The improvement is removal of the measured history-dependent rewrite cost, not
a general latency pass. All 42 after-fix router requests were retained in the
diagnostic report: 21 authorized exact/native-receipted responses and 21 denied
invalid/revoked requests. All 24 requests across the matched first three phases
were audited. At the separate real byte quota, 13 of 16 appends were refused,
with another two refusals during the post-capacity revocation/sibling checks.
The visible degraded flag remained set. Quiescent revocation was observed at
29.614 ms; this single observation does not establish a causal speedup or the
full in-flight/repeated containment target. All 14 diagnostic checks passed.

The Treasury after-fix diagnostic passed 17 checks over 13 actual Treasury
method calls plus one direct protected control. The retained small-entry chain
reached 8195 rows: permitted reads still returned the exact projection, synthetic
reuse and cross-scope access returned 403. A separate large-entry seed reached
8,388,404 retained canonical bytes. Subsequent permitted, synthetic-token and
cross-scope requests returned 503 with no projection; committed history remained
unchanged and verified. This is actual finite-capacity refusal, not archival
recovery. Initial native dashboard evidence consumers read both new journals
and DRONA remained offline. Setup and dashboard calls are prerequisites, not
counted as the 13 measured Treasury calls.

The existing native Treasury regression passed all 46 checks: 22 recorded ingress
responses, six pairs of exact simultaneous Treasury/legitimate reads, independent
DB/Vault denials, audit-write failure and recovery, signed history and matched
baseline cross-scope exposure. The existing native operator regression passed
41 checks, including a verified controlled-process stop and access fence, outage
handling, signed export verification, benign access, reset receipt replay and
three fresh reconciliations without growth of an unchanged broker journal. The
last observation confirms the existing coalescing behavior; it does not remove
the broker's finite capacity.

All completed native runs checked exact owned cleanup, unchanged source, local
manifest signatures and actual owned image IDs. Native execution remains author
run on WSL2/Docker Desktop. Historical failures and full acceptance limits remain.

## Verification scope

The initial full suite passed373 tests before the physical-capacity regression
was added; that new test independently passes. Focused cases use actual local
SQLite/filesystem behavior for concurrent writers, lock refusal, transaction
rollback, wrong keys/domains, deleted/modified history, explicit legacy import,
symlinks, and abrupt process exit before/after commit. They do not establish
container security, standard-Linux portability or host power-loss durability.

The existing native offline DRONA regression passed all 19 checks: 200 crafted
replies and 200 direct unsafe broker requests were rejected; permitted native
containment, revoked re-entry denial and exact benign work were verified. These
are fixtures, with zero provider calls. Final-head independent review remains pending. Original router/Treasury capacity failures stay retained. Full
G14/G16/G17/G20 acceptance, independent custody, sustained routed revocation,
remaining journals and live DRONA evaluation remain incomplete.


## Evidence and reproduction

[Qualification bundle](evidence/decision-journal-qualification.json) preserves
complete selected report bytes, signed manifests, public keys, exact source maps
and runtime image receipts for each separate cohort. Before-run diagnostic PASS
means the expected exhaustion was reproduced; its 503s and degraded audits are
retained. It is not a product acceptance PASS.

For each cohort, verify Ed25519 over
`b"CHAKRAVYUH-STABILIZATION-REGRESSION-v1\0" + canonical(manifest["value"])`.
Hash UTF-8 `raw_report` and `raw_owned_runtime_images` and compare with the signed
manifest's `child_sha256` and `owned_runtime_images_sha256`. Parse `raw_report`
to inspect all attempts/checks. The public artifacts now permit this local
signature check without reading private evidence. Local keys do not establish
independent execution, provenance authority or off-host custody.

Both the outer driver (`harness_sha256` in the historical manifest) and child
instrumentation (`instrumentation_sha256`) are archived byte-for-byte under
[evidence/decision-journal-harnesses](evidence/decision-journal-harnesses/).
The filenames in each cohort identify which is which. This addresses those
provenance ambiguities for this new qualification; PR34's old records remain
unchanged. Source-map hashes can be compared with `git show REV:path`.

These are owner-only diagnostics. Copy the selected driver and instrumentation
to ignored `.local/stabilization-20261026/` (directory 0700, files 0600) and run
with `.venv/bin/python` from the intended clean checkout. The wrapper serializes
native fixtures and creates a private output directory; baseline drivers also
require a branch named `main`, reflecting their original execution context.
Do not run copied baseline drivers against new source and label it the old
baseline. Native image builds and actual owned fixture operations occur; no
provider call is made. Existing suites require the repository's pinned native
prerequisites. Preserve nonzero results and reconcile owned cleanup before any
new native run. A local signature does not replace an independent validation host.


The final serialized unit run passed **374 tests in 74.740 s**. An earlier full
run at the same source failed one test in 80.417 s: one of four concurrent
writers received `database is locked` at `BEGIN IMMEDIATE` after the unchanged
one-second SQLite timeout. Artifact/source-hash verification was concurrent with
that first unit run; this is a coincidence, not an established cause. Three
isolated focused repeats passed (0.843 / 0.827 / 0.753 s), then the full rerun
passed without code or assertion changes. The original failure is retained in
[unit results](evidence/decision-journal-unit-results.json). Bounded lock refusal
is visible and does not trigger a replay; contention availability remains an
unresolved risk for the reviewer to assess under EA-01. These results do not
establish sustained-load success. Future fairness/admission work must preserve
bounded waits and must not retry an uncertain committed operation.
