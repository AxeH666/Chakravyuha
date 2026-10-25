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
mode. The implementation checks the returned pragmas instead of assuming an
unknown pragma worked. [SQLite synchronous documentation](https://www.sqlite.org/pragma.html#pragma_synchronous)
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
database, then publishes without replacing an existing destination. The original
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

## Verification scope

The initial full suite passed373 tests before the physical-capacity regression
was added; that new test independently passes. Focused cases use actual local
SQLite/filesystem behavior for concurrent writers, lock refusal, transaction
rollback, wrong keys/domains, deleted/modified history, explicit legacy import,
symlinks, and abrupt process exit before/after commit. They do not establish
container security, standard-Linux portability or host power-loss durability.

Corrected native timing/capacity/Treasury runs and final-head independent review
remain pending. Original router/Treasury capacity failures stay retained. Full
G14/G16/G17/G20 acceptance, independent custody, sustained routed revocation,
remaining journals and live DRONA evaluation remain incomplete.
