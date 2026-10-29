# R2 — bounded credential-history lifecycle

28 October 2026. **Merged as [PR57](https://github.com/AxeH666/Chakravyuha/pull/57)
/ `ac6380e` after designated exact-head READY review at `8642394`; the full HTTP
seven-layer path is not proven and remains R7.** Base main `a16978d` (R1 PR56 merged). Pre-merge branch
`readiness/r2-closed-history` (removed); evidence head
`a3285565bbd447328396063e4bc8fb69ab07fafd`. The reviewed head `8642394` adds
only the corrected archive test and documentation relative to that evidence
head; the native proof remains at `a328556`. Full roadmap and V1 acceptance
remain incomplete.

## Confirmed defect

`sessions.crypto_handles` retained every historical row forever, and
`MAX_HISTORY=4096` counted total rows. Once 4,096 lifetime issuances existed,
legitimate new issuance was refused even when every old handle was closed. R0
natively reproduced the ceiling with a seeded boundary. Raising the number
only postpones the failure.

## Change boundary

- New `sessions.crypto_archive`: append-only, hash-chained records of
  **natively closed** handles (`phase='closed'` with a real `closed_at`). It is
  a local verifiable record, **not independent custody**.
- New `sessions.crypto_archive_state` cache and a signed head file beside the
  executor lease (`/run/credential-runtime/archive-head.json`). The DB chain is
  fully re-verified on startup; a signed head behind a valid chain is a
  recoverable interrupted write and is advanced, while a head ahead of the DB
  or a broken chain fails closed.
- A `crypto_handle_delete_guard` trigger permits deleting only an exact closed
  row whose archive record already exists; the archive table rejects
  UPDATE/DELETE and `session_service` receives only SELECT/INSERT there. The
  only new privilege is DELETE on the guarded hot table.
- Reclamation is bounded: at most 64 rows per batch, only when the hot count is
  within one batch of the ceiling, with a finite archive cap (100,000 rows /
  256 MiB of canonical records). A full archive refuses issuance and never
  deletes evidence. Orphaned hot rows whose archive commit succeeded but whose
  delete did not are retried even when no new row is eligible.
- `CredentialManager.recover()` verifies the chain before serving, then archives
  surviving closed rows after retiring live authority. No bearer token is
  persisted in the archive (accessors/parents only, as before).
- No application authority, policy, quota or credential protocol changes.

## Verification

- **14 focused archive tests and 5 revocation-archive tests PASS**, covering
  chain determinism, duplicate/reordered/corrupt/missing items, closed-only
  reclamation, idempotence, orphan retry, finite row/byte refusal without
  deletion, head-behind recovery, head-ahead rejection, missing-key fail-closed,
  bad head signature, tampered-record rejection, exact archived id return,
  manager cache invalidation, archived-retire evidence, operator close and the
  verifier's archive fallback.
- **Full unit suite 525 PASS** on the stable source with the required private
  scratch directory.
- **Direct component-native archive lifecycle PASS 11/11** at `a328556`
  (capture `lp04-r2-component-0859117a59874d60b4e40ad20a4dcc32`,
  `r2-component11-verified.json`). This uses the real session Postgres and real
  Vault mint/accessor/closure through `CredentialManager`; it is not the full
  HTTP path and not acceptance. Verified checks:
  - 12 real mint/closure cycles archived; hot rows 12 → 0; chain rows 12,
    signed head valid;
  - an exact archived hot row reinserted (lost-delete simulation) deleted by
    the next reclaim with no new chain row;
  - a labeled synthetic closed preload reached the old 4,096-row ceiling
    (4,095 synthetic rows plus existing real rows); a fresh-family real
    issuance then succeeded after bounded reclamation (hot 4,096 → 4,033,
    archived 76);
  - interrupted signed-head write left archive state rows 140 with 4,033 hot
    rows; recovery advanced the head and reclaimed further batches to 204 chain
    rows without losing authority;
  - a DB-level corrupt archive record made a fresh manager recovery fail
    closed; restoring the exact retained record allowed recovery;
  - after external reclamation, the manager's stale cached entries were
    expired and a new issuance succeeded with `ready=True` (the reviewed B1
    denial-of-service path is no longer reachable).
  The capture was verified for signature, artifacts, actual source hashes and
  exact owned cleanup. Synthetic preload is **not** evidence of 4,096 real
  mints.

## Independent review blockers and corrections

The designated exact-head review of `0fdf4e9` returned BLOCKED with two
findings. B1 is fixed and unit/native covered in `0cb88c6`. The first B2
attempt in `0cb88c6` wrongly required archive evidence for closed handles
still in the hot table; the independent re-review caught that false negative,
and the corrected hot-handle behavior is in `a328556`:

- **B1, stale manager cache after reclamation.** `reclaim()` deleted closed
  rows still referenced by the manager's `entries`; a later `retire()` raised
  and latched `ready=False`. `reclaim()` now returns the archived ids, the
  manager drops matching entries/current atomically, and `retire()` accepts a
  missing hot row only with an exact digest-bound archived closed record. The
  component probe expires the stale cache and re-acquires (`ready` stays true).
- **B2, archive-unaware consumers.** The operator reconciliation and the
  revocation verifier only read the hot table, so a reclaimed closed handle
  looked unknown. Both now consult the exact archived closed record (digest
  bound) **only for handles absent from the hot inventory**; a closed handle
  still in the hot table needs no archive row, and a missing/corrupt record
  remains unknown. Unit tests cover the archived-retire, hot-handle,
  operator-close and verifier paths. A first B2 attempt wrongly required
  archive evidence for every handle; the independent re-review caught the
  resulting false negative and it is corrected in `a328556`.

## Retained failures (not passes)

- `lp04-integration-r2-3c034787...` (wrapper): the wrapper already held the
  shared lease and the child re-acquired it; no fixture was created, no owned
  resources remained, and the stale marker was reconciled only after verifying
  that.
- `lp04-integration-r2-...direct2`: the first short-worktree attempt hit the
  Unix-socket path limit (an OpenCode-managed deep path); moved to a short
  worktree (`/home/axehe/chak-r2`), not a product change.
- `lp04-native-19abc929...`, `lp04-native-daec6fd7...` and the earlier HTTP
  runs: the HTTP edge path failed to become ready within 20 s, ending in Envoy
  `upstream connect error` and a session-DB `credential denied`. The R1 merged
  code passed the same simple login/read in a separate fresh fixture, so the
  R2 HTTP failure is **NOT ATTRIBUTED**; it is not claimed as archive proof and
  remains an R7 integration item. All failed captures are retained.
- The component probe itself exposed and corrected a real product defect: the
  new ceiling branch referenced an unimported `BATCH` constant (`NameError` on
  every acquire). The import is fixed, the suite rerun, and the native capture
  repeated. Probe-only SQL/assertion corrections are also retained in history.
- The direct component proof does **not** measure acquisition/reconciliation
  time at the boundary and does not exercise a real disk/write failure,
  concurrent renew/revoke, or the full HTTP path; these remain follow-ups.

## Limits and deferred work

- The archive is local. It is **not** G11 independent custody.
- The boundary uses a labeled synthetic closed preload plus 12 real cycles; a
  4,096-real-mint soak is NOT TESTED.
- Startup verification is a full chain scan; its cost at the 100,000-row cap is
  NOT MEASURED.
- HTTP-path equivalence, aged-history routing, archived-history restore
  consumers and real disk-failure behavior remain R7/follow-up work.
- G11/G14/G16 and all other gates are unchanged; no acceptance is claimed.

R3 (three native restores, rollback and the final-source 7,200 comparison),
R4 (capacity/pool and the 32-family bound), conditional R5/R6 and R7 remain
required. Internal foothold and agent accountability remain R7 priorities.
