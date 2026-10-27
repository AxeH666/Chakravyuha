# LP-03 SQL round-trip failure table

Built before edits at source
`241ee9ab9e908cb2833c39d92b6c28d2a7aac529` (the planned before/after
failure table for `latency_reduction_plan.md` LP-03).

LP-03's first step only removes redundant database round trips inside an
existing transaction and read-only admission check. It adds no new durable
state, no new SQL function, and no new lock. The table therefore proves that
each removed round trip had no crash window whose loss changes a permitted
outcome.

| # | Point | Before edit | After edit | Permitted external outcome |
|---|---|---|---|---|
| 0 | Crash before the audit INSERT | No durable decision record | No durable decision record | No evidence of admission; request fails closed |
| 1 | Crash between audit INSERT and the separate `context` UPDATE (`authorization_server.Handler.record`) | Audit row committed with empty `context`; decision status durable but stage/resource/workload/revision lost | Window removed: `context` is written by the same INSERT, so both commit or neither does | Output is still withheld because the transaction did not commit the correlation; a committed row always carries its full closed context |
| 2 | Commit failure of the fused audit/decision INSERT (deferred constraint trigger, disk/DB failure) | INSERT+UPDATE roll back together | Single INSERT rolls back | No correlation, no decision evidence, response withheld (503/unknown) — unchanged |
| 3 | Console/evidence delivery reads a committed audit row | Session fixtures keep their original schema (no `context` column; delivery treats absent metadata as empty). Authorization rows always had the column and were briefly incomplete between INSERT and UPDATE | Authorization rows are complete at insert; session rows are unchanged and still carry no authorization metadata | Collector sees the same fields as before; no new nullable window in either schema |
| 4 | Crash/error while `_locked` re-reads credential/family expiry | Reads in separate statements; failure aborts the transaction | Family re-check rides in the credential SELECT; failure aborts the same transaction | No identity is yielded; guard closes; no authority granted |
| 5 | Lock wait on principal/family during `_locked` | Principal `FOR SHARE` then family `FOR SHARE`/`FOR UPDATE`; expiry evaluated after the wait | Same statements and order; the final family expiry re-check is evaluated with database `clock_timestamp()` after the family lock returns | Expiry is never judged from a pre-wait timestamp or client clock |
| 6 | Credential expires while a guarded transaction waits for a family lock | Credential `unexpired` computed after the family lock; family re-check after the credential read | Credential `unexpired` and family re-check are computed in one statement after the family lock | Expired credential or family is denied; legitimate unexpired work proceeds |
| 7 | Renewal/revocation concurrently changes family epoch under the guard | `_locked` reads principal/family/credential under locks, then checks epoch/state/expiry | Same checks; only statement count changes | Stale token denied; principal→family lock order and the committed fence are unchanged |
| 8 | Guard drops/commits after the sensitive effect | Ledger "admit" audit is committed in its own transaction before output; the fencing transaction stays open through the effect | Unchanged (LP-03 does not touch `guard`, the admission outbox, or the output guard) | Evidence-before-output and the held execution guard remain intact |

## Invariants that must survive the edit

1. Live reads and locks on every guarded call: credential digest, principal,
   family row and credential row are re-read from PostgreSQL; no decision is
   cached.
2. Principal→family lock order for all operations, including disable.
3. Expiry is evaluated with database time after any lock wait.
4. The admission audit row is durable before protected output; the fencing
   transaction remains open through the effect.
5. The separate long-lived output guard and the admission outbox are not
   combined (a committed output guard would release the revocation fence too
   early). Control and protected databases stay separate.
6. No statement is pipelined or reordered so that a guarded effect runs before
   the permission result is checked.

## Scope deferred unless measurements justify it

Finite server-side functions for registration/locking (the second LP-03 step)
are not part of this change. After the first step is measured, the remaining
round trips and their client/native cost are recorded; a function is added only
if it removes meaningful measured work while preserving the invariants above.
