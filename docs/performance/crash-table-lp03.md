# LP-03 SQL round-trip failure table

Built before edits at source
`241ee9ab9e908cb2833c39d92b6c28d2a7aac529` (the planned before/after
failure table for `latency_reduction_plan.md` LP-03).

LP-03 removes redundant database round trips inside an existing transaction and
inside the live admission check. It adds no new durable state. It does add one
finite, owner-scoped server-side read function, because measurement showed that
four of the remaining client statements per guarded call (`_locked`) were the
dominant cost. The table therefore proves that each removed round trip had no
crash window whose loss changes a permitted outcome, and that the function
adds no authority.

| # | Point | Before edit | After edit | Permitted external outcome |
|---|---|---|---|---|
| 0 | Crash before the audit INSERT | No durable decision record | No durable decision record | No evidence of admission; request fails closed |
| 1 | Audit decision row and its closed context (`authorization_server.Handler.record`) | Two statements in one transaction: a crash rolled both back, so a committed row was never left with a half-written context — the cost was a round trip, not a durability window | One INSERT writes row and context together; one round trip fewer | Output is still withheld unless the correlation committed; a committed row always carries its full closed context (unchanged property, fewer statements) |
| 2 | Commit failure of the fused audit/decision INSERT (deferred constraint trigger, disk/DB failure) | INSERT+UPDATE roll back together | Single INSERT rolls back | No correlation, no decision evidence, response withheld (503/unknown) — unchanged |
| 3 | Console/evidence delivery reads a committed audit row | The authorization fixture had `context`; the session fixture did not, and non-authorization callers used a five-column INSERT | Both fixtures bootstrap the same `context jsonb NOT NULL DEFAULT '{}'` column; authorization rows are complete at insert and everything else keeps the five-column INSERT | Collector sees the same fields as before; no new nullable window, no migration (fixtures are always freshly bootstrapped) |
| 4 | Crash/error while `_locked` re-reads credential/family expiry | Five client statements: identity JOIN, principal `FOR SHARE`, family lock, credential read, separate family-expiry check | One `sessions.lock_identity` call in the same transaction returns the identity or raises `28000` | No identity is yielded; guard closes; no authority granted |
| 5 | Lock wait on principal/family during `_locked` | Principal `FOR SHARE` then family `FOR SHARE`/`FOR UPDATE`; expiry evaluated after the wait | Same principal→family order and same lock strength inside the function; all expiry comparisons use `clock_timestamp()` after both waits | Expiry is never judged from a pre-wait timestamp or client clock |
| 6 | Credential or family expires while a guarded transaction waits for a lock | Expiry re-checked statement-by-statement after the locks | One statement inside the function evaluates principal enablement/epoch, family state/epoch/expiry and credential epoch/expiry/revocation after the locks | Expired or stale credential or family is denied; legitimate unexpired work proceeds |
| 7 | Renewal/revocation concurrently changes family epoch under the guard | `_locked` reads principal/family/credential under locks, then checks epoch/state/expiry | Same checks and locks, now server-side; the decisive read happens in the caller's own transaction | Stale token denied; principal→family lock order and the committed fence are unchanged |
| 8 | Function error other than a denial (connection loss, lock timeout, statement timeout, programmer/schema error) | Client read failure propagates as a database error | `lock_identity` propagates everything except SQLSTATE `28000`; only `28000` maps to `Denied` (pinned for `OperationalError`, `LockNotAvailable` and `QueryCanceled`) | Request fails closed (503/unknown); no identity is fabricated and no denial is disguised as success |
| 8a | Principal row missing for an existing credential (unreachable while the foreign key chain holds; data-integrity fault) | Client raised an uncaught `TypeError` on the missing row (generic failure, not a denial) | The function reports it as the same `28000` denial | Still fail-closed with no identity and no authority; the fault now surfaces as a 401 denial instead of a generic failure, which is conservative but less diagnostic |
| 9 | Caller without the function grant or schema usage tries the function | Not applicable (four direct table reads under the same grants) | `REVOKE ALL … FROM PUBLIC`, `GRANT EXECUTE … TO session_service`; `evidence_writer` is denied with SQLSTATE `42501` | An unrelated compromised database role gains no new path through the function |
| 10 | Function is altered or re-owned to gain privilege | Not applicable | `SECURITY INVOKER`, owner `session_service`, `SET search_path = pg_catalog` with fully qualified names; no dynamic SQL | The function executes with the caller's own privileges; it cannot exceed the caller's table rights |
| 11 | CSRF digest comparison | In Python via `hmac.compare_digest` on the credential row | Unchanged: the function returns the digest; Python still compares it in constant time | CSRF binding is not moved into SQL or weakened |
| 12 | Guard drops/commits after the sensitive effect | Ledger "admit" audit is committed in its own transaction before output; the fencing transaction stays open through the effect | Unchanged (LP-03 does not touch `guard`, the admission outbox, or the output guard) | Evidence-before-output and the held execution guard remain intact |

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
7. The new function is `SECURITY INVOKER`, schema-qualified, search-path pinned,
   owned by `session_service`, not executable by `PUBLIC`, and grants no
   privilege the caller did not already hold.

## Scope deferred

The finite function covers only the guarded identity read. Operation
registration/terminal transitions and the admission outbox keep their current
statement shape; combining them would add durable state or move the fence, which
LP-03 does not authorize.
