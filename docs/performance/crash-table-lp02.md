# LP-02 operation-lifecycle crash table

Built before edits at source `5e68e03a8e55fd2e1fa7eca0727c30ddfb893871` (the
planned "before/after crash table" from `latency_reduction_plan.md` LP-02).
Each point lists durable rows at crash time, possibly live authority, the
recovery action and the externally permitted outcome. The after-edit table must
preserve every row's safety properties while reducing commits on the normal
path. "Terminal" means the single checked update that sets `resources.phase`
and `closed_at` together (LP-02 candidate 3); "fence proof" means the immutable
executor-internal object created only after the fence transaction commits
(candidate 2); "atomic registration" means the initial context inserted with
the operation row (candidate 1).

| # | Crash point | Durable rows at crash | Possibly live authority | Recovery action | Permitted external outcome |
|---|---|---|---|---|---|
| 0 | Before registration | None (no operation row) | None | None; nothing to reconcile | Request fails; no effect, no evidence of admission beyond the admit audit |
| 1 | After registration INSERT, before capability | (Before edit: operation row with no `resources`. After edit: one atomic row with the initial `preparing` context) | None (no capability, no Vault grant) | Recovery completes the lifecycle: `close()` recognises preparing-with-no-capability-and-no-accessor, performs the terminal update with no proof, and reports the failure; unknown states still never close | Request fails; no authority exists; drain terminates |
| 2 | After capability INSERT (one-use capability, 30 s expiry) | Operation row + `business.capabilities` row (unused, `closed=false`) | Unusable capability digest only — no Vault token exists | Terminal update or expiry closes it; fence marks `closed` | No protected effect occurred; no credential leaked |
| 3 | While preparation holds the capability row lock (FOR UPDATE) | Capability row locked, not yet updated | None yet — parent/child Vault grants not issued (issuance happens only after `before_issue` records the parent) | Lock drains with the session; terminal state via fence/close | No effect; retry/cancel serialized by the same lock |
| 4 | After parent journal (`phase=issuing`, parent accessor recorded) | Operation row with `parent_accessor`; Vault parent token may exist | Parent token (issuance-parent authority, not a data key) | `close()`/recovery reads journal, revokes non-closed accessors | Parent token must be revoked before `closed` is externally visible |
| 5 | Issuance with lost reply (Vault committed, response lost) | Operation row at `issuing`; Vault child token exists but is unknown to the executor | Unknown child token (may exist server-side) | Vault audit reconciliation / accessor inventory finds and revokes it; the executor must treat the result as UNKNOWN, never retry blindly | Unknown result stays unknown; no output |
| 6 | After child journal (`phase=issued`, child accessor recorded) | Operation row with `vault_accessor` | Child data key live until used/revoked | Preparation continues or `close()` revokes it | No protected output without the effect fence |
| 7 | After Transit encrypt/decrypt call (effect used), before payload update | Operation row `issued`; capability row may hold payload | Child token possibly already used once (one-use) | Fence + close revoke/verify | No external output yet |
| 8 | After business commit with lost response | `business.receipts` row committed (effect is durable, native one-transaction boundary); capability `used=true` | Vault child possibly closed already (`vault_closed` journaled) | `fence()` reads the receipt; the contradictory-state check rejects missing/extra receipts | Effect happened; response to caller may be unknown; evidence durable before any output |
| 9 | After fence commit (`closed=true`, receipt matched) — the executor crashed before `close()` completed | Capability `closed=true`; receipt present; operation row not yet terminal | No live capability authority; Vault child already revoked/closed (or revoke happens in close's finally) | `close()`/recovery performs terminal update idempotently; revoke is idempotent | Output may or may not have been emitted; evidence precedes output |
| 10 | After Vault closure journaled (`vault_closed=true`), before terminal update | Operation row fully reconciled; capability closed | None | Terminal update only | No live authority; safe to report closed |
| 11 | Crash between terminal journal (`phase=closed`) and `closed_at` set — the gap LP-02 candidate 3 removes | (Before edit: phase closed but `closed_at IS NULL` — revocation drain loop still counts it as pending) | None | (Before edit) terminal update must be retried; (after edit) impossible — one atomic update | Revocation drain must never report `revoked` while any authority could be live |
| 12 | Before output (response to caller) | All above durable; evidence correlation committed at admit | None after 10/11 | Output may be withheld (crash) — permitted | Caller sees unknown, never a success without durable evidence |

## Invariants that must survive the edit

1. One-use Vault tokens and verified closure: unchanged (LP-02 does not touch
   `Issuer.issue`/`revoke` semantics).
2. The receipt (native effect proof) is committed before any protected output.
3. A fence result reused by `close` must be an immutable executor-internal
   object created only after the fence transaction committed, bound to the
   same operation. Reuse applies once the fence has committed — including when
   a LATER validation step (forged reply shape, ciphertext mismatch) fails —
   because the fence's native closure is already durable; any failure BEFORE
   the fence commit (including the fence itself) forces a fresh native fence
   in `close`. A fence that finds an unused capability and no receipt returns
   no proof (no protected effect occurred); the caller reports the failure and
   the lifecycle still completes so the revocation drain never wedges.
   Recovery after restart always re-reads/fences native state; no in-memory
   authority is trusted.
4. `closed_at` may be set only when no live authority remains (drain loop
   counts `closed_at IS NULL`); the terminal update is one atomic checked
   transition, and it is idempotent under concurrency and crash retry.
5. Principal→family lock order, post-wait database-time expiry and the held
   execution guard are untouched.
