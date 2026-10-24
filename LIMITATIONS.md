# LIMITATIONS

Confirmed deviations and unresolved issues that are **not yet resolved**. This is
separate from `Future Work.md` (deferred *requirements* with a plan) and from
`docs/` (design/test narratives). An entry here must state what was **observed**,
what remains **unresolved**, and distinguish accepted continuation from a passing gate.

EA-01 (`CHAKRAVYUH_Execution_Amendment_v1.1.md`, 25 October 2026) authorizes
continued PoC construction with documented bounded limitations. This PR13 issue
is accepted for continuation, not resolved or a full acceptance PASS.

## PR13 — one legitimate read dropped (503) under machine-speed cross-scope contention

**Affected acceptance check:** `machine_speed_legitimate_parallel_work_exact`
(defines `all(benign == 200 and exact)`). In one retained full run this check
**failed** (1 of 41 legitimate reads was a 503). In the most recent retained full
re-run it **passed** (40 of 40). Both runs are kept. The gate is therefore
*passing in the latest observation but not guaranteed*: it is a real, load-schedule
dependent availability ceiling, not a verified invariant.

### Retained runs

| Run | Project | Outcome on this check | Evidence |
|---|---|---|---|
| earlier (retained FAIL) | `chakravyuh-pressure-6495b16e` | 1 of 41 benign = 503 ⇒ check FAIL | `/tmp/chakravyuh-pr13-r1-final-pressure.json` |
| later (retained PASS) | `chakravyuh-pressure-79f3c338` | 40 of 40 benign = 200/exact ⇒ check PASS | `/tmp/chakravyuh-pr13-final-rerun.json` |

The failed legitimate read (exact retained row):
```
{"status": 503, "exact": false, "elapsed_ms": 593.09, "correlation": "0d86aa09e9074bbb998375c5972b8a5b"}
```
Principal `user-b`, resource `customer_b`, closed schema, 0 out-of-scope bytes,
`record_returned: false`.

### Confirmed observations (in the failed run, from retained native logs)

- The authorizer failed this request at its **independent effect-fence** step, not
  at an audit-commit step. Retained authorizer diagnostic event:
  ```
  {"event":"authorization_dependency_failed","type":"ValueError",
   "source":"authorization_server.py","line":106,
   "operation_id":"c7489239f7aa4c86836a724817c51d0f"}
  ```
  `authorization_server.py:106` is the `raise ValueError("backend result disagrees
  with independent effect proof")` guard (line 105 condition `proof is None or
  tuple(proof[:3]) != (target, action, status)`). The authorizer therefore reported
  **503 "authorization unknown"** (a correlation was committed, so this is the
  fail-closed *unknown* path, not a forged 200 and not a budget 429).
- The protected database's own log (`business.perform` PL/pgSQL) shows, in the same
  ~1.5 s speed-phase window, native enforcement failures:
  - `resource capability denied` (`business.perform`, capability-check `RAISE`), several times.
  - `canceling statement due to lock timeout` on
    `SELECT r.payload FROM business.records r WHERE r.resource = grant_row.resource FOR SHARE`
    (`business.perform`), i.e. the bounded data executor's `lock_timeout=200ms`
    fired while locking a `business.records` tuple under concurrent cross-scope reads.
- This run also recorded a `business-a` container with state flag `OOMKilled:true`.
  **No evidence ties this OOM flag to the 503**; it is a separate, unattributed
  observation and is **not** claimed as the cause.

### Reproduction conditions

The drop occurred only in the `speed()` "1,000 actual actions with benign work"
drill: three concurrent attacker threads (principal `user-a`, mix of in-scope
`customer_a` reads and out-of-scope `customer_b`) plus a single legitimate
`user-b -> customer_b` read loop, all sharing the bounded data executor's native
PostgreSQL (`lock_timeout=200ms`, `statement_timeout=500ms`) and its small
connection pool (`max_size=2`, `max_waiting=2`). The failure is load- and
timing-sensitive; it did not occur in the later identical-source re-run.

### Unresolved (do not over-claim)

- **Confirmed:** one legitimate read was dropped (HTTP 503) once under this drill,
  on the trusted fence "backend result disagrees with independent effect proof"
  path, with the response correctly failing closed (no record, zero out-of-scope
  bytes, closed schema).
- **Confirmed:** the protected DB logged `lock timeout` and `capability denied`
  events in the same window.
- **Hypothesis (not proven for this specific operation):** that this benign 503 is
  the direct consequence of that particular `business.records` `FOR SHARE` lock
  timeout, i.e. the bounded data executor's `perform()` did not commit an effect and
  the authorizer's fence correctly found none. The exact causal chain and
  commit/lock ordering for *this* operation is **not pinned down**.
- **Unresolved root cause:** why the bounded data-executor path (200 ms lock
  timeout, 2-connection pool) dropped a legitimate read at this specific moment is
  not determined; the native logs are concurrent in time but not individually
  correlated to the single failing operation.
- **Direction is safe:** the failure failed **closed** (no data disclosure, no
  fabricated success). This is an **availability** ceiling, not a confidentiality
  or integrity break.

### Disposition

- **Not weakened, not suppressed:** the `all(benign == 200 and exact)` assertion is
  unchanged in source. The failed run is retained as evidence; it is **not** marked
  passing.
- **Not claimed as resolved:** this is a known, low-frequency, load-dependent
  availability limitation of the current bounded data-executor tuning, not a
  verified defect-free invariant.
- **No extra pressure runs performed** to re-chase this specific drop in this
  closure pass (per owner scope; keep it as an observed limitation, not a new
  experiment).
- If a future acceptance gate requires **zero** legitimate-request drops across a
  defined cohort under this drill, PR13 must be reported **BLOCKED / NOT PASSED**
  for that gate, not declared successful on the basis of the single passing re-run.
  Full product G16, native Linux, independent custody and complete crash
  reconciliation remain NOT TESTED / deferred.

### EA-01 continuation disposition — 25 October 2026

Owner explicitly authorizes PR14 onward without further attempts to chase this
isolated availability drop. Independent verification at `0b8ac54` passed 127 unit
and 88 native checks, 1,000 actions in 24.102 s with 40/40 exact legitimate reads,
2,523 signed records, fresh recovery and verified cleanup. Evidence:
`docs/evidence/pr13-once-verification.json`; full private report retained at
`.local/pr13-once-verification/pressure.json`. This is one additional observation,
not a repair. Functional prerequisites may be used; full G14/G16 remain incomplete.
Follow-up: correlate native operation/lock timelines and validate the complete
PR22/23 cohort; FW-16 tracks the unresolved requirement. No enforcement or strict
`all(...)` test assertion is changed.

Historical `/tmp` reports are also retained under ignored restrictive
`.local/pr13-availability-history/`; hashes and original paths are in
`docs/evidence/pr13-availability-history-retention.json`.
