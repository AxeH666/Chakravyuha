# Designated DeepSeek independent review

Reviewer: `fireworks-ai/accounts/fireworks/routers/deepseek-v4p1-flash-1017-spot`,
separate OpenCode session. Raw verdict follows; author dispositions are separate.

## Independent review — PR18 / Component 18 (GitHub PR17)

**Reviewed commit:** `f613108a591133c505505a9492fb83fb302557c7` (`feat/18-runtime-supervisor`, base `52482ac7943cf3f6c07e6696b528af607d678b13`)
**HEAD check:** `git rev-parse HEAD` = `f613108a591133c505505a9492fb83fb302557c7`; branch `feat/18-runtime-supervisor`; working tree clean. Reviewed committed content only.

### Verdict: **PASS-with-non-blocking-findings** (component-level; full v1.0 acceptance remains INCOMPLETE)

---

## What I verified (read-only, no containers started)

| Verification | Result |
|---|---|
| Diff scope | 4 commits, 28 files; production code touched only in `response_broker.py`, `supervisor.py` (new), `response_lab.py`, `treasury.py`, `router_lab.py`, `remote_simulator.py` |
| HEAD vs final production source | `git diff 271cc66..f613108 -- chakravyuh runtime tests …` is **empty**; the 194-test suite I ran at HEAD therefore equals the final production source |
| Unit tests (hermetic) | `unittest discover` → **194 collected, 194 passed, OK** (10.7 s, no native fixture) |
| Report hashes | All 7 artifacts: file bytes = summary `sha256`, decompressed bytes = `raw_sha256`; exact match |
| Broker journal chains | Ed25519 + hash-chain verified: full **2117**, exploratory 49, dispatch-fault 36, final-scope 36, broker-regression 1018 |
| Runtime registry chains | Verified against `runtime_registry_public_key`: full **714**, fault reports 28 each |
| Source attribution | `source_inputs` (101 files) match `7074bee` (full), `921ff4b` (dispatch-fault/treasury/broker), `271cc66` (final) **exactly, zero mismatches**; exploratory matches `7074bee` byte-for-byte, consistent with its `source_dirty: true` at base `52482ac` |
| Counts | local **100/100**, remote **100/100**, benign **500/500**, all successful; journal states `requested 703 / denied 500 / awaiting 55?/approved 203 / executing 202 / executed 202 / verified 203 / stale 1` — exactly 100 local + 100 remote + 500 benign, one stale fault, one restart re-verification |
| Timings | Nearest-rank p50/p95/max recomputed from raw rows and **identical** to report and summary: local dispatch p95 2600.375 ms / max 2630.958; local trigger p95 2848.291 / max 2882.324; remote trigger p95 366.155 / max 464.830 |
| Thresholds | Unchanged vs locked spec (`CHAKRAVYUH_Final_Product_Spec_v1.0.md:474,477`): ≤3 s local p95, ≤5 s/≤15 s trigger, 100-run cohorts. Reduced runs record `quantitative_checks = False`; only the 100/100/500 run can pass them |
| Checks removed/renamed | None. `full` (21) ⊂ `final-scope` (30), 0 removed, 9 added; PR17 regressions preserve identical check-name sets: broker **33/33 identical**, treasury **46/46 identical**, session 44/44 (names are per-run `login_<random>`, 9 + fixed names, same as `docs/evidence/pr17-broker-summary.json`) |
| Secrets | Independent scan of all decompressed reports + added diff lines for PEM blocks, `token`/`password`/`secret`/`AKIA`/`sk-`/`hvs.`/private markers: **0 material hits** (single "secret" hit is the check name `journal_no_secret_material`) |
| Remote outcome integrity | All 100 remote rows: pre-read 200 with record, post-revoke 403 ×3 with **same PID and advancing heartbeat**, process still polling at outcome time, `remote_process = "potentially running; access neutralized only"` |
| Runtime target bounding | `_target`/`validate` enforce family→owner-registered `(manifest, descriptor)`, `slot == controlled-agent`, exact 64-hex container ID, immutable descriptor, current generation, ownership labels and full confinement via `trap_lab.observe`; no host PID, create/restart/remove, or arbitrary Docker argument is exposed (`supervisor.py:20-66`) |
| Approval boundary | Runtime actions always require an operator signature (`response_broker.py:201-204`), re-verified at dispatch with request/policy/expiry binding (`:236-244`); a tampered stored approval yields `stale` with `registry.calls == 0` (`tests/test_supervisor.py:31-38`) |

---

## BLOCKING findings

**None.** I found no path where a model/caller proposal can select a target, create authority, or reach a runtime effect without evidence + policy + operator approval + registered identity; no false `AGENT_INSTANCE_TERMINATED`/`INTRUSION_NEUTRALIZED` claim; no weakened assertion or fabricated evidence.

---

## NON-BLOCKING findings

**NB-1 — A dependency outage on the pre-dispatch identity check is recorded as a terminal `stale` request with a context/approval reason, and cannot be retried.**
`chakravyuh/response_broker.py:199-209` (reason string at `:208`) converts *any* validation failure — including a real controller/checkpoint outage raised by `Supervisor.validate` — into `stale: "context_or_approval_no_longer_valid"`. `stale` is terminal, so an owner-approved decapitation is lost until a new proposal carries fresh evidence (120 s window). The native fault at `chakravyuh/supervisor_probe.py:248-259` deliberately asserts this (`actual_controller_checkpoint_outage_prevents_dispatch`), and `docs/runtime-supervisor.md:33-39` describes `stale` only for "context or approval no longer valid". Fails closed (no effect, no false completion), and `ckpt` outage is not in `LIMITATIONS.md:298-326`. Record it under FW-18 as an availability limitation, or give dependency failures a distinct non-terminal record. Not a security defect.

**NB-2 — PR17 finding N1 is only partially closed: "registry rejected" and "outcome unknown" still share one record, and `dispatched: true` is asserted even if the revocation raised before any effect.**
`chakravyuh/response_broker.py:223-233`: every exception from `registry.revoke`/`runtime_supervisor.execute` lands in `executing` with `{"reason": "dispatch_result_unverified", "dispatched": True}` (`:232`). The never-dispatched case is now correctly separated (`stale`), which is the main part of N1; but a pre-effect revocation rejection (epoch/state change) is durably labelled `dispatched: true` and never reaches a terminal reason, so an operator still cannot distinguish rejection from an unknown effect. No test covers the revoke-raises path (only the post-revoke stop failure, `docs/evidence/...` `stop_dispatch_fault`). Fail-closed; SUGGEST a distinct reason before the PR20 facade consumes these states.

**NB-3 — The new durable `stale` state is missing from the broker's documented state enumeration.**
`docs/response-broker.md:18-19` still lists "requested, denied, awaiting approval, approved, executing, executed and verified". `stale` is now a signed, durable, terminal operator-visible state (`response_broker.py:208`, `tests/test_supervisor.py:25,34,73`). Update that list when the review record is added.

---

## OBSERVATIONS

1. **Repeated `reconcile()` on an already-verified request appends a new signed journal entry each call** (`chakravyuh/response_broker.py:262-272`; `_transition` is unconditional). With the 16384-entry fail-closed bound (`:65-74`) continuous `reconcile()` polling consumes capacity — same family as FW-18. No cohort exercises sustained polling.
2. **`revoke_family` on a family that also has a registered instance verifies with no outcome label** (`response_broker.py:265-269`): only `instance is None` yields `INTRUSION_NEUTRALIZED`, only non-revoke actions yield `AGENT_INSTANCE_TERMINATED`. That mixed path is neither exercised nor documented.
3. **Post-restart re-verification re-asserts termination from current native state** (`supervisor.py:47-58`): after an out-of-band `docker start` + owner `docker stop`, the registry holds `stopped` with no signed event for the restart, so `AGENT_INSTANCE_TERMINATED` is reachable again without a new stop authorization. This is the documented intent ("fresh reconciliation", `docs/runtime-supervisor.md:24-31`; checks `actual_restart_invalidates_verified_runtime_outcome`, `fresh_native_stop_reconciles_after_restart`) and the claim is "currently stopped" — worth stating explicitly in `docs/runtime-supervisor.md`.
4. **Full cohort provenance is correctly handled and I confirmed the source delta independently:** the 100/100/500 cohort ran at `7074bee`; the only production delta to `271cc66` is `chakravyuh/response_lab.py:38-39` (service-b path) plus probe fixture code, with `test_inputs` byte-identical. That branch is not on the user-a/user-b verification path (`path = "/customers/" + scope` unchanged for both), so the cohort result stands for the exercised paths and is **not** relabelled — consistent with `LIMITATIONS.md:316-322` and `source_changes[2]`.
5. **`pr18-session-regression` embeds no `source_revision`/`source_dirty`** (pre-existing probe shape; the PR17 report had the same gap). Disclosed honestly ("not recorded; source hashes verified"), and I independently matched all 101 `source_inputs` to `921ff4b`.
6. **`tests/test_response_broker.py:97-103`** replaced a raised-denial assertion with a `stale` state assertion (correct for N1); the zero-effect property for that expiry path is no longer asserted in that test itself, though it is covered at `:100` (before the advance) and by `tests/test_supervisor.py:22-29`. No net weakening.
7. **Record-keeping for merge:** `IMPLEMENTATION_PLAN.md` PR18 row carries no GitHub link/merged SHA (expected pre-merge), and nothing yet records that component 18 = GitHub PR17; also open: 194-test run at the final source is asserted in `docs/reviews/pr18-self-review.md:49` but has no retained artifact (I reproduced 194/194 OK at HEAD, so the claim holds).

---

## PR17 follow-up resolution (verified against `docs/reviews/pr17-independent-review.md`)

| Item | Status |
|---|---|
| N1 stale/dispatch reason | **Partially resolved** (see NB-2): never-dispatched now terminal `stale`; rejection vs unknown effect still conflated |
| N2 stored approval re-verified | **Resolved** — signature + request/policy/expiry re-verification at dispatch (`response_broker.py:236-244`), tamper test `tests/test_supervisor.py:31-38` |
| N3 independent evidence domain/key | **Resolved** — `TreasuryEvents`/`EVENT_DOMAIN` (`treasury.py:27-34,74`), broker consumes treasury domain (`response_broker.py:21`), probes hold separate router/evidence/journal keys; all three accepted kinds are treasury-only, so no producer is orphaned |
| O2 verifier scope | **Resolved** — user-a/b + service-a/b selected from the live principal, other principals raise (fail closed); service-b now probes its granted `/billing/b` with a 200 positive control (`response_lab.py:14-42`, `supervisor_probe.py:236-246`) |
| O3/O4 | Resolved (bounded non-JSON denial `:132-137`; evidence age derived from `POLICY`) |
| O5/O6 | Still open, correctly assigned to PR20/FW-18 |
| O7/N4/N5 | Carried from PR17, unchanged |

## EA-01 / FW-18 / FW-19 continuation

- **EA-01:** correctly applied — the component's working core (registered stop, fresh native verification, remote neutralization without termination claim) is usable for dependent components; no enforcement, layer, denominator or target was weakened; no false PASS (all reports carry `product_acceptance: INCOMPLETE`, `native_linux: NOT TESTED`, `independent_custody: NOT TESTED`).
- **FW-18:** remains DEFERRED (`Future Work.md:30,315-326`); the new availability surfaces in NB-1 and Observation 1 belong there and are not yet recorded.
- **FW-19:** correctly recorded as unused/deferred — the supervisor/broker never call `Router.rollback`.
- Earlier failed samples (PR13 503, matched-baseline latency FAIL) remain preserved and are explicitly not repaired (`LIMITATIONS.md:304-305`).

---

**Exact reviewed commit: `f613108a591133c505505a9492fb83fb302557c7`.** Enforcement boundaries, evidence attribution and quantitative targets hold; three non-blocking findings (NB-1/NB-2 availability-and-reason recording, NB-3 documentation) should be recorded before or alongside the merge record.

## Author dispositions

NB-1/NB-2 and repeated-reconciliation journal growth are explicitly retained
in LIMITATIONS.md/FW-18; PR20 must distinguish attempted dispatch from known
effect, stale authority from dependency outage, and historical/current results.
N1 is only partially resolved; no complete reason taxonomy is claimed. NB-3
is corrected in the broker state enumeration. Mixed local-family revoke and
owner-repaired current-stop semantics are documented. Final merge/head/cleanup
will be recorded after final-head approval. Unit log retention is documented in
`docs/evidence/pr18-unit-verification.json`.

The raw review contains a tentative `awaiting 55?` count. Exact full-journal
state counts recomputed from the retained archive are:

```json
{
  "approved": 203,
  "awaiting_approval": 103,
  "denied": 500,
  "executed": 202,
  "executing": 202,
  "requested": 703,
  "stale": 1,
  "verified": 203
}
```

Also, legacy regressions use `product_acceptance: NOT TESTED`; the supervisor
reports use `INCOMPLETE`. Both are non-passing product dispositions. The raw
review is retained verbatim; these details do not alter its verdict.
