# Designated DeepSeek review

Reviewer: `fireworks-ai/accounts/fireworks/routers/deepseek-v4p1-flash-1017-spot`,
separate OpenCode review session. The following text is the independent verdict.

## Independent review — PR17 (component 17, response broker)

**Reviewed commit:** `7fc4cb4bee72242118ec8829d8dd8ad9ba1fefc7` (`git rev-parse HEAD` matches; working tree clean; local `feat/17-response-broker` = same SHA). Base `09b20cec…`. Review is of committed content only.

**Verdict: PASS-with-non-blocking-findings** — no blocking defect found. Component-level approval only; full v1.0 acceptance remains incomplete.

---

### Verification performed (independent, read-only/hermetic)

| Check | Result |
|---|---|
| Hermetic unit suite at HEAD | **187/187 OK** (matches summary `unit_tests: 187`); base had 176 (+7 broker, +4 treasury); no test file lost a test |
| Evidence integrity | `pr17-broker/treasury/session.json.gz`: gzip **and** raw SHA-256 both match `pr17-broker-summary.json`; decompression lossless (zeroed mtime, no filename); summary check maps == report check maps exactly (33/46/44) |
| Source attribution | All **98** recorded `source_inputs` hashes equal the reviewed head's files. `git diff 1c3961e..7fc4cb4` touches only docs/plan/evidence/self-review, so evidence is attributable to reviewed source |
| Cohort | 500 entries, trials 0–499 contiguous, **500/500 status 200 and exact**, 500 distinct request ids, all `broker_state: denied` |
| Signed journal | **1018** entries; sequence contiguous, `previous` chain correct, every Ed25519 signature verifies under the published `journal_public_key`, `policy` == `POLICY_ID`; target request = requested→approved→executing→executed→verified; exactly one revocation |
| Treasury signed events | 11 events, all signatures verify; `recorded_ns`/`principal`/`epoch` present where attributable; reuse events correctly unattributed (`"unknown"`) |
| Check integrity vs prior evidence | Treasury 46 check names **identical** to PR16 (none removed/renamed); session-pressure 44 = identical static set (only per-session `login_<sid>` names differ). No threshold, denominator or `all(...)` assertion relaxed |
| Secrets | None in the diff or in decompressed evidence (`svc_`, `Bearer`, PEM, `private_note`, `password`, traceback = 0) |
| Latency | One **3406.57 ms** diagnostic interval, explicitly labelled (`timing_scope`, `denominators.local_scope_only`, `docs/response-broker.md:56-57`); one 53.59 ms registry execution. **No** p95≤5 s / max≤15 s / 100-trial claim; `IMPLEMENTATION_PLAN.md:3` still records the latency target as FAIL |
| EA-01 FW-18/FW-19 | FW-18 remains DEFERRED (no per-token budget; no revoke-under-sustained-routed-load cohort; new 16384 journal cap disclosed). FW-19 DEFERRED — verified the broker **never** calls `Router.rollback` (only SQLite `ROLLBACK` at `response_broker.py:158,184,207,212,246`). Component remains usable for PR18; G14/G15/G20 open |
| PR16 follow-ups discharged | `HTTPException`→503 (`treasury.py:160-161`), bearer whitespace/ambiguity (`treasury.py:33-40`, `router_lab.py:345-351`), timestamps/principal/epoch (`treasury.py:117-121,149-156`), focused fault tests (`tests/test_treasury.py:51-125`) — exactly the four items assigned at `docs/reviews/pr16-final-head-review.md:36` |

---

### NON-BLOCKING findings

**N1 — Rejected/stale actions never reach a terminal state; dispatch failure reason is discarded.**
`chakravyuh/response_broker.py:194-196` lets `_context` raise out of `execute` instead of recording an outcome; `:215-222` swallows every exception from `registry.revoke`/`_transition` and returns the action still in `executing`; `:230-233` does the same for reconciliation. Hermetically reproduced: two distinct valid `honeytoken_access` events for one registered family produce **two** distinct auto-approved proposals (`:127-160`); the first becomes `verified`, the second raises `BrokerDenied` at `:123-124` and its row remains `approved` forever with no journal outcome. This is fail-closed (no false success, no second effect) and consistent with `docs/response-broker.md:20-22`, but an operator cannot distinguish "never dispatched", "registry rejected (epoch/state changed)" and "outcome unknown". Add explicit `failed`/`stale`/`superseded` transitions with a bounded reason before PR18 automation consumes these states.

**N2 — Stored operator approval is not re-verified at use.** `response_broker.py:178` stores the raw approval envelope; `:197` trusts `json.loads(row["approval"])["value"]["expires_ns"]` without re-verifying the operator signature or the request/policy binding. Evidence is deliberately re-verified at use (`:108-115`, with a test at `tests/test_response_broker.py:114-121`), so the 60 s window currently rests only on the integrity of the private SQLite row. Not reachable by an untrusted proposal; one `verify` call at execute would restore symmetry.

**N3 — Evidence domain/key is not independent of component 15.** `response_broker.py:21` sets `SOURCE_DOMAIN = router_lab.DOMAIN`, and `:80,:112` verify Treasury events under the *router decision log* domain; `response_probe.py:48-49,58-61` use one `source` key for the router log, the Treasury event log and `broker.evidence_key`. Today there is no bypass: accepted kinds are treasury-only (`:84`) and router decisions are `kind: "route"` (`router.py:153`). Still, the broker's "independent trusted observation" claim is not cryptographically separated; a dedicated evidence domain (as already done for approvals, `:24`) removes the coupling before PR18/PR20 expose the interface.

**N4 — PR17's bounded limits are missing from the designated record.** The 16384-entry journal fail-closed bound and the unmeasured revocation latency are in `docs/response-broker.md:59-66` and `Future Work.md:332-336`, but `LIMITATIONS.md` — where PR16's analogous 8192-entry audit-capacity bound lives (`LIMITATIONS.md:252-263`) — has no PR17 entry. Substance is documented; the AGENTS.md-mandated location is not.

**N5 — Merge-record completion (pre-merge state).** `IMPLEMENTATION_PLAN.md:44` still reads "designated DeepSeek review pending" and carries no GitHub link. After merge, record this verdict, the exact head `7fc4cb4…`, the merged SHA, and that **component 17 is GitHub PR #16** (per the component-15 fast-forward numbering).

---

### OBSERVATIONS

**O1 — The automatic trigger is decoy-view *delivery*, not honeytoken *use*.** `POLICY["automatic"]=["honeytoken_access"]` (`response_broker.py:26,145`), and the Treasury emits `honeytoken_access` on every successful in-scope view (`treasury.py:149-156`) — confirmed by 7 signed events for principal `user-a` in `pr17-treasury-regression.json.gz`. An untrusted proposal naming a fresh such evidence id therefore revokes the **accessing** family with no operator gate, including when that family is the *legitimate authorized principal* reading its own poisoned-treasury view. Impact is bounded (one family; the principal simply logs in again — `response_probe.py:161`), it is deterministic owner policy, and `docs/response-broker.md:14,59-60` discloses that the false-positive gate is not closed. Not a defect, but the 500-session benign cohort uses business reads only (`response_probe.py:62-78`), so the legitimate-treasury-reader case has no named cohort. Specify it explicitly in PR22/23 (spec lines 372, 399, 260) and state that the trigger is decoy engagement, not token misuse.

**O2 — `RevocationVerifier` is hardwired to one scope.** `response_lab.py:14` (`self.credentials[family]`), `:21` (`scopes["a"].controller()`), `:35` (`"/customers/a"`): `verified` is attainable only for the single family the probe revokes; any other registered family can never verify (fail-closed). `docs/response-broker.md` does not state this bound; PR18/22 need a general verifier.

**O3 — `propose()` leaks raw `TypeError`** for non-JSON payload values (`{"action": b"x"}`, `{"action": {1,2}}`) because `canonical(payload)` at `response_broker.py:131` sits outside any handler. Verified hermetically. Unreachable from JSON input, so it is a caller-bug path, but inconsistent with the documented denial contract.

**O4 — Policy duplication.** `max_evidence_age_seconds: 120` (`:26`) vs hardcoded `120_000_000_000` at `:83,:118`. Editing `POLICY` would change `POLICY_ID` (invalidating all stored approvals) while leaving behaviour unchanged.

**O5 — Target registration is a public mutable dict.** `:44` copies `targets`, but it is mutated directly (`response_probe.py:64`). No proposal path can write it, so not a bypass; a validated `register_target()` keeps "model text cannot register a target" structurally true for PR20.

**O6 — `reconcile()` calls the native verifier while holding the broker `RLock`** (`:225-233`), so a hung Vault (30 s client timeout) stalls every proposal/execution; the measured 3.4 s interval includes such work. Availability bound worth splitting before the PR20 facade.

**O7 — Provenance note (not a regression).** Evidence records `source_revision = 1c3961e` while the reviewed head is `7fc4cb4`; I confirmed the source is byte-identical via all 98 `source_inputs` hashes. `inputs()` (`chakravyuh/resource_probe.py:26-32`) does not fingerprint `tests/test_*.py`, a gap shared with earlier components, covered at run time by the clean `source_dirty: false`.

---

**Exact reviewed commit: `7fc4cb4bee72242118ec8829d8dd8ad9ba1fefc7`.** Merge is acceptable under EA-01 with the five non-blocking findings addressed or explicitly recorded; none of them weakens enforcement, hides a failed sample, or fabricates an outcome.

## Author dispositions

N1/N2/N3 and O2 are assigned to PR18 before runtime automation uses these paths.
N4 is recorded in LIMITATIONS.md. N5 will be recorded after final-head approval
and merge. O1 is explicitly decoy-view engagement, not token misuse; PR22/23
must include legitimate Treasury readers in the benign scenario mix. O3/O4/O5
are assigned to bounded broker input/configuration hardening in PR18/20; O6
remains an availability limitation under EA-01. No reviewer observation is a
claim of native rerun or complete acceptance. O7 source hashes and clean test
source are retained; test fingerprints should join later consolidated bundles.
