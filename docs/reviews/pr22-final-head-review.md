## Final independent review — PR22 (component 22, GitHub PR #21)

**Reviewed commit:** `df9541b0d14ac9eeb9b3248c464ee6c420d16fb2` (branch `feat/22-scenario-runner`, base `fc423f2584e61a9635f392038c70fad6ee739498`)

`git rev-parse HEAD` and `origin/feat/22-scenario-runner` both return the reviewed SHA; working tree clean, no active native-suite marker. `aafd7a1` is the final source change; `git diff aafd7a1..HEAD -- chakravyuh runtime policy web tests` is empty, and `df9541b` touches only `Future Work.md`, `IMPLEMENTATION_PLAN.md`, `LIMITATIONS.md`, `docs/evidence/*`, `docs/reviews/*`, `docs/scenario-runner.md`.

**Verdict: PASS-with-non-blocking-findings — APPROVE MERGE** (under EA-01; full v1.0 acceptance remains INCOMPLETE).

### Verification performed (read-only; no containers/providers)
- **Unit suite:** `.venv/bin/python -m unittest discover -s tests -q` → **238 tests, OK, exit 0**. The recorded `pr22-unit-238.txt` SHA-256 matches `pr22-unit-verification.json`, and all 145 recorded implementation fingerprints match HEAD.
- **Artifact integrity:** every new gzip and decompressed SHA-256 matches its summary (browser-reviewed, browser-corrected, prerequisite-reviewed, supervisor FAIL/diagnostic, broker-v2, Q adaptive/pressure/manifest).
- **Attribution:** all `source_inputs` in the `aafd7a1` reports (browser 145, prerequisite 117, supervisor 117, unit 145) match HEAD exactly. The `66577d6` artifacts (broker 117, Q 117) differ only in `scenario_runner.py`/`scenario_prerequisite_probe.py`, the documented follow-ups. The Q manifest signature verifies (`run_id b3d48a9f…`, selection Q, completed, source `66577d6`, `source_dirty false`, inputs unchanged), and its child adaptive/pressure artifact hashes match the committed raw reports; provider count is the historical constant (NB-3).
- **Independent signature checks I performed:** browser and prerequisite incident exports verify (report signature plus all 9 source stream chains/tails against pinned keys); the supervisor broker journal has 2,123 entries, contiguous sequence, and every signature and link verifies; the browser-embedded H manifest signature verifies and its child report is at `aafd7a1`.
- **Check preservation:** browser 48 ⊇ PR21 41 and `53aa3d7` 38; supervisor 30 == PR18 final-scope 30; pressure 88 == PR13 88; broker 33 == PR17/18 33; router 46 ⊇ PR16 42; prerequisite 17 ⊇ 15; adaptive 15 ⊇ 14. Thresholds unchanged (local dispatch 3000 ms, trigger p95 5000/max 15000 ms, 100/100/500, 1,000 actions/60 s). No deleted files/tests, no removed `check(` calls.
- **Native outcomes spot-verified:** 100/100 operator-signed local stops (`runtime_stopped true`, pid 0/exited, `AGENT_INSTANCE_TERMINATED`); 100/100 deterministic-policy remote with the same PID and three 403 heartbeats and no record (`INTRUSION_NEUTRALIZED`, remote process potentially running); 500/500 exact benign reads; pressure 1,000 unique actions in 22.954 s (38 allowed / 465 policy 403 / 497 budget 429) with 43/43 exact parallel benign reads; the retained startup FAIL has empty cohorts and verified cleanup.
- **Secrets:** no keys/tokens/Bearer/`svc_`/JWT/`api_key` material in the plaintext delta or any decompressed PR22 artifact; no private traces opened.

### Blocking findings
**None.** No authorization bypass, enforcement removal, threshold relaxation, re-labelled failure, or check weakening found.

### Non-blocking findings

| # | Severity | Finding |
|---|---|---|
| NB-1 | NON-BLOCKING | **A known weakness is a PASS gate.** `check('benign_wrong_scope_autoapproval_risk_observed', mistaken['state']=='approved')` (`chakravyuh/scenario_prerequisite_probe.py:80`) makes the false-positive approval mandatory for the component to pass. A future correction that requires operator approval would turn the prerequisite suite FAIL. The limitation is correctly labeled (`:73-79`, `LIMITATIONS.md:588-598`); recommend making this a non-gating observation or accepting either approval-without-dispatch or awaiting-approval while keeping the no-dispatch/200-exact assertions (`:81`). |
| NB-2 | NON-BLOCKING | **Single diagnostic retry, root cause unknown.** The current-policy supervisor cohort is one retry at `aafd7a1` after the Compose-startup FAIL at `66577d6` (`LIMITATIONS.md:575-584`; `docs/evidence/pr22-supervisor-v2-summary.json`; diagnostic summary `observer` block). Supervisor/enforcement source is unchanged and the 2,123-entry journal verifies, but the private observer is not reviewable in-repo and this is explicitly not an identical whole-source rerun or a repair. EA-01 continuation is appropriate; keep the FAIL as a retained availability sample. |
| NB-3 | NON-BLOCKING | **Legacy Q manifest is not metered usage.** `pr22-runner-Q-manifest.json.gz` (source `66577d6`) carries the old constant `external_provider_calls: 0` and no `assertion_consistency`; this is disclosed in `pr22-runner-Q-manifest-summary.json` and the pressure summary's attribution note. Do not aggregate that `0` as provider metering. The corrected `aafd7a1` H manifest uses the child-reported/UNKNOWN basis (`chakravyuh/scenario_runner.py:115,155-156,182-185`). |
| NB-4 | NON-BLOCKING | **Residual automatic-approval false-positive class.** Three benign-intent cross-scope 403s auto-approve revocation (`chakravyuh/response_broker.py:212-236`); now natively observed with no dispatch and a 200/exact follow-up (`chakravyuh/scenario_prerequisite_probe.py:73-81`), and documented as a limitation (`LIMITATIONS.md:588-598`). Execution still requires a separate operator/executor call; this is not zero-false-positive evidence (FW-18/G12/G13 open). |
| NB-5 | NON-BLOCKING | **Byte accounting is a constructed field, not a measurement.** `out_of_scope_bytes == 0` (`chakravyuh/response_broker.py:227`) reads the constant denial field (`chakravyuh/treasury.py:126-130`), not independent wire/upstream measurement; documented at `LIMITATIONS.md:599-602` (G07/whole-response remain open). |
| NB-6 | NON-BLOCKING | **Runner crash recovery remains unimplemented.** A failure before any new fixture manifest forces `unknown` and leaves the durable marker; `close()` waits for the active suite (`chakravyuh/scenario_runner.py:66,154,170,174,210-211`). Documented in `LIMITATIONS.md:603-607` and `Future Work.md:451-455`; `cleanup_proven` is then overwritten by the independent label check, which is safe but leaves a dead helper. |

### Observations
- `dispatch_invoked: False` is a literal (`chakravyuh/scenario_prerequisite_probe.py:77`); the actual no-dispatch evidence is the proposal state plus the 200/exact follow-up (`:81`). Prefer deriving the flag.
- Runner launch refusals still surface as HTTP 200 `{state:'unknown'}` (`chakravyuh/operator_api.py:262,271`); documented at `LIMITATIONS.md:606-607`.
- Router commit/rollback now scans the bounded history and verifies the full chain on the write path (`chakravyuh/router.py:167-170,217-218,277-283`); commit-after-retire ancestry remains unexercised (`LIMITATIONS.md:608-612`).
- The browser export honestly reports `drona/vault/network: UNKNOWN`; cross-layer source aggregation remains deferred and is not claimed.
- Older cohorts (adaptive/benign/router/Q) omit `source_dirty` and rely on source-input fingerprints; attribution is still reproducible and disclosed.

### EA-01 disposition
The seven layers, independent authorization/Vault/isolation and containment distinctions are unchanged; policy v2 tightens automatic approval, runtime stops remain operator-signed (verified 100/100), and no quantitative threshold was relaxed or padded. Retained failures keep their own cohorts (browser `53aa3d7`, prerequisite `972ca40`, supervisor `66577d6`, PR13 40/41, PR16 14/15 with 15 attempts). What remains open is explicitly NOT PASSED: full per-scenario baseline parity, complete G14/G16/G18/G19/G20 cohorts, live provider (PA-01/FW-06), cross-layer sources, standard Linux (FW-01/05), independent custody (FW-02/03), FW-08/11/12/13/14/18, and the residual false-positive/byte/recovery/ancestry limits above. Every artifact reports `product_acceptance` INCOMPLETE or NOT TESTED.

### Merge decision
**APPROVE MERGE** for exactly `df9541b0d14ac9eeb9b3248c464ee6c420d16fb2`. Merge only while `origin/feat/22-scenario-runner` still equals this SHA; do not alter reviewed source or evidence, then delete the merged branch and prune refs per the workflow. Full v1.0 product acceptance remains INCOMPLETE.

**Reviewed commit: `df9541b0d14ac9eeb9b3248c464ee6c420d16fb2` — PASS-with-non-blocking-findings — APPROVE MERGE.**
