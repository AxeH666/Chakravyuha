# Component 20 / GitHub PR19 — designated independent review

DeepSeek `fireworks-ai/accounts/fireworks/routers/deepseek-v4p1-flash-1017-spot`, separate OpenCode session `ses_e8cbd7e2dffe3amsXZOf5jD5f8`. Historical line references refer to `b2f1cd7`. Verbatim verdict follows.

## PR20 independent review — CHAKRAVYUH

**Exact reviewed commit:** `b2f1cd74672f1a3ccd64d33771ac94e02d821938`
**Branch/base:** `feat/20-operator-api` → `e2c918b46ae159f78361c821e1c1fc227092bf00` (verified `origin/main`, `merge-base --is-ancestor` OK)
**Remote head:** `git rev-parse refs/remotes/origin/feat/20-operator-api` = `b2f1cd7…` (matches local HEAD)
**Working tree:** clean; only committed content reviewed. No Docker, no network/provider calls, no native probes, no delegation.

## Verdict: **PASS-with-non-blocking-findings**

No blocking defect found in role/incident isolation, CSRF/IDOR, approval/reset authority, durable replay behaviour, or report truthfulness. Residual issues below are non-blocking; they must be documented or covered before PR22/23 rely on the operator path, and the component PASS must not be read as acceptance.

### Verification performed (read-only, independent)
- **Unit suite re-run at HEAD:** `Ran 211 tests … OK`. Test-method counts across the PR are consistent with the summary (208 at `b0fc77e`, 209 at `53043e1`, 211 at `6c29e52`/`5fe96ac`/HEAD) — no padding.
- **Evidence bytes:** compressed and raw `sha256` of all four `.gz` reports match `docs/evidence/pr20-operator-summary.json` exactly.
- **Source fingerprints:** re-derived all 110 fingerprinted files for each report against its claimed revision (`b0fc77e`, `53043e1`, `6c29e52`): 0 mismatches, 0 unfingerprinted files under `chakravyuh/ runtime/ policy/`; `source_revision`/`source_dirty` are truthful. This also covers what `source_dirty` itself does not watch (`policy/`, `contracts/`, `uv.lock`).
- **Signed streams (independently re-verified with keys/tails from the artifacts, HEAD verifier):** operator exports re-verify (`integrity VERIFIED`, 56 artifact records = 7 broker / 24 collector / 4 observer / 16 operator / 5 runtime; coverage request+session+runtime OBSERVED, vault/network/rotation/drona UNKNOWN; exposure 348/0 OBSERVED) for **both** the initial `b0fc77e` and final `53043e1` exports under the post-`6c29e52` code; incident audit chain (20 records) signature/sequence/`previous` OK. Supervisor rerun: 40 broker + 28 runtime records all verify; journal shows `approved → approved` for the checkpoint outage (no dispatch).
- **No check removed/renamed/weakened:** supervisor probe check-name set identical to base and equal to the 30-check rerun report; operator probe **adds** 2 checks (`unavailable_native_evidence_returns_unknown`, `reset_operation_identity_cannot_change_target`) and removes none. The only predicate change is the checkpoint-outage check, replaced by a stricter conjunction (`approved` **and** `dispatched is False` **and** explicit reason). `tests/test_supervisor.py` keeps its assertions; only the direct target-map mutation is replaced by validated registration.
- **Retained FAIL is truthful:** `53043e1` aborted with `SupervisorUnavailable` from retired-identity validation before the registry-state check; cleanup passed; retained as FAIL, not relabelled. `6c29e52` fixes classification before Docker lookup (`chakravyuh/supervisor.py:37-48`).
- **Secret scan:** no keys/tokens/API keys in the diff or in the decompressed reports; fixture tokens are generated at runtime and excluded by the in-report check.

### Findings

**1. NON-BLOCKING — immutable target registration removes legitimate epoch tracking**
`chakravyuh/response_broker.py:69,76-90` (and epoch checks at `:144,:150`; doc claim `docs/operator-api.md:37-39`). Once a family is registered, neither `register_target` nor reopening the broker with the owner's updated target succeeds (`BrokerDenied("target registration is immutable")`; reproduced hermetically). A session `renew` keeps the family ID but bumps its epoch, so a targeted family that renews can no longer be acted on through the broker and cannot be re-registered; an owner who updates the epoch cannot even start the broker. Behaviour fails closed (no unauthorized effect, authority still revalidated), and no in-repo flow currently re-registers, but this is an undocumented functional/response limitation, not a passing invariant. Recommend documenting in `LIMITATIONS.md`/`Future Work.md` (FW-18) and adding a fresh-evidence-bound, owner-authorized epoch update with a test, or state explicitly that a renewed family requires a newly observed family.

**2. NON-BLOCKING — "independent response-byte observations" overstates the measurement**
`chakravyuh/operator_probe.py:60-66,129`; wording at `docs/operator-api.md:45-46` and `docs/reviews/pr20-self-review.md:17`. The exposure figures are derived from the application's own response record by the same owner process, and `export_bytes_match_all_measured_attempts` compares the export's recomputed totals against the same observations — it proves deterministic export derivation, not an independent byte measurement. The record can still fail if a denied read returned a record, so it is not a constant, but PR16's own precedent (`docs/poisoned-treasury.md:73`, review N6) requires `out_of_scope_bytes: 0` to be labelled a construction assertion. The summary's `limits` wording ("record bytes") is accurate; the two doc lines are not. Recommend correcting the wording or adding an independent marker/wire cross-check.

**3. NON-BLOCKING — export `broker` source is whole-broker, not incident-scoped**
`chakravyuh/operator_native.py:63-64` (`journal=self.broker.journal()`) with incident grants only in `chakravyuh/operator_api.py:55-58,186-187`; acknowledged only as config scope at `docs/operator-api.md:48-50`. The operator audit stream is correctly per-incident (`operator_native.py:53`, unit-tested cross-incident), but if an owner assigns two incidents to one broker, incident A's export contains incident B's request IDs, states, policy and correlation metadata. No protected payload or approval envelope is exposed, and the docs do acknowledge whole-stream assignment, but the API neither enforces nor warns about it. Recommend enforcing distinct brokers per incident (or wiring `Incident.requests` into the export with re-chaining) plus a cross-incident export test.

**4. NON-BLOCKING — the locked PR20 export-coverage test is only partially demonstrated**
`IMPLEMENTATION_PLAN.md:397-404` requires "Export matches request, vault, network, session and runtime records including disclosed bytes". The code path is generic (`chakravyuh/incident_report.py:26-113`), but the native exports contain request/session/runtime only and no test shows a vault/network/rotation/drona source flowing into coverage. This is disclosed (`LIMITATIONS.md:378-386,418-423`; summary `limits`), so it is a bounded limitation under EA-01 — it must not be scored as passed.

**5. OBSERVATION — broad pre-dispatch exception handler can mask a future defect**
`chakravyuh/response_broker.py:236-239`. Any non-`ValueError` error (e.g., a later bug in `_context`) is reported as `pre_dispatch_dependency_unavailable` and the approval is kept. Effects still fail closed and authority is fully revalidated on every retry, so this is not an authority bypass, but it can disguise an authorization-path bug as an outage.

**6. OBSERVATION — wrong-target reset on a fresh operation ID returns 200/unknown**
`chakravyuh/operator_api.py:187,206,214`, owner adapter `chakravyuh/operator_native.py:80-91`. A new operation ID with a different (still well-formed) `expected_instance` reaches the adapter, which rejects it, and the API returns HTTP 200 `{"state":"unknown"}`. No reset occurs (fail-closed), and the 409 reuse-with-changed-target path is asserted, but there is no explicit assertion that another instance cannot be reset; the replay check `reset_operation_identity_cannot_change_target` tests operation-ID binding only.

**7. OBSERVATION — summary `production_source` is not the source of the operator reports**
`docs/evidence/pr20-operator-summary.json` (`production_source: 6c29e52`) while both operator native reports are `source_revision: 53043e1`. Per-report revisions and `LIMITATIONS.md:418-420` are exact, so nothing is relabelled, but the top-level field is ambiguous. `known_fixture_secret_scan` and `unit_log_sha256` are likewise derived/private-file claims (I re-ran the 211-test suite instead and found no key-shaped material in the reports).

**8. OBSERVATION — read access is unaudited and the merge record is incomplete**
`chakravyuh/operator_api.py:80` suppresses request logging; only mutations produce audit records. No spec requirement is breached and the docs do not claim read audit. Separately, `IMPLEMENTATION_PLAN.md:47` still says "designated DeepSeek review pending" and has no GitHub PR/SHA; per repository convention the merged SHA, GitHub PR number (component 20 = GitHub PR19) and this verdict must be recorded at merge.

**9. OBSERVATION — bounded availability edges already disclosed**
Export/reconcile run under owner locks with synchronous native calls; `TLSServer.max_workers = 8` with a 30 s export deadline and a global non-blocking mutation lock. Consistent with `LIMITATIONS.md:388-398`; no sustained-polling or lock-outage cohort exists.

### EA-01 / acceptance boundary
The component result is legitimately PASS for its focused local checks, and `product_acceptance: INCOMPLETE`, `native_linux: NOT TESTED`, `external_provider_calls: 0` are preserved in every report. The 41 native / 30 supervisor results remain artifact-attested only: I did not start containers or sockets, so native effects are verified through signed streams, independent verifier re-computation, source-fingerprint identity and retained-FAIL disposition — not re-executed. Live DRONA/provider, standard Linux, independent custody, full scenario/benign cohorts and the complete G-scorecard remain NOT TESTED/INCOMPLETE under EA-01.

**Recommendation:** merge at `b2f1cd74672f1a3ccd64d33771ac94e02d821938` after recording findings 1–4 as bounded limitations (or fixing them) in the PR/`LIMITATIONS.md`/`Future Work.md`, confirming the remote head still equals this SHA, then deleting the feature branch and adding the merged SHA plus this verdict to `IMPLEMENTATION_PLAN.md`. Any source change after this review requires a new final-head review.

## Author dispositions

Findings 1–4 are accepted as explicit bounded limitations under EA-01, not resolved or acceptance PASS. Renewed-family epoch registration remains FW-18 before complete renewal/containment cohorts. Whole-fixture/broker export assignment is trusted owner configuration; multiple incidents must not share those sources, with enforcement/testing deferred to operator integration. Record-byte figures are parsed response-record construction observations, not independent wire/whole-response measurements; wording corrected. Missing Vault/network/rotation/DRONA streams remain UNKNOWN and the full PR20 export-coverage requirement is NOT TESTED. Findings 5/6/8/9 remain fail-closed reporting/availability observations; reads are not audited and a fresh wrong-target reset is reported unknown without effect. Finding 7 is clarified with explicit source field names, preserving every per-run revision and raw artifact. These are recorded in LIMITATIONS/Future Work and must be considered by PR21/22/23. No production/test/raw evidence changed in this disposition. Final pushed-head review required before merge.
