Independent final-head review by OpenCode `chakravyuh-reviewer`, Fireworks DeepSeek V4.1 Flash 1017. Parent session `ses_e8a95ec13ffeYz8USw3KIzOQ4X` and both verification helpers used `accounts/fireworks/routers/deepseek-v4p1-flash-1017-spot`. Reviewed commit `d00a4c38e4d95269e1fdaa74524cb63d09165ada`; source frozen throughout. The shared GitHub account posts this record and is not a separate human reviewer.

# Independent final-head review — PR35 (`fix/transactional-decision-journal`)

**Exact reviewed commit:** `d00a4c38e4d95269e1fdaa74524cb63d09165ada`
**Base:** `6d93ee46b45c23e24fe2d568dcb133579652ea32` (ancestor verified, 2 commits)
**Branch/HEAD:** `fix/transactional-decision-journal`; `git rev-parse HEAD` matches; working tree clean before and after all checks.
**Scope:** full `6d93ee4..d00a4c3` diff (39 paths), both public JSON artifacts read in full, all changed source/tests/docs.
**Verdict:** **PASS-with-non-blocking-findings** — no blocking defect. Component is mergeable at this exact head under EA‑01. Full v1.0 acceptance is **not** approved.

---

## What I verified independently

- **Freeze/denominator:** `f854946..HEAD` touches only `docs/**` and root `*.md` — zero changes under `chakravyuh/`, `tests/`, `runtime/`, `web/`, `policy/`, `contracts/`, `uv.lock`. Runtime/tests under test are exactly the final head.
- **Hermetic execution (serialized, no Docker/network/provider):** `.venv/bin/python -m unittest discover -s tests` → **374 tests, OK, 75.231 s** (2 pre-existing `TemporaryDirectory` ResourceWarnings). Focused four-writer test re-run 3× → **OK (0.834/0.847/0.835 s)**. `compile()` clean for all changed modules. No tracked edits.
- **Artifacts (programmatic):** 7/7 cohort manifests **Ed25519-valid** over `CHAKRAVYUH-STABILIZATION-REGRESSION-v1\0 + canonical(value)`; 7/7 `sha256(raw_report) == child_sha256`; 7/7 `sha256(raw_owned_runtime_images) == owned_runtime_images_sha256`; 7/7 archived **outer driver == `harness_sha256`** and **instrumentation == `instrumentation_sha256`** (this closes the PR34 provenance ambiguity for these cohorts); 7/7 `source_inputs` match `git show <rev>:path` with **0 mismatches** (170 entries at `6d93ee4`, 172 at `f854946` = +`decision_log.py`, +`test_decision_log.py`); every check true; counts **12/14/10/17/46/41/19**; `cleanup_verified`/`source_unchanged` true; cleanup observations empty; `external_provider_calls` 0; `independent_execution`/`independent_custody` = **NOT TESTED**.
- **No check removed/renamed/weakened:** unchanged suites are **46/46, 41/41, 19/19 identical raw check names** vs `pr17-broker-summary`, `pr20-operator-summary`, `pr19/pr22` drona summaries; thresholds untouched; `tests/` is additive (+13 tests = 374). The replaced `test_decision_log_bound_fails_visibly` → `test_decision_log_byte_bound_fails_visibly` retains the same assertions (bounded refusal + history preserved + chain verifies) and adds per-entry/per-DB bounds; neither locked document contains an 8192 requirement (grep of spec + decision log: none).
- **Doc/artifact arithmetic cross-check:** all `docs/decision-journal.md` numbers match the raw reports — non-empty/8/4096/8190 append ranges, retained 8/8, 4104/4104, 8192/8198, “13 of 16 refusals + 2”, revocation 29.614 ms, 8195 rows, 8,388,404 retained bytes, 42 requests (21×200/21×401), 24/24 first-phase audits, 22 observations/6 pairs, 200/200 DRONA.
- **Secrets:** 0 matches across the 4167-line committed diff (`PRIVATE KEY|svc_|ghp_|AKIA|sk-|password=|Bearer <token>`); neither JSON embeds tokens, private notes or tracebacks.
- **Structural code review** of `decision_log.py` (transaction/tip binding, rollback, canonical/duplicate-key checks, lstat/O_NOFOLLOW/owner-mode boundary, legacy import publish-without-replace), consumer migrations (`latest()`/`entries()`), Treasury fail-closed ordering, and broker independence.

I did **not** re-run native Docker/WSL2 cohorts, provider calls, or read any private evidence (`.local/`, logs, keys). Native results remain author-reported, bound by the verified public hashes/signatures/source maps.

---

## Findings

### BLOCKING
**None.**

### NON-BLOCKING

**N1 — Concurrent-writer availability: real, bounded, visible, and explicitly EA‑01-accepted (with mandatory follow-up).**
`chakravyuh/decision_log.py:129` (`timeout=1.0`), `:176` (`BEGIN IMMEDIATE`), `:188-189`; `tests/test_decision_log.py:65-75`; `docs/evidence/decision-journal-unit-results.json`; `docs/decision-journal.md:184-195`; `LIMITATIONS.md:985-994`; `Future Work.md:722-730`.
Same-source full run: 374 tests / 1 error (`database is locked` at `BEGIN IMMEDIATE`, 80.417 s) retained; three focused repeats and the serialized full rerun passed without source/timeout/assertion changes. I reproduced the pass side (374 OK; 3× focused OK) and confirmed the retained traceback’s `decision_log.py:176/189` and `test_decision_log.py:68/70` map exactly to head.
Impact analysis: the failure occurs **before any write**, so entry + signed tip roll back together — no partial, duplicated or silently dropped row and no replay. Consequence is visible and fail-closed on the data path: router responses carry `audit_degraded=True` (`router_lab.py:189-197`) and never claim the attempt was recorded; Treasury withholds the entire projection with 503 (`treasury.py:157-171`). No authorization decision reads the journal, so this is **not** an enforcement bypass. Residual risks that must stay in FW‑12/18/G17: (a) the append sits inside the Treasury rotation/session fence (`treasury.py:113-166`), so a contended write can add up to ~1 s to a concurrent revoke — only quiescent revoke (29.614 ms) was measured; (b) a transient busy timeout latches the process-wide sticky `audit_degraded` (`router_lab.py:126,191,196`), so the signal becomes non-specific for the process lifetime; (c) dashboard `entries()` reads (`dashboard.py:29-30`) share the same 1 s lock budget and can transiently fail under write contention. These are availability/observability residuals, not lost evidence — if any of them were silent, this would be blocking.

**N2 — Legacy JSON histories larger than the new 8 MiB logical budget cannot be imported/continued.**
`chakravyuh/decision_log.py:25` (`MAX_LEGACY_BYTES = 64 MiB`), `:69-70` (`_validate` enforces `MAX_LOG_BYTES = 8 MiB` over the legacy array), `:255-260`; `docs/decision-journal.md:60-68` states import validates “size” but not that the 8 MiB total, not the 64 MiB read bound, is the effective ceiling. Behaviour is safe and visible (original bytes preserved, no truncation/eviction, destination not replaced), and realistically unlikely (8192 rows × ~300–800 B ≈ 2–6 MB), but it is an undocumented migration boundary that should be one line in `docs/decision-journal.md`/`Future Work.md`.

### OBSERVATION

**O1 — Stale 8192-row wording in authoritative docs.** `docs/poisoned-treasury.md:34` (“The 8192-event local log bound”) and `Future Work.md:30` (FW‑18 row) still describe the replaced row quota; `docs/decision-journal.md` is now authoritative. No functional impact.
**O2 — Doc precision.** `docs/decision-journal.md:50` says “checks the returned pragmas”; only `journal_mode` and `synchronous` are read back (`decision_log.py:131,140`). `trusted_schema`/`temp_store` are set without verification.
**O3 — `latest()` intentionally does not validate prior history** (`decision_log.py:191-210`). A mid-chain row deletion does not block subsequent appends; it is detected only by `entries()`/`verify()`/dashboard export (`:212-241`, unit-covered for tip/end tamper only). Documented; detection, not prevention.
**O4 — Private unit logs.** `decision-journal-unit-results.json` publishes only `log_sha256`/`log_bytes`; those hashes cannot be checked from the repository. The substantive claims were independently reproduced (374 OK; 3× focused OK; traceback line mapping), so this is supplementary provenance, same class as PR34 N3.
**O5 — Coverage gaps:** concurrency is thread-only (no multi-process writer test), byte capacity is not re-verified across reopen, and mid-chain tamper semantics under `latest()` are not asserted.

---

## Explicit EA‑01 assessment of the disclosed failed concurrency run

The disposition is **sound and correctly recorded**, and I accept it as a bounded availability limitation, not a defect:

- the failed result, exact source (`f854946`), both full-run denominators (374/1 error, 374/0) and three focused repeats are retained publicly; the assertion and 1 s timeout were not changed or weakened;
- no uncertain commit is retried, no row is dropped, no timeout is raised, no result is filtered;
- the component remains usable for downstream work (single-writer journals are the production shape; contention degrades visibly and fails closed for Treasury);
- the limitation is correctly scoped to audit **availability**, and G14/G16/G17/G20, sustained routed revocation, finite retention/archival, independent custody and live-model evaluation remain explicitly incomplete (also confirmed by the artifacts: `independent_execution`/`independent_custody` = NOT TESTED; `product_acceptance` = INCOMPLETE).

Contention/fair-admission follow-up is required before G17/G14 claims; the three residual risks in N1 should be added to the FW‑18 text.

---

## Merge statement

**Ready to merge at `d00a4c38e4d95269e1fdaa74524cb63d09165ada`.** No blocking findings; N1 is an EA‑01-accepted bounded availability limitation with retained failure and required follow-up, N2 is a documented-behaviour gap to note, O1–O5 are documentation/coverage observations. If any tracked file changes before merge (e.g., adding the PR35 review record), the new head requires re-confirmation under `AGENTS.md`.

This does **not** approve full CHAKRAVYUH acceptance: off-system/independent audit custody (spec §Audit evidence), G14/G16/G17/G20, sustained routed revocation, finite retention/archival, standard-Linux and host power-loss durability remain failed, deferred or NOT TESTED.

## Author disposition and precision corrections

Accepted for this focused component under EA-01; no blocking findings and no source changes after approval. N1 remains a real bounded availability limitation: the original failed full run remains retained; no timeout, assertion, sample or security control was relaxed. Carry its three specific risks into FW-12/18 at the next documentation update: in-fence audit waiting can delay concurrent revoke, the router's sticky degraded flag is process-wide, and dashboard snapshots can fail on contention. These are not sustained-load or G14/G17 passes. Concurrent handler threads may append; there is no production single-thread guarantee. The accepted disposition relies on transaction serialization and visible bounded refusal, not on assuming concurrency is absent.

N2/O1/O2/O5 are retained follow-ups: explicitly document the 8 MiB total legacy-import ceiling (64 MiB is only the input read bound), supersede old 8192-row wording, distinguish checked pragmas, and add meaningful multi-process/reopen/prior-history-consumer coverage if those guarantees are extended. No archival, independent rollback anchor or unlimited retention is claimed. The required final review record/merge closure and these follow-ups will be carried in the next sequential documentation update so this approved head stays frozen.

Several broad review statements need precision: the public unit-results JSON intentionally contains the retained failure traceback; it contains no known secret. The code also checks the returned `max_page_count`, in addition to journal mode and synchronous level; `trusted_schema` and `temp_store` are set without readback. The tests include a non-tail row deletion with full-snapshot rejection, although `latest()` behavior after that deletion is not explicitly asserted. There are 13 new tests, and two existing router tests were adapted to the storage format/byte quota; the test diff is not purely additive. These clarifications do not change the unchanged locked requirements or the review verdict.

The review helper's first verification program used the wrong JSON field nesting and failed; its corrected cohort-level access then verified all seven signatures, hashes and source maps. This was a reviewer-script error, with no repository mutation. Complete parent/helper exports remain private and were scanned against 1,128 actual dedicated-key/owned-fixture values plus literal/base64/URL forms: zero matches, not a universal secret-detection claim. Native execution remains author-run; independent verification covers code, hermetic tests and public artifact integrity/arithmetic. Full v1.0 acceptance and live-model evaluation remain incomplete.

Merged as `9a47c9a60a3ab67e176610aa63983bdce227612f`; both feature branches deleted and tracking pruned. The approved head remained unchanged. This closure is carried in the next sequential component.
