# Designated independent review — component 21

Reviewer: DeepSeek V4.1 Flash 1017 via Fireworks/OpenCode, separate reviewer session
`ses_e8c99c9d3ffeyNedo52ZwN9Dmw`. Same GitHub account is not a separate human identity.
The following verdict is retained verbatim.

## Verdict: **PASS-with-non-blocking-findings**

**Exact reviewed commit:** `fb1d31d398768ea63f2ddd9cc7592f6cdabd2007`
**Branch/base:** `feat/21-chakra-dashboard` → `6b41aa2b9322381a7c821fd59289015b0ba52fb4`

`git rev-parse HEAD` = `fb1d31d…`; `origin/feat/21-chakra-dashboard` = `fb1d31d…`; working tree clean. Only committed content was reviewed. The delta after the tested revision `30a2fa7` is documentation/evidence only — no change under `chakravyuh/`, `web/`, `tests/`, `pyproject.toml` or `uv.lock`.

### Verification performed

- **Diff scope:** 32 files; no prior evidence, test, or acceptance record was modified/deleted. No secrets found in the added lines or committed artifacts; `.local` traces remain untracked.
- **Evidence integrity:** all eight `pr21-native-*.json.gz` reports match the recorded raw and gzip SHA-256 values; every report's `checks` map matches `pr21-dashboard-summary.json` exactly. Six FAIL runs and two PASS runs are retained.
- **Check preservation:** the 32-check responsive PASS is preserved inside the final 36 checks; four checks were added (`failed_stop_*`, `browser_reset_replaces_only_registered_instance`, `fresh_reconcile_removes_retired_runtime_success`). No check was renamed, removed, or weakened in the fix commits (`c8a8ed3`, `4189c75`, `fe8e7fe`, `30a2fa7`).
- **Source binding:** every report's 137 `source_inputs` hashes match the committed tree at its recorded revision; the final `30a2fa7` hashes match HEAD.
- **Export:** re-verified the committed final export against the retained public keys/domains/schemas/tails; `integrity=VERIFIED`, coverage/exposure recompute, and a mutated entry is rejected. This is not independent custody (correctly `NOT TESTED`).
- **Hermetic suite:** `214 tests … OK` at HEAD; new modules `py_compile` clean.
- **Boundaries:** static review confirms server-side operator-role gates, incident grants, origin/host checks, TLS 1.3, P-256 browser certificate separate from internal Ed25519 mTLS, same-origin CSP with no inline script, `textContent`-only rendering, and exact-text approval decoding. No Docker or external services were started; the native browser suite was not re-executed.
- **Outputs:** `docs/evidence/pr21-desktop.png`, `pr21-mobile.png`, `pr21-outcomes.png` match the hashes of the final run's private screenshots and show no token or credential.

### Findings

1. **NON-BLOCKING — the signed routing decision stream is empty and unexercised, but the documentation says routing observations are integrated.**
   `chakravyuh/dashboard.py:32` registers the routing source; `chakravyuh/dashboard.py:56` maps layer 6 to `['broker','routing']`. The routing log is appended only in `RoutingService.workspace` (`chakravyuh/router_lab.py:229`), reached only from the routing HTTP path (`chakravyuh/router_lab.py:365`). The dashboard fixture never starts or calls it, and its reads use `business_lab.call` directly (`chakravyuh/dashboard_lab.py:102`). Consequently `artifacts.routing.entries` is empty in both PASS exports (`docs/evidence/pr21-native-final.json.gz`, `pr21-native-responsive.json.gz`), while `coverage.rotation` is `OBSERVED` from the world decoy streams (`chakravyuh/dashboard.py:31-39`). `LIMITATIONS.md:457-458` and `docs/dashboard.md:38-39` therefore overstate the routing integration; the summary limitations (`docs/evidence/pr21-dashboard-summary.json:281-286`) omit this gap. No security outcome depends on it — layer 6 is still backed by real broker records, and the Rotating World screen is backed by live `router.current(..., verify_chain=True)` — but the claim should be corrected or the path exercised. Recommended: populate the decision log with at least one real routed request, or document routing as unexercised/unsampled and review whether `coverage.rotation` should derive from world streams.

2. **NON-BLOCKING — several UI checks are weaker than their names/claims and do not support an eight-screen data-coverage reading.**
   - `chakravyuh/dashboard_probe.py:66`: `not main.inner_text().startswith('Source unavailable')` is effectively unreachable, because `render()` always appends the page-head before any fallback note (`web/app.js:128-132`). The `screen_*` checks therefore prove navigation plus an `h1`, not screen data.
   - `chakravyuh/dashboard_probe.py:76`: “no animation” is checked via the `data-rotation-count` attribute, not `document.getAnimations()`; the run also uses reduced motion, so ring motion is never observed.
   - `chakravyuh/dashboard_probe.py:135`: `disconnect_clears_evidence` checks for the full 32-hex incident id in `main`, but the current DRONA screen never displays it; this can pass even if the view is not cleared.
   - `chakravyuh/dashboard_probe.py:131`: the reset check proves a new running descriptor replaced the old, but not that *only* the registered instance changed or that the old instance was removed (the implementation does so; the assertion is narrower than its name).
   - The decoy-preview claim that `api_key` is omitted (`docs/dashboard.md:45-46`; implementation `chakravyuh/dashboard.py:110`) has no assertion. PR20's equivalent credential-leak check (`chakravyuh/operator_probe.py:152`; `no_known_credentials_or_protected_plaintext_exported`) has no dashboard counterpart, and the self-review's known-secret-scan claim (`docs/reviews/pr21-self-review.md:33-35`) is not evidenced by the retained probe. My own scan found no secrets.
   These are not the security checks: the failed-stop/no-success, independent termination, remote-revocation-not-kill, exact benign work, signed-export, reset and fresh-reconciliation checks are substantive and were retained.

3. **NON-BLOCKING — a 401 during a mutation leaves a stale view and an “Authenticated · operator” label.**
   `web/app.js:34` clears the token on 401, but `refresh()` returns immediately when the token is empty (`web/app.js:46`) and `operate()` does not re-render or reset the view (`web/app.js:118-123`; `setConnected` at `:41`). The login form reappears, but the prior evidence remains visible with disabled controls until reload/reconnect. Server authority is unaffected; this is a local UI consistency bug.

4. **OBSERVATION — owner-generated world traffic shares the signed world stream with would-be decoy engagement.**
   Read-model refresh performs owner health checks and synthetic preview GETs (`chakravyuh/dashboard.py:94,104-113`), which append to the same `world_*` signed stream as agent decoy accesses. The stream fields (`chakravyuh/dashboard.py:34`) contain no actor discriminator, so layer-5 counts include owner traffic. `LIMITATIONS.md:465-467` discloses the side effect but not the conflation. The UI correctly labels records as historical, not as proof of adversary engagement.

5. **OBSERVATION — published per-run reports retain private tracebacks/local paths.**
   Failed-run artifacts contain `private_traceback` with absolute local paths (`chakravyuh/dashboard_probe.py:139`; e.g. `docs/evidence/pr21-native-initial.json.gz`) and the native-ui report includes a full Playwright failure snapshot. No credentials were found, but `docs/dashboard.md:63-64` says only “reviewed redacted summaries” are published; consider redacting paths/tracebacks or wording this as “reviewed reports.”

6. **OBSERVATION — stale plan row.** `IMPLEMENTATION_PLAN.md:49` still says “PRs 21–26 | Not started” while the PR21 row (`:48`) is active. At merge, record the merged SHA and this verdict in `:48`, change the remaining sequence to PRs 22–26, delete the feature branch and prune refs per `AGENTS.md`.

7. **OBSERVATION — failed runs can show all-true recorded checks.** `native-observed` has 13/13 recorded checks true and `native-ui` 24/24, but both are FAIL because the failure occurred outside `check()`; the summary's `result: FAIL` and artifacts' `error_type` are authoritative. Adding `error_type`/failed stage to the summary index would prevent a casual “13/13” misreading. No check was padded.

8. **OBSERVATION — operator key/plaintext tokens are co-located with the API private directory.** `dashboard_lab.py:87-95` writes `credentials.json` and `operator-approval.key` into the directory passed to `OperatorAPI`. The application/HTTP boundary claimed at `docs/dashboard.md:31` holds (the API code never reads them), but OS/filesystem separation does not; a stronger operator boundary would place them outside the API state directory.

### EA-01 assessment

Continuation is appropriately disclosed: the scenario launcher is disabled (`scenario_runner.state='unavailable'`), Pressure/Escape streams and complete Vault coverage are `UNKNOWN`, DRONA is offline with zero external provider calls, and native Linux/independent custody/live-provider acceptance are `NOT TESTED`. Product acceptance is consistently `INCOMPLETE`; no enforcement was removed or weakened and no false PASS is claimed. The empty routing stream (finding 1) is an incomplete-integration/documentation gap, not a destroyed security boundary or false containment result, so it does not block continuation under EA-01; it should be added to `LIMITATIONS.md`/`Future Work.md` (or exercised) because the current wording implies integration that was not demonstrated. The prior component-20 immutable renewed-family epoch limitation and rollback path are not exercised here (fresh families, no rollback), so they do not affect this verdict.

### Merge disposition

No blocking security or correctness defect found in the committed head. The PR is mergeable with the non-blocking findings above; finding 1's documentation correction (or explicit EA-01 limitation entry) should be included in the merge documentation, and the PR21 row/branch cleanup completed per `AGENTS.md`. Full product acceptance remains **INCOMPLETE**, with the stated gates **NOT TESTED**.

**Reviewed commit: `fb1d31d398768ea63f2ddd9cc7592f6cdabd2007`.**
