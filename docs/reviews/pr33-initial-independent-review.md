# PR33 initial independent review

Designated OpenCode DeepSeek V4.1 Flash 1017 reviewer; exact head `46ab0ee9439d304a05333b38796d6080ad6506a4`. This initial approval is superseded for merge by subsequent source changes and requires a new final-head review. The reviewer independently ran local tests and probes; native Docker results were author-provided, hash-bound evidence.

Author disposition after the initial review (not an independent approval):

- NB1 corrected at `4d31a99`: an expired cleanup returns the completed response
  and disposes the socket. A new actual TLS regression failed before the fix
  and passed after it; the independent review's 9/900 failed samples are retained.
- NB2/NB3: narrow the documented idle-byte guarantee and state the 11-borrower
  capacity ceiling explicitly. A twelfth borrower fails before send; no retry.
- NB4: add regressions for completed-response expiry, admission capacity,
  in-flight shutdown, delayed surplus idle bytes and real 2s/30s expiry.
  Shared certificate-fixture setup remains a documented maintenance follow-up.
- NB5/OBS2: publish all 396 pre-change timing rows and the separate profiling
  failures/corrected receipts in `vault-transport-prechange-diagnostics.json`.
- OBS1: new unit/TLS evidence uses combined logs; prior empty stdout hashes
  remain accurate. OBS3: PR32's review record is now in the document map.
- OBS4/OBS5: retain the current-oracle coupling and explicitly bounded lazy idle
  disposal. Native reruns pass; these observations do not justify cached authority.

Corrected runtime source passes 360 unit/18 TLS, 82 native resource and 23 native
fault checks. New reduced timing evidence remains separate and still fails G16.
Final pushed-head independent review is required before merge. Initial review
and this disposition were recorded in the PR conversation; the implementation
account is not represented as a separate human reviewer.

## Verdict

**PASS-with-non-blocking-findings** — ready to merge at the reviewed head, with the follow-ups below. This is a component verdict only: **G16 remains FAIL**, full G01–G20/A–T/BO acceptance remains **INCOMPLETE**, and the startup failure remains **UNKNOWN**.

**Exact reviewed commit:** `46ab0ee9439d304a05333b38796d6080ad6506a4` (`perf/bounded-vault-connections`, base `b950fdd2c69119154b0a931176d683625838947c`)
`git rev-parse HEAD` = `git rev-parse perf/bounded-vault-connections` = `origin/perf/bounded-vault-connections` = `46ab0ee…`; `git status --porcelain` empty; base is an ancestor; tree clean before and after all checks.

## What I independently verified

- **Post-`58cde5` delta is documentation/evidence only.** `git diff --name-status 58cde5..46ab0ee` = 7 files (`Future Work.md`, `IMPLEMENTATION_PLAN.md`, `LIMITATIONS.md`, `README.md`, `docs/README.md`, `docs/vault-transport-reuse.md`, the evidence JSON). Zero changes under `chakravyuh/`, `runtime/`, `tests/`. All 11 reviewed source blobs are byte-identical at `58cde5` and HEAD.
- **Provenance binding holds.** All **169/169** `source_inputs` entries in `docs/evidence/vault-transport-reuse-qualification.json` match `git show 46ab0ee:<path>` (and `58cde5`, 169/169). **Copied from `prior_separate_reduced_cohort`:** the recorded p95 values are bound to `b950fdd`.
- **Hermetic suites re-run at HEAD:** `Ran 355 tests in 35.990s / OK` (exit 0); focused TLS `Ran 13 tests / OK` (6 in `tests/test_transport_budget.py` + 7 in `tests/test_vault_transport.py`); `py_compile` exit 0 on all 7 changed source/test modules. This independently corroborates `unit_tests.passed: 355` and `focused_local_tls_passed: 13`.
- **No check removed, renamed, padded or weakened.** `native_regression.checks` = **82 = 76 prior + exactly 6 new `pooled_tls_*`**, in the same order; the 23-key fault block is byte-identical in name-set to all four prior resource hostile/fault blocks (`pr08-hostile`, `pr08-independent-hostile`, `pr09-hostile-regression`, `pr13-resource-fault`). No test function was removed (`git diff tests/` removes 0, adds 7). The `resource_revocation_p95_within_1000ms` bound (1000 ms) and the 20 % overhead target are unchanged.
- **Evidence arithmetic is internally consistent.** 396 rows = 360 measured (180/180) + 36 warmups; 0 non-exact, 0 non-200, 0 duplicated correlations; nearest-rank p95 recomputes to `10.135789` / `163.637712` exactly; maxima `217.323221` / `25.472292` match; overhead `1514.4546…%`; `target_result: FAIL`. The 6 code check names match the 6 published check names verbatim.
- **No secrets.** Diff scan finds only identifiers, header names, and the *path* `resource-controller.password`; no private-key block, no `fw_`/`sk-`/`ghp_`/`AKIA`/`Bearer` literal. The evidence publishes only booleans, IDs, ports and SHA-256 digests of the audit segment — no tokens or plaintext.
- **Behaviour probes** (loopback-only, scratch code outside the repo): pool bound ≤3 sockets under 12 concurrent borrowers; kernel-buffered unexpected bytes on an idle socket are disposed before reuse; `pool.close()` with an in-flight request completes it (200) and returns nothing to the pool, later calls raise `Exhausted`; no request was ever sent twice.

**Review-scope limitation (stated, not a finding):** per instruction I did not read `.local/` private state, so the native 82/23 results, signatures, audit segment, retained failure logs and `signature_verified`/`cleanup_verified` flags are **author-reported and hash-bound but not re-executed or re-verified by me**. Native re-execution is **NOT TESTED** in this review (Docker forbidden). Verdict rests on committed code, committed evidence, the hermetic suites I ran, and the source-hash binding.

## Findings

### BLOCKING
None. I found no authorization/revocation-race, credential-handling, isolation, denial-of-service, privilege-escalation or evidence-integrity defect that invalidates the component. Per-request authority is preserved: `Client.call` sets `X-Vault-Token` per request (`chakravyuh/vault.py:65-68`), no decision/grant is cached, the pool carries no token, and the pool is endpoint **and** `SSLContext`-identity bound (`chakravyuh/transport_budget.py:215-216`, enforced at `chakravyuh/vault.py:60-61`). Same-connection denials (`200/403/403/403/200`) are recorded with one native remote port. `Exhausted`/socket errors surface as **503 "authorization unknown"**, never as a false 403 denial or an allow (`runtime/authorization_server.py:148-161`, `:49`).

### NON-BLOCKING

**NB1 — A fully received, successful Vault response can be raised away at context-manager exit (fail-closed, but a completed operation is reported as failed).**
`chakravyuh/transport_budget.py:191-196` (`release_response`) calls `self.deadline.remaining()` inside the `with self.deadline.clock.changed:` block, and `remaining()` raises `TimeoutError` once `until` has passed or `expired` is set (`:87-90`). Because this runs from the `yield` exit path (`:252-253`) consumed by `with lease as connection:` (`chakravyuh/vault.py:70-72`), the exception replaces an already-computed successful return.
Reproduced: **9 of 900** iterations (3/300 in each of three runs) had the server write a complete, correct 200 response and the client raise, with the response already fully read (`isclosed: true`, `length: 0`, `will_close: false`); traceback frame chain `call -> __exit__ -> connection -> release_response -> remaining`, exception `TimeoutError('absolute transport deadline')`. In 6/9, `deadline.expired` was still `false`, i.e. the raise came from the monotonic check, not from the expiry thread. Post-condition is clean (`pool.idle == []`, slots/admission released).
Impact: a legitimately completed decrypt/revoke becomes 503 → contributes to the legitimate-workflow/5xx class the project already tracks (EA-01's PR13 1-of-41 503) and is **inconsistent with the non-pooled path**, which returns the same over-deadline-but-complete response unchanged (`chakravyuh/vault.py:70-71`). It is not a security-boundary failure (no disclosure, no false allow, no false denial, no replay), and it is **not** covered by the documented limitation "Idle-close races may still fail one request" (`LIMITATIONS.md:867-868`). Recommended fix: return `False` (discard the connection) when the deadline has elapsed/expired instead of raising, or record the residual in `LIMITATIONS.md`. Also contradicts `docs/vault-transport-reuse.md:27-28` ("A completed response detaches its old deadline").

**NB2 — The documented idle-socket control is imprecise; the residual is not in `LIMITATIONS.md`.**
`docs/vault-transport-reuse.md:30-31` claims "Ready/unexpected bytes on an idle socket cause disposal before sending a new request", implemented at `chakravyuh/transport_budget.py:236-239`. Observed: (a) surplus bytes already delivered into the client's buffered response are silently discarded and the socket is reused — no leak, safe, but not "disposal"; (b) surplus bytes still in the kernel buffer at borrow time **are** detected and the socket is disposed (identity 1→2, no exception); (c) surplus bytes arriving *after* checkout, with the next request already on the wire, are parsed as the next response and produce `BadStatusLine` (the injected bytes literally appear in the status line) — the call fails, the connection is dropped, and **nothing is retried**. Case (c) is only reachable by the Vault endpoint itself, which is already the decryption trust anchor, so this is not a boundary regression — but the doc overstates the control and the residual should be recorded.

**NB3 — Pool admission refuses a 12th concurrent borrower immediately (latent, masked in the deployed server).**
`chakravyuh/transport_budget.py:211,220-221`: `admission = BoundedSemaphore(max_size+8)` with `acquire(blocking=False)`. With `max_size=3`, 12 concurrent borrowers gave **11 successes, 1 immediate `Exhausted('connection pool wait capacity exhausted')` at 0.0000 s wall, with no request sent**, and the 11-thread control had zero failures (3 sockets in both cases). In the authorization server this is unreachable because handler concurrency is capped at 3 (`runtime/authorization_server.py:209`) and one thread never holds two leases, so `max_size=3` is never even contended; it fails closed (503) and never replays. Worth stating the ceiling in `docs/vault-transport-reuse.md:26` as a caller contract, or asserting the `admission_slots` relationship in a test.

**NB4 — Test coverage gaps for controls this PR claims.**
`tests/test_vault_transport.py:1-146` covers reuse, per-request token/revocation, fresh-after-idle deadline, wait-without-send, partial body, header bound/`Connection: close`, endpoint/cert binding, explicit close, and 64-use rotation. **Not covered:** the 2 s idle / 30 s age disposal branches (`transport_budget.py:236`), disposal on unexpected idle bytes (`:237-239` — I verified empirically that it works, but there is no regression test), `pool.close()` with an in-flight borrower (verified by probe, untested in repo), and the NB1 post-success raise. `tests/test_vault_transport.py:49` also reaches into another TestCase's classmethod (`tls_fixture.TransportBudgetTests.setUpClass.__func__(cls)`), which couples the two suites' fixtures.

**NB5 — Pre-change cohort lacks the raw samples the doc says are published.**
`docs/evidence/vault-transport-reuse-qualification.json` → `prior_separate_reduced_cohort` records only `measured_attempts: 360`, `warmups: 36` and the two p95s; there is **no per-row latency list, no per-variant 180/180 split and no `exact` counter**. `docs/vault-transport-reuse.md:3-4` asserts "180 baseline and 180 protected exact responses" and `:71` claims the evidence contains "every reduced timing sample including warmups" — true only for the post-change cohort. The pre-change p95s therefore cannot be recomputed from committed evidence. (The post-change cohort is complete: all 396 rows, all exact, p95/max/attempts re-verified.) Recommend committing the pre-change rows or narrowing the wording; this does not affect G16, which stays FAIL.

### OBSERVATION

- **OBS1** `unit_tests.stdout_sha256` is the empty-input digest `e3b0c44…` (`docs/evidence/…json` → `unit_tests`); the 355 count is bound only by `stderr_sha256`. I reproduced 355/OK at HEAD, so the claim is true, but a single combined log would be stronger (same nit as PR32 OBS6).
- **OBS2** Profiling figures "18 exact requests / 247.918285 ms / 112 TLS handshakes" (`docs/vault-transport-reuse.md:6-8`) and the 20-failed-readiness detail (`:11-12`) exist only in prose/private harnesses, not in the committed artifact; not independently verifiable here.
- **OBS3** `docs/reviews/pr32-independent-review.md` (PR32's review record, `+71`) is introduced by this PR33 branch and is not listed in `docs/README.md`; documentation-only, no functional impact. Its "posted by the implementation account, not a separate human identity" wording is consistent with `AGENTS.md`.
- **OBS4** `resource_validation.py:69-70,79-80` compares decrypted plaintext with `p.oracle['customer_a']`, which `direct_credentials()` may have rewritten before this phase; the check reads the *current* DB ciphertext (`:55-56`), so it is correct, but the oracle coupling is implicit rather than re-derived in the phase.
- **OBS5** The pool holds up to 3 idle mTLS sockets per issuer indefinitely (no reaper; closed lazily at next borrow or `pool.close()`, `transport_budget.py:264-270`). This is documented (`docs/vault-transport-reuse.md:31-33`) and carries no token or authority, so it is an accepted design choice, not a leak of privilege.

## Spec / EA-01 disposition

- **EA-01 (bounded limitation, not a defect):** G16's ≤20 % p95 overhead (`CHAKRAVYUH_Final_Product_Spec_v1.0.md:489`) is **unchanged and still FAIL** (1514.45 %), correctly stated in `LIMITATIONS.md:876-886`, `Future Work.md`, `IMPLEMENTATION_PLAN.md` and `docs/vault-transport-reuse.md:61-66`; the reduced 180+180 cohort is explicitly labelled diagnostic, not a comparable cohort. The `b950fdd`/`58cde5` cohorts are not pooled, and no baseline was padded, no sample filtered, no threshold relaxed, and no authorization/revocation control removed. The startup Docker exit-1 with UNKNOWN cause is retained (`retained_initial_native_failure`, `cause: "UNKNOWN…"`), and the later pass is explicitly said not to resolve it. Those are documented bounded limitations and do not block this component.
- **Not excused by EA-01:** NB1 is a defect (undocumented behaviour and a pooled/non-pooled inconsistency), not a limitation; NB2/NB3 are documentation/test gaps. None of the three breaks the component's core function or security boundary, so none is blocking — but NB1 should be fixed or recorded before the G16/legitimate-workflow numbers are treated as final.

## Merge statement

**Ready to merge at `46ab0ee9439d304a05333b38796d6080ad6506a4`.** The security-relevant properties of this PR — per-request token use on a reused connection, no cached authorization/decrypt grant, endpoint + certificate-context binding, fresh absolute deadline per request (including for reused sockets), no replay after a possibly-sent request, incomplete/oversized/`Connection: close` responses never reused, live revocation still natively verified, and unchanged check inventory/thresholds — hold under code review, the 355-test hermetic suite, the 13 focused TLS tests, and my independent probes. Findings NB1–NB5 and OBS1–OBS5 are non-blocking and should be addressed as follow-ups; **full v1.0 acceptance remains incomplete and G16 remains FAIL**. No source, test or evidence file was modified during this review; no Docker, external network, provider call, credential or private-evidence access occurred.
