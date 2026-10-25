# PR33 final independent review record

Reviewer: OpenCode `chakravyuh-reviewer`, Fireworks DeepSeek V4.1 Flash 1017.
Exact reviewed head: `55abc010c8b487e3d3e6bb19ec082194c0bffec6`.
Merged as `e822ce80705e1b777d7ebeb04c23d06d12ebf1de`; both feature branches deleted.
[Review posted before merge](https://github.com/AxeH666/Chakravyuha/pull/33#issuecomment-6404402590).
The shared GitHub account is the posting identity, not a separate human reviewer.

## Retained independent report

I have completed the review. Below is the full independent report.

---

# Independent final‑head review — PR33 (`perf/bounded-vault-connections`)

**Exact reviewed commit:** `55abc010c8b487e3d3e6bb19ec082194c0bffec6`
**Base:** `b950fdd2c69119154b0a931176d683625838947c` (merge‑base; 4 commits)
**Branch refs:** `git rev-parse HEAD` = `perf/bounded-vault-connections` = `origin/perf/bounded-vault-connections` = `55abc010…`; `git status --porcelain` empty before and after every check.
**Delta `4d31a99→head`:** 6 files, docs/evidence + review record only — **source and tests at head are byte‑identical to `4d31a99`**.

## Verdict

**PASS-with-non-blocking-findings** — merge‑ready for this scoped component at `55abc010c8b487e3d3e6bb19ec082194c0bffec6`.

This is a component verdict only: **G16 remains FAIL** (1865.096 % overhead vs the locked ≤20 %), **full G01–G20/A–T/BO acceptance remains INCOMPLETE**, and the startup Docker exit‑1 remains **UNKNOWN**. Those are documented bounded limitations under EA‑01, not defects, and they are not excused by this verdict.

---

## What I verified independently (not taken from the PR text)

**Build/test (pinned local `.venv`, Python 3.12.3, no Docker/network/provider):**
- `py_compile` on all 7 changed source/test modules → `COMPILE_OK`; tree stayed clean.
- Focused TLS: `Ran 18 tests in 44.130s / OK` (6 `test_transport_budget` + 12 `test_vault_transport`) — reconciles with the recorded `18`.
- Full hermetic suite: `Ran 360 tests in 72.778s / OK` — reconciles with the recorded `360`.
- Acceptance still correctly labelled: `component_result` requires `all(checks.values())` (`chakravyuh/resource_probe.py:370`), so no check can be silently false while reporting PASS.

**Initial NB1 (the actual defect) — fixed, and the fix is discriminating:**
- `git diff 46ab0ee..55abc010 -- chakravyuh/transport_budget.py` is a single 6‑line hunk replacing `self.deadline.remaining()` with `try/except TimeoutError: return False` (`chakravyuh/transport_budget.py:191-198`).
- I monkey‑patched the **verbatim `46ab0ee` body** onto `HTTPSConnection.release_response` and ran the committed regression: it **ERRORs with `TimeouteError('absolute transport deadline')` out of `contextlib.__exit__` → `connection.release_response` → `remaining()`**, i.e. a fully read/validated 200 replaced by an exception on pool exit. With head code the same test passes. The regression is real and it detects the defect by exception, not by a weak later assertion.

**Behaviour probes I ran on head code, real local TLS (loopback only):**
- Chunked response (`Transfer-Encoding: chunked`, no `Content-Length`) → `length is None` reuse branch: 5/5 200s, **1** server connection, pool holds 1 idle. This branch is **untested in the committed suite** (see NB‑2).
- 403 bodies with distinct tokens: 3/3, 1 connection, tokens observed `token-1/2/3` per request.
- Interleaved tokens `A,B,A,B,A,B`: server echoed exactly `A,B,A,B,A,B` on 1 connection — per‑request credentials are not cached on the socket.
- `pool.close()` with an in‑flight request: the in‑flight call still returns 200, nothing is returned to idle, the next call raises `Exhausted`, and the server saw exactly **1** request (no replay).
- Deadline expiry mid‑body on a *reused* connection: call fails once, pool empties, next call gets a new connection (identity 1→2), server saw `/v1/drip` exactly once (no replay).

**Evidence integrity / arithmetic (all three committed JSONs, parsed with a duplicate‑key detector):**
- No duplicate JSON keys, no duplicate rows, no duplicate `(variant, workload, latency)` triples, no non‑finite/≤0 latencies, no `status != 200`, no `exact != true`, all check keys `^[a-z0-9_]+$`, all values boolean `True`.
- `A.matched`: 396 rows = 180/180 measured + 18/18 warmups; nearest‑rank p95 baseline **8.981101**, protected **176.487258**, max 10.997917 / 209.249592; overhead recomputes to **1865.0960166 %**; `target_result: FAIL`; 20 % target unchanged.
- `B.post_change_reduced_cohort`: p95 **10.135789 / 163.637712**, overhead 1514.4546 %, `FAIL`.
- `C.prechange_matched_cohort`: 396 rows, p95 **8.995672 / 184.926745**, and its `manifest_sha256 46674ae2…` + `harness_sha256 ea3eb195…` **exactly match** `B.prior_separate_reduced_cohort` — so NB5 (unpublished pre‑change rows) is genuinely closed, not asserted.
- Provenance: `A` `source_inputs` **169/169** match head (and `4d31a99`); `B` **169/169** match `58cde5f`/`46ab0ee`.
- Check inventory **not weakened**: base `docs/evidence/pr13-resource-regression.json` has 76 → head 82 = 76 + exactly the six `pooled_tls_*` names, order preserved, zero removals/renames, zero value changes; the 23 fault checks are name/order/value identical to `pr13-resource-fault-regression.json`; `pooled_tls` appears **0** times in the base tree; `overhead <= 20` and `p95 <= 1000` thresholds are unchanged (`resource_benchmark.py` byte‑identical; `resource_validation.py:154` unchanged).
- Tests: diff to `tests/` is additive only (0 deletions); 7 tests at `58cde5f` → 12 at head, 13→18 focused reconciles exactly.
- Secrets: no key material, no `hvs.`/`Bearer`/`BEGIN … PRIVATE KEY`, no 40+‑char non‑SHA hex; the only `fw_`/`sk-`/`ghp_`/`AKIA` hits are inside the committed review document's own scan sentence.

**Security boundary (code inspection):** token set per request (`chakravyuh/vault.py:65-68`); pool holds no token/decision/grant (`transport_budget.py:205-219`); endpoint **and** `SSLContext` identity binding (`transport_budget.py:221-222`, enforced `vault.py:60-61`); fresh absolute `Deadline` per request including wait and reused sockets (`transport_budget.py:232-257`); no reuse for incomplete/oversized/`Connection: close`/unobserved‑idle‑byte connections (`transport_budget.py:185-202,235-249`, `vault.py:75-79`); no retry/replay anywhere; `Exhausted`/`TimeoutError`/`RuntimeFailure` → 503 "authorization unknown", never a false allow/deny (`runtime/authorization_server.py:148-161`); the new truncation guard (`vault.py:78-79`) *closes* a previously possible truncated‑but‑valid‑JSON acceptance.

---

## Findings

### BLOCKING
**None.** I found no authorization/revocation‑race, credential‑handling, isolation, privilege‑escalation, unbounded‑resource, false‑allow/false‑deny or evidence‑integrity defect that invalidates the component.

### NON-BLOCKING

1. **`docs/evidence/vault-transport-reuse-qualification.json:181` — provenance sentence no longer holds at head.**
   `"Executed on identical runtime/test bytes immediately before58cde5 commit; subsequent changes only documentation/evidence"`. The two entries in that file that do **not** match head (167/169) are exactly `chakravyuh/transport_budget.py` and `tests/test_vault_transport.py`, which changed at `4d31a99`. The artifact is honest about `tested_source_revision: 58cde5f` and is superseded by `vault-transport-cleanup-qualification.json` (169/169 at head), and `IMPLEMENTATION_PLAN.md:812-816` records the source change — so this is a wording/staleness defect, not a false test claim. **Action:** correct the sentence (and/or add an explicit "superseded for head by the cleanup qualification" field) at the next documentation update; do not regenerate or delete the `58cde5f` evidence.

2. **`chakravyuh/transport_budget.py:188-189` — the `length is None` reuse branch has no committed regression test.**
   `release_response` decides reuse on `response.length in (None, 0)`; every committed response in `tests/test_vault_transport.py` uses `Content-Length`, so the chunked branch that authorises socket reuse is untested. My hermetic probe shows it behaves correctly (5/5, 1 connection), so this is a coverage gap, not a defect. **Action:** add one chunked‑response reuse test.

3. **`chakravyuh/resource_validation.py:83-92` — the pooled‑connection audit check is environment‑sensitive (fails closed).**
   It delimits the *shared* `vault-audit/audit.jsonl` only by byte offset and then requires `len(decrypts) == 5`, `len(endpoints) == 1` and **every** request in the segment to have a response. Any concurrent Vault traffic during the phase (the document itself states the CEO demo is kept running) can add a decrypt or leave a response unflushed and make this check fail spuriously. It can only produce a false FAIL (component FAIL), never a false pass. **Action:** bind the check to the phase's own request IDs (or a per‑connection port set) rather than "everything appended after byte N".

4. **`Future Work.md:660` vs `Future Work.md:665` — contradictory status in the same final file.**
   `:660` says the cleanup timeout "is being corrected before merge" while `:665` records it "**resolved locally at `4d31a99`**". The later block supersedes, but a reader scanning FW‑09 sees both present‑tense states. **Action:** make `:660` past tense/reference the corrected block.

5. **`tests/test_vault_transport.py:225-241` — ~31 s real‑clock test with a ~1 s boundary margin.**
   Rotation is asserted at `age ≥ 30 s` with samples every 0.75 s while `all(identity == second for elapsed < 29)`; correct and passed twice (44.107 s / 44.130 s), but it roughly doubles the focused suite's wall time and is the most likely future flake if the suite is ever loaded. **Action:** keep it (it is the only real 2 s/30 s check), but consider a shorter configurable age limit for CI use.

### OBSERVATION

6. **Native evidence is author‑reported and not re‑executed here.** 82 resource / 23 fault checks, signatures and `cleanup_verified_by_author` are hash‑bound claims; no Docker was permitted. No image digest is recorded, so the native binding rests on the 169/169 source hashes, `sources_unchanged_during_run`, and `business_lab.build()` rebuilding each image per start (`chakravyuh/business_lab.py:190`). Consistent with prior PR practice; stated as NOT TESTED in this review.

7. **"Same connection" is inferred from `(remote_address, remote_port)` for the five decrypts** (`vault-transport-cleanup-qualification.json:323-349`) plus audit request/response IDs. Strong native inference (five fresh sockets would almost certainly take five ephemeral ports), but not a server‑side connection identifier. The artifact itself scopes this correctly as "not full G02/G08 acceptance".

8. **`release_response` returning `False` on cleanup expiry silently burns a good socket** on every near‑deadline success. Correct and deliberate (prevents replay), but it means pooled reuse is lost exactly in the slow tail; worth remembering when attributing future p95 work.

9. **`B.unit_tests.stdout_sha256` is the empty‑input digest** (`e3b0c442…`). Historical for `58cde5f`; the corrected qualification uses combined log hashes (`A` `unit.provenance`, `:177-182`), so this is resolved for current evidence.

10. **Idle sockets (≤3 per issuer, ≤6 in the authorizer) are retired only on the next borrow or `pool.close()`** (`transport_budget.py:270-276`). Documented (`docs/vault-transport-reuse.md:43-45`, `LIMITATIONS.md`); no token/authority is retained, so this is accepted design, not a privilege leak.

---

## Initial finding dispositions — independently checked

| Initial | Disposition I verify |
|---|---|
| **NB1** post‑success cleanup raise | **Fixed and genuinely regression‑tested** (`transport_budget.py:191-198`, `tests/test_vault_transport.py:156-171`). Old body monkey‑patched → test ERRORS with `TimeoutError`; head → passes. Retained before/after hashes `A:184-192` (private logs, hashes unverifiable here). |
| **NB2** idle‑byte claim overstated | **Corrected**: `docs/vault-transport-reuse.md:34-42` now separates buffered surplus from post‑checkout peer bytes and states the race is unpreventable, no replay. Residual recorded in `LIMITATIONS.md`. |
| **NB3** 11‑borrower admission ceiling | **Documented** (`docs/vault-transport-reuse.md:26-29`, `LIMITATIONS.md:893-899`) and **tested** (`tests/test_vault_transport.py:173-198`: exactly 1 `capacity`, 11 × 200, 11 server calls, ≤3 sockets). |
| **NB4** coverage gaps / shared fixture | **Closed except the fixture**: expiry, admission, in‑flight shutdown, delayed surplus, real 2 s/30 s all now have tests. `tests/test_vault_transport.py:73` still reaches into `TransportBudgetTests.setUpClass.__func__` — retained as a **documented** test‑maintenance deferral (`Future Work.md:669-672`). |
| **NB5** pre‑change rows unpublished | **Closed** by `vault-transport-prechange-diagnostics.json` (396 rows, p95 8.995672 / 184.926745) and its `manifest_sha256`/`harness_sha256` exactly equal `B.prior_separate_reduced_cohort` — the rows provably belong to the summarized cohort. |
| **OBS1/3/4/5** | OBS1 closed by combined log hashes in `A`; OBS3 closed (`docs/README.md:70`); OBS4/OBS5 retained and documented as bounded (oracle coupling correct because `resource_probe.py:194` updates the oracle after the update; lazy idle disposal stated). |

## EA‑01 / PA‑01 / spec disposition

- **G16 is still FAIL** and is not disguised anywhere: `A.matched.target_result "FAIL"`, `1865.096 %`, `docs/vault-transport-reuse.md:126-134`, `LIMITATIONS.md:907-913`, `Future Work.md:665-672`, `IMPLEMENTATION_PLAN.md:824-829`. The three cohorts are kept separate, no baseline padded, no sample filtered, no threshold relaxed (`overhead <= 20` and `p95 <= 1000` unchanged), no authorization/revocation control removed, no cached decision introduced. This is a bounded documented limitation under EA‑01, **not** a pass and **not** a defect.
- **Startup Docker exit‑1** stays `UNKNOWN` and preserved (`B.retained_initial_native_failure`, `LIMITATIONS.md:875-880`); the later pass is explicitly not claimed to resolve it.
- **PA‑01/DRONA:** untouched; `external_drona_calls_this_change: 0`; no provider, credential or `.local/` access by me.
- **Locked spec/lock‑log/AGENTS.md:** not modified by this PR; nothing in the lock log forbids transport reuse.

## Merge statement

**Ready to merge at `55abc010c8b487e3d3e6bb19ec082194c0bffec6`.** The security‑relevant properties of this PR hold under code review, the 360‑test hermetic suite, the 18 focused real‑TLS tests, a discriminating old‑vs‑new regression reproduction, and my own loopback probes: per‑request token use on reused sockets, no cached authorization/decrypt grant, endpoint + certificate‑context binding, a fresh absolute deadline per request, no reuse of incomplete/oversized/`Connection: close`/surprising‑byte connections, no replay after a possibly‑sent request, revocations still natively verified, and an unchanged check inventory and thresholds (82 = 76 + 6, 23 unchanged, `≤20 %` and `≤1000 ms` unchanged).

Findings 1–5 are non‑blocking documentation/test‑coverage items and should be corrected in the next sequential documentation update; finding 1 changes evidence wording only, so any edit still requires a final‑head confirmation of the new push. **Full v1.0 acceptance remains incomplete and G16 remains FAIL.** No source, test, evidence or configuration file was modified during this review; no Docker, external network, provider call, credential or private evidence was accessed.

## Author disposition

No blocking findings. NB1 and NB4 wording is clarified in the following PR34 documentation update; the historical evidence remains intact. NB2 chunked-response coverage and the shared TLS test fixture remain deferred maintenance work. Keep NB5 actual production-age tests and serialize suites; no production timeout reduction is authorized for a faster CI test.

NB3 needs a scope correction: the existing CEO demo has a separate Vault container and separate `${CHAKRA_STATE_DIR}/vault-audit` bind mount (`runtime/vault-compose.yaml`). Its traffic does not enter this fixture's audit file. Concurrent traffic within the same fixture could cause the described false FAIL; own-request-ID scoping remains a robustness follow-up. It cannot establish a false PASS.

Native checks were not independently rerun by this reviewer. The next pressure regression captures immutable image IDs from exact owned containers before cleanup; those observations do not retroactively add image IDs to PR33 artifacts. Full acceptance remains incomplete, with G16 FAIL and native-Linux/independent-custody gaps unchanged.
