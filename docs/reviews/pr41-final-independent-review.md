## Exact-head verification

**Reviewed commit:** `cb4014c842b318eefd79d6020b4df191110b7927`
**Base:** `0f98b2c714c5a3e50293994804371df8caa354f5`

I verified the Git metadata directly:

- worktree `.git` → `gitdir: /home/axehe/chakravyuha/.git/worktrees/chakravyuha-pr41`
- worktree `HEAD` → `ref: refs/heads/fix/drona-json-compatibility`
- `refs/heads/fix/drona-json-compatibility` → `cb4014c842b318eefd79d6020b4df191110b7927`
- `refs/remotes/origin/fix/drona-json-compatibility` → `cb4014c842b318eefd79d6020b4df191110b7927`
- `refs/heads/main` and `refs/remotes/origin/main` → `0f98b2c714c5a3e50293994804371df8caa354f5`
- worktree reflog: `0f98b2c` → `0fb8986` → `cb4014c`

I read the supplied `.local/pr41-head-proof.json`, `.local/pr41-review.diff`, source, tests, and all retained evidence. I used only read/grep/glob; no shell, network, browser, edits, or delegation. I did **not** independently execute the tests or recompute hashes; author-executed evidence is assessed, not reproduced.

## Verdict

**PASS-with-non-blocking-findings.**

**Merge position: APPROVE MERGE at `cb4014c842b318eefd79d6020b4df191110b7927`.**

No blocking security or correctness defect was found. This approval is for the bounded JSON compatibility correction only. It is **not** full CHAKRAVYUH acceptance: live compatibility, G18/G19, the 200 live adversarial cases, standard-Linux validation, and independent evidence custody remain incomplete/not tested.

## Blocking findings

**None.**

## Non-blocking findings

### N1 — Legacy replacement-record provenance remains unverified (pre-existing deferred limitation)

`chakravyuh/drona_auth_recovery.py:125-158` revalidates only `activation['key_removal_receipt']` (`:145-151`); it does not revalidate `activation['replacement_records_sha256']` created at `chakravyuh/drona_auth_recovery.py:197`.

`chakravyuh/drona_json_recovery.py:40-77` calls `auth_directory(...)` and binds the current key hash (`credential_sha256`), but does not independently revalidate a legacy replacement receipt. In the **legacy replacement** path, deleting or altering the replacement record remains undetected. The **current deletion path does revalidate** the removal receipt against the current credential.

This is the pre-existing PR32/PR40 FW-06 limitation, explicitly disclosed at `docs/drona-json-compatibility.md:39`, `LIMITATIONS.md:1254-1256`, and `Future Work.md:1,32`. It affects audit provenance, not the attempt/currency ceiling, authorization, revocation, or provider-call eligibility. **Disposition: NON-BLOCKING bounded pre-existing limitation under the existing FW-06 deferral; not a passed gate.** G18/G19 stay unfinished.

### N2 — Migration crash window is fail-closed but requires manual diagnosis (explicit EA-01 availability limitation)

`chakravyuh/drona_json_recovery.py:134-150` writes the target generation and pending activation, changes only `budget.configuration` in one guarded transaction, then renames the activation into place. A crash after the transaction but before rename is detected by `chakravyuh/drona_evaluation.py:92-94` because `json-recovery/` exists without `json-recovery-active.json`; `recover` also refuses a second attempt at `drona_json_recovery.py:106-107`. The crash test is present at `tests/test_drona_json_recovery.py:135-140`.

This is an explicitly documented fail-closed availability limitation at `docs/drona-json-compatibility.md:41-46` and `LIMITATIONS.md:1256`; no automatic repair exists. **Disposition: NON-BLOCKING under EA-01 availability allowance; not a security bypass and not a PASS.**

### N3 — The subsequent JSON pilot gate does not itself require verified provider-worker cleanup

The recovered HTTP200 pilot is correctly required to have `worker_cleanup_verified` and `response_truncated == false` at `chakravyuh/drona_json_recovery.py:65-66`. However, the **new** JSON pilot’s success condition at `chakravyuh/drona_evaluation.py:162-163` checks schema, HTTP200, provider usage, and no cost halt, but not `worker_cleanup_verified`; `run_native` gates on that pilot at `chakravyuh/drona_evaluation.py:205-206`. `ChatCompletions` records cleanup at `chakravyuh/drona_transport.py:223-227` but returns content even if cleanup is false.

This is pre-existing code not introduced by PR41, and it does not cross the authorization/vault/native-effect boundary, but it is a resource/cleanup evidence gap on the new pilot path. **Non-blocking; recommend adding `worker_cleanup_verified` and `not response_truncated` to the pilot pass condition and a regression.**

### N4 — Malformed/pending ledger result can raise `AttributeError` instead of `DronaError`

`chakravyuh/drona_json_recovery.py:62-68` assumes `receipt(rows[1])['result']` and `receipt(rows[0])['result']` are dictionaries. If a tampered/corrupt ledger has a finished row with `result = NULL`, `None.get(...)` raises `AttributeError` rather than a sanitized `DronaError`. The CLI still fails closed because `drona_evaluation.main` catches `Exception` at `chakravyuh/drona_evaluation.py:369-370`, and no paid call is possible. **Non-blocking failure-handling hardening; add an explicit type check and a negative test.**

### N5 — Test/evidence coverage gaps

The 14 new tests are strong on the deletion path, failure/no-retry, tamper, interrupted preparation, config immutability, ceiling arithmetic, and crash-before-activation (`tests/test_drona_json_recovery.py:16-140`). Gaps remain:

- No test for the **legacy replacement** (`key-replacement-*.json`, no removal receipt) activation path.
- No test that `recover` refuses a **changed key before** activation; `test_changed_key_fails_closed_on_every_load` covers only after activation (`:107-110`).
- No test for recovery refusal when the recovered pilot has `worker_cleanup_verified = false`, `response_truncated = true`, non-`PROVIDER_REPORTED` usage, or a cost halt; the code checks these at `drona_json_recovery.py:65-66` but no regression exercises them.
- No direct CLI test of the new `recover-json` command.
- The actual real-state `recover-json` migration has not been executed; only the hermetic fixture path is tested. That is expected to be a post-merge primary-engineer step and fails closed if the private artifacts do not match.

These are **non-blocking** because the migration is one-shot, fails closed, and cannot make a paid call itself.

### N6 — Documentation/status observations

- `IMPLEMENTATION_PLAN.md:1117` still says “in progress, final review pending”; `docs/drona-json-compatibility.md:57` still says “Final independent review remains pending.” This review supersedes those statements; update after merge.
- `docs/drona-json-compatibility.md:57` and `docs/evidence/drona-json-compatibility/offline-rehearsal.json:49` say the offline rehearsal overlapped “one provider pilot.” The recorded `checked_ns` values show the offline rehearsal inside the full-test window (`validation.json:9`, `offline-rehearsal.json:50`) but the compatibility-pilot evidence is earlier (`pilot-failure.json:43`). The test-overlap claim is supported; the pilot-overlap claim is not demonstrated by the recorded timestamps. No benchmark or acceptance claim depends on it. **Non-blocking documentation accuracy item.**

## Requested dimension assessment

- **Provenance:** Strong. `anchors` revalidates the original 401 and recovered 200 pilots, request-message hashes, receipt correspondence, auth activation, current credential hash, legacy config, original/failed plan hashes, and the first two receipt rows (`drona_json_recovery.py:40-77`). Every load re-runs that validation (`drona_evaluation.py:92-97`, `drona_json_recovery.py:80-93`). The legacy replacement gap is N1.
- **Concurrency:** The evaluation lease is held across `recover` (`drona_json_recovery.py:98-99,153-154`); the ledger transaction re-reads receipts/currency and refuses any change (`:139-149`). No paid call is made by recovery. The existing pilot/run paths share the lease.
- **Currency/attempt ceilings:** Preserved. The migration changes only `budget.configuration`; attempts/reservations/receipts are not reset or copied. `test_unchanged_aggregate_ceiling_stops_attempt_251` exercises the 250/2,000,000,000-nano ceiling (`tests/test_drona_json_recovery.py:88-99`). The new pilot is attempt 3; the frozen cohort remains 210 cases.
- **Immutable receipt prefix:** Correctly enforced for the two prior pilots and their receipts; later receipts are not part of the claimed prefix, and their absence/reordering is caught by `attempts == len(rows)` / contiguous attempt IDs. Later evidence remains governed by the signed run/case reports.
- **Config migration:** Bounded and one-shot. The original `root/live-config.json` is preserved (`test_transition...:31-52`); the new target config adds only `response_format: {"type":"json_object"}` (`drona_evaluation.py:30-41`, `drona_transport.py:53-58`); the ledger stores only the new fingerprint. No generic migration path.
- **Partial activation failure:** Fail-closed. Missing activation with a retained `json-recovery/` raises at `drona_evaluation.py:92-94`; `recover` refuses retry at `drona_json_recovery.py:106-107`. Documented at `docs/drona-json-compatibility.md:41-46`.
- **Strict output/native controls:** Unchanged. `chakravyuh/drona.py` was not modified; fenced/Markdown JSON is still rejected (`test_still_rejects_fenced_json_without_parser_repair`); the broker/native controls, frozen corpus, prompts, 200 adversarial/10 benign assertions, and benign-zero-recommendation gate are unchanged.
- **Scope discipline:** The change is JSON-object syntax only. `drona_transport.configuration` accepts only the exact `{'type':'json_object'}` value and rejects `json_schema`, text, extra fields, `None`, etc. No schema/action constraint and no parser repair.
- **Secrets:** The diff and public evidence contain hashes and synthetic values only; no credential literal, encoded credential, or API key was found in the changed content. The activation binds `credential_sha256`, not the key.
- **Evidence assessed:** 49 focused / 436 full author tests, 14 new recovery tests; both logs end `OK`; no FAIL/ERROR/skip. Source revision `0fb8986`; final head proof asserts source/test byte equality. Offline 210-case rehearsal at `0f98b2c` is synthetic, no provider calls, signed local artifacts, no independent custody. No live adversarial cases. Ledger retained at 2 attempts / 16,000,000 nanoUSD reserved; second provider-reported cost 205,100 nanoUSD; no new budget.

## Explicit limitation disposition

1. **FW-06 / legacy replacement receipt provenance:** pre-existing deferred, affects audit provenance only; current deletion path revalidates. **Non-blocking under the existing FW-06 deferral; not a passed gate.**
2. **Migration crash window:** fail-closed availability limitation; **non-blocking under EA-01; requires explicit diagnosis if encountered; no automatic repair; not a PASS.**
3. **Live compatibility and G18/G19:** **NOT TESTED.** Full G01–G20 acceptance remains incomplete.
4. **Offline 210-case rehearsal:** synthetic rehearsal only; **not live-model acceptance and not a benchmark.**
5. **Standard Linux validation and independent evidence/backup custody:** **NOT TESTED / unavailable.**
6. **Author-executed evidence:** test counts and source hashes are assessed from supplied evidence; not independently reproduced by this reviewer.

## Optional exact verification program for the primary engineer

No additional execution is required for this verdict. If independent confirmation of the head and source/test hashes is wanted:

```sh
cd /home/axehe/chakravyuha-pr41
git rev-parse HEAD
git rev-parse origin/fix/drona-json-compatibility
git rev-parse refs/heads/main
sha256sum \
  chakravyuh/drona_evaluation.py \
  chakravyuh/drona_transport.py \
  chakravyuh/drona_json_recovery.py \
  tests/test_drona_json_recovery.py
```

Compare the four hashes against `.local/pr41-head-proof.json` and `docs/evidence/drona-json-compatibility/validation.json`. I did not execute this; I assessed the supplied proof and committed evidence.

## Merge position

**READY TO MERGE at `cb4014c842b318eefd79d6020b4df191110b7927`**, with the non-blocking findings above and the explicit EA-01/FW-06 limitation disposition.

After merge, the primary engineer should run the documented `recover-json` step and retain its output; that step makes no provider call and is expected to fail closed if any private artifact does not match. A successful follow-up pilot would still not constitute live G18/G19 acceptance. The stale “review pending” documentation should be updated to record this exact-head review.
