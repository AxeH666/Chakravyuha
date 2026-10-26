# PR40 — Final independent review

**Exact reviewed commit:** `62b34fb4fb47ce0267203b7c557010320c7284f2`
**Base:** `ab8ec0f91f8f9e6b61b05794ef2114c366f42b09`
**Branch:** `refs/heads/fix/drona-delete-first-recovery`
**Reviewer:** DeepSeek V4.1 Flash 1017 Spot (Fireworks), no delegation, no shell/network execution.

## Head verification

The repository is a linked worktree. I verified the head through Git metadata rather than `git rev-parse`:

- `/home/axehe/chakravyuha-pr40/.git` → `gitdir: /home/axehe/chakravyuha/.git/worktrees/pr40-delete-first-worktree`
- worktree `HEAD` → `ref: refs/heads/fix/drona-delete-first-recovery`
- `refs/heads/fix/drona-delete-first-recovery` → `62b34fb4fb47ce0267203b7c557010320c7284f2`
- reflog: `050e0d3a23946379e722d532ad634c668f481231 → 62b34fb4fb47ce0267203b7c557010320c7284f2 "Retain PR40 exact-source validation and reviewer model audit"`

The supplied `pr40-final-head-proof.json` additionally records remote head `62b34fb…`, a clean worktree, tested code head `050e0d3…`, four matching tested source hashes, and a docs/evidence-only delta since the tested head. **I did not execute shell, tests, hashing, or network requests; the test counts below are the author-executed committed evidence, assessed but not independently reproduced.**

## Verdict

**PASS-with-non-blocking-findings.**
**Merge position: APPROVE MERGE at `62b34fb4fb47ce0267203b7c557010320c7284f2`.**
No blocking code or security defect remains. The bounded legacy provenance limitation is explicitly accepted under EA-01; full G18/G19 and complete product acceptance remain incomplete.

## Evidence assessed

- Initial review at `2b689eb`: 20 evaluation + 7 setup focused tests OK, 420 full tests OK, source hashes match `validation.json`, final grep exit `1` retained as “no matches” rather than relabelled pass (`docs/evidence/drona-delete-first-recovery/initial-review/index.json`, `reviewer-program.stdout`, `reviewer-program.stderr:418-470`).
- F1 remediation at `050e0d3`: **422 full tests PASS**, including **22 evaluation + 7 setup**, with the full console retained (`remediation/full.stderr:113-147,431-435`) and source hashes recorded (`remediation/validation.json:3-19`; `remediation/index.json:2-14`).
- The two new F1 regressions are present and listed as OK in the 422-test log: `test_replace_key_refuses_after_signed_deletion_before_prompt` and `test_legacy_replacement_record_cannot_bypass_signed_removal_binding` (`tests/test_drona_evaluation.py:344-379`).
- Initial 420-test log and remediated 422-test log are both retained; no test name was removed or renamed, and the setup count remains 7. Threshold/contract/budget files were not part of the PR diff.

## Findings

### Blocking findings

**None.**

### F1 — mixed-transition bypass — RESOLVED

`replace_key` now refuses when any signed deletion receipt exists before prompting (`chakravyuh/drona_auth_recovery.py:69-70`). `recover` now processes any `key-removal-*.json` unconditionally and requires exactly one valid receipt, even when a legacy replacement record also matches (`chakravyuh/drona_auth_recovery.py:174-183`). `active_directory` re-verifies the activated removal receipt against the current key and carried budget on every load (`:145-151`).

The two regressions directly cover the old bypass and the pre-prompt refusal (`tests/test_drona_evaluation.py:344-354`, `:356-379`). The mixed-state test corrupts the removal receipt while leaving an authentic legacy replacement record in place, confirms refusal, then confirms the valid mixed activation binds the removal receipt and rejects a post-activation key change. The fix is sound.

### F2 — legacy replacement provenance limitation — NON-BLOCKING, explicit EA-01 disposition

`active_directory` re-verifies only `key_removal_receipt`; it does not re-verify `activation['replacement_records_sha256']` (`chakravyuh/drona_auth_recovery.py:125-158`, with the signed list created at `:197`). Deleting a legacy `key-replacement-*.json` after activation therefore remains undetected. This is the pre-existing PR32 limitation, disclosed at `docs/drona-delete-first-recovery.md:65-68`, `LIMITATIONS.md:1243-1245`, and tracked as **FW-06 / PR32-40 — DEFERRED** at `Future Work.md:898-902`. The delete-first path does re-verify its receipt.

**Disposition:** NON-BLOCKING bounded provenance limitation. It affects audit provenance for G18/G19, not the attempt/currency ceiling, authorization, revocation, or provider-call eligibility. Accepted for continuation under EA-01; completion remains deferred and full G18/G19 acceptance stays incomplete.

### N1 — “unrecorded deletion must fail closed” is broader than the legacy path — NON-BLOCKING

`docs/drona-delete-first-recovery.md:36` states that unrecorded deletion must fail closed. However, `recover` still accepts the legacy replacement branch when no removal receipt exists (`chakravyuh/drona_auth_recovery.py:174-183`). An unrecorded delete → `store-key` → `replace-key` → `recover` sequence can produce a legacy activation with no `key_removal_receipt`, losing deletion provenance. This is the same pre-existing replacement-path class as F2: no extra spend or attempt is possible, the rejected key is gone, and authorization is unchanged. Recommend narrowing the sentence to the deletion-receipt path or adding an explicit regression/documentation note. Not blocking.

### N2 — CLI failure handling for tampered signed records — NON-BLOCKING

`drona_setup.main` catches `OSError`, `ValueError`, `RuntimeFailure`, `GetPassWarning`, and `EOFError` (`chakravyuh/drona_setup.py:73-75`), but not `cryptography.exceptions.InvalidSignature`. `remove-rejected-key` calls `initial_failure` (`chakravyuh/drona_auth_recovery.py:32-34`), which calls `ev.signed_read`; a tampered plan/pilot/started record can therefore produce an uncaught traceback rather than the sanitized “Credential setup unavailable” message. It still fails closed and prints no key material. Add `InvalidSignature` to the CLI catch and a CLI tamper regression. Non-blocking.

### N3 — stale documentation/state labels — OBSERVATION

- `IMPLEMENTATION_PLAN.md:7-8` still says “All27 focused hermetic tests passed”; the remediated result is 29 focused cases in the 422 full suite (`remediation/index.json:3-6`).
- `docs/drona-delete-first-recovery.md:47` and `LIMITATIONS.md:1237` still say the fresh final-head review is pending; this review supersedes that wording.
- `pending_answers.md:22` now labels PA-01 “historical … superseded,” but the cell still ends “owner replacement is still pending.” The label fixes F5, but the residual sentence should be clarified to avoid a future re-prompt.

These are documentation hygiene items; no code or evidence change is required before merge.

### N4 — evidence narrative ambiguity — OBSERVATION

`remediation/validation.json:10` says “no native suite concurrently running,” while `docs/drona-delete-first-recovery.md:47-49` says the hermetic tests overlapped later diagnostic native probes. If the latter refers only to the initial 20/7 run, say so; if it includes the `050e0d3` run, the validation scope line is inaccurate. No timing is claimed as a benchmark, so there is no security or acceptance impact.

### N5 — owner plain-chat credential entry — OBSERVATION

`docs/drona-delete-first-recovery.md:51-55` and `pending_answers.md:3-14` disclose that the owner pasted the replacement credential into visible/retained chat before transferring it to the hidden prompt. This is an owner-authorized deviation from the preferred hidden-entry mechanism; the value is not repeated in source, reports, or commits. My scan of the changed docs/evidence found only synthetic literals and SHA-256 hashes; the retained author grep likewise returned exit `1` for no matches. Treat the chat-retained credential as potentially exposed and validate/rotate it if that retention scope is unacceptable. This is outside the reviewed diff and is not a PR40 code defect.

## Locked-spec and security-boundary assessment

- No change to `contracts/`, `policy/`, or `chakravyuh/drona_transport.py`; the USD 2 / 250-attempt ceiling, USD 0.008 non-refundable reservation, frozen 210-case corpus, 200 adversarial cases, and 212-attempt pilot-plus-cohort arithmetic remain intact (`tests/test_drona_evaluation.py:176-181`, `:275-276`).
- No secret value is committed. The deletion receipt contains hashes, timestamps, scope text, and the signed budget snapshot, not the credential (`chakravyuh/drona_auth_recovery.py:97-103`).
- Deletion ordering remains fail-closed: `files.write` fsyncs the receipt and its directory before `unlink` (`chakravyuh/backup_store.py:48-55`; `drona_auth_recovery.py:97-106`). Failed unlink and crash states are tested and documented (`tests/test_drona_evaluation.py:313-321`; `docs/drona-delete-first-recovery.md:62-68`).
- The evaluation lease is shared by removal and recovery; contention is tested (`tests/test_drona_evaluation.py:222-234`, `:323-334`).
- No paid provider call is added by any of the new commands; `recover` only creates signed local state.

## Merge position

**READY TO MERGE at `62b34fb4fb47ce0267203b7c557010320c7284f2`.**

No blocking findings. The bounded legacy provenance limitation is explicitly accepted under EA-01 as a documented pre-existing limitation, not a passed gate. Recommended post-merge follow-ups: update the stale “review pending”/27-test labels and the PA-01 cell wording; keep FW-06 / PR32-40 open; keep G18/G19 and full PoC acceptance `NOT TESTED`. I did not independently execute the test suite and do not claim independent shell reproduction; this verdict assesses the committed author evidence and the supplied exact-head proof.
