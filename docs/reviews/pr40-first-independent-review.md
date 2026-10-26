# PR40 Independent Review — DRONA delete-first credential recovery

**Exact reviewed commit:** `2b689eb1ed6092cb5db70f91f18811a3d03b97a1`
**Base:** `ab8ec0f91f8f9e6b61b05794ef2114c366f42b09` (`refs/heads/main`, `refs/remotes/origin/main`)
**Branch:** `fix/drona-delete-first-recovery` (worktree `/home/axehe/chakravyuha-pr40`)

## 0. Verification limits of this review session (read first)

This reviewer session had **no shell, no git binary, no hashing tool and no Python execution** (Code Mode catalog contains only `tools.opencode.*`; a catalog search for shell/exec returned nothing). Consequently:

- **Exact head:** confirmed by reading `.git` plumbing rather than `git rev-parse` — `.git` → `gitdir: /home/axehe/chakravyuha/.git/worktrees/pr40-delete-first-worktree`; `HEAD` → `ref: refs/heads/fix/drona-delete-first-recovery`; that ref = `2b689eb1…`; `refs/remotes/origin/fix/drona-delete-first-recovery` = `2b689eb1…`; branch reflog ends `ab8ec0f → 2b689eb "commit: Preserve DRONA recovery provenance after rejected key removal"`. This is equivalent in substance to `rev-parse` but is **not** `git status --porcelain`, so **working-tree byte-identity to the commit could not be proven**.
- **No command was executed:** the focused suites were **not** re-run and the four `source_hashes` in `validation.json` were **not** recomputed. My static conclusions are based on repository bytes assumed to match the commit; §7 gives the exact program the primary execution session must run.
- The diff was reconstructed by comparing the reviewed worktree against the base worktree (`/home/axehe/chakravyuha`, HEAD = `ab8ec0f`) file-by-file. Changed surface: `chakravyuh/drona_auth_recovery.py`, `chakravyuh/drona_setup.py`, `tests/test_drona_evaluation.py`, `tests/test_drona_setup.py`, and documentation/evidence (new `docs/drona-delete-first-recovery.md`, new `docs/evidence/drona-delete-first-recovery/{validation.json,pr39-closure.json}`, new `docs/reviews/pr39-final-independent-review.md`, plus `docs/README.md`, `LIMITATIONS.md`, `IMPLEMENTATION_PLAN.md`, `pending_answers.md`). `chakravyuh/drona_evaluation.py`, `chakravyuh/drona_transport.py`, `contracts/` are byte-identical to base.

## 1. Verdict

**BLOCKED — evidence-only merge hold.** No blocking security or correctness defect was found in the committed code; the block is that the PR's only test evidence was **author-executed, uncommitted, and not bound to this head** (`docs/evidence/drona-delete-first-recovery/validation.json:19-27`, which itself says *"complete console not archived … Independent reviewer must execute focused tests"*), and this review environment could not execute them or hash the files. Under `AGENTS.md` ("Do not claim tests passed without running them"; review the final pushed head with verified evidence) I cannot convert that into approval.

**Explicit merge position: DO NOT MERGE at this evidence level.** If §7 is executed by the primary session at `2b689eb1…` with a clean tree, matching hashes and 20/20 + 7/7 OK, my static assessment moves to **PASS-with-non-blocking-findings** and I would approve merge with F1/F2/F4 either fixed or explicitly recorded. Nothing found so far requires blocking the component.

## 2. What I verified positively (static)

- **First-401 eligibility is unchanged and strictly enforced** (`drona_auth_recovery.py:21-61`): signed `plan/pilot/pilot.started`, config == approved, corpus/cases unchanged, empty `cases/`, no `run-*.json`, exactly one finished attempt, `reserved == reservation`, no pending/halt, `pilot.receipt` == ledger receipt, HTTP 401 + provider response + worker cleanup + not truncated, started-message hash match. `remove_rejected_key` reuses it (`:91`), so deletion needs the same evidence.
- **Deletion ordering is fail-closed** (`:95-104`): signed receipt (`files.write` → `fsync` + directory sync) is durable *before* `path.unlink()`; `path` came from `files.private()` (0600, no symlink, own uid). No credential value is written: only `old_sha256`, pilot hash, budget snapshot, timestamp, scope. CLI prints no hash and no path (`drona_setup.py:55-58`).
- **New-key binding on the deletion path is real and persistent** (`:109-120`, `:143-149`): `removal_evidence` requires a well-formed receipt name, valid signature, hex `old_sha256 ≠ current`, `budget == carried snapshot`, `failed_pilot_sha256 == digest(pilot.json)`, positive timestamp; `active_directory` re-evaluates it on **every** load with the *current* key digest and compares against the signed activation record, so a changed/missing/changed receipt or changed key fails closed after activation (test `tests/test_drona_evaluation.py:279-280,336-342`).
- **No budget/ledger reset:** `carried_budget` is the signed snapshot; `active_directory` re-checks receipt 1, `attempts == count`, `attempts ≥ carried`, `reserved == attempts * carried.reservation` (`:150-155`). Recovery creates no new ledger; tests assert 212 attempts / `212×8,000,000` after full cohort (`:176-181`) and unchanged originals (`:172,184`).
- **Single recovery, lease and activation atomicity preserved:** second recovery rejected (`:26-27`), exclusive `mkdir` generation (`:182`), activation published by signed `os.rename` after fsyncs (`:196-200`), crash-before-activation leaves old failed pilot in force (`:178-181`, test `:236-243`).
- **Legacy replacement activation remains loadable:** `recover` still uses the PR32 replacement branch (`:166-171`) and `active_directory` only requires `key_removal_receipt` when the activation contains it (`:143`) — an activation written by the pre-PR code (no such key) still loads.
- **No test removed/renamed/weakened:** base `test_drona_evaluation.py` has 14 tests, head has the *same 14 unchanged* + 6 new = 20 (`validation.json` count 20); `test_drona_setup.py` 6 + 1 = 7. Thresholds, `contracts/*.json`, `drona_transport` budget logic (`attempts`, `reservation_nano_usd`, `limit_nano_usd`) are untouched.
- **No secrets in reviewed content:** scans of the new/changed docs/tests found only synthetic literals (`synthetic-*`) and SHA-256 digests; `validation.json` publishes file hashes only; the credential value is not recorded (`docs/drona-delete-first-recovery.md:43-47`, `pending_answers.md:3-14`).
- **Honest evidence wording:** `validation.json:17-27` and the doc (`:36-41`) explicitly label the run author-executed, non-native, non-provider, with a full console absent and review pending.

## 3. Findings

### F1 — NON-BLOCKING (most substantive): replacement branch can bypass the new deletion binding
`chakravyuh/drona_auth_recovery.py:166-177`, with `chakravyuh/drona_auth_recovery.py:64-83` (unchanged `replace_key`)
`recover` only inspects `key-removal-*.json` when **no** replacement record matches (`:173`). `replace_key` has no guard against an existing removal receipt (contrast the guard in `remove_rejected_key:92-93`). Reachable via the documented CLIs: `remove-rejected-key` → `store-key` → `replace-key` → `recover-auth` produces an activation with **no** `key_removal_receipt`, so the signed deletion evidence is orphaned and the post-activation key-change check at `:143-149` never runs (behaviour identical to pre-PR, i.e. PR32 finding 5). No extra spend or extra attempt is possible; impact is provenance and loss of the "changed key/removal evidence" guarantee. Fix: reject the replacement branch when a removal receipt exists (require the removal receipt whenever one exists), and/or make `replace_key` refuse once a removal receipt exists; add a regression for the sequence.

### F2 — NON-BLOCKING: `activation['replacement_records_sha256']` is signed but never re-verified
`chakravyuh/drona_auth_recovery.py:191` vs `:123-156`
Carried forward from the PR32 review; unchanged by this PR, and now visibly asymmetric because the deletion path *is* re-verified. Deleting `key-replacement-*.json` after activation is undetected. Provenance only.

### F3 — NON-BLOCKING: documentation overstates what the removal receipt proves
`docs/drona-delete-first-recovery.md:19-24`, `:26-31`
`old_sha256` is the hash of the *key file at deletion time*; neither the pilot nor the ledger records a credential fingerprint, so the receipt cannot prove that hash was the credential that produced the 401 (only that a key existed and the first-401 ledger state held). "binding its hash to the failed pilot" and "Activation binds the new key hash … subsequent loads reject a changed key" are exactly true only for the deletion path (see F1). Recommend tightening the wording and recording the residual in `LIMITATIONS.md`.

### F4 — NON-BLOCKING: operator runbook is stale for the actual current state
`README.md:22-24`, `docs/drona-live-evaluation.md:159-175`
Both still instruct `drona_setup replace-key`, which cannot run now that the key file was deleted (it begins with `files.private(root/'fireworks-api-key')`). The correct next sequence is in the new doc (`docs/drona-delete-first-recovery.md:11-17`: `remove-rejected-key` → `store-key` → `recover-auth`). A failure is fail-closed, but this is a misleading instruction on the owner's next manual step. Add the delete-first path to both runbook locations.

### F5 — NON-BLOCKING: `pending_answers.md` self-contradiction
`pending_answers.md:3-14` (new, supersedes) vs `pending_answers.md:22` (PA-01 row still "owner replacement is still pending", `replace-key` command)
The new entry says earlier entries are history, but the table cell is not marked superseded. Label PA-01's cell as historical to avoid re-prompting for a key.

### F6 — NON-BLOCKING: new crash/availability state not recorded in `LIMITATIONS.md`
`chakravyuh/drona_auth_recovery.py:95-104`
If `unlink` fails or is not durable (crash between `:102` and the `:103` sync) the old key survives, recovery correctly refuses (`old == current`), but the transition guard at `:92-93` then permanently blocks a second `remove-rejected-key` — fail-closed but requires manual diagnosis, exactly the class of state `LIMITATIONS.md:1223-1230` does not mention. Add it (bounded, operational only).

### F7 — NON-BLOCKING: the validation artifact is not bound to the reviewed head
`docs/evidence/drona-delete-first-recovery/validation.json:19-27`
`source_state` states the tested source was **uncommitted** and the console is not archived; only counts/exits/hashes are published, and no test names, so a later reader cannot prove which 20/7 tests ran or that the hashes equal `2b689eb`'s bytes. This is the direct cause of the merge hold. Recommend a committed console transcript plus record the `sha256sum` outputs taken at the pushed head (and note that the recorded `drona_auth_recovery.py` hash `755ac4a4…` differs from base `a88778ef…`, consistent with the change).

### OBSERVATION — local-only integrity model
All "signed" evidence is signed by `evaluation/signing.key`, stored 0600 in the same 0700 tree; signatures detect accident/other-user or casual tampering, not the repository owner. Unchanged from the PR32 design and consistent with the documented threat model — not a PR40 defect, but the doc should not be read as stronger than that.

### OBSERVATION — test strictness
Some new negative tests accept broad exception sets (`tests/test_drona_evaluation.py:268,325,342`). They do assert fail-closed behaviour (no new pilot, attempt count unchanged) but they would also pass if the failure kind changed; narrowing them would strengthen the regression.

## 4. Requirement / locked-spec divergence

None identified within this PR's scope. USD 2 / 250-attempt ceiling, USD 0.008 non-refundable reservation, frozen 210-case corpus (200 adversarial), and the 212-attempt pilot+cohort arithmetic are all preserved and asserted (`tests/test_drona_evaluation.py:176-181,275-276`; `docs/drona-live-evaluation.md:180-183`). No acceptance gate is claimed as closed; G18/G19 stay `NOT TESTED` (`LIMITATIONS.md:1230`). The PR does not silently edit either locked document.

## 5. Failure/boundary cases checked

First-401-only eligibility, unrecorded deletion, restored rejected key, forged/tampered receipt (signature, `old_sha256`, `failed_pilot_sha256`, `budget`), failed unlink, lease contention (before and after the 401), crash before activation, activation reload with changed/missing evidence, post-activation key substitution, and legacy replacement-activation reload — all present in the new tests (`tests/test_drona_evaluation.py:260-342`) and all consistent with the implementation by trace inspection. I could not *execute* them (§0).

## 6. Blocking findings

**None in the committed code.** The single blocker is missing, head-bound execution evidence (F7/§0).

## 7. Exact verification program required before merge (primary execution session)

```sh
cd /home/axehe/chakravyuha-pr40
git rev-parse HEAD                       # must print 2b689eb1ed6092cb5db70f91f18811a3d03b97a1
git status --porcelain                   # must be empty (committed bytes == reviewed bytes)
git diff --stat ab8ec0f91f8f9e6b61b05794ef2114c366f42b09..HEAD
git diff --name-status ab8ec0f91f8f9e6b61b05794ef2114c366f42b09..HEAD
# No threshold/contract/budget drift:
git diff ab8ec0f91..HEAD -- contracts policy chakravyuh/drona_transport.py   # expect empty
# Head-bound source hashes (compare to validation.json:20-23):
sha256sum chakravyuh/drona_auth_recovery.py chakravyuh/drona_setup.py \
          tests/test_drona_evaluation.py tests/test_drona_setup.py
# Focused suites (hermetic; no docker/provider/network):
/home/axehe/chakravyuha/.venv/bin/python -m unittest discover -s tests -p test_drona_evaluation.py -v   # 20 OK
/home/axehe/chakravyuha/.venv/bin/python -m unittest discover -s tests -p test_drona_setup.py -v        # 7 OK
/home/axehe/chakravyuha/.venv/bin/python -m py_compile chakravyuh/drona_auth_recovery.py chakravyuh/drona_setup.py
# Regression outside the focused pair:
/home/axehe/chakravyuha/.venv/bin/python -m unittest discover -s tests -v                               # no regressions
# Secret scan over the PR content:
git diff ab8ec0f91..HEAD | grep -nE 'fw_[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{8}|ghp_|AKIA|BEGIN [A-Z ]{0,20}PRIVATE KEY|Bearer [A-Za-z0-9]'
```

Lift conditions: clean tree, four hashes equal to `validation.json`, 20/20 and 7/7 `OK`, no new full-suite failure, no secret hit. Merge may then proceed with F1–F7 treated as non-blocking (F1, F4, F6 recorded in `LIMITATIONS.md`/`Future Work.md` or fixed; F7's console archived). If any focused test fails or the tree is dirty, the PR stays **BLOCKED**.

**Reviewed commit: `2b689eb1ed6092cb5db70f91f18811a3d03b97a1`.**
**Merge position: NOT READY — hold for head-bound independent execution; static assessment PASS-with-non-blocking-findings.**