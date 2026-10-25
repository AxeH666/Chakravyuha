PR32 merged as `b950fdd2c69119154b0a931176d683625838947c`; final reviewed head `4887d14fa3815bc083147cef2bda2811802163cd`. Both feature branches removed.

[Posted review and author disposition](https://github.com/AxeH666/Chakravyuha/pull/32#issuecomment-6403588002).

Reviewer: owner-designated DeepSeek V4.1 Flash 1017, separate OpenCode reviewer session `ses_e8b0d3065ffe7XquLoi5Olm55b`. Posted by the implementation account, not represented as a separate human identity.

# Independent review — PR32 (`fix/drona-auth-recovery`)

**Reviewed commit:** `4887d14fa3815bc083147cef2bda2811802163cd`  
**Base:** `120af24bc54ce5854666c5fa138ffa2e3ddf895b`  
**Verdict: PASS-with-non-blocking-findings — merge-ready at the reviewed commit** (offline recovery component only; live-model and full product acceptance remain **NOT TESTED/INCOMPLETE**).

`git rev-parse HEAD` equals the requested commit; the working tree is clean and `origin/fix/drona-auth-recovery` also points at `4887d14`. `f3153d4` is its parent and `120af24` is the merge-base. The second commit is documentation/evidence only (5 files, +285; no source or test changes), so the `f3153d4` qualification applies to the reviewed head.

## What I independently verified

- **Unit suite:** reran the committed hermetic suite at HEAD — **348 tests, 0 failures/errors/skips** (31.8 s), matching `Ran 348 tests ... OK` in the retained `pr32-final-unit.stderr`; `py_compile` on all three changed modules passes. No test was deleted or renamed (base→head only `tests/test_drona_evaluation.py` modified; 341→348).
- **TLS:** I did not rerun Docker/TLS. I inspected the retained private report `.local/stabilization-20261026/pr32-tls.out`: `source_revision: f3153d4`, `source_dirty: false`, **42/42 checks true**, `external_provider_calls: 0`, and its `source_inputs` hashes for `drona_evaluation.py`, `drona_setup.py`, `drona_auth_recovery.py` and `tests/test_drona_evaluation.py` equal the current committed hashes. The 42 public check names in `docs/evidence/drona-auth-recovery-qualification.json:180-222` are identical to the prior PR31 TLS evidence; none removed/renamed/padded.
- **Retained first-failure evidence:** the three private signed artifacts hash exactly to `signed_artifact_sha256` in `docs/evidence/drona-live-pilot-auth-failure.json`, and all three Ed25519 signatures verify against `signing.pub`. The signed pilot has `pass: false`, `receipt.state: finished`, `attempt: 1`, `http_status: 401`, `provider_response_received: true`, `worker_cleanup_verified: true`, `response_truncated: false`, budget `reserved_nano_usd: 8000000`, `unknown_cost_attempts: 1`. The ledger has exactly 1 receipt, `attempts=1`, `reserved=8000000`, `halt_reason=NULL`; the public JSON agrees with the signed metadata.
- **Recovery would work on the real evidence:** I replicated every `initial_failure()` predicate read-only (signatures, config/corpus/cases, empty `cases/`, no `run-*.json`, ledger state, pilot↔ledger receipt equality, `pilot.budget`↔snapshot equality, started messages hash, HTTP401/cleanup/truncation). **All pass.** No `auth-recovery-active.json`, no `auth-recovery/`, no `key-replacement-*.json`, no native markers; `.local/drona` and children are `0700/0600`, owned by uid 1000. I did not read the credential or `signing.key`.
- **Secrets/checks:** no key material in the committed diff or committed tree; the credential is untracked and ignored. Budget/threshold constants are unchanged (250 attempts, USD2, 8,000,000 reservation, 200+10 cases, 16 KiB/2,048 tokens). `approved_configuration()` is untouched.

## Findings

### BLOCKING

**None.** I found no failure of authorization, isolation, credential handling, budget enforcement, or evidence integrity that would invalidate the component or require a fix before merge.

### NON-BLOCKING

1. **Post-activation carried-ledger check is only partial.** `active_directory` verifies receipt 1 and `reserved == attempts * reservation` (`chakravyuh/drona_auth_recovery.py:99-110`), but a coordinated removal of trailing receipts while keeping receipt 1 and lowering `budget.attempts` **and** `currency.reserved` together is not detected. The new test only covers zeroing `reserved` and deleting **all** receipts (`tests/test_drona_evaluation.py:245-254`), so the “reduced” case in its name is not exercised. Impact is confined to the existing local-tamper model (the ledger has no signed anchor; case/`started` markers still prevent ordinary replay), so it is not a new security-boundary bypass, but it weakens the “same unchanged ledger” assurance. Recommendation: add a signed per-run checkpoint or extend the test to the reduced-but-receipt-1 case and document the residual in `LIMITATIONS.md`.

2. **The “replacement must differ from rejected credential” invariant is not global.** `replace_key` compares only against the immediately previous file (`chakravyuh/drona_auth_recovery.py:69-73`), so `old → A → old` is accepted; `recover` then matches the second signed record (`:121-128`) and activates recovery with the known-bad credential. The second pilot is still bounded to one attempt and a 401 stops the path, but it can waste one reservation/USD 0.008 against the documented “refuses … unchanged keys” claim (`docs/drona-live-evaluation.md:167-173`). Recommendation: reject any key whose hash appears as an earlier record’s `old_sha256`, or require exactly one replacement generation.

3. **Test-name/self-review overstatement.** `tests/test_drona_evaluation.py:197-207` covers only 503 and pending states despite its name (“…mismatched_and_native_started_states”); mismatch/native-marker are covered by the next test (`:209-220`), and the “reduced” ledger case is not covered. `docs/reviews/pr32-self-review.md:4-7` therefore overstates the exercised cases. NON-BLOCKING, test-clarity only.

4. **Public TLS summary drops provenance present in the private report.** `docs/evidence/drona-auth-recovery-qualification.json:179-227` lists the 42 checks but omits the report’s `source_revision`, `source_inputs` and raw-report hash (unlike PR31’s public summary). The retained private report at `f3153d4` is complete and matches HEAD, so the claim is true; embedding the revision/hash would make the public evidence independently auditable. NON-BLOCKING, provenance.

### OBSERVATION

5. **`active_directory` never verifies `activation['replacement_records_sha256']`.** The activation signs the replacement-record digests (`chakravyuh/drona_auth_recovery.py:139-143`) but no load path re-checks them (`:85-111`), so deletion of `key-replacement-*.json` after activation is undetected. Provenance-only; the signed activation still anchors the generation and receipt 1.

6. **Unit evidence binds an empty stdout file.** `docs/evidence/drona-auth-recovery-qualification.json:229` is the SHA-256 of an empty file; the 348 count is bound by `pr32-final-unit.stderr` (verified: `Ran 348 tests ... OK`). Recommend recording a single combined log.

7. **Stale status wording (pre-existing, not fixed here).** `Future Work.md:590` still says the freeze/tests/rehearsal are “IN PROGRESS” while `:598` records the final validation; `LIMITATIONS.md:803` still says “Validation/review pending”; `pending_answers.md:9` says recovery is “in development”. These conflict with the newer blocks at `Future Work.md:625-629`, `LIMITATIONS.md:853-857` and the qualification evidence.

8. **Documented crash limitation.** A crash after `target.mkdir` but before activation permanently blocks a retry (`chakravyuh/drona_auth_recovery.py:129-134` raises `FileExistsError`), requiring manual diagnosis; this is explicitly retained in `LIMITATIONS.md:843-848`. Correctly documented under EA-01, not a defect, but it is an operational availability risk for the live path.

9. **“Immutable original evidence” is precise only for the signed plan/pilot/started files** (verified unchanged); the ledger and case markers remain locally mutable by design. The wording at `docs/drona-live-evaluation.md:175-180` is accurate at recovery time but should not be read as cryptographic immutability of the whole ledger.

## PA-01 / EA-01 and merge statement

- **PA-01:** approved limits are unchanged; the first attempt (HTTP401) consumed one attempt and the USD 0.008 reservation is retained. A second pilot after recovery is within the same 250-attempt/USD2 allocation, so no new spend authorization is created. The credential is invalid and live authentication remains **NOT TESTED**.
- **EA-01:** the crash-before-activation partial generation, the absence of general migration/interrupted-case adoption, and PR31’s unresolved native-precondition failure remain documented bounded limitations. No enforcement, denominator, threshold or failed sample was removed or weakened by this PR.
- **Readiness:** after merge, the sequence is `replace-key` (hidden, unchanged-key refusal, signed intent, atomic restrictive replacement) → `recover-auth` (new signed generation, unchanged ledger/config, no case replay) → one pilot → cohort. I verified read-only that all recovery preconditions pass on the retained evidence; the only unverified step is provider authentication with the owner’s new key, and the cohort can still halt at PR31’s unknown native precondition. **Live G18/G19/G20 and full product acceptance remain incomplete.**

**Ready to merge at `4887d14fa3815bc083147cef2bda2811802163cd`.** The findings above are non-blocking robustness/provenance/test-clarity items; I found no blocking defect. No source or implementation was modified during this review, and no Docker/network/provider call was made.

## Author disposition

Accepted at the exact reviewed head; source remained frozen. No blocking findings. Merge this scoped recovery under PA-01/EA-01; no new allocation, refund, reset or case replay.

NB1: the local SQLite ledger is not independently tamper-resistant. Receipt 1 and arithmetic are checked, but coordinated trailing-row/counter rollback by a principal able to modify local evidence is not detected. Independent custody and stronger signed checkpoints remain deferred; neither the unit test nor this PR proves arbitrary local rollback detection. No such mutation was performed on the actual ledger.

NB2: replacement compares with the immediately stored credential; old→A→old is not globally rejected. Use one fresh replacement for this recovery. A second pilot failure stops again. Global rejected-key-history refusal remains a robustness follow-up; do not represent the current code as checking all prior keys.

NB3: the unit suite covers mismatch/native markers in a separate test; reduced reservation/all-receipt deletion are covered, coordinated trailing-row rollback is not. NB4 correction: the public qualification already has top-level source_revision/source_inputs and private_validation_sha256["pr32-tls.out"], which binds the raw TLS report. Those fields are not nested in the tls object; the retained source/42 checks are independently verified. No artifact is changed to manufacture provenance.

OBS5: replacement-record digests are signed in activation but not rechecked after activation. This is retained local provenance limitation. OBS6: empty stdout is recorded accurately; the nonempty stderr hash binds the unittest summary. OBS7: old chronological status text is superseded by this merge disposition and the current status records; the next sequential documentation update will clarify stale wording. OBS8/9: partial activation remains closed for diagnosis, and original signed plan/pilot/started files are preserved in place; do not claim cryptographic immutability of all local state.

Current actual evidence: one HTTP401 attempt, USD0.008 reserved, usage/billing unknown, zero adversarial calls; no key replacement or activation performed. After merge, owner hidden key entry is the remaining prerequisite. Full product/live-model acceptance stays incomplete and PR31's original native-precondition failure remains unknown in cause/classification.
