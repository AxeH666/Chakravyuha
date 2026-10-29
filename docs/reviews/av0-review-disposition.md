# V0 independent review — author disposition

**Reviewed head:** `0a9bacc56d429a7e9be2d08dcf8dfdeb8b6376e9`
**Corrected head:** `c6916515ae5b1e9093e112043a80aee8eeaef5be`
**Final review head:** the branch head at review dispatch (`git rev-parse HEAD`);
this disposition commit is documentation only.

After the corrected head, V0 added a native reachability observation and refreshed
test/preflight evidence. This is the first-review history; the later
`av0-second-review-disposition.md` records the final validator hardening.
**Reviewer:** separate `chakravyuh-reviewer` session (initial verdict BLOCKED)
**Date:** 29 October 2026

The reviewer found no product-code defect but blocked on retained verification
evidence and two check weaknesses. This disposition records the corrections.
It is retained as history; `av0-second-review-disposition.md` records the later
validator hardening. This document is not a re-review.

## Blocking findings

| ID | Finding | Disposition |
|---|---|---|
| B1 | Test/preflight claims were not retained as verifiable artifacts | Added `docs/evidence/adversarial-validation-v0-tests.json` with exact source revision, commands, test counts, return codes, output tails and file SHA-256 values. The preflight object is retained separately (`...-preflight.json`) and the secret scan is retained in `...-secret-scan.json`. The corrected counts are 45 focused and 575 full. |
| B2 | Contract hash/source binding could not be verified from the retained preflight alone | Regenerated the preflight/reachability/tests evidence at code head `f5e682b`; the test evidence binds `contract_sha256` and the changed files. Later commits are documentation/evidence only. |

## Non-blocking findings

| ID | Finding | Disposition |
|---|---|---|
| N1 | Compose port check accepted absent `host_ip` and non-dict port entries | Port entries must be dicts and `host_ip` must be exactly `127.0.0.1`; negative tests added for absent IP and string form. Native compose preflight remains READY. |
| N2 | Zero-security metrics could be loosened to `lte 5` | `ZERO_METRICS` now requires `eq 0`; negative test added. The frozen contract already used zero. |
| N3 | Some cases lacked an explicit positive-control assertion | Added `positive_control.reachable` to F3, F4, F6, F7, F8, F9, F10, F11, F12, A4, A5, A6 and A7; a test now requires it for every F/A case. |
| O1 | Default preflight could print READY on a dirty tracked tree | `source_state` is now explicit; `source_clean` is false on a dirty tracked tree. The retained preflight uses `--require-clean`. |
| O2 | Git-status failure was indistinguishable from dirty | `git status unavailable` is a failed check; `source_state: unknown` is reported. |
| O3 | Contract lacked programme-level `PARTIAL` | Added `PARTIAL` to the verdict vocabulary and a contract test. Trial verdicts remain PASS/FAIL/INCOMPLETE/UNKNOWN/NOT_APPLICABLE. |

## Retained limitations

No attack, vulnerable fixture, tool install or gate claim was added. Atomic
Red Team and Caldera remain `NOT_APPROVED`; V7/V8 require exact pins and owner
approval. R7 failures, standard Linux, independent custody and live DRONA
statuses are unchanged. The native preflight checks configuration, not runtime
enforcement.

**Author verdict:** ready for a fresh independent review of the final pushed head.
