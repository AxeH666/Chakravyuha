# V0 third independent review — author disposition

**Reviewed head:** `72f77c161346e61d6f17fdd4d042a106ef6b7d3b`
**Corrected code head:** `434a648db7934c994959e655b255a4bdd6eaf1a1`

*Amendment note: this record is updated to the final corrected head; the original reviewed head remains `72f77c1`.*
**Reviewer:** separate `chakravyuh-reviewer` session; verdict REQUEST-CHANGES
**Date:** 29 October 2026

The reviewer accepted the no-attack scope, AV-C1/AV-C2 gates, R7 statuses and
most prior corrections, but found three false-READY paths in the preflight.
This disposition records the fixes. A fresh review of the final pushed head is
still required.

## Blocking findings

| ID | Finding | Disposition |
|---|---|---|
| B-1 | Leading-zero UIDs (`00:1000`) and root GIDs (`1000:0`) passed the non-root check | `_zero_id` parses numeric IDs (including leading zeros/signs) and rejects UID/GID 0 and `root`; tests cover `0:1000`, `00:1000`, `000:1000`, `1000:0`, `1000:root`. |
| B-2 | Mount roots were prefix-checked without resolving traversal/symlinks | Mount sources are resolved with `Path.resolve()` and must remain under the allowed roots (`.local`, repository root, `/tmp/opencode`); `/tmp/opencode/../../etc` and outside paths are rejected by tests. |
| B-3 | Resource limits were only truthy checks (`-1`, `"0"` could pass) | `pids_limit` must be a positive integer; `mem_limit`/`cpus` must be finite positive numbers; negative/zero tests added. |

## Non-blocking findings

| ID | Finding | Disposition |
|---|---|---|
| N-1 | Self-review said 45 tests | Corrected to 49 focused / 579 full; all current records use 49/579. |
| N-2 | Secret-scan command was not literally reproducible and range ended at an ancestor | Artifact now records the exact regex command and scans `704cc9f..845d82c`; later commits are evidence-only. |
| N-3 | Planning base/source provenance not enforced | Preflight now requires `git merge-base --is-ancestor <planning_base> HEAD`; `planning_base` is reported in the output. Clock provenance remains a contract stop condition, not a machine clock proof. |
| N-4 | `plan.resolve()` `RuntimeError` not caught | `RuntimeError` is wrapped as `ContractError` for plan/source resolution. |
| N-5 | Cleanup could be optimistic if `stop` failed | A cleanup error forces `cleanup_verified: false` even if the label query is empty. |
| N-6 | `env_file`, `configs`, `secrets`, `volumes_from` unchecked | All must be empty on every service; tests cover the four fields. |
| N-7 | Missing edge-case tests | Added tests for leading-zero/root-GID users, traversal/outside/symlink mounts, string/NaN/infinite and negative/zero resources, and external secret surfaces. |
| E-2 | Secret scan lacked contract hash | Artifact now records `contract_sha256`; command uses an exact regex without masking Git failure as a pass. |
| S-1 | Reachability used a weaker non-root check | Reachability reuses `_non_root_user`, including GID/leading-zero parsing. |
| S-2 | Allowed roots were re-resolved and could widen via symlink | Allow roots must not be symlinks and must not resolve to `/`; a symlinked mount source test is retained. |
| S-3 | Resource bounds were business-app only | Positive PID/memory/CPU checks now apply to every service in the resolved compose file. |
| S-4 | Provenance accepted any planning-base ancestor | `planning_base` must equal the frozen `704cc9f` and be an ancestor of HEAD. |
| D-1 | Second-review disposition was edited after later reviews | Added an amendment note; the original reviewed head remains recorded. |

## Retained limitations

No attack, vulnerable fixture, tool install or gate claim was added. Atomic Red
Team and Caldera remain `NOT_APPROVED`; V7/V8 require exact pins and owner
approval. R7 remains 8 PASS / 4 FAIL / 8 NOT TESTED. Preflight is
configuration/reachability evidence, not runtime enforcement. Reachability uses
business fixtures without the native Escape overlay (disclosed); the compose
overlay is checked separately.

**Author verdict:** ready for a fresh independent review of the final pushed head.
