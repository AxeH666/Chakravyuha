# DeepSeek prerequisite review — 25 October 2026

Reviewer: DeepSeek V4.1 Flash 1017, configured Fireworks/OpenCode path.
This is a read-only review of committed component 15, not approval of PR16.

## Prerequisite review — CHAKRAVYUH `main` @ `e7a525cd47595f48cde49e14c1483ace1a08a675`

**Reviewed commit:** `e7a525cd47595f48cde49e14c1483ace1a08a675` (`docs: record the PR15 merge and the final APPROVE-MERGE verdict`), HEAD == local `origin/main`. PR15 fast-forward lineage: `af6f092 → … → ef4ae3d → 5d12319 → c67bc6d → … → 56e3ff7 → 9c2f3c9 → fb87641 → e7a525c`; consistent with "PRs 1–14 on GitHub, component 15 landed by fast-forward". All nine review heads cited in the record exist as commits.
**Read-only:** no edits, no network, no containers, no ignored/private files, no delegation. Only `git status/log/diff/show/rev-parse`, `rg`, `cat`/`sed`.

### Verdict

**REQUEST-CHANGES (prerequisite record) — not a blanket block on starting PR16.**

The *decision path* is a sound prerequisite for PR16: fail-closed branch selection, family-isolated signed route state, pointer/history CAS, owner-held checkpoint anchoring, operator-certificate separation and decoy isolation all hold as documented, and the bounded limitations (FW-18, EA-01/PR25) are properly recorded. Two findings must be corrected or explicitly dispositioned before PR16 cites PR15 as verified:

- **B1** is a real correctness defect in a claimed PR15 invariant (stale-reference/rollback semantics). It is operator-reachable only and does not break the external boundary, so per AGENTS.md it is fix-or-explicitly-record, not stop-the-line.
- **B2** is a record-accuracy defect of the class this PR was repeatedly blocked on (stale/unreproducible evidence attribution).

No attacker-reachable bypass of the authorization boundary, the decoy isolation, or the registry fence was found.

### Blocking findings

**B1 — Rollback reuses `route_version`, so the version is not a unique transition identity; a second rollback can move the pointer forward to the route just abandoned.**
- `chakravyuh/router.py:304-315` — rollback builds `restored = dict(target, state="active", …)` and appends it, so the **target's `route_version` is duplicated in history** (probe confirms: `chakravyuh/router_probe.py:299-302` asserts the post-rollback `route_version` equals the pre-rotation `route_a["route_version"]`).
- `chakravyuh/router.py:267-285` — `previous_active` scans newest-first and returns the first `active` row whose `route_version != expect_version`. With history `A(v1), B(v2), A'(v1)`, the next rollback skips both `v1` rows and returns **B (v2)** — a row *newer* than the live pointer row — i.e. rollback can re-activate the superseded world instead of failing "nothing older".
- `chakravyuh/router.py:211, 246, 310` — every CAS compares only `pointer.route_version`, which is no longer unique after a rollback. An operator expectation read **before** the A→B rotation (`v1`) still matches **after** the rollback (`v1`): the ABA case defeats the invariant stated at `chakravyuh/router.py:8-10` and the round-2 fix ("the caller must have read exactly this state").
- Test/probe gap: `tests/test_router.py:123-134` covers one rollback plus a *stale-version* refusal, not rollback-after-rollback semantics; `chakravyuh/router_probe.py:330-336` (`unhealthy_rollback_target_refused`) passes **for the wrong reason** — world B was stopped in step 8, so the health check (`router.py:294-295`) masks the forward selection. This is the same "test passes for the wrong reason" class the PR's earlier rounds flagged.
- Not recorded: absent from `Future Work.md` FW-18 (line 30) and `LIMITATIONS.md`.
- Required: make the CAS token unique (pointer row hash, or a fresh `route_version` plus a separate `restored_from_route_version` binding field) and constrain `previous_active` to rows strictly older than the current pointer row; add the two regression cases. If deferred instead, it must be entered in FW-18/LIMITATIONS with impact, and the affected evidence wording ("pointer moves only by compare-and-swap on the current route version", `router.py:8-10`) must be qualified.

**B2 — The merged evidence attributes the run to a commit whose probe source it did not use.**
- `docs/evidence/pr15-router.json:1` records `reviewed_head = 5d12319f6d53…` but `source_inputs["chakravyuh/router_probe.py"] = 1555eed5…`. At `5d12319` that file is `dbf1ad32…`; `1555eed5…` is the version introduced by `ef4ae3d` (unchanged through HEAD — `git diff ef4ae3d e7a525c -- chakravyuh/router_probe.py` is empty).
- `docs/reviews/pr15-independent-review.md:78` states `reviewed_head` is "the source head the probe executed" and that "the evidence-only commit after it changes no probed file" — `ef4ae3d` changed `chakravyuh/router_probe.py` **and** `tests/test_router.py`.
- `docs/hall-of-mirrors.md:138,154` repeats "the head the recorded runs executed … source fingerprints match the probe".
- Consequence: the report cannot be reproduced by checking out its own `reviewed_head`; PR16 would cite a prerequisite artifact whose head attribution is wrong. Fix: correct `reviewed_head` to the true run head (or re-run at the recorded head), and fix the three claims.
- Related stale record content on `main`: `IMPLEMENTATION_PLAN.md:42` — the PR15 ledger row has **no evidence cell** (no 33/174 unit counts, no 42-check probe, no source head, no open FW-18 items) unlike every other row; `IMPLEMENTATION_PLAN.md:3` still says "PRs 01–13 merged; PR14 in progress"; `docs/hall-of-mirrors.md:156` says "eight review rounds are recorded" then enumerates a ninth, and `:164-167` still says the verdict is pending while `docs/reviews/pr15-independent-review.md:104-112` records APPROVE-MERGE at `fb87641`.

### Non-blocking findings

| # | Location | Finding |
|---|---|---|
| N1 | `chakravyuh/world_lab.py:181` + `chakravyuh/router_lab.py:247-254` | The decoy branch accepts only GET/POST; a routed family's PUT/DELETE becomes a 503 "branch execution failed". Fail-closed and fine for PR16, but undisclosed and unprobed (probe only exercises GET on the decoy). |
| N2 | `chakravyuh/router.py:139-157`, `chakravyuh/router_lab.py:100-104` | `credential_version` is recorded from the (static) world spec but never enforced against the live session credential epoch. Old-token replay is caught only by the registry (`router_probe.py:265-271`), so the five-field pin is a recorded binding, not an enforced transition check. Disclose or enforce before PR16 relies on "pinned credential version". |
| N3 | `chakravyuh/router_lab.py:214-229` | The decision log is written *after* the branch effect and outside the fence: a crash in that window loses the record (fail-open on auditing). A `Denied` request (`:212-213`) is appended without `status`/`outcome`. `audit_degraded` is sticky for the process lifetime (`:164, 227-228`) — conservative over-reporting. |
| N4 | `chakravyuh/router.py:65-76` | `Eligibility.load` catches `InvalidSignature/ValueError/KeyError/TypeError` but not `OSError`, so a missing policy file raises `FileNotFoundError` rather than `RouterFailure`. Startup-fail-closed, minor. |
| N5 | `docs/hall-of-mirrors.md:138` | The 33/174 unit counts are self-reported; the tracked evidence set contains only the 42-check native probe report. Run log is in ignored `.local/` (not inspected). Counts verified independently by enumeration (33 methods in `tests/test_router.py`, 174 total). |

### Confirmed correct / properly bounded (usable for PR16)

- Fail-closed decisions: `router.py:393-417`, `router_lab.py:186-204`; decoy outage denies and never falls back to real (probe `outage_fail_closed_denies` / `outage_never_leaks_real_view`).
- Family isolation and stale-pointer detection: `router.py:367-380, 385-388`; cross-family repoint rejected (probe `cross_family`, unit `test_cross_family_pointer_repoint_is_detected`).
- Atomic transition + post-COMMIT checkpoint with distinct `CheckpointFailure`: `router.py:191-230, 232-261, 288-325`; all three mutators unit-covered (`tests/test_router.py:289-348`).
- Bounded ingress via `runtime.transport.TLSServer` (`router_lab.py:400-411`), body bound `MAX_BODY=4096` (`:319-323`), encoded-traversal rejection (`:336-339`, probe `:274-280`).
- Operator/session certificate separation is a policy check in one trusted process — correctly disclosed (`hall-of-mirrors.md:168-169`).
- Documented bounded limitations, correctly disposed as limitations rather than defects: FW-18 decoy-branch budgets, revoke-during-routed-flight cohort, evidence credential scan, decision-log bound + per-request O(history) walk; EA-01/WSL2 PID-1 and PR13 retained 503; native Linux NOT TESTED (`docs/evidence/pr15-router.json` `native_linux: NOT TESTED`, `product_acceptance: NOT TESTED`), FW-01/PR25.

### Workspace note (outside reviewed commit)

The working tree is now **dirty and changing during this review**: `M .gitignore` (`.openforge/`, untouched), plus `M chakravyuh/router_lab.py` and untracked `chakravyuh/treasury.py`, `chakravyuh/treasury_probe.py`, `tests/test_treasury.py` — apparently PR16 work in progress. This appeared after my first status check; **none of it is part of `e7a525c` and none of it was reviewed here.** `main` at `e7a525c` is not a clean-tree state at present, so any pre-PR16 "clean tree" claim would be false.

### Acceptance statement

PR15 is a component result only: 42/42 recorded probe checks and 33 router / 174 total unit checks at the approved code (`ef4ae3d` code == `fb87641`/HEAD code). PR13's measured latency FAIL, FW-01/PR25 native-Linux validation, FW-18 deferrals and all locked scorecard gates remain open. **No complete product acceptance, native-Linux portability, or universal-security claim is supported by this commit.**
