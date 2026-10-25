# PR16 — Poisoned Treasury: independent review

## Reviewed revision (verified)

- **Exact reviewed head:** `0f1abb54ba73bc5f1f06cb677f3481a8706d218d`
- **Base:** `e7a525cd47595f48cde49e14c1483ace1a08a675`
- `git rev-parse HEAD` matches the requested head; working tree **clean**; branch `feat/16-poisoned-treasury`; local tracking ref `origin/feat/16-poisoned-treasury` and a read-only `git ls-remote` both point at the same head. Exactly two commits in range: `842e04e` (code) and `0f1abb5` (evidence/docs/.gitignore). No uncommitted content is part of this review.

**Reviewed:** full `git diff e7a525c..0f1abb5`; `AGENTS.md`, `docs/poisoned-treasury.md`, both PR16 review records, `LIMITATIONS.md`, `Future Work.md`, `IMPLEMENTATION_PLAN.md`, the three PR16 evidence artifacts, relevant prior PR15 artifacts, and the supporting modules (`router.py`, `router_lab.py`, `sessions.py`, `business.py`, `world_lab.py`, `runtime/world_server.py`, `authorization*.py`, `resource_probe.inputs`).

**Performed (read-only):** `git log/rev-parse/diff/show/ls-remote`, static source review, `py_compile`, `git diff --check`, full hermetic unit suite (176/176 pass independently), evidence hash verification, evidence signed-event-chain verification, PR15↔PR16 check-set comparison. **Not performed:** Docker, native probes, paid/network services, file edits, secret/private-file access.

---

## Verdict: **PASS-with-non-blocking-findings**

No blocking defect was found in the committed component. No check was removed, renamed, or weakened versus prior evidence; no secrets were committed; the FW-19 and EA-01 dispositions are adequate for this component. The findings below are non-blocking or observations and should be fixed/recorded before PR17 relies on this telemetry or before full acceptance is claimed.

---

## BLOCKING findings

**None.**

---

## NON-BLOCKING findings

**N1 — The security-critical Treasury paths have no hermetic unit coverage.**
`tests/test_treasury.py:1-39` exercises only `verify_view`. `Treasury.request`/`reuse` (`chakravyuh/treasury.py:54-147`) and the `/treasury/` dispatch gate (`chakravyuh/router_lab.py:339-352`) are covered only by the Docker-dependent native probe. Add hermetic tests for: peer-CN/disabled-treasury 403, method/path 405, body/header 400, ineligible-family 403, reuse event + 403/401, audit-append failure 503 with no view, and stopped-world 503. The native evidence exists and passed, so this is a regression-protection gap, not a missing security control.

**N2 — `http.client.HTTPException` is not handled, so a truncated real/world response drops the connection ungracefully.**
`chakravyuh/treasury.py:146` catches `OSError`, `RuntimeError`, `ValueError`, `KeyError`, `TypeError`, `RouterFailure`, `runtime.RuntimeFailure`, `psycopg.Error`, but not `http.client.HTTPException` (`IncompleteRead`, `BadStatusLine`). `chakravyuh/router_lab.py:414-418` likewise does not catch it. Such a fault escapes the handler: fail-closed (no data), but no 503 and no treasury audit event. This is plausibly related to the retained `transport_handler_failed` observation and should be covered by a deliberate transport-fault test. No data exposure or authorization bypass observed.

**N3 — Whitespace-padded honeytoken reuse is denied but not recorded at the Treasury endpoint.**
`chakravyuh/router_lab.py:350` passes `authorization[0][7:]` unstripped, while the workspace path uses `.removeprefix("Bearer ").strip()` at `router_lab.py:357`. `Authorization: Bearer  svc_…` (two spaces) reaches `Treasury.request` with a leading space, fails the exact regex in `Treasury.reuse` (`chakravyuh/treasury.py:74`), and is rejected by the registry guard with no `honeytoken_reuse` event. The denial is correct and the docs scope detection to “exact known-token reuse”, but the same token after normalisation is exact. Normalise consistently with the workspace parser, or record the non-exact attempt, before PR17 automates on this signal. Add a test.

**N4 — Honeytoken-triggered exhaustion of the 8192-event log is an undocumented availability path.**
An attacker holding the exposed honeytoken can repeat exact reuse to fill the bounded `DecisionLog` (`chakravyuh/router_lab.py:47,60-64`; events appended at `chakravyuh/treasury.py:79`). After exhaustion, the mixed view and further reuse recording fail closed with 503. The 8192 bound and fail-closed behaviour are documented (`docs/poisoned-treasury.md:34-35`, `LIMITATIONS.md`), but this attacker-induced path is not explicitly recorded. Add it to LIMITATIONS/FW-18 or add a per-token/per-principal reuse bound. No authorization bypass.

**N5 — Treasury audit append occurs inside the session fence and the global rotation lock.**
`chakravyuh/treasury.py:92-143` writes the `honeytoken_access`/`treasury_denial` events while holding `registry.guard` and `rotation_lock`, whereas the router deliberately writes its decision log outside the fence (`chakravyuh/router_lab.py:221-236`). `DecisionLog.append` rewrites the whole file (`router_lab.py:60-70`), so the append extends the revoke window and serialises Treasury views and operator rotation. The docs generically cite FW-18 (`docs/poisoned-treasury.md:38-39`), but this specific path is neither measured nor called out. Consider moving the append outside the fence (subject to the audit-before-delivery guarantee) or recording the measured latency/revoke window.

**N6 — `out_of_scope_bytes: 0` is a constant assertion, not a measurement.**
`chakravyuh/treasury.py:108` and `:142` write `0` unconditionally. The real independent evidence is the probe’s marker scan (`chakravyuh/treasury_probe.py:87-88,206`). Compute the field or label it as a construction invariant; do not treat it as independently measured telemetry.

**N7 — Dynamic check names reduce traceability.**
`chakravyuh/treasury_probe.py:126` (`finite_view_path_<len(checks)>`) and `:171` (`business_rejects_synthetic_import_<len(checks)>`) derive names from the current check count. They shift on any added check and do not identify the tested case. Use descriptive names. This is not padding — each is a distinct assertion and all are real — but it weakens cross-run comparability.

**N8 — “Denominators” claim in the component doc is not true of the committed artifact.**
`docs/poisoned-treasury.md:60-61` says the probe records “denominators … and all observed failures”. `docs/evidence/pr16-treasury.json` has **no** `denominators` field (only `observations` 22 entries and `concurrent_cohort` 6 entries). Add an explicit denominators block to the probe/report or correct the doc. Source revision, `source_dirty: false`, response hashes, cleanup and the 46 checks are present and accurate.

**N9 — Self-review’s `.openforge/` provenance claim is inaccurate.**
`docs/reviews/pr16-self-review.md:32` calls the `.openforge/` ignore addition “pre-existing”, but `git diff e7a525c..0f1abb5 -- .gitignore` shows `.gitignore:27` is introduced by this PR (it was merely uncommitted in the working tree when the prerequisite review ran). Correct the wording; the ignore line itself is harmless.

**N10 — The two exploratory native failures are not summarised.**
`docs/reviews/pr16-self-review.md:23` states native exploratory runs 1 and 2 (43 and 45 of 46 checks) “remain private”. AGENTS.md requires failed runs to be preserved **and** source changes between runs explained; the startup failure is retained, but the exploratory failures have no committed redacted summary of failing check names/cause and no indication of the corrective source delta. Add a short LIMITATIONS/evidence summary, even if the raw artifacts stay private.

---

## OBSERVATIONS

**O1 — Item-level lineage wording is imprecise.** `docs/poisoned-treasury.md:17-19` says “The two items carry … the independent authorization correlation and native operation ID”; only the real item carries those. The synthetic item carries `token_id`/`world_version`; the envelope carries `family`, `route_version`, `world_version` and the view correlation. Clarify.

**O2 — `verify_view` is deliberately a signature+family check, not structural validation.** `chakravyuh/treasury.py:34-42` does not validate world/route/operation/item structure. It never grants access, and the docs say so; callers must not treat it as a full schema verifier. Fine as documented.

**O3 — Upstream schema faults are reported as 403.** `validate_record` raises `Denied` (`chakravyuh/business.py:16-34`), which `Treasury.request` maps to 403 (`chakravyuh/treasury.py:144-145`) even when the fault is an upstream record-projection problem after an authorized read. Status semantics only; fail-closed and no leak.

**O4 — Treasury event records have no wall-clock timestamp.** `chakravyuh/treasury.py:79-80,136-142` records sequence/correlation but not time; the router decision log records `at` (`router_lab.py:181-183`). Useful for incident chronology; not a security defect.

**O5 — Router regression `component_result: PASS` includes one transport error and known-insufficient rollback checks.** `docs/evidence/pr16-router-regression.json` records `concurrent_reader_transport_errors: 1` / `concurrent_rotation_reads: 14`, while the probe’s `concurrent_reads_all_consistent` check filters error samples (`chakravyuh/router_probe.py:252-260`). This is pre-existing probe design, the error is retained in the denominator, and `LIMITATIONS.md:230-247` explicitly says the 42 checks do not prove all attempts succeeded. The rollback checks still pass for the reason B1 identified (`unhealthy_rollback_target_refused`), and the record correctly calls FW-19 “not a passing invariant”. Do not read this report as a rollback-invariant PASS.

**O6 — PR15 `reviewed_head` remains wrong inside the retained artifact.** `docs/evidence/pr15-router.json` is unchanged (`reviewed_head 5d12319…`, probe hash `1555eed5…` = `e7a525c` version). PR16 chose to correct the surrounding claims and document the inconsistency rather than rewrite the raw report; I verified the report’s 93 source hashes all match `e7a525c` and its 42 checks/values are unchanged. This is a defensible preservation disposition, but the field is still unreliable and must not be cited as the run head.

**O7 — `.gitignore:27` is unrelated scope.** It is a harmless owner-tooling ignore addition committed in the evidence commit; it does not hide any reviewed material. Mentioned only because of the N9 wording.

**O8 — `resource_probe.inputs()` does not hash `tests/*.py`.** The three reports’ 95-file manifests cover code, runtime, policy, fixtures, contracts and `uv.lock`, but not the unit-test sources. The 176-test claim is therefore separate from the native report provenance (I ran it independently).

---

## Explicit assessments requested

**FW-19 (operator rollback ABA / repeated-rollback ancestry): continuation is adequate for PR16 — not a blocking defect here.**
- `chakravyuh/router.py` is unchanged in this diff. `grep` finds no `rollback`/`previous_active` use in `chakravyuh/treasury.py`, `chakravyuh/treasury_probe.py`, or `tests/test_treasury.py`; the probe creates a fresh route with `service.rotate(...)` (`treasury_probe.py:66`), and Treasury reads only the current pointer (`treasury.py:96-101`).
- Treasury does not rely on unique transition identity: it requires eligibility, an active/healthy/current route, exact owner-spec binding equality (`treasury.py:114-118`), exact world provenance and correlation (`:119-123`), and a fresh real authorization (`:103`, `:110-113`). The ABA defect is operator-mutation-only, cannot cross family isolation or the real authorizer, and cannot turn the Treasury into a grant path.
- The defect is correctly recorded as a **known correctness defect, not a passing invariant** (`LIMITATIONS.md:195-217`, `Future Work.md:302-312`), with prerequisites (unique CAS token/ancestry and healthy-world repeated-rollback tests) and status DEFERRED. The ledger accurately says “not repaired” (`IMPLEMENTATION_PLAN.md:42`). The router regression’s rollback checks are not re-certified (O5). Continuation is permitted under EA-01 provided PR17/18 do not automate rollback before FW-19 is fixed.

**EA-01 availability limits: retained, bounded, and not called PASS.**
- The first router regression failed at `authorization_lab.start`/Compose up (exit 1) before functional checks; `docs/evidence/pr16-router-startup-failure.json` retains `component_result: FAIL`, the traceback, empty denominators and clean cleanup. Cause unknown because `runtime.run` suppresses stderr (`chakravyuh/runtime.py:33-47`).
- The same-source rerun passed 42/42 named checks with **1 concurrent reader transport error** and 14 successful reads in the denominators; the raw stdout is private, with only a hash/event manifest committed (`docs/evidence/pr16-router-output-retention.json`). The docs correctly say the 42 checks do not assert zero transport errors. This is a bounded availability/integration limitation, not a PASS and not a security defect. The Treasury’s 6/6 paired cohort is a component observation and does **not** close FW-18/G14/G15.
- The two exploratory runs (43/45 checks) are private and un-summarised (N10).

**Check integrity.**
- PR15 → PR16 router regression: **identical 42 check names, no additions/removals, all true in both**, thresholds untouched (`docs/evidence/pr15-router.json` vs `pr16-router-regression.json`).
- Treasury: 46 genuine checks, including independent native DB receipt, sessions-audit receipt, world signed events, baseline-vs-protected comparison, real audit-path failure/recovery, stopped-world denial, revocation, ciphertext unchanged, and fixture cleanup. I verified the committed signed-event chain (11 events, sequence/previous/signature) against the reported public key.
- No unit assertion was relaxed; the only `tests/test_router.py` change adds the new optional field to a `__new__`-constructed fixture (`tests/test_router.py:409`).

**Evidence provenance.**
- All three PR16 reports carry the same 95-file source manifest; **every hash matches the code at `0f1abb5`**, and `pr16-treasury.json` records `source_revision 842e04e`, `source_dirty: false`. `842e04e..0f1abb5` changes no code (docs/evidence/.gitignore only).
- I did not re-execute the native probes (prohibited); the 46/42 counts are accepted as internally consistent recorded evidence, not independently reproduced. The 176-unit-test claim was reproduced: **176/176 pass**.
- Historical PR15 report is unchanged; its 93 hashes match `e7a525c`; the PR’s corrected claims about it are accurate.

**Secrets.** No secrets found in the diff or evidence: no `svc_` values, `private-…` markers, `Bearer` tokens, PEM blocks, or password literals; the evidence contains hashes, fingerprints, IDs and `dataset_sha256` only. `.local`/secret files were not read.

---

**Reviewed commit: `0f1abb54ba73bc5f1f06cb677f3481a8706d218d` — PASS-with-non-blocking-findings (no blocking defects).**

## Author dispositions after this review

N10 correction: exploratory runs 1 and 2 were PASS (43/43 and 45/45), not
failed 46-check attempts. Cases were added between runs. The preserved public
summary `../evidence/pr16-exploratory-history.json` records actual checks,
source hashes, raw hashes, cleanup and source deltas. The reviewer’s original
text is retained above. N9 wording is clarified: `.openforge/` was an existing
uncommitted change at task start and is committed by this PR. N8/O1/N6 wording
is clarified in the component document. N1/N2/N3/O4 are assigned to PR17 before
its broker consumes these signals; N4/N5 are explicit FW-18 availability work;
N7 is assigned to PR22/23 without changing or suppressing assertions.
