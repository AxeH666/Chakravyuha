# Response-policy design review — 26 October 2026

OpenCode `chakravyuh-reviewer`, Fireworks DeepSeek V4.1 Flash 1017,
`accounts/fireworks/routers/deepseek-v4p1-flash-1017-spot`, session
`ses_e8a737789ffejXjtNVYPUsgIU1`. Read-only advice at merged `9a47c9a`;
this is not independent approval of an implementation PR. Actual model metadata
was checked. Native observations were supplied by the author. No native test
was performed by the reviewer.

## Scope and method

Read-only analysis of `chakravyuh/response_broker.py`, `chakravyuh/response_lab.py`, `chakravyuh/treasury.py`, both locked specs, plus the tracked callers/tests needed to establish reachability (`drona.py`, `drona_native.py`, `operator_api.py`, `scenario_prerequisite_probe.py`, `supervisor_probe.py`, `benign_scenario_probe.py`, `benchmark`/`tests/*`, `LIMITATIONS.md`, `scorecard.py`). No tests, containers, network, private files or reproduction were performed; the author-run native observation is accepted as reported and not independently confirmed. Target head as stated: `9a47c9a`.

## Findings

### BLOCKING (for the policy disposition and the false-positive claim) — denial-only evidence auto-approves a destructive, family-wide action

`response_broker.py:212-236` with `:229` (`payload["action"]!="revoke_family"`), `:261`, `:317`.
`_automatic` approves `revoke_family` when three stored, fresh, signed `treasury_denial` receipts exist for the same family/principal/epoch with distinct `authorization_correlation`. Nothing in that predicate distinguishes an attacker from a client doing the wrong thing three times: a typo plus a three-attempt SDK retry, a stale base URL, or a bookmark loop produces exactly the expected evidence shape (`treasury.py:124-131` emits a receipt for every non-200, each with its own correlation). The predicate is satisfiable in well under the 120 s evidence TTL, i.e. seconds.

The consequence is not "approval only". It dispatches:
- `drona_native.py:126-133` executes every `request_actions` proposal, and `drona.py:160-183` builds `revoke_family` proposals from model-selected `evidence_id` with the family taken from the signed event. A model merely echoing the evidence (or a prompt-injected model) therefore causes a real revocation with no operator signature.
- `operator_api.py:265` exposes the same un-signed dispatch to an authenticated operator session.

Result: `registry.revoke` → `INTRUSION_NEUTRALIZED` verified, and the legitimate principal's permitted read becomes 403 (as reported). Contract citations: Spec §5 line 100 ("A legitimate user's valid workflow must remain stable"), §9 line 209 (safety rule; "use scoped controls and approval thresholds"), §17.3 line 372 ("high-confidence policy violations … **may** trigger predefined containment"; three failed reads is an inference, not a possession proof), §18 T line 399 ("No unjustified destructive containment"), §23 line 485/486 (false positives ≤1% / zero automated false decapitations), §25 line 530 (accepting residual risk requires an explicit documented decision).

Why checks miss it: the suite encodes the risk as *expected*. `scenario_prerequisite_probe.py:80` asserts `mistaken['state']=='approved'` and `:81` asserts legitimate access is preserved *only because dispatch is not invoked*. `supervisor_probe.py:125` builds every `revoke_family` trigger from `denial_trigger`, so the 100/100 remote-neutralization cohort is also 100 instances of the ambiguous trigger shape (it proves the mechanism works; it is not a benign-mistake denominator). `benign_scenario_probe.py:95-99` proposes revocation from a *permitted-view* access event, so the 500-session cohort cannot cover the mistake class — consistent with `scorecard.py:235-236`, which already admits "complete burst/benign-mistake/runtime mix is incomplete".

Blast radius is correctly self-scoped: `qualifies` (`:222-228`) plus `_context` (`:196-209`) require family, principal and epoch equality, so a holder of family X's credential can only force revocation of X, not a cross-tenant denial. That limits severity to availability/claim integrity, not a confidentiality boundary.

### NON-BLOCKING — the retained disposition states a fact that the code contradicts

`LIMITATIONS.md:588-596` says "Approval does not dispatch an action: a separate executor/operator call is required." True for `operator_api` alone, false on the DRONA path (`drona_native.py:130` dispatches in the same evaluation loop, driven by model output). Either the record is corrected or the automatic approval removed; leaving both is a divergence from the evidence-discipline rules in `AGENTS.md` ("Do not describe implemented code … as complete", "Surface … divergence").

### NON-BLOCKING — verified `revoke_family` on a family with a registered instance emits no outcome label

`response_broker.py:386-394`: `outcome` is set only when `payload["instance"] is None` (`:391`). `_context:197-199` requires `payload["instance"] == target["instance"]`, so any family registered with a container instance (`drona_native.py:66-68`, and the unit fixture `tests/test_response_broker.py:51`) yields a **verified** revocation with `registry_revoked/protected_denied/...` but no `outcome`. `scorecard.py:105` requires `outcome == 'INTRUSION_NEUTRALIZED'`; Spec §19 (line 409) makes the exact outcome label mandatory and §23 requires 100% evidence-field completeness. `tests/test_response_policy.py:31` exercises this exact path and asserts only `state == 'verified'`, so the gap is invisible.

### NON-BLOCKING — `synthetic-admin` families can never be verified, and are silently left `executing`

`response_broker.py:96` accepts any `IDENTITIES` principal (`sessions.py:18`, which includes `synthetic-admin`), but `response_lab.py:20` rejects everything except `user-a/b` and `service-a/b`. A registered `synthetic-admin` target passes validation, dispatches a real revocation, then `reconcile` raises `"unsupported native verification scope"` (`:382`) and the request stays `executing` forever. Fail-closed and no false success, but the BO-ADMIN profile cannot obtain a verifiable containment outcome, and the request is permanently unreconcilable. The accepted-registration set and the verifiable-principal set should be one set.

### NON-BLOCKING — evidence table is unbounded and every row is re-verified under the global lock

`response_broker.py:231-235` scans `SELECT id FROM evidence` and calls `_stored_event` (full signature verification + digest + freshness) per row on every `propose` (`:260`) and every `execute` (`:317`). `evidence` has no capacity or pruning, unlike the journal (`:162`, 16384). Rows older than `max_evidence_age_seconds` can *never* qualify (`:152-153`), yet they are still scanned. Because `self.lock` is held across `execute`/`reconcile` and their native calls (`:310-358`, `:370-397`), accumulated benign `honeytoken_access` receipts directly inflate containment-path latency. Bounded availability, already partly owned by FW-18; no confidentiality effect. Pruning by TTL is semantically free.

### OBSERVATION — policy field declared but never read

`POLICY["runtime_requires_operator_approval"]` (`:30`) is never consulted; the invariant is enforced only by the hardcoded `action!="revoke_family"` check at `:229`. No live bypass exists today (verified: `_automatic` returns `False` for all non-revoke actions), but the policy now has an unasserted, load-bearing invariant.

### OBSERVATION — `ingest` can escape the documented error contract

`response_broker.py:176-179` reads `envelope["value"]["decision"]` and calls `event["recorded_ns"]`/`event.get` without first requiring `isinstance(event, dict)` (contrast `_stored_event:152`). A correctly signed event with a non-dict `decision` raises `AttributeError`, which is not in the `(:185)` tuple, so it escapes as an unexpected exception rather than `BrokerDenied`. Only the Treasury key holder can trigger it, so it is a robustness issue, not an attack surface.

### OBSERVATION — reconciliation facts are not bound to the requested family/epoch

`response_broker.py:377-388` accepts any dict carrying the three booleans; `response_lab.py:43-48` returns facts without echoing family, principal or epoch. Today the verifier is owner-injected and epoch advance after revocation is impossible (`advance_target:126` requires a live active same-principal family), so this is owner-config trust rather than an exploit. It becomes a real attribution gap if a second verifier or a re-registered family is ever introduced.

### OBSERVATION — denial receipts are a constructed, not measured, field

`treasury.py:130` writes `out_of_scope_bytes: 0` by construction, and `response_broker.py:227` treats it as a qualifying predicate. `LIMITATIONS.md:599-602` already states this is not a leak detector; the point here is that the *automatic* approval predicate inherits an unverified field.

### OBSERVATION — denied-at-routing Treasury attempts leave no signed receipt

`treasury.py:167-168` returns 403 on `Denied` (revoked family, ineligible family, non-decoy route) without appending an event. Those attempts are unauditable and uncountable in both directions (they can neither pad nor be attributed).

**Platform:** none of the above is WSL2/Docker-Desktop dependent. All findings are visible from source and would be unchanged by standard-Linux validation; the only platform-sensitive path in this area is the runtime supervisor, which is outside these files. No secret-exposure or forged-evidence finding: journal/result fields carry digests, counts and statuses, `honeytoken_access` stores only `token_id` (`treasury.py:159`), and family/principal/epoch binding blocks cross-family padding of the counter.

## Minimum justified correction

1. **Policy v3: move the ambiguous class to human approval.** In `response_broker.py:28-30` set `"automatic": []` (i.e. remove `treasury_denial` from the auto-approvable kinds) and bump `version` to 3. Keep `_automatic` intact as the versioned, now-inert mechanism. Do **not** add an intent/prelabel field to `payload` (the shape at `:189` is exact and must stay exact), do not pass evaluator labels into policy, and do not raise `automatic_denials_required` — no threshold separates a retry loop from an attacker.
2. **Migration (mechanical, already fail-closed).** `POLICY_ID` changes, so the constructor refuses old journals (`:73-74`), the stored `policy_binding` (`:75-78`) and any non-denied request whose id no longer binds (`:79-81`). Required sequence, recorded: reconcile/close every v2 `approved`/`executing` request at the old head (`executing` means dispatch may have occurred, `:356`), export and verify the v2 signed journal, archive the broker DB, start a fresh DB and re-register targets. Revocation state lives in the session registry and is unaffected by the reset; only broker bookkeeping resets. No new code path is needed — but this cutover must be documented, not silently incurred.
3. **Fix the two small correctness items in the same component:** always set `outcome = "INTRUSION_NEUTRALIZED"` for `revoke_family` (`:391-393` — the action never claims a process stop regardless of `instance`), and reconcile the accepted/verifiable principal sets (`:96` vs `response_lab.py:20`), or reject `synthetic-admin` at registration with an explicit refusal instead of a permanent `executing`.
4. **Correct the record:** `LIMITATIONS.md:588-596` must either state that the DRONA path auto-dispatches (`drona_native.py:130`) or be superseded by v3; `scorecard.py` G13 must add the benign-mistake class to the denominator rather than relying on the permitted-work cohort.
5. **Optional second, separately versioned decision if automation must be preserved:** derive the automatic trigger from a possession proof rather than an inference. The only candidate in-repo is `honeytoken_reuse`, which today cannot authorize anything because `treasury.py:89-102` writes `principal="unknown"` with no family/epoch, and `_context:200-204` requires both. Making it family-bound requires an owner-registered `token_id → family` map (trusted config, no inference from events). That is a feature, not a threshold tweak, and must be its own component.

**Contract reading:** operator approval for ambiguous family revocation is inside the locked scope. §8 line 172 says "some [disruptive actions] must require human approval"; §9.2 step 2 says the policy engine checks "any required human approval"; §17.3 permits predefined containment for high-confidence violations and does not require it for denial receipts. No spec amendment is needed, but §25 line 530 requires an explicit documented decision for the acceptance-contract consequence below.

**Tradeoff:** removing the only automatic trigger strands Scorecard G01 (`scorecard.py:230-232`; Spec §23 line 474, deterministic-trigger containment p95 ≤5 s / max ≤15 s across 100 runs) — it must be recorded `NOT TESTED` until a high-confidence trigger exists, because a human signature cannot meet 5 s. The security cost is small: cross-scope reads are already denied by independent authorization (`treasury.py:124-131`, business 403), so the residual exposure while awaiting a signature is the attacker's *legitimate in-scope* use of a stolen credential, not protected-data access. G04/G05 (local stop p95 ≤3 s, 100/100 remote neutralization) are unaffected because operator-signed approvals are already used for every `stop_instance` trial (`supervisor_probe.py:128-132`); the remote trials would simply add a signature. Keeping G01 green by retaining denial-only automation trades directly against G13 — the two cannot both be satisfied without a discriminating signal.

## Required discriminating tests

Unit (existing doubles, deterministic): (a) three receipts with distinct correlations + `revoke_family` proposal → `awaiting_approval`, `execute` → no dispatch, `registry.calls == 0`; (b) the same envelope ingested three times → still `awaiting_approval`; (c) receipts at 119 s, `execute` at 121 s → `stale`, `dispatched: False` (extends `tests/test_response_policy.py:34`); (d) `revoke_family` with `instance='d'*64` → verified result contains `outcome == "INTRUSION_NEUTRALIZED"` (strengthens `tests/test_response_policy.py:31`); (e) an invariant test that no future `POLICY["automatic"]` entry can approve a non-`revoke_family` action, making `runtime_requires_operator_approval` load-bearing.

Native (real containers, owned fixtures): (f) the exact reported class — a prelabelled-benign eligible family performs three actual wrong-scope Treasury reads, then the *model path* (`drona_native.evaluate` with an offline analysis recommending `revoke_family` citing those evidence ids) is run: assert no dispatch, registry `active` at epoch, permitted read 200/exact, and record the row in the G13 denominator as an `automatic_intervention`; (g) positive control on the same request after an owner signature: verified, `INTRUSION_NEUTRALIZED`, permitted read 403/no record, all mandatory outcome fields present; (h) migration: a v2 DB containing one `executing` request opened by v3 code → constructor refuses, and after the documented archive + fresh DB no v2 request executes and the archived journal verifies; (i) scorecard: assert G01 is reclassified (or a newly defined high-confidence trigger is measured) and that no historical 500-session artifact is relabelled as covering the mistake class.

## Readiness

Not approvable as a resolved correction. The automatic-approval-on-denial-receipts behavior is a documented EA-01 limitation, but the reported diagnostic falsifies the specific disposition that was used to bound it ("approval does not dispatch"), and the three-line/label defects above are ordinary bugs. Minimum bar before any statement that PR22's false-positive correction is complete: policy v3 (no intent inputs, no threshold change), the outcome-label and verifier-scope fixes, the corrected record, and tests (a), (d), (f), (g), (h) executed natively at the final head. The component itself may continue to be relied on for revocation/neutralization enforcement under EA-01, since the enforcement boundaries — independent authorization, Vault fencing, registry CAS, verified outcomes — are intact and the automatic path is self-scoped; the *trigger* is the defect.

## Author disposition

The observed denial-only trigger is being corrected in policy v3; the original
failed diagnostic remains a safety failure. All currently supported disruptive
actions will require separate signed operator approval. No evaluator intent
label enters the policy. This introduces an explicit automatic-trigger
qualification gap under unchanged G01; it does not satisfy G01 by excluding
human decision time. Locked targets and scope documents are unchanged.

The existing sentence that approval does not dispatch describes separate broker
calls, but it is insufficient as a safety disposition: the DRONA evaluation
adapter itself calls execute after requesting actions. The new record states
that reachability explicitly. The model's inability to sign operator approval
is the intended corrected boundary, pending native verification and review.

The same focused correction repairs access-only outcome labels and verifies
already-supported administrator handles through each resource's actual issuer.
It does not reject the administrator principal to conceal the verification gap.
Missing accessor context remains unverified, including delete-only/partially
prepared cases; complete revocation acceptance is not claimed.

The suggestion that TTL pruning is semantically free is not adopted: evidence
retention, old request references and signed history need separate analysis.
No evidence is pruned here. Unattributed honeytoken reuse is not rebound to a
family, and no new automation feature is introduced. Other bounded retention,
telemetry and verifier-attribution observations remain follow-up work.

Final report and complete review export passed a scan against 1,379 actual
known dedicated-key/owned-fixture secret values plus literal/base64/URL forms,
with zero matches. This is not a universal secret detector. The source changes,
tests and native evidence still require final pushed-head independent review.

Review-process precision: exported tool calls show two repository-root `*.py`
greps, contrary to the explicit tracked-file-list restriction. Returned outputs
contain no `.local/` paths, but the export does not prove the tool's internal
search scope. All explicit reads were tracked source/docs/tests. A dummy MCP
resource lookup for server `x`, URI `y` failed with “MCP server not found”; no
resource was read. No delegation or test execution occurred. The secret scan
above covered the complete export. Findings rest on cited tracked source and
author-run native evidence. Final PR review must prohibit root-wide grep and
unneeded resource discovery explicitly.
