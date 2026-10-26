# PR36 final independent review and closure

Merged `211f544a9b0f2837bdc2c2268f8fb3edf738bab0` on 26 October 2026 UTC after final-head approval at `f68c5e6077ea9a4b989134a4f4156fcf515288b4`. Both feature branches were deleted and stale references pruned; the merged tree exactly matches the reviewed tree.

[GitHub review](https://github.com/AxeH666/Chakravyuha/pull/36#issuecomment-6406067153) · [complete public verifier/results](https://github.com/AxeH666/Chakravyuha/pull/36#issuecomment-6406068405) · [archived exact command outputs and program](../evidence/response-policy-v3-review-verification.json).

Independent review record for PR36, exact head `f68c5e6077ea9a4b989134a4f4156fcf515288b4`.

Reviewer: OpenCode `chakravyuh-reviewer`, verified Fireworks `accounts/fireworks/routers/deepseek-v4p1-flash-1017-spot`, session `ses_e8a456c5dffeib5CDVIzTXuevq`. This comment is posted by the author on the shared repository account; it is not a separate human GitHub identity.

Final verdict: **PASS-with-non-blocking-findings**. Initial BLOCKED is retained below. The reviewer independently designed the verification program, reviewed source/diffs, and assessed full results. All C1–C7 commands were executed by the authorized primary executor. The reviewer performed no shell execution; its permission boundary remained unchanged. Native cohorts were author-run on WSL2; no independent reproduction/custody claim.

Validation: exact-head C5 passed382 tests in75.201s; unchanged reviewer-designed C6 passed374/374 checks; C7 matched the exact pushed head. Earlier exact-head author382PASS76.319s and archived382PASS75.773s are separate retained runs. Both native failed runs and the original verifier field-name failure remain visible. Raw reports/review packets scanned against1877 known dedicated/owned-fixture values with0matches; this is producer-side, not a universal secret detector.

N1 observed-handle coverage, N2 future scorecard approval-context qualification, N3 producer/scorecard approval predicates, N4 paired cohort scope and N5 chronological wording dispositions remain recorded. F1 exact diffs and F2 exact driver mapping were subsequently assessed and closed. F3 historical-context verification limits and F4 bounded secret-scan scope remain. No locked requirement was waived; G01 and complete v1.0 acceptance remain incomplete.

Author precision: the final closure report says a cohort revision equals the revision a driver “refuses to run under”; the intended meaning, demonstrated by the archived equality guards, is the revision the driver *requires*. Index self-hashing and producer-specific stream-count wording were corrected in the closure report.

<details>
<summary>Initial review — BLOCKED, retained</summary>

## Review report — PR36 @ `f68c5e6077ea9a4b989134a4f4156fcf515288b4`

**Reviewed head:** `f68c5e6077ea9a4b989134a4f4156fcf515288b4` — confirmed locally: `.git/HEAD` → `refs/heads/fix/explicit-revocation-approval`, whose ref file contains exactly `f68c5e6077ea9a4b989134a4f4156fcf515288b4`.

**Verdict: BLOCKED (review-evidence incomplete). No blocking *source* defect was found, but I cannot approve because the independent verification the request requires (hermetic test execution, artifact hashing/gzip decompression, signature/journal-chain recomputation, remote-head comparison) could not be performed in this environment.** Details in B1/B2 below; everything else is a non-blocking finding or observation.

---

### Blocking (verification evidence, not code defects)

**B1 — Hermetic unit suite not independently executed; cross-revision source-equality not recomputed.**
This environment exposes no shell/process tooling (file read + content search only), so `git diff`, `py_compile`, and the 382-test suite could not be run by me. The only unit evidence is producer-side: `docs/evidence/response-policy-v3-qualification/unit-and-source/policy-v3-frozen-unit.stderr:11,13` (`Ran 382 tests in 75.773s` / `OK`) with `policy-v3-frozen-unit.json` binding `source_inputs` at `927b375`. The request's claim that production/verifier/unit-test files are byte-identical between `927b375`, `46eb435` and `be7f2de` is asserted in `docs/response-approval-policy-v3.md:147-158,212-215` and `IMPLEMENTATION_PLAN.md:939-941,965-966`, but I could not recompute those blobs. `AGENTS.md` requires the reviewer to verify, not assume, this.
Per the standing rule “do not approve when evidence is missing,” this alone prevents a merge sign-off from this review.

**B2 — Public artifact integrity (hashes, plan/manifest signatures, journal chains, compressed reports) not independently verified.**
I could not compute SHA-256, decompress `*.gz`, or run Ed25519 verification, so the following were read but not verified: `docs/evidence/response-policy-v3-qualification/index.json:93-437` (file hashes), each cohort's `plan.json`/`manifest.json`/`signing.pub`, `supervisor/qualification-verification-v2.json`’s `broker_chain`, and the claimed “1,877 known values, zero matches” secret scan (`index.json:441-450` is only a limits list; no scan artifact is published). The archive is *structurally* sound and self-consistent, and `provenance/verify-policy-v3-native.py:14-25,34-45,111-124` would enforce plan/manifest/child/source hashing and timing recomputation — but that verifier was not executed under this review. I could not access the remote, so `AGENTS.md`’s “verify the remote head matches the approved commit” is also unmet.

---

### Non-blocking findings

**N1 — `resource_handles_fenced` is scoped to *observed* operations only; expected-scope coverage is not required.** `chakravyuh/response_lab.py:26-38,50,57`: `known` requires every *present* operation to be closed and accessor-bearing, and `controls` requires only that the observed scopes have reachable positive controls. A `synthetic-admin` family whose billing operation row is missing/partially prepared could yield `resource_handles_fenced: True` with only scope `a` checked. The export schema explicitly admits `[]`/`['a']`/`['b']`/`['a','b']` (`chakravyuh/operator_native.py:35-37`), so the under-coverage is representable and signed. Mitigations are real: `registry_revoked` comes from the live registry and `protected_denied` from a fresh token attempt (`response_lab.py:55-57`), and the scope string says “observed database and Vault handles” (`response_lab.py:60`). Recommendation: require the principal class’s expected scopes (e.g. both services for `synthetic-admin`) or label the field observed-only in the signed detail.

**N2 — Scorecard attaches a numeric G01 `observed_threshold: 'PASS'` while G01 status is `NOT TESTED`.** `chakravyuh/scorecard.py:221-222` initializes all gates `NOT TESTED`; only G04/G05 can be set `FAIL` (`:229`) and G01 never gets a status (`:230-232`), so the gate remains `NOT TESTED` — consistent with `index.json:2`, `docs/response-approval-policy-v3.md:46-49` and `IMPLEMENTATION_PLAN.md:960-962`. Today the catalogue still points at pre-v3 PR22 artifacts (`contracts/scorecard-inputs-v1.json:6-10`), so no G01 acceptance is manufactured. However, if the v3 supervisor report were ever wired into that catalogue, `:230-232` would compute a G01 “PASS” from operator-signed trigger timings. Recommendation: gate that measurement on an unattended/`approval_authority == 'none'` condition.

**N3 — Remote-cohort success predicates do not themselves require the operator signature.** `chakravyuh/supervisor_probe.py:226-228` and `chakravyuh/scorecard.py:102-109` check outcome/denial/heartbeat but not `approval_authority == 'operator_signature'`, unlike the local predicate (`scorecard.py:97`). The retained cohort *is* covered because `provenance/verify-policy-v3-native.py:113,121` asserts `signed_remote == 100` and `G01_qualification.startswith('NOT TESTED')`. Defense-in-depth gap only; recommend adding the assertion to the producer and scorecard predicate.

**N4 — The access-only/instance-associated pair is split across cohorts.** `chakravyuh/drona_probe.py:116-126` signs a `revoke_family` on a family registered with `descriptor["container_id"]` and requires `INTRUSION_NEUTRALIZED`, but does not assert the controlled instance is still running afterwards. That assertion exists in another cohort (`chakravyuh/response_probe.py:182-186`). Behaviour is verified; the paired evidence is not co-located.

**N5 — Stale present-tense wording in `LIMITATIONS.md`.** `LIMITATIONS.md:1010-1019` says policy v3 “is being implemented” and “Corrections are in progress,” while `docs/response-approval-policy-v3.md:172-219` records completion. Chronological records are legitimate, but the present tense reads as current status, contrary to the “keep documentation current” rule.

---

### Observations (no action required for merge)

- **O1** `response_broker.py:214-239` keeps `_automatic` as dead-but-versioned code with `automatic: []` (`:29`). Deliberate; `tests/test_response_policy.py:62-68` makes emptiness load-bearing, and any change re-binds `POLICY_ID`.
- **O2** `response_broker.py:385-388` downgrades a previously `verified` request to `executed` on a *transient* verifier exception, not only on contradiction. History stays in the journal and a later reconcile restores it; fail-safe.
- **O3** The design review’s unbounded-evidence-scan latency concern is effectively neutralised on the hot path: `propose` returns from `qualifies` before scanning (`:225-232`), and `execute` short-circuits on `row["approval"]` (`:320`). The evidence table still has no retention bound (`Future Work.md:757-763`).
- **O4** `response_broker.py:320` makes the operator-approval requirement conditional on `POLICY["automatic"]` staying empty; the invariant is tested but not structurally asserted in code.
- **O5** Evidence archive integrity is self-consistent: `prerequisite_incomplete` is marked `UNVERIFIED` with `producer_error_type: KeyError`, 23 checks, and no `recomputed_effects` (`prerequisite_incomplete/qualification-verification.json`), while the corrected run adds exactly one check (`admin_control_responses_all_have_signed_collector_receipts`) and recomputes 4/4 before, 4/4 after, `vault_scopes ['a','b']`, `unsigned_effect: awaiting_approval`, `signed_positive_control: INTRUSION_NEUTRALIZED`. `browser_harness_failure` is retained as `FAIL` after 38 checks with the lease diagnosis (`harness-lock-diagnosis.json`). The supervisor’s first verifier output is retained without `G01_qualification` and the `KeyError` is diagnosed (`verifier-schema-diagnosis.json`). No check was removed or renamed between runs.

---

### Confirmations from source review (the checklist items I could verify)

- **Justification within locked spec:** §8 line 172 (“some must require human approval”), §9.2 step 2 (“checks authorization and any required human approval”), §17.3 line 372 (“may trigger predefined containment”) — explicit approval for ambiguous denial-driven revocation is inside scope; G01 is a quantitative target (`Spec §23 line 474`), not a mandated automatic layer. G01 is consistently reported `NOT TESTED` (`index.json:2`, `docs/response-approval-policy-v3.md:46-49`, `supervisor_probe.py:76`, `verify-policy-v3-native.py:121`), never presented as full acceptance.
- **Action semantics:** `response_broker.py:389-397` — `revoke_family` always sets `INTRUSION_NEUTRALIZED` plus `remote_process: "potentially running; access neutralized only"` regardless of an associated instance; `AGENT_INSTANCE_TERMINATED` only when `runtime_stopped is True`, which requires native proof (`supervisor.py:54-66`, and `Supervisor.execute` revalidates identity under the owner lock at `:48-52`).
- **Verifier authority:** per-resource controller selection (`response_lab.py:29-34,41-49`), credential/principal binding (`:22`), reachable positive controls before *and* after (`:35-38,50`), and missing resource/accessor → `known=False` (`:31-33,44-46`).
- **Old-store rejection:** `response_broker.py:69-83` rejects any differing journal policy, a differing `policy_binding`, and any non-`denied` request whose ID no longer binds, closing the DB before raising; `tests/test_policy_binding.py:18-35` preserves the v2 executing-state fixture, asserts `BrokerDenied` and byte-identical file, with `registry.calls == 0`. No implicit migration, deletion or replay.
- **Regression tests:** the three-denial shape is retained (`tests/test_response_policy.py:24-40`, `tests/test_response_broker.py:65-70`) and now requires a separately signed positive control; `tests/test_response_policy.py:51-60,62-68` prove model-selected denials and every disruptive action stay unsigned/pending; `tests/test_response_verification.py:48-76` covers admin dual-service lookup, principal-suffix correction, failed positive control and missing context.
- **Native prerequisites:** `scenario_prerequisite_probe.py:69-99` exercises the real `request_actions`+`execute` path on actual 403 receipts (pending, permitted access preserved) then a separately signed, natively fenced revoke; `:101-130` covers administrator reads across customer *and* billing plus post-revoke denials; the readiness loop (`:131-156`) only re-reads exports and raises rather than replaying business requests. Unsigned DRONA paths are pending with permitted work intact (`drona_probe.py:115-126`).
- **Cohort separation:** broker 500, operator, offline DRONA 200, browser scenario H (49 checks incl. child-hash/cleanup), supervisor 100/100/500 are distinct directories with distinct revisions, and `index.json:442-450` forbids pooling. Fixture signatures are explicitly not human latency (`supervisor_probe.py:76`, `verify-policy-v3-native.py:121`).
- **Secret exposure:** no private-key blocks or token/secret JSON keys found in `chakravyuh/*.py` or uncompressed `docs/evidence/*.json`; only 32-byte public keys and hashes are published (`index.json:114-165`). This is a bounded scan, not a universal detector, and excludes compressed reports.

---

### Process disclosure / deviations

- Verified HEAD via `.git/HEAD` + `.git/refs/heads/fix/explicit-revocation-approval` (git object paths) because no `git` CLI is available. The literal diff `9a47c9a..f68c5e6` and worktree cleanliness were **not** inspected; my review covers the committed final content at that ref.
- Two directory-scoped globs (`chakravyuh/*.py`, `tests/*.py`) were used to enumerate filenames instead of `git ls-files`; no root-wide glob/find/grep was issued, and every content search was scoped to a named file or directory.
- No containers, Docker, DRONA/provider calls, network access, installations, `MCP` resource discovery, delegation, or source edits. No ignored/private/`.local` paths or archived native drivers were executed or opened.
- Because B1/B2 remain open, **these changes are not ready to merge on the evidence of this review.** A reviewer with execution and hashing capability must (i) rerun the hermetic suite at the final head and confirm production/verifier/unit-test blobs are unchanged from `927b375`, (ii) recompute the `index.json` hashes, plan/manifest signatures, broker/operator/runtime journal chains and supervisor timings from the raw reports, and (iii) confirm the remote head equals `f68c5e6077ea9a4b989134a4f4156fcf515288b4` — or the owner must explicitly accept a source-only review and keep full G01 acceptance incomplete.

</details>

<details>
<summary>Reassessment — PASS with findings</summary>

## Final review — PR36 @ `f68c5e6077ea9a4b989134a4f4156fcf515288b4`

**Evidence provenance first:** C1–C7 were executed by the owner-authorized primary executor under the program I specified. I did not execute them. My independent contribution is the verification design, the source review, and the assessment below; where useful I re-checked the executor outputs against source and artifacts I read directly in the first round. **This is not independent reproduction of native cohorts**, and nothing here changes same-host local-key custody.

**Verdict: PASS-with-non-blocking-findings** (previous BLOCKED lifted; B1/B2 closed). No blocking security or correctness defect identified. Full v1.0 acceptance remains incomplete and **G01 remains NOT TESTED**.

---

## B1 reassessment — closed

| Evidence | Result |
|---|---|
| C5 `unittest discover -s tests -t .` (exact head) | `exit_code=0`, `Ran 382 tests in 75.201s`, `OK`, stdout empty (`C5`) |
| Tree after suite | `git status --porcelain -- chakravyuh runtime policy contracts tests` empty (`C5-post-status`) |
| Test/source blobs at head vs `927b375` | `immutable:tests`, `immutable:chakravyuh/{response_broker,response_lab,supervisor,operator_api,drona_native,treasury,scorecard,operator_native}.py` all true (`C6`) |
| Exact changed set over `source_inputs` (173 paths) | `927b375→HEAD` = exactly `{chakravyuh/drona_probe.py, chakravyuh/scenario_prerequisite_probe.py}` (`diff:only_two_probes_changed`) |
| Revision-to-head accounting | `46eb435→HEAD` = `{drona_probe.py}` only; `be7f2de→HEAD` = ∅ (`C6` notes; `C4-3` empty) |
| Unit artifact binding | `unit:source_inputs_bound` true against `927b375` blobs; `Ran 382 tests` / `OK` in the archived stderr |

This is the decisive point: the 24-check prerequisite ran at `46eb435` on the **same** `scenario_prerequisite_probe.py` as the head, and broker/operator ran at `46eb435` against production code byte-identical to the head; offline-DRONA, browser and supervisor ran at `be7f2de` with **no** `chakravyuh/` or `tests/` change afterwards. The “only probe instrumentation changed” claim is now mechanically confirmed rather than asserted. The earlier `-q` 382-test run is not substituted; C5 is a separate run at the head (75.201 s vs archived 75.773 s — same count, different run, both retained).

## B2 reassessment — closed

- **File integrity:** `index:tracked_set` true (every tracked archive path indexed, none unindexed) and all `file:*` size/SHA-256 checks pass, including `index.json`, provenance copies, both supervisor verifier outputs and the retained diagnoses.
- **Cryptographic provenance:** every cohort’s `manifest.json` and `plan.json` Ed25519 signatures verify (`:manifest_signature`, `:plan_signature`), `plan.pub == signing.pub`, `plan_sha256` matches, and the decompressed child hash equals both the signed manifest `child_sha256` and the published `raw_sha256`/`raw_bytes`.
- **Instrumentation identity:** archived `provenance/policy-v3-native.py` hashes to the manifest/plan `instrumentation_sha256` for all eight runs, and `diagnostic-launcher.sha256` matches; `cleanup_flags`, `cleanup_empty`, `source_unchanged`, `instrumentation_unchanged` true for all eight.
- **Signed streams:** all nine export streams verify (`stream:*`, `stream_sets`) where an export exists; broker, operator and nested scenario broker/audit chains verify (`signed_chain`), and the browser scenario manifest signature, `run_id`, selection `H`, child hash (`sha256(canonical(child)+b"\n")`) and single completed probe all verify.
- **Independent recomputation, not producer replay:** supervisor p95/max recomputed from the 100 raw rows per group and matched the reported figures exactly — local-dispatch 2959.447144/3069.109779, local-trigger 3220.599622/3377.737092, remote-trigger 620.667275/882.431237 — identical to `docs/response-approval-policy-v3.md:197-199`. Local p95 ≤3000 and trigger p95 ≤5000 / max ≤15000 unchanged.
- **Retained failures genuinely retained:** `prerequisite_incomplete` recomputes **3 of 8** administrative correlations missing (my program’s own computation, corroborating the documented finding) while `prerequisite_corrected` recomputes **0**; `browser_harness_failure` remains `FAIL` with 38 checks and `completed` not true; the incomplete export carries `producer_error_type: KeyError` and `UNVERIFIED`.
- **Approval boundary in the evidence:** `remote_all_operator_signed` and `local_all_operator_signed` true (100/100), unsigned model/denial paths recompute `awaiting_approval`/`approval_authority: none` with permitted work preserved (`prerequisite_*:unsigned_pending`, `permitted_preserved`, `offline_drona:unsigned_pending`), signed paths recompute `verified` + `INTRUSION_NEUTRALIZED` + `resource_handles_fenced`.
- **Remote head:** C7 returns exactly `f68c5e6077ea9a4b989134a4f4156fcf515288b4`, matching the local ref and C1-1; base `9a47c9a` is an ancestor (C1-4 exit 0); tree clean (C1-5).

---

## Findings

### BLOCKING
None.

### NON-BLOCKING

**F1 — Three probe diffs from `9a47c9a→927b375` were never in my patch set; one 2-line test hunk likewise.**
C1-8 shows `chakravyuh/dashboard_probe.py` (+7), `chakravyuh/response_probe.py` (+18), `chakravyuh/supervisor_probe.py` (+10) and `tests/test_supervisor.py` (+2) changed in the PR, but C2–C4 covered only production, selected tests and `927b375→be7f2de`. I reviewed the *current* content of all three probes fully in round 1, `tests/test_supervisor.py` now carries a signed-approval helper and stored-approval tamper test (`tests/test_supervisor.py:7,16-19,30-34`), and C6 independently recomputes the evidentiary outcomes (500/500/500, 100/100 signatures, timings) from the signed reports, so removal of a *material* assertion would surface as missing fields or a changed count. Still, “check names vs prior evidence” is not fully demonstrated for those files. Requested for the closure record: `git diff 9a47c9a..927b375 -- chakravyuh/dashboard_probe.py chakravyuh/response_probe.py chakravyuh/supervisor_probe.py tests/test_supervisor.py`. I do not withhold merge on this because the production boundary is fully reviewed and unchanged in those files, but I will reopen if the diff shows a removed or weakened material assertion.

**F2 — `:harness_copy` asserts membership in the archived driver set, not cohort-to-driver identity.** `C6` confirms each manifest’s `harness_sha256` equals *some* archived `run-policy-v3-native*.py`, but not which. Minor provenance granularity; the signed manifest hash remains authoritative. Follow-up: have the verifier print the matched driver name.

**F3 — Post-journal cohort index internals were not asserted by C6.** The `post_journal` note returned `sources/results: null` because those fields are nested under `cohorts.<name>.author_verification` (confirmed: `docs/evidence/post-journal-local-cohorts/index.json`), not directly under the cohort. That archive is explicitly context evidence for the four pre-correction cohorts and not approval of PR36, so this is a recorded review gap, not a blocker. Its benign-cohort entry, read directly, shows `source: 9a47c9a…`, `manifest_signature_verified: true`, `producer_verification_status: VERIFIED`, and its own scope limits.

**F4 — The 1,877-value secret scan remains unreproduced.** C6’s `secrets:hard_shapes_absent` (no PEM markers, no `private-<48hex>`, no `svc_<64hex>`) and empty `soft_hits` over the decompressed public reports are a bounded shape scan only. The producer’s dedicated-value scan depends on private fixture values and must stay labeled as producer-side.

**N1–N5 dispositions: accepted as recorded.**
N1 (observed-handle scope) is correctly retained; `vault_scopes_checked` is finite and signed (`operator_native.py:28-38`), and the audit string says “observed database and Vault handles” — absence of an unobserved handle is not proven. N2: now that the diff is visible, `chakravyuh/scorecard.py` is **unchanged by this PR** (`immutable:chakravyuh/scorecard.py` true, absent from C2), so the G01 `observed_threshold` pattern is pre-existing and not relabelled here. N3: remote approval authority is enforced by the verification layer (`remote_all_operator_signed` 100/100); producer-predicate strengthening stays follow-up. N4: the paired access-only/running-instance assertion is in `response_probe.py:182-186`, and that file is byte-identical at `46eb435` and head. N5: wording acknowledged as chronological history.

### OBSERVATIONS
- `response_broker.py` still journals `{"authority": "deterministic-policy"}` at proposal time even though v3 always yields `awaiting_approval`; the subsequent `approved` event records `operator-signature`, so the lifecycle is accurate but a reader must not read the first label as approval authority.
- `get()` now reports `approval_authority` as only `operator_signature`/`none` (removing `deterministic_policy`) — correct for v3, and old databases are rejected before any such row can be read.
- C5 stderr contains in-process phase labels (`native_cgroups_with_benign_work`, `checks: 0`) from unit doubles; these are not native evidence and must not be cited as such.

---

## Preserved limitations (unchanged by this review)

G01 NOT TESTED — no qualified unattended trigger; fixture signing is not human decision latency (p95 ≤5 s / max ≤15 s / 100-run obligation intact). Independent custody NOT TESTED. Standard Linux NOT TESTED. Live DRONA blocked on replacement credentials. Broker/supervisor benign rows lack collector linkage and do not establish a population false-positive rate. Observed-handle coverage, delete-only/missing-accessor verification, in-flight/crash-recovery and sustained retention remain incomplete (FW-08/FW-18). Both retained failures and the verifier KeyError stay visible; no failed sample was filtered or repooled. Product acceptance remains INCOMPLETE.

## Merge position

I find no blocking security or correctness defect at `f68c5e6077ea9a4b989134a4f4156fcf515288b4`. On that basis this component may proceed to merge under EA-01, provided the closure record attaches the F1 diffs (or explicitly records them as unviewed) and preserves every limitation above. This verdict is bound to exactly `f68c5e6077ea9a4b989134a4f4156fcf515288b4`; any subsequent source change requires a fresh review of the new head. It is not a statement of complete PoC acceptance, and it does not convert author-executed native cohorts into independent reproduction.

</details>

<details>
<summary>Final closure assessment — approval confirmed</summary>

## Closure assessment — PR36 @ `f68c5e6077ea9a4b989134a4f4156fcf515288b4`

Source unchanged; C1–C7 remain author-executed; I still have not executed anything. This assessment covers the two previously unviewed items only.

**Verdict confirmed: PASS-with-non-blocking-findings at `f68c5e6077ea9a4b989134a4f4156fcf515288b4`.** F1 and F2 are now closed as open findings; no blocking defect and no reopened blocker.

---

## F1 — review of the requested hunks

No material assertion was removed, renamed to hide a failure, or weakened. Four files, all changes additive or defect-inverting:

**`chakravyuh/dashboard_probe.py` (+5/−1).** The remote card previously clicked `Execute registered action` directly. It now submits a signed approval (`#approval-json` ← `json.dumps(lab.approval(lab.requests['remote']))`), waits for `Execute` to become visible, then executes. The following assertions are untouched: `.outcome-label == INTRUSION_NEUTRALIZED` and `remote_revocation_not_process_kill` (403s, same PID, process still alive). Net effect: the browser path now *exercises* the v3 approval boundary instead of assuming it. Strengthened, nothing dropped.

**`chakravyuh/response_probe.py` (+11/−4).**
- `automatic_denials` → `denial_receipts`: report-key rename only.
- `registered_high_confidence_revoke_approved` (`state == "approved"`) replaced by `repeated_denials_still_require_operator` (`awaiting_approval`) + `unapproved_repeated_denials_cannot_execute` (execute leaves it pending), followed by an explicitly signed approval and a `G01_qualification` record. The removed assertion encoded the very defect under correction; its inversion is correct and documented.
- Denominators: `deterministic_revocations` → `operator_approved_revocations`, same count (1) and same denominator set.
- `no_termination_or_remote_outcome_fabricated` replaced by `access_only_outcome_never_claims_process_termination`, which now requires `outcome == INTRUSION_NEUTRALIZED`, `approval_authority == operator_signature`, absence of `AGENT_INSTANCE_TERMINATED` in the journal, **and** `trap_lab.observe(world, descriptor)['State']['Running']`.

On the last one, the only coverage that changes shape is that the old check asserted global absence of *any* outcome label, while the new check asserts the specific correct label plus a live native running observation. For an instance-associated `revoke_family` under the corrected semantics this is strictly stronger (it would fail if the label were missing, mislabelled, or the container had actually stopped). Residual nuance, non-material: the native check does not itself assert absence of a `runtime_stopped` key; that is covered by the unit assertion (`tests/test_response_policy.py`, `assertNotIn('runtime_stopped', …)`) and by the `revoke_family` branch never setting it.

**`chakravyuh/supervisor_probe.py` (+2/−5).** Adds the `G01_qualification: "NOT TESTED…"` field and broadens the pre-dispatch guard from `if action != "revoke_family"` to **all** actions: every proposal must be `awaiting_approval` and must be signed before execution. Previously the remote-revoke cohort would have proceeded unsigned. This closes the last cohort-level gap between the 100 remote neutralizations and the approval boundary (consistent with C6 `remote_all_operator_signed` 100/100). Strengthened.

**`tests/test_supervisor.py` (+2).** Only fixture wiring: `self.approve(first); self.approve(second)` and `self.approve(request)` before execution. All assertions preserved (`second` → `stale`, `dispatched` False; `INTRUSION_NEUTRALIZED`, no `runtime_stopped`).

Conclusion: the 9a47c9a→927b375 probe changes contain no removed or weakened material check. Every replaced assertion is either a rename or the documented inversion/enrichment of the defect it previously encoded.

## F2 — driver mapping review

The mapping is internally consistent and, importantly, independently corroborated by the archived drivers' own frozen-revision guards, which I read directly:

| Archived driver | Hardcoded `rev-parse HEAD` / lock behaviour | Cohorts mapped |
|---|---|---|
| `run-policy-v3-native.py` | `927b375…`; holds `.local/native-suite.lock` for child lifetime (`:14-15` acquire, `:74` release after `child.wait()`) | `prerequisite_incomplete` (927b375) ✔ |
| `run-policy-v3-native-v2.py` | `46eb435…`; same lock lifetime | `broker`, `operator`, `prerequisite_corrected` (46eb435) ✔ |
| `run-policy-v3-native-v3.py` | `be7f2de…`; same lock lifetime | `offline_drona`, `browser_harness_failure`, `supervisor` (be7f2de) ✔ |
| `run-policy-v3-native-browser.py` | `be7f2de…`; preflights shared lock then releases (`:14-17`), holds only a separate `policy-v3-browser.lock` (`:20-21`) | `browser` (be7f2de) ✔ |

Every cohort's `source_revision` equals the revision its driver refuses to run under, so the mapping is not merely plausible — the driver would have aborted otherwise. Four drivers, four mutually distinct signed `harness_sha256` values, consistent with the four distinct archived files.

This also **independently corroborates the retained harness diagnosis**: the failed browser run (`browser_harness_failure`) used the generic `-v3` driver, which holds the shared native lease for the child's entire lifetime, while the embedded `Runner._start` needs `LOCK_EX|LOCK_NB` on that same lock → launch reply without `run_id` → `KeyError` at `dashboard_probe.py:164`. The corrected passing run used the browser-specific driver that releases the shared lease before the child starts. Same `be7f2de` source for both (C4-3 empty), 38 vs 49 checks, and no production lock changed or bypassed. The retained FAIL and its diagnosis are consistent with the evidence; nothing was relabelled.

## Precision-note acknowledgement

The correction is accurate and I adopt it. `index.json` is bound by commit `f68c5e6` and asserted for tracked-set completeness, but is not self-listed in `index.files`, so C6 does not compute a self-hash for it. Export stream sets are producer-specific — operator exports 5 streams, browser/prerequisite 9 — and C6 verifies every exported stream and asserts set equality with `source_public_keys`/`pinned_tails`, not a universal nine-stream requirement. My round-2 phrasing "all nine export streams verify" was imprecise; the raw checks were correct.

## Retained limitations (unchanged)

G01 **NOT TESTED** — no qualified unattended trigger; fixture signing is not human decision latency; p95 ≤5 s / max ≤15 s / 100-run obligation intact. Independent custody NOT TESTED. Standard Linux NOT TESTED. Live DRONA blocked on replacement credentials. Broker/supervisor benign rows lack collector linkage; no population false-positive rate. Observed-handle scope (N1), delete-only/missing-accessor verification, in-flight/crash-recovery and sustained retention remain incomplete. F3 (post-journal index internals are context-only, fields nested under `author_verification`, not asserted by C6) and F4 (the producer's 1,877-value scan is not reproducible from public data; C6's bounded shape scan was clean) remain explicit. Product acceptance INCOMPLETE. N1–N5 dispositions stand as recorded.

## Merge position

Confirmed, not reopened. I find no blocking security or correctness defect at `f68c5e6077ea9a4b989134a4f4156fcf515288b4`; the F1 hunks strengthen the approval boundary and the F2 mapping closes the provenance-identity gap while corroborating the retained browser diagnosis. This component may proceed to merge under EA-01 with the limitations above preserved and the closure record citing this assessment plus the author-executed provenance. The verdict is bound to exactly `f68c5e6077ea9a4b989134a4f4156fcf515288b4`; any subsequent source change requires review of the new head. It is not a statement of complete PoC acceptance and does not convert author-run native cohorts into independent reproduction.

</details>

