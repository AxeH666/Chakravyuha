# Deterministic contain-first trigger — independent review

**Reviewer:** separate `chakravyuh-reviewer` agent running DeepSeek V4.1 Flash
1017 (independent of the implementing agent; shared owner account, no separate
human GitHub identity claimed). **Date:** 17 November 2026. **PR:** #98.
**Branch:** `feature/contain-first-trigger`. **Reviewed head:**
`7ba32358195c7bac760304ab1a082c24e65f93b6`; **final-head confirmation:**
`f06075b1092a6522a8c092de81870ad1f981e2b2`. **Base:** `main` at
`ef72f8a464f35e6c8a84a8f85188c0c766c5708c`.

This is independent review, not the author's self-review. The reviewer's shell
and edit tools were denied, so it reviewed the worktree at the branch whose
pushed ref is `7ba3235`, verified the ref via Git metadata, and did not read
`.local` private evidence. The mechanical checks below are recorded as
primary-executed by the implementing agent.

## Verdict

**BLOCKED** on two documentation/provenance findings (B1, B2). **No blocking
security or correctness defect** was found in the source. The reviewer stated
that if B1/B2 are fixed docs-only and the verification program passes, its
source-level verdict is **PASS**.

## Blocking findings

### B1 — Evidence ledger stated the wrong check denominator

`IMPLEMENTATION_PLAN.md` and the self-review said "all 30 checks PASS", but the
committed summary contains **35** checks (29 per-trial + 6 run-level), all
`true`. The "30" figure matched the earlier model-mode cohort and was carried
over. Resolution: corrected to 35 (29 per-trial + 6 run-level) in a docs-only
commit. The private report and the public summary both contain 35 checks, all
`true`; the summary's check names match the head code's `policy` +
`review_only` check set.

### B2 — Ledger cited a non-existent independent review record

`IMPLEMENTATION_PLAN.md` referenced
`docs/reviews/contain-first-trigger-independent-review.md`, which did not exist
at `7ba3235`. Resolution: this record is committed in a docs-only commit, and
the final pushed head is re-reviewed for the docs-only delta.

## Non-blocking findings and disposition

| ID | Finding | Disposition |
|----|---------|-------------|
| N1 | Policy+live can record component PASS with an unverified/absent live analysis (`analysis_attempt_recorded` accepts calls 0/1). No authority impact; containment already happened. | Deferred; recorded in `Future Work.md`. |
| N2 | The trigger's policy identity is not bound into the broker's durable request/approval; the broker journal alone cannot distinguish a deterministic-trigger proposal from a model-driven one. | Deferred; a signed policy-decision artifact or versioned broker payload is out of scope. |
| N3 | `contain_first.py` has no envelope size bound and does not catch `RecursionError`/`UnicodeError` from `canonical`; the "never raises" docstring is not strict for adversarial nesting. The runner still fails closed. | Deferred; recorded in `Future Work.md`. |
| N4 | `resource` is required by the foothold schema but its value is not bound. | Deferred; recorded in `Future Work.md`. |
| N5 | Type-lax numeric comparisons (`False == 0`, `True == 1`, `200.0 == 200`). Only a trusted Treasury signer can produce these. | Deferred; recorded in `Future Work.md`. |
| N6 | The static capability map contains mode-dependent claims emitted in every report. | Deferred; recorded in `Future Work.md`. |
| N7 | Model/live runs carry trigger metadata even when unused. | Deferred; minor provenance clarity. |
| N8 | `direct_verify` hardcodes `stop_instance` while policy mode executes `quarantine_instance`; harmless because the adapter is action-agnostic for both stop actions. | Deferred; recorded in `Future Work.md`. |
| N9 | Test gaps: cross-key/cross-domain envelopes, missing/non-dict Treasury decision, extra Treasury fields, `resource` contradiction, size/recursion refusal, and no unit test of the runner's policy branch. | Deferred; the native checkpoint covers the runner path once. |
| N10 | The public summary has no source-input digest map, private-report SHA-256 or committed summarizer/verifier; aliases are not mechanically reproducible. Consistent with the documented custody limitation. | Deferred; recorded in `Future Work.md`. |
| N11 | `README.md` and `docs/thirdparty-containment.md` describe only the model-driven flow. | Deferred; the opt-in mode is documented in the plan. |
| N12 | `contain_first.py` imports domain constants from `exhibition_live`, a live-provider module. No import side effects. | Informational; no action. |

## Requirement-by-requirement result

1. **No execution/approval/registration/credential/model access — PASS.**
   `contain_first.py` imports only hashing/time/crypto/evidence/domain
   constants; `evaluate` only verifies signatures and compares fields.
2. **Always `quarantine_instance`, exact instance, never `revoke_family` or a
   second target — PASS.** The action is a fixed constant; the instance is the
   caller-supplied registered target. Registration is enforced by the runner and
   independently by the broker.
3. **Fail-closed predicate — PASS with the precision gaps in N3/N4/N5.** Target
   shape/hex/epoch, both envelopes under their owning key/domain, Treasury
   decision presence, exact foothold schema, declared foothold facts,
   instance/correlation/family/principal/epoch, freshness, and any non-`True`
   check refuses.
4. **Broker validation and separate operator signature preserved — PASS.**
   Broker `_context` revalidates stored evidence, registered instance,
   family/principal/epoch and live active epoch; `propose` yields
   `awaiting_approval`; pre-approval `execute` is refused; approval is
   operator-key signed and bound to request+policy+expiry; dispatch revalidates;
   verification requires registry+protected+handles+`runtime_stopped`. Policy v3
   (`automatic: []`) and the evidence domains are unchanged.
5. **Policy mode: DRONA after containment, no execution authority; model default
   unchanged — PASS.** `request_actions` is called only in the model branch;
   default remains `trigger="model"`, `analysis_fixture="containment"`.
6. **Summary accuracy/no overclaim — PASS on the artifact; B1 corrected in the
   ledger.** The 35 check names, policy/trigger fields, decision attribution,
   sibling/stopped/substitute/denial data and claim limits are consistent with
   the head code. N10 records the reproducibility gap.
7. **Tests cover the claimed cases/pass — PARTIAL.** 12 evaluator/broker/fixture
   tests cover the main refusals; N9 records the gaps. The pre-existing
   adversarial V1 plan-binding failure is unrelated.
8. **Core function/boundary defects — none found.** No path from the trigger to
   execution, approval, registration or model; the broker and operator remain
   mandatory and re-verify; sibling/guard/substitute targets are denied.

## Documented bounded limitations (not defects)

- Synthetic in-process operator key, not human/independent approval.
- Declared controlled foothold, not a detected exploit.
- Runner-relayed Treasury request; not proof the foothold process opened the
  connection.
- Labelled offline `review_only` fixture; zero provider calls.
- Non-reversible stop: both registered actions map to the exact-workload stop;
  the broker still revokes the compromised family.
- One native checkpoint; standard Linux portability and independent custody NOT
  TESTED; V1 scorecard INCOMPLETE.
- Pre-existing adversarial V1 plan-binding failure is unrelated and documented
  in `Future Work.md`.

## Primary-executed verification at the reviewed head

The implementing agent ran the reviewer's read-only program at `7ba3235`:

- `git rev-parse HEAD` = `7ba32358195c7bac760304ab1a082c24e65f93b6`; working tree
  clean; `origin/feature/contain-first-trigger` = `7ba3235`; `origin/main` =
  `ef72f8a`.
- `git diff --name-status 0c5173d..7ba3235` shows only documentation files; no
  paths under `chakravyuh/`, `tests/`, `runtime/` or `web/`.
- `contain_first.TRIGGER_ID` equals the summary `policy.id`; action is
  `quarantine_instance`; artifact checks = 35, all `true`.
- Private report: `component_result: PASS`, 35 checks all `true`, trigger
  `policy`, `source_dirty: false`, and `source_inputs` include
  `chakravyuh/contain_first.py` and `tests/test_contain_first.py`.
- Focused tests: `tests.test_contain_first` 12/12 PASS;
  `tests.test_exhibition_thirdparty` 21/21 PASS. Related regression at
  `f06075b`: `tests.test_exhibition_live`, `tests.test_response_broker`,
  `tests.test_drona`, `tests.test_treasury` and `tests.test_threat_radar`
  69/69 PASS (102/102 with the two focused modules). The four exhibition-suite
  modules (`test_exhibition`, `test_exhibition_demo`, `test_exhibition_drona`,
  `test_exhibition_replay`) were also run separately at `7ba3235`: 12/12 PASS.
- Full suite: 941 tests, one pre-existing failure
  (`test_adversarial_v1…test_committed_artifact_binds_contract_and_plan`), also
  failing on `main` and recorded in `Future Work.md`.

## Re-review of the docs-only delta

After the B1/B2 corrections, the final pushed head `f06075b` differs from
`7ba3235` only in documentation files. The source, tests, runtime and web trees
are unchanged, so the native checkpoint at `0c5173d` remains the tested source.
The reviewer re-checked the corrected denominator and the presence of this
record and returned **PASS at `f06075b1092a6522a8c092de81870ad1f981e2b2`**,
with only the non-blocking precision items P1–P6 (final-head naming, evidenced
wording, reviewer identity, test denominators, `Future Work.md` per-item fields
and the document map). Those items are addressed in the final docs-only
confirmation commit; they do not change any security or correctness conclusion.
