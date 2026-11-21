# Containment evidence and authority — independent review

**Reviewer:** `chakravyuh-reviewer` subagent session
`ses_e01c402bbffe1rGDtBvz7aZ07s` (agent reviewer; not a human and not a
separate GitHub identity).
**Date:** 21 November 2026. **PR:** #108. **Branch:**
`feature/containment-evidence-authority`.
**Base:** `main` at `6e11c20afc9ff28ea4585741c2e30bf2cbf7af0c`.

## Round 1 — BLOCKED at `d5bb70d`

The reviewer verified the tested source `065636f` and found one blocking
evidence-integrity defect:

- **B1 — unsigned ordering verdict.** The policy/model analysis-ordering check
  was applied only in `RadarJournal.view()`. The observer-signed verification
  event and `report()`/export retained `state=verified` for a capture whose
  analysis event followed the broker proposal. The reviewer demonstrated the
  split with the retained `model-observer-4` capture at `7eb46e8`.

Non-blocking findings: analysis status duplicated the mode; malformed empty
journal and short observation lists could raise `IndexError`; trigger freshness
was re-evaluated at the decision's own clock; extra non-operator approval
entries were tolerated; type-lax zero call counts; a missing doubles-based
runner-order/regression test; the focused-test total in the records was
inconsistent; the retained model attempt was labelled with the wrong revision;
AUD-08/AUD-15 status notes were stale.

## Round 2 — PASS at `67d28a3`

The reviewer re-checked the exact pushed head
`67d28a304306fbe3e1fbe9ac460499e72df59faf` and returned **PASS**.

**B1 fixed.** `RadarJournal.observe` now evaluates
`containment_order_reasons` against the already-signed prior events and writes
`state=unknown`, `ordering_reasons` and appended `unverified_reasons` into the
signed verification facts before signing. `report()` reproduces the signed
state; the viewer retains defence-in-depth post-processing. The reviewer traced
and closed the missing-analysis, analysis-after-verification, model-after-
proposal and policy-before-reconciliation paths. The regression
`test_observer_signed_order_verdict_cannot_export_verified` asserts signed,
report and view all `unknown`; the positive control
`test_observer_signs_verified_only_with_prior_analysis` asserts signed
`verified` only with prior analysis.

**Corrected findings.** N1 analysis status, N2 `IndexError`, N3 observation
clock with a 2×120 s worst-case bound, N4 non-operator approval authority,
N5 exact zero-call types, N7 focused/full totals, N8 retained-attempt revision
and N9 AUD-08/AUD-15 notes are fixed or explicitly frozen as residuals.

**Evidence checked by the reviewer:** source and tests at `390410c`; the
synthetic B1 result (signed/report/view all unknown; hash
`555b83073f6a419de7685e24c80ebe284e9eb486a33472be66e921913d1371d2`); native
policy hash `b726f836…8270`, native model hash `425686fa…d559`; retained model
503 at `390410c` hash `21977e75…bee2`; native views showing verification
`verified` with no unverified or ordering reasons. Static counts confirmed 103
focused tests and 1,048 total tests.

## Non-blocking residuals

1. Trigger freshness is bounded at 2 × 120 s at observation; record that
   precise bound or add a direct envelope-age check later.
2. `live_analysis_verified` keeps type-lax `calls == 1` and
   `secret_output_matches == 0`; the row-level exact-int check still applies and
   live provider is NOT TESTED.
3. A signed-path observation test for the model "analysis before verification
   but after proposal" shape is still absent; the rule is unit-tested and the
   native model run covers the correct order.
4. A pre-fix capture's `report()` retains its historical signed `verified`
   bytes; the viewer and records label it unknown. This is the recorded
   compatibility treatment; a future legacy annotation is deferred.
5. `projection(..., now_ns=None)` skips the observation-staleness check; only
   `RadarJournal.observe` supplies the clock today.
6. The 2× bound is not yet repeated in the implementation-plan Limits
   paragraph.

## Limitation disposition assessed

The reviewer assessed the journal-tail, host-startup, transient-503,
live-provider, standard-Linux and independent-custody limitations as
bounded and consistent with the owner-approved progress rule. None is
presented as a pass. AUD-07 remains open beyond the guarded exact-stop claim.

## Merge gate

This PASS does not authorize the merge. The owner must approve the exact final
pushed head, the remote head must still equal that commit at merge time, and
the documentation-only review-record commit must not alter tested source. Full
V1 acceptance, the frozen acceptance cohort, recording and public release
remain separate owner gates.
