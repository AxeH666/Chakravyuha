# Bounded rehearsal sampling — self-review

**Author:** implementation agent (self-review; not independent review).
**Date:** 20 November 2026. **PR:** #103. **Branch:** `feature/bounded-rehearsal-sampling`.
**Source head reviewed:** `9737f32` (source commits `c8cea04`, `e89bc9f`,
`5c309c2`, `a4012ea`, `5da3fba`, `996de3e`, `a7d611c`, `d115b14`, `41d70e7`, `9737f32`).
**Base:** `main` at `1fbc217` (PR #102 merged).
This record and the accompanying documentation updates are packaging commits; the
independent review of the final pushed head is recorded separately.

## Scope

Demonstration Release v1.1 package 2: instrument bounded rehearsal and sibling
continuity. Coverage: AUD-05, L3-02–04, UI-07, ACC-02/04/06/09.

## Change summary

- `chakravyuh/sampling.py`: slot sampler with one request in flight, every slot
  recorded including overruns, nearest-rank p95, maximum, individual latencies,
  a narrow execute/reconcile overlap window, lead/tail, expected-slot and
  contiguity accounting, and a pressure reconciliation helper.
- `chakravyuh/exhibition_thirdparty.py`: sampler starts after the baseline,
  guarantees a 30 s pre-dispatch window, records the action interval around
  dispatch and native verification, samples a 30 s tail, and reports the
  summary in the trial and private report. Approval-to-verified and
  lead-adjusted trigger-to-verified are measured separately; boot, incident and
  cleanup times are recorded separately. Failed runs retain private service logs
  before cleanup.
- `chakravyuh/threat_radar.py`: verification contract v2 adds the five rehearsal
  checks and carries the rehearsal summary in the signed facts. Contract-v1
  captures display as legacy-unverified with their signed bytes unchanged.
- `runtime/authorization_server.py`: idle downstream connection lifetime raised
  from 1 s to 5 s. Liveness only; no admission, budget, TLS, deadline or
  authorization change.
- `tests/test_adversarial_v2.py`: declares the fixture file as extended by this
  later reviewed change; the recorded-revision blob check and artifact are
  unchanged.

## Verification performed

- `tests/test_sampling`: 13 tests covering nearest-rank p95, accounting,
  contiguity, broad and narrow overlap, lead/tail from the sampling window,
  individual failures and missed slots, exception-as-failure, one-in-flight,
  `wait_until`, and argument refusal.
- Focused related modules: `test_threat_radar`, `test_contain_first`,
  `test_exhibition_thirdparty`, `test_adversarial_v2`, `test_response_broker`,
  `test_response_policy` — all pass.
- Full regression: 971 tests, one failure, the known AUD-09 `plan_sha256`.
- Native policy (`review_only`, zero provider calls) at `a7d611c`: PASS, 82/82
  ordinary requests, zero missed, zero failed, p95 89.28 ms, max 153.48 ms, 18
  execute/reconcile overlaps, 30.000 s lead and tail, approval-to-verified
  21,507 ms, trigger-to-verified 17,358.844 ms after the lead subtraction, boot
  93.9 s, cleanup 8.96 s, cleanup zero.
- Native model (`containment`, zero provider calls) at `a7d611c`: PASS, 81/81,
  p95 86.40 ms, max 165.06 ms, 17 overlaps, approval-to-verified 20,530 ms,
  trigger-to-verified 16,586.546 ms, cleanup zero.
- A final-source policy run at `41d70e7` repeated the envelope: 82/82 attempted,
  zero missed and failed, p95 98.90 ms, 17 execution overlaps,
  approval-to-verified 21,470 ms, PASS with zero cleanup remaining.
- Signed viewer stream at `41d70e7`: contract 2, 34 literal-true checks,
  `verified`, export `VERIFIED`; the signed verification facts carry the
  rehearsal summary.
- Redacted characterization record with raw-report and suite-log hashes:
  `docs/evidence/bounded-rehearsal-characterization.json`.
- Daemon inventory returned to baseline after every run.

## Review corrections

Independent review of `c21b491` returned BLOCKED on five measurement gaps; all
five are fixed at `a7d611c`:

1. The overlap window was too broad to prove execute/reconcile overlap. A
   narrower window around `broker.execute` and `reconcile` is now recorded and
   the check is renamed accordingly.
2. The projection did not require the rehearsal summary. It now requires and
   cross-checks the summary, with negative tests for missing, incomplete and
   contradictory summaries.
3. The partial-run summary could raise and skip owned cleanup. The summary is
   now built defensively so cleanup always runs.
4. The accounting check was true by construction. It now compares expected
   slots against contiguity and recorded slots.
5. The owner-confirmed 45-second approval-to-verified stage was unmeasured while
   trigger-to-verified included the lead wait. Approval-to-verified and
   lead-adjusted trigger-to-verified are now separate measurements.

A second review at `0c439aa` found two remaining fail-open paths in the
projection: the rehearsal thresholds were read from the capture being checked,
so a self-consistent summary could lower them, and a non-dict check set raised
instead of projecting `unknown`. `d115b14` moves the locked thresholds into the
projection, rejects a summary whose declared targets differ, and returns a
bounded reason for a malformed check set, with negative tests for both.
`41d70e7` also pins the one-second interval in the target set and type-checks
the summary's integer values.

## Failed attempts and diagnosis

Four native rehearsal runs failed `sibling_rehearsal_no_unexpected_failures`
with 4, 3, 2 and 7 fast, non-JSON 503 responses respectively; the last had 7 out
of 82. The retained edge log showed Envoy generated them itself with no
correlation header, consistent with Envoy reusing a downstream connection the
authorizer had just closed after its one-second idle lifetime, exactly the
sampling interval. The next run passed after the five-second idle lifetime,
consistent with the diagnosis. The failed runs and private logs are retained;
no sample was filtered.

## Risks and limitations accepted

- One host and one fixture set; this is characterization, not a frozen
  acceptance cohort. The owner must confirm the envelope and pin set.
- The 30 s lead and tail extend a native run by about 60 seconds; they are not
  part of the enforcement operation.
- The Pressure Shield's native limit trial was not re-run. The reconciliation
  helper is unit-tested and has no runner caller; the native pressure cohort
  remains the pressure component's evidence.
- G14 and G16 remain failed and are reported separately from the demonstration
  envelope. No capacity or latency claim is inferred from these runs.
- Contract v2 means contract-v1 captures display as legacy-unverified.

## Self-review checks

- No secret, token or private path added to source, tests or docs.
- The sampler cannot approve, dispatch, execute or retry.
- No enforcement, approval, evidence-domain or budget rule was weakened; the
  only fixture change is connection liveness.
- Cleanup was verified against the daemon inventory before and after each run.
