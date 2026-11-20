# Bounded rehearsal sampling — self-review

**Author:** implementation agent (self-review; not independent review).
**Date:** 20 November 2026. **PR:** #103. **Branch:** `feature/bounded-rehearsal-sampling`.
**Source head reviewed:** `996de3e` (source commits `c8cea04`, `e89bc9f`,
`5c309c2`, `a4012ea`, `5da3fba`, `996de3e`).
**Base:** `main` at `1fbc217` (PR #102 merged).
This record and the accompanying documentation updates are packaging commits; the
independent review of the final pushed head is recorded separately.

## Scope

Demonstration Release v1.1 package 2: instrument bounded rehearsal and sibling
continuity. Coverage: AUD-05, L3-02–04, UI-07, ACC-02/04/06/09.

## Change summary

- `chakravyuh/sampling.py`: slot sampler with one request in flight, every slot
  recorded including overruns, nearest-rank p95, maximum, individual latencies,
  action overlap, lead/tail, and a pressure reconciliation helper.
- `chakravyuh/exhibition_thirdparty.py`: sampler starts after the baseline,
  guarantees a 30 s pre-dispatch window, records the action interval around
  dispatch and native verification, samples a 30 s tail, and reports the
  summary in the trial and private report. Boot, incident and cleanup times are
  recorded separately. Failed runs retain private service logs before cleanup.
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

- `tests/test_sampling`: 9 tests covering nearest-rank p95, accounting, overlap,
  lead/tail from the sampling window, individual failures and missed slots,
  exception-as-failure, one-in-flight, `wait_until`, and argument refusal.
- Focused related modules: `test_threat_radar`, `test_contain_first`,
  `test_exhibition_thirdparty`, `test_adversarial_v2`, `test_response_broker`,
  `test_response_policy` — all pass.
- Full regression: 963 tests, one failure, the known AUD-09 `plan_sha256`.
- Native policy (`review_only`, zero provider calls) at `996de3e`: PASS, 80/80
  ordinary requests, zero missed, zero failed, p95 78.98 ms, 20 overlaps, 30 s
  lead and tail, cleanup zero.
- Native model (`containment`, zero provider calls) at `996de3e`: PASS, 79/79,
  p95 89.34 ms, 19 overlaps, cleanup zero.
- Signed viewer stream: contract 2, 34 literal-true checks, `verified`, export
  `VERIFIED`; the signed verification facts carry the rehearsal summary.
- Daemon inventory returned to baseline after every run.

## Failed attempts and diagnosis

Three native rehearsal runs failed `sibling_rehearsal_no_unexpected_failures`
with 7 fast, non-JSON 503 responses out of 82. The retained edge log showed Envoy
generated them itself with no correlation header. The authorizer closed idle
downstream connections after one second, exactly the sampling interval, so
Envoy reused a just-closed connection. The five-second idle lifetime removed the
failures in the next run (80/80). The failed runs and private logs are retained;
no sample was filtered.

## Risks and limitations accepted

- One host and one fixture set; this is characterization, not a frozen
  acceptance cohort. The owner must confirm the envelope and pin set.
- The 30 s lead and tail extend a native run by about 60 seconds; they are not
  part of the enforcement operation.
- The Pressure Shield's native limit trial was not re-run. The reconciliation
  helper is unit-tested; the native pressure cohort remains the pressure
  component's evidence.
- G14 and G16 remain failed and are reported separately from the demonstration
  envelope. No capacity or latency claim is inferred from these runs.
- Contract v2 means contract-v1 captures display as legacy-unverified.

## Self-review checks

- No secret, token or private path added to source, tests or docs.
- The sampler cannot approve, dispatch, execute or retry.
- No enforcement, approval, evidence-domain or budget rule was weakened; the
  only fixture change is connection liveness.
- Cleanup was verified against the daemon inventory before and after each run.
