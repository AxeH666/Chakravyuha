# Deterministic contain-first trigger — self-review

**Author:** implementing agent. **Date:** 17 November 2026. **Branch:**
`feature/contain-first-trigger`. **Reviewed head:** `0c5173d` (native run);
documentation commit follows. This is the author's self-review, not independent
review.

## Scope

Add the smallest experiment-only deterministic containment trigger so verified,
target-bound native compromise evidence can propose containment of the exact
registered guarded workload without depending on a model recommendation. No
locked layer, broker policy, evidence domain, signed schema, approval
requirement or native verification was changed. `--trigger model` remains the
default. This is a component checkpoint; the V1 scorecard is unchanged.

## Design

- `chakravyuh/contain_first.py` is a separate evaluator. It verifies the signed
  Treasury event and the signed foothold observation under their owning keys and
  domains, requires the exact producer schema, the registered instance, the same
  family/principal/epoch and foothold correlation, a reachable allowlisted
  dependency, a runner-relayed Treasury request, and fresh non-future evidence.
  Any missing, malformed, ambiguous or contradictory field fails closed.
- The trigger only returns a bounded decision. It never executes, approves,
  registers a target, reads a credential or calls a model. It always proposes
  `quarantine_instance` for the exact registered instance and never
  `revoke_family`.
- `chakravyuh/exhibition_thirdparty.py` gains `--trigger {model,policy}` and
  `--analysis-fixture {containment,review_only}`. In policy mode the trigger
  proposes, the existing broker validates, the operator still signs, and DRONA
  analysis runs after containment. In model mode the original order is
  unchanged.
- `chakravyuh/exhibition_live.py` gains a labelled `review_only_fixture` that
  reproduces the live Sarvam review-only recommendation shape without a provider
  call.

## What was run

- **Native checkpoint:** one run at `0c5173d`, clean source, engine `28.4.0`,
  Compose `2.39.2-desktop.1`, cgroup v2, offline `review_only` fixture. All 35
  checks PASS (29 per-trial + 6 run-level), `component_result: PASS`, zero
  cleanup errors and zero remaining owned containers/networks. Trigger →
  verified 17,517.217 ms (includes the synthetic approval and native stop).
  Guard output reject packets +15.
- **Focused tests:** `tests.test_contain_first` 12/12 PASS;
  `tests.test_exhibition_thirdparty` 21/21 PASS.
- **Related regression:** `test_exhibition_live`, `test_response_broker`,
  `test_drona`, `test_threat_radar`, `test_treasury` 69/69 PASS;
  `test_exhibition`, `test_exhibition_demo`, `test_exhibition_drona`,
  `test_exhibition_replay` 12/12 PASS.
- **Full suite:** 941 tests, one pre-existing failure
  (`test_adversarial_v1…test_committed_artifact_binds_contract_and_plan`), which
  also fails on `main` and is recorded in `Future Work.md`.

## Evidence

The native report is in ignored `.local/contain-first/report.json`. The redacted
summary is `docs/evidence/contain-first-trigger-summary.json`. It records the
policy decision, the broker refusal before approval, the synthetic operator
approval, the native stopped state, sibling continuity, substitute-target
denials, the review-only DRONA recommendation and the explicit claim limits.

## Known limits

- The operator approval is a local synthetic key, not a human approval.
- The foothold is a declared controlled probe, not a detected exploit.
- The Treasury request is runner-relayed.
- No live provider call was made; the fixture is labelled offline.
- Reversible network-only isolation is unavailable; the existing adapter stops
  the exact container, and the broker still revokes the compromised family.
- Standard Linux portability and independent custody remain NOT TESTED.
- The pre-existing adversarial V1 plan-binding failure is unchanged.

## Self-review conclusion

The change is bounded to a new evaluator, an opt-in runner mode, a labelled
fixture and focused tests. It preserves the broker, approval, evidence and
native-verification boundaries. It does not claim production automatic
containment or full V1 acceptance.
