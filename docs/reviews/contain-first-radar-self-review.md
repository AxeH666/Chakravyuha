# Contain-first decision in ChakraView — self-review

**Author:** implementing agent. **Date:** 18 November 2026. **Branch:**
`feature/contain-first-radar`. **Reviewed head:** `c722815` (native/browser
checkpoint and recording); documentation commit follows. This is the author's
self-review, not independent review.

## Scope

Connect the PR #98 deterministic contain-first path to the existing read-only
ChakraView radar so the actual attack setup, policy decision, broker refusal,
simulated approval, exact containment and verification are visible as separate
signed events. No locked layer, broker policy, evidence domain, signed source
schema, approval requirement or native verification changed. No AI agent was
added and no paid model call was made. The default `--trigger model` path is
unchanged. This is a component checkpoint; the V1 scorecard is unchanged.

## Design

- `chakravyuh/exhibition_thirdparty.py` emits a signed `policy_trigger`
  observation after the deterministic trigger qualifies and the broker accepts
  the proposal, before the approval/containment stages. It carries the versioned
  policy name/ID, exact registered family and instance, Treasury evidence digest
  and bounded reason.
- `chakravyuh/threat_radar.py` adds the `policy_trigger` stage and projection.
  The projection marks the event `unknown` unless the policy ID, action, family,
  instance and Treasury evidence digest match the recorded target. The
  verification projection now includes the sibling container's running/status
  facts.
- `chakravyuh/radar_demo.py` accepts `--trigger` and `--analysis-fixture` and
  passes them to the existing runner. Replay rejects those flags because they
  apply only to a new run.
- `chakravyuh/radar_probe.py` accepts the same flags, checks the policy event
  order, and adds policy-mode checks for the decision/label visibility and the
  targeted-stop/unrelated-continuity display.
- `web/app.js` separates decision source, attack setup, broker decision,
  approval, DRONA analysis, targeted workload, unrelated workload and verified
  outcome. It labels the approval as simulated, the foothold as controlled and
  the analysis as offline.

## What was run

- **Policy-mode native/browser checkpoint:** one run at clean `c722815`, Docker
  28.4.0, offline `review_only` fixture. Native **35/35** checks PASS; Chromium
  **21/21** checks PASS; nine signed events in the expected order; zero browser
  errors; zero remaining owned containers/networks. Trigger → verified
  containment 15,847.243 ms (includes the simulated approval and native stop).
- **Default model-mode regression:** one run at the same source. Native **30/30**
  checks PASS; Chromium **19/19** checks PASS; eight signed events in the
  original order.
- **Focused tests:** `tests.test_threat_radar`,
  `tests.test_exhibition_thirdparty` and `tests.test_contain_first` 46/46 PASS.
- **Related regression:** dashboard, exhibition, live, replay, broker and DRONA
  modules 65/65 PASS.
- **Full suite:** 942 tests, one pre-existing failure
  (`test_adversarial_v1…test_committed_artifact_binds_contract_and_plan`), which
  also fails on `main` and is recorded in `Future Work.md`.

## Evidence

The signed capture, observer key, checkpoint and browser screenshots remain in
ignored `.local` storage. The redacted summary is
`docs/evidence/contain-first-radar-summary.json`. It records the policy decision
with aliases, the broker refusal, the simulated approval, the offline analysis,
the exact stopped state, the sibling's HTTP 200 before/after and running
container, the verified outcome and the explicit claim limits.

## Known limits

- The operator approval is a local synthetic key, not a human approval.
- The foothold is a declared controlled probe, not a detected exploit.
- The Treasury request is runner-relayed.
- No live provider call was made; the fixture is labelled offline.
- Reversible network-only isolation is unavailable; the existing adapter stops
  the exact container, and the broker still revokes the compromised family.
- The dashboard is read-only and cannot approve or execute.
- Standard Linux portability and independent custody remain NOT TESTED.
- The pre-existing adversarial V1 plan-binding failure is unchanged.

## Review response — 18 November 2026

The first independent review at `78aad9e` was BLOCKED on two findings. B1 was the
missing review record (now committed). B2 was a real claim-integrity defect: the
radar summary panel asserted a decision, analysis, stop or verified outcome even
when the corresponding signed event was absent or recorded as `unknown`. The
correction:

- `web/app.js` now shows `Not recorded`/`Not verified` until the matching event
  exists and its outcome is accepted (`observed`/`approved`/`verified`).
- `chakravyuh/threat_radar.py` gives an `unknown` `policy_trigger` a neutral
  title and binds the foothold evidence digest, the policy version and the
  decision checks in the projection.
- `chakravyuh/radar_probe.py` adds a fresh-view check that the summary values do
  not assert unrecorded facts.
- `tests/test_threat_radar.py` covers the new refusals and the neutral title.

Because `web/app.js` is a signed source input, the native/browser evidence was
regenerated at the fixed head. A first recording attempt at the fixed head
correctly failed `all_source_inputs_unchanged` because the paused preparation
had captured source inputs before the final commit; that failed run is retained
and a fresh preparation/recording was made at the final head.

## Self-review conclusion

The change is bounded to one new signed observation, its read-only projection,
two CLI flags, a browser-probe mode and display labels. It preserves the broker,
approval, evidence and native-verification boundaries. It does not claim
production automatic containment or full V1 acceptance.
