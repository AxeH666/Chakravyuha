# Verified-evidence join — self-review

**Author:** implementation agent (self-review; not independent review).
**Date:** 20 November 2026. **PR:** #102. **Branch:** `feature/verified-evidence-join`.
**Source head reviewed:** `d69b9d94eae9c372b1f6393e989094778c89d60e`.
**Base:** `main` at `071e8b755c9868f0366ea505a74a2a63af694b71`.
This record and the accompanying documentation updates are packaging commits; the
independent review of the final pushed head is recorded separately.

## Scope

Demonstration Release v1.1 package 1: bind response evidence before projecting
success. Coverage: AUD-06, guarded AUD-07, AUD-08 provenance limits, SEC-01–07,
UI-04–06, ACC-03/05.

## Defects addressed

1. `projection('verification')` projected `verified` from the runner's own row.
   It tolerated a missing journal, any subset of truthy checks, and never
   compared the journal's request, policy, action, target, generation or result.
2. `projection('policy_trigger')` compared the decision's foothold digest with a
   row field the producer had copied from that same decision (PR99 R1).
3. An analysis exception aborted the trial before the verification emit, losing
   already-verified containment facts.
4. A legacy capture could be displayed under the new contract's authority.

## Change summary

- Envelope-derived trigger digests, verified in the projection under both
  source keys and domains.
- Request-anchored broker-journal join: pinned chain, selected request's own
  terminal `verified` entry, requested/approved/executing history, exact result
  equality, bound family/instance/generation, action agreement.
- Exact per-mode check vocabulary (`VERIFICATION_CORE_CHECKS` plus
  `VERIFICATION_MODE_CHECKS`) with literal booleans and an optional
  `drona_recommended_review_only`.
- Analysis failure recorded separately; containment facts preserved; the
  integrated claim stays unknown until the planned analysis exists.
- `VERIFICATION_CONTRACT_VERSION = 1` and a display-only legacy downgrade that
  never alters signed bytes or exports.
- Broker journal records the bound family, instance and dispatch generation on
  the `executing` and `verified` transitions.

## Verification performed

- Focused modules: `test_threat_radar` (24 tests), `test_contain_first`,
  `test_exhibition_thirdparty`, `test_response_broker`, `test_response_policy`,
  `test_adversarial_v3` — all pass.
- Full regression: 949 tests, one failure, the known AUD-09 `plan_sha256`
  (owner-approved historical binding disposition; package 5).
- Native integrated policy trial at `ed40504`: PASS, broker `verified`,
  `AGENT_INSTANCE_TERMINATED`, stopped `running=false pid=0 exited`, sibling
  HTTP 200 and running, owned cleanup zero remaining.
- Signed viewer stream at `d69b9d9`: nine events, `verification=verified`,
  contract 1, generation 1, 29 literal-true checks, derived digests equal to the
  decision digests, export `VERIFIED` with the pinned observer key and tail.
- A first native attempt at `c118400` failed `KeyError: 'container_id'`; the
  failed report is retained privately and its cleanup was verified. A second
  attempt exposed the trailing-refusal journal ordering, fixed at `d69b9d9`.

## Risks and limitations accepted

- The broker journal tail is derived from the captured entries; a
  stale-but-consistent snapshot cannot be detected without an independently
  pinned broker tail. Recorded in Future Work under AUD-06.
- `chakravyuh/response_broker.py` is declared as extended by a later reviewed
  change in `tests/test_adversarial_v3.py`; the recorded-revision blob check and
  the signed artifact are unchanged.
- The retained `c722815` capture predates contract v1 and now displays as a
  legacy-unverified claim. Its signed bytes and export are unchanged.
- No new adapter, reversible network isolation, signer/authority migration or
  broker policy change. AUD-07 remains open beyond the guarded-instance claim.
- DRONA made zero provider calls; all analysis used the labelled offline fixture.

## Self-review checks

- No secret, token or private path added to source, tests or docs.
- Both trigger modes use the same approval path and the same dispatch function.
- No enforcement, approval or evidence-domain rule was weakened.
- Cleanup was verified against the daemon inventory before and after each run.
