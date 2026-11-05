# Live DRONA recovery and Exhibition chain — self-review

**Date:** 5 November 2026  
**Branch:** `drona/openrouter-live`  
**Status:** self-review only; independent review of the final pushed head is still required.

## Scope

1. The reviewed host-port preflight in `chakravyuh/drona_native.py` and the
   two-prior pre-case transition in `chakravyuh/drona_cohort.py` (author hashes
   `5968d40…`, `7ed7cd4…`, `0417fd6…`, `6aebb30…` for the four production files).
2. A new one-shot live exhibition chain in `chakravyuh/exhibition_live.py`:
   seven real layer effects/denials → bounded runner-signed projections → one
   live DRONA assessment → evidence-bound recommendation → existing broker →
   separate synthetic operator signature → fresh native verification.
3. Focused hermetic tests in `tests/test_exhibition_live.py`.

## Review findings addressed during self-review

- The live chain cannot execute a model request before an operator signature;
  `_execute_chain` calls the broker's unsanctioned execute path first and raises
  if the state becomes `executed`/`verified`.
- `AGENT_INSTANCE_TERMINATED` requires a native stopped observation of the
  registered container plus a healthy sibling and a denied compromised read;
  `revoke_family` is labelled `INTRUSION_NEUTRALIZED` and never claims a process
  kill.
- A failed/absent seven-layer effect or denial withholds the paid assessment
  before any provider call. The model call itself is exactly one attempt; there
  is no retry.
- The live chain reuses the existing guarded-target/broker/verifier path; it
  does not add a new authorization or containment boundary.
- The offline fixture mode is labelled `OFFLINE_FIXTURE`; it uses no ledger or
  provider and cannot be cited as live acceptance.

## Tests run on the working source

```sh
.venv/bin/python -m unittest tests.test_drona_cohort tests.test_drona_startup \
  tests.test_backup_store tests.test_drona_evaluation tests.test_drona_corpus \
  tests.test_credential_capacity tests.test_exhibition_live
# 78 tests OK
```

The earlier focused-suite failure (two nondeterministic overlap tests) remains
retained; the correction changed only test-double timing.

## Limitations / not claimed

- The host-port preflight is a bounded setup probe, not a permanent reservation;
  a later bind conflict is still a failure. It explains the observed Docker
  Desktop excluded-port failure, not the earlier startup failure or the original
  Vault 503.
- The three-start unpaid qualification was run while source changed; it is not
  an exact final-head acceptance run.
- The live exhibition's seven layer facts are runner-signed projections, not
  independently custodied raw evidence. Only the Treasury event can create
  broker authority; non-Treasury model citations are denied by design.
- The operator signature is a local synthetic key, not a human approval.
- The model may return no actionable recommendation; that outcome is retained
  as INCOMPLETE, not retried.
- Provider billing is not verified; the reservation ledger is the enforced
  bound.
- Standard Linux, independent evidence custody and the full locked V1
  scorecard remain separate open requirements.

## Evidence

- `docs/evidence/drona-openrouter-host-port-failure.json`
- `docs/reviews/drona-host-port-preflight-review.md`
- Private startup qualification:
  `.local/drona/startup-qualification-1793863169689781522.json`
  (SHA-256 `4cf6f97de70fd75eada62d07e09d21eeac8513b6eb047dd430947d6bab9a1430`)
- Retained pre-case reports:
  `.local/drona/openrouter2/evaluation/cohorts/e9df678c60f942b184332611a3dacb49/run-1793858433051071723.json`
  and
  `.local/drona/openrouter2/evaluation/cohorts/beba2d48bce04aec852ce62d9f26ab33/run-1793863063228487966.json`
- Original partial cohort:
  `.local/drona/openrouter2/evaluation/run-1793857164456045844.json`
