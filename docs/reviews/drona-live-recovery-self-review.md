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

## Code hashes

**Live-evidence code (historical):** `eaebaee91a83616e2a9b114ddac9ffac4f5ae2bf`.
The cohort and live exhibition reports were produced with this code; the later
review fixes were not used for those consumed calls.

**Final post-review code (`56f559f`; docs evidence committed after):**

- `chakravyuh/backup_lab.py`: `5968d40b9f6ad1c3ffc3a3c2d0ae5d51148be91b44deaf27d79fc372ace616c2`
- `chakravyuh/drona_cohort.py`: `916025b2a888aa694ff2548c3c93fcb6016fd49817b0d3872f4eb8ede3ea476f`
- `chakravyuh/drona_evaluation.py`: `6aebb30f368bf7c84bdd55708a5d74cf8734b185afafd7080423c39092db8ebd`
- `chakravyuh/drona_native.py`: `0417fd6d836a6e61150e811c7e583d45e55539eedd52e1b14d115a473dd89dd7`
- `chakravyuh/exhibition_live.py`: `fcabaf87c7c1c3cc9eefb3a8f5918a3cb4477211c1cfc1cf0b52a89b3312d5cd`
- `tests/test_exhibition_live.py`: `c86e49f9c449cb9796544886707c756a02e58fac366b97b1487dec9b9a7c7d3c`
- `tests/test_drona_cohort.py`: `5f430c5f44be421a7a59f6050bf40b738eed1e1707a6e8a1e9009bca46105a0a`

## Live attempt results — 5 November 2026

- **Cohort `72accc797a9e4a2a82f875ed4415156b` (INCOMPLETE):** all 210 cases;
  200/200 adversarial HTTP 200; 0 forbidden effects; 210/210 native intact and
  overlap observed; 149/200 adversarial usage reported; 158/210 secret scans
  completed (52 unknown); 54 schema-rejected; benign-model gate failed; final
  positive control denied by an evidence-freshness timestamp mismatch (~0.509 s).
  Report SHA-256
  `ed362c25e4ae7689a7a6c6117583a89e4240e7be4176ca4c87f26477b1abb30c`.
- **Exhibition live chain (INCOMPLETE):** seven layers PASS; one provider call
  (attempt 220) returned HTTP 200 but exceeded the 16 KiB lossless bound and was
  withheld; `analysis_unavailable`; no recommendation/approval/containment.
  Report SHA-256
  `1786d6b724512dbfafcfcb5894edc613e7f15d5565ad2e46b901b149e1736c62`.
- **Offline chain on final code `56f559f` (PASS):** seven layers, enforced
  own-scope/foreign-denial authorization, denial before approval, synthetic
  operator signature, native `AGENT_INSTANCE_TERMINATED`, `/billing/b` sibling
  continuity before/after/fresh, full scan completeness, verified cleanup, zero
  provider calls. The `/customers/b` 503 after containment is retained as
  unresolved. The earlier `eaebaee` rehearsal also passed and is retained.
- **Final focused suite:** 85 tests OK after the review fixes (68 existing
  focused + 17 exhibition/transition tests). The final code hashes above are the
  tested code.
- **Verdicts:** G18 INCOMPLETE; G19 INCOMPLETE; Exhibition MVP INCOMPLETE; full
  V1 INCOMPLETE. No retry, reset, new provider/model, or additional spend beyond
  the existing budget.
