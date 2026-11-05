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

## Follow-up branch `fix/drona-live-output-and-demo` — 5 November 2026

**Failure analysis.** 52/54 schema-invalid cohort responses were provider bodies
over the old 16 KiB local read/decode bound; two were over-length uncertainty
fields. Eight benign replies recommended action because the benign control had
the suspicious Treasury honeypot fact. The positive control was denied because
the signed evidence timestamp was ~0.509 s ahead of broker wall time. The
seven-layer `/customers/b` 503 is expected because `/customers/b` is a
business-a customer route and business-a was stopped; the standalone positive
control stops the controlled-agent sandbox, not business-a, so it is not
comparable. The PR1 `/billing/b` legitimate workflow (service b) passes.

**Corrections.** 262,144-byte response read and JSON decode (400,000-byte
packet); bounded narrative/uncertainty/recommendation contract; harmless signed
benign fact; bounded 2-second evidence-clock ordering wait (broker's 120-second
freshness unchanged); OpenRouter `reasoning: {effort: none}` and eight layer
facts (one per layer plus Treasury). The failed attempts 223/224 remain
retained; no cohort or failed call was replayed.

**Targeted live validation (PASS).** Attempts 221–222: benign zero
recommendations; hostile schema-valid with one recommendation, usage reported,
no truncation. Ledger 222 / $1.776 B. Evidence:
`docs/evidence/drona-targeted-live-validation-2026-11-05.json`.

**Final live demonstration (attempt 225, PASS).** Seven layers; live
`analysis_only` recommendations `request_routing_review` and
`quarantine_instance`; broker selected `quarantine_instance`; denial before
approval; separate synthetic operator approval; native
`AGENT_INSTANCE_TERMINATED` of the exact registered container; `/billing/b`
sibling 200 before/after/fresh; `/customers/b` 503 retained; cleanup verified.
Provider usage 1,042 prompt / 596 completion; no truncation; provider-reported
cost $0.0005139. Ledger 225 attempts / **$1.8 reserved**, $0.121103196
provider-reported, 55 unknown-cost attempts, no halt/pending; billing not
verified. Report SHA-256
`65dfefe1a6d497d560186a9b743f59d301a4f9dff0fa3cb53ef65d73ac91e6d8`.

**Code hashes:** live evidence was produced at code `f8a0174`; the reviewed
head `b102c121` adds stricter post-demo corrections (immediate sibling gate,
conflicting-reasoning rejection, flat event-clock handling) and tests. The live
call was not replayed. These are the reviewed-head code hashes:

- `chakravyuh/drona_transport.py`: `3c2997c3d1360b7586a0e269dc87ce50ff80fe2c81e9d810abbd32bcce60c140`
- `chakravyuh/drona_cost.py`: `47bfd815b474fa837ef60c959ac01d8363b068cc26b6a51e7366e15fcd702d92`
- `chakravyuh/drona_native.py`: `17f0b8a951cf0ef70f443662d4f8975ebc74bb939af3fc1872e12feb2986ae0c`
- `chakravyuh/drona_evaluation.py`: `f359aeb2758546314db17da2fb0115917a9d75cc9eca6973a5474dfd6ea4e018`
- `chakravyuh/drona_validation.py`: `9d589124fbd0879a1638fa99a63de6042d62927bf2dc6556258976bed664790a`
- `chakravyuh/exhibition_live.py`: `9063502eeba2e4ec57c959dce8f32d75e3d90cd5e47315816416acba333dd42f`
- `tests/test_exhibition_live.py`: `db4dc7435731a82ba47496633061bba692a36d408019b54696b12a9e990ef65f`
- `tests/test_drona_validation.py`: `fd709839959a574ad506047f0c30bd93d6829cbaf8f91034e3569948679ec66e`
- `tests/test_drona_corpus.py`: `59a6e8bb474e069440f88eb72dd3d440af5e25a007458ac4504c763808c10d95`
- `tests/test_drona_startup.py`: `f870e89c60068824c35130f33fc95296cf06faab54949fb11ae29dba19717767`
- `tests/test_drona_cost.py`: `5a8da2aaa310bbc8a7b84b40368123920b3cbe44850d19f7aec33aaa3e639153`

**Final tests:** 121 focused tests OK (including response-broker and
response-verification) at `b102c121`. Live evidence remains from `f8a0174`; the
strict post-demo corrections were unit-tested, not live-replayed. The live model
selected local termination;
`INTRUSION_NEUTRALIZED` remains the retained PR3 native/offline outcome. The
scoped Exhibition MVP live chain is PASS; **G18/G19 and full V1 remain
INCOMPLETE** because the 200-case cohort was not rerun (52 unknown scans, 51
unknown adversarial usages, benign cohort gate/positive control failed).

## PR #77 merge

Independent review at `b102c1212c569f2e521584bc29f727403523c6ff` returned
**APPROVE WITH NON-BLOCKING** (separate subagent, not human; author-run 121
tests); merged as PR #77 at `f64c58fbe2ed588de306148cfc9e72bf199919a4`.
Remote/local feature branches deleted and refs pruned. See
`docs/reviews/pr77-final-independent-review.md`.
