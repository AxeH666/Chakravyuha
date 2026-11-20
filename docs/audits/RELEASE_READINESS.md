# Release readiness assessment

Audit date: 18 November 2026. Source: **7a88668a90e377e160bfc3e6736260959be44bfe**, main. This is an audit recommendation, not a release approval, a new requirements baseline or an architecture redesign. It preserves the original locked gates and the owner-accepted v1.2 credential exception. Risk IDs refer to [RISK_REGISTER.md](RISK_REGISTER.md); executed checks are in [TEST_EXECUTION.md](TEST_EXECUTION.md).

## Verdict

| Question | Answer |
|---|---|
| Is there a working local synthetic security PoC? | **Yes.** Seven functional layers, independent authorization/Vault, native containment and signed evidence exist and have retained local evidence. |
| Is the full locked V1.0 acceptance complete? | **No.** G08/G12/G14/G16 are retained FAIL; eight gates remain unqualified in the V1 record; the latest signed scorecard is more conservative still. |
| Is it production ready? | **No.** Independent custody, production identity/key lifecycle, standard-Linux validation, general detection and capacity/availability qualification are absent or unproven. |
| Is a **stable demonstration release** ready now? | **Not yet.** It should remain on hold until the P0 items below are dispositioned. |
| Can a **narrowly described local demonstration** be shown honestly today? | **Yes, with explicit labels and disclosures.** It must not claim full acceptance, production readiness, live-model success or independent custody. |

The distinction matters: a credible component demonstration and a complete acceptance PASS are different outcomes. This audit does not convert one into the other.

## What can honestly be claimed now

These claims are supported by retained local evidence or by source inspection. They remain scoped to the stated fixture, source and environment.

- **Seven functional defensive layers exist and are observable.** `dashboard.LAYERS`, the per-layer modules and the signed exhibition artifact cover all seven. The audit's historical replay verified the signed layers and cohort without re-executing them.
- **Authorization is independent of DRONA.** Inspected paths show `drona.request_actions` reaches only `Broker.propose`; it has no shell, policy-write, key-export, target-registration, approval or direct runtime authority. Deterministic OPA/registry/Vault/broker controls continue when the model is unavailable.
- **Scoped resource access and an independent Vault are implemented.** One-use DB capabilities, durable effect receipts, Vault Transit `aes256-gcm96` non-exportable keys and exact-purpose decrypt paths exist, with retained native component evidence.
- **Native containment is real for defender-owned workloads.** Retained local evidence shows exact-owned container stops and remote protected-access denial, with an unaffected sibling in specified cases. Remote neutralization is access fencing, not remote process termination.
- **Signed evidence and tamper checks work in the executed scope.** Historical signature replay and chain/checkpoint verification passed for the policy, model and recording captures. Modified-event and wrong-key rejection were demonstrated for the policy and model captures; the recording capture's chain/checkpoint verified, but a modified-event/wrong-key test was not run on it.
- **The third-party demonstration is a controlled scenario, not a discovered exploit.** It starts from an owner-declared Docker-exec foothold, relays a Treasury request through the runner, and uses a synthetic operator approval. These labels are essential and are already published in the committed summary.

## Stable demonstration blockers (P0)

Resolve or obtain an explicit bounded disposition before calling a demonstration "stable".

| Priority | Risk | Blocker | Why it blocks a stable claim |
|---|---|---|---|
| P0 | AUD-09 | Full suite is red on `plan_sha256` | An all-tests-green release assertion is impossible while a real regression remains. The artifact is not tampered; the test compares a historical digest to a later plan. A reviewed test-only binding decision is needed. |
| P0 | AUD-06 | Radar can show `verified` from a contradictory runner row (RP-1) | A stable evidence-backed success claim needs source-to-display binding. Current producer captures are consistent, but the generic invariant is contradicted. |
| P0 | AUD-10 | Public evidence is not independently reproducible | Summaries are unsigned/redacted, aliases omit source maps, private tooling/reports depend on this workstation, and video QA defaults to an older raw report. A stable package needs a source-bound, hash-pinned recipe. |
| P0 | AUD-05 | Availability/performance envelope is not qualified | Retained G14/G16 failures and legitimate 503/drop risk mean a live demonstration can fail under load. A bounded operating envelope must be evidenced or explicitly disclosed. |

These are audit recommendations. They do not reverse older scoped component or exhibition PASS decisions; they qualify a **new stable-demo claim**.

## Conditional disclosures (may proceed with explicit labels)

These do not block a small, honestly labelled local demonstration, but they must be disclosed and must not be presented as solved.

| Risk | Disclosure required |
|---|---|
| AUD-01 | The v1.2 reusable Vault bearer window is owner-accepted exposure. A stolen internal leaf plus Vault reachability can repeat its exact action until native expiry or verified revocation. Original-v1 G08 remains FAIL. |
| AUD-02 | Approval in the demonstration is generated and auto-signed by the trusted runner. Separate keys do not create independent human authorization. |
| AUD-04 | The foothold is declared, not detected. Legitimate decoy access or denial can be mistaken for compromise; unseen in-scope abuse may produce no signal. |
| AUD-07 | The generic broker does not require `guard_quarantined` for `quarantine_instance`; the current third-party aggregate compensates. Do not claim the broker alone proves network quarantine. |
| AUD-08 | The Treasury request is runner-relayed; it is not proof that the foothold process opened the connection. Trigger identity is absent from the durable broker payload. |
| AUD-11 | Fixture TLS certificates are short-lived and raw local signing keys have no demonstrated production rotation/revocation/enrollment. |
| AUD-12 | Collector/journal/credential/runner limits can make the system unavailable; unknown work may need operator recovery. |
| AUD-13 | Results are WSL2/Docker Desktop; standard-Linux behavior is NOT TESTED. |
| AUD-16 | Unknown policy can fall back to DRONA attribution; partial/failed panel coverage is incomplete; a failed radar refresh clears the view until manual refresh. Early video overlay captions are a presentation risk. |
| AUD-17 | Provider endpoints/models, supply-chain vulnerabilities and remote-only review discussion were not qualified live. |

## Production blockers

Production use requires all of the following. None is satisfied by this audit.

1. **Independent evidence and backup custody.** Same-owner control of producer keys, logs, checkpoints and restore destinations defeats independent audit and rollback claims (AUD-03; FW-10/FW-20, PRs03/09).
2. **Production identity, signer and key lifecycle.** No per-human signer enrollment, approval accountability, key rotation/revocation or CA operations are demonstrated (AUD-02, AUD-11).
3. **General detection and safe autonomous response.** No unfamiliar-attack benchmark, no general telemetry ingestion, and no measured benign/hostile precision or false-containment rate (AUD-04; G12/G18 NOT TESTED/FAIL).
4. **Availability and capacity qualification.** G14/G16 remain FAIL; sustained retention, HA/SLO and recovery races are incomplete (AUD-05, AUD-12).
5. **Standard-Linux portability.** Critical isolation, containment and recovery repeats are NOT TESTED on a standard Linux host (AUD-13; PR25/FW-01).
6. **Reversible network-only containment.** The registered guarded workload actions stop the exact container; a general reversible quarantine/re-enable transaction is NOT IMPLEMENTED there (AUD-07).
7. **Complete security-action evidence.** Full G17 all-action reconciliation and off-system anchors are incomplete (AUD-14).
8. **Live external DRONA evaluation.** G18/G19/G20 live qualification is NOT TESTED; no new paid budget is authorized (AUD-08, AUD-14).
9. **Supply-chain and dependency assurance.** No CVE/image scan or production build attestation was performed (AUD-17).

## Known failures and unknowns

**Retained failures (not repaired, not hidden):**

- `test_adversarial_v1.CommittedEvidenceTests.test_committed_artifact_binds_contract_and_plan` — `plan_sha256` mismatch (AUD-09).
- G08 original-v1 — reusable-leaf replay accepted under v1.2, not a PASS (AUD-01).
- G12 — retained policy-v2 benign-mistake loss-of-access safety finding (AUD-04).
- G14 — legitimate workflow completion below 99% under load (AUD-05).
- G16 — protected p95 overhead far above 20% in both retained records (AUD-05).
- Historical dashboard/UI reconciliation probe failure and retained startup failure (AUD-10, AUD-16).

**Unknowns:**

- Remote-only PR98/PR99 discussion coverage (GitHub connector returned HTTP 404).
- Exact copied-from-operation Vault leaf path (historical equivalent-leaf replay only).
- Fresh video decode/visual review (hash re-verified; decode NOT RUN).
- Standard-Linux behavior, independent custody, live provider compatibility and current-head full acceptance.
- Whether any unexecuted path contains a vulnerability; absence of a demonstrated Critical remote bypass is not proof of absence.

## Priorities

1. **Disposition AUD-09** with a reviewed test-only binding decision that preserves the signed artifact and the retained failure.
2. **Fix or explicitly bound AUD-06** so success displays cannot contradict a signed journal.
3. **Publish a reproducible evidence package** (AUD-10): source-bound recipe, exact input hashes, raw-report selection and retained failures.
4. **Define and rehearse a bounded demonstration envelope** (AUD-05) with parallel legitimate work, retaining every failed sample.
5. **Keep AUD-01/AUD-02/AUD-08 disclosures prominent** in every demonstration and document.
6. **Plan the requirements-document phase** using this audit as factual input: reconcile owner decisions and original-v1 versus v1.2 exposure, and separate prevention, observation, detection, authorization, execution and verification.

## Documentation integration status

**20 November 2026 update:** This documentation change indexes the audit in
`docs/README.md` and registers AUD-01–AUD-17 in `Future Work.md`. The following
paragraph records the earlier state at the time of the audit; it does not describe
the status of this documentation change or constitute approval of a merge.

These audit documents are **uncommitted, provisional audit outputs**. They are not yet indexed in `docs/README.md`, and the AUD-01–AUD-17 deferred items are not yet registered in `Future Work.md`. This audit deliberately changed no file outside `docs/audits/`, per the task boundary. Before any merge or publication, the owner should decide whether to index these documents and record the deferred AUD items in their owning records. Until then, this register must not be treated as an approved or merged project record.

## What this assessment does not do

- It does not write a new requirements baseline, redesign the architecture or waive any locked gate.
- It does not authorize implementation, deployment, publication, paid calls or a merge.
- It does not upgrade any historical component result to current-head acceptance.
- It does not claim production security, universal detection or independent custody.
- It does not turn the owner-accepted v1.2 exception into a G08 PASS.

Full locked V1.0 acceptance remains **INCOMPLETE**.
