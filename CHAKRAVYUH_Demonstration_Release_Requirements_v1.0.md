---
title: "CHAKRAVYUH — Demonstration Release Requirements"
subtitle: "Seven-layer behavior, ChakraView evidence, and release acceptance"
author: "Project working draft"
date: "20 November 2026"
version: "Proposed v1.0 | Owner review required"
---

> Historical v1.0 proposal. The owner subsequently approved the
> [v1.1 requirements](CHAKRAVYUH_Demonstration_Release_Requirements_v1.1.md) and
> implementation plan on 20 November. See the [decision ledger](pending_answers.md#20-november-2026--demonstration-release-v11-approval-and-constraints).


> **Status: PROPOSED — NOT APPROVED FOR IMPLEMENTATION.** This document defines a smaller **demonstration release**. It does not replace the locked CHAKRAVYUH V1.0 specification, change its G01–G20 thresholds, close existing failures, authorize policy changes, or claim production readiness.

**Evidence basis.** Comprehensive audit of repository source `7a88668a90e377e160bfc3e6736260959be44bfe` (18 November 2026), including `CHAKRAVYUH_SYSTEM_AUDIT.md`, `SECURITY_REQUIREMENTS_TRACEABILITY.md`, `RISK_REGISTER.md`, `RELEASE_READINESS.md`, `TEST_EXECUTION.md` and `INDEPENDENT_REVIEW.md`. Subsequent documentation corrections in PR #101 were reported as merged at `071e8b7`; this proposed release document does not constitute a fresh source-code audit of that commit.

# 1. The decision in plain language

We want to demonstrate a working cyber-defense system, not an attractive animation and not an unfinished enterprise product. A viewer should be able to see **all seven defenses doing real work**, open their **actual evidence** in ChakraView, and then watch a **controlled compromise lead to correctly authorized, target-specific containment** while an unrelated application continues working.

**What “strong and reliable” means here:** real controls; honest status; repeatable runs; no wrong-target action; verified outcomes; ordinary work preserved inside an explicitly measured demonstration envelope. It does **not** mean universal detection of unknown hackers, high availability at enterprise scale, or immunity to a compromised host.

**Two demonstrations, not one artificial sequence:**

1. **Seven-layer proof tour.** Run an appropriate positive and negative controlled test for each defensive function. A layer shows PASS only after its own verification.
2. **Integrated incident.** Show a real guarded test workload, controlled foothold, signed observation, deterministic Contain-First proposal, broker refusal before approval, **synthetic** operator approval, exact-workload stop, native outcome verification, sibling availability, and **post-containment** DRONA analysis.

The seven layers are complementary protections. **Do not present them as seven compulsory network hops or imply that one attack exercises every layer.**

# 2. Release boundary and non-goals

## In scope

- The existing Windows + WSL2 + Docker Desktop local test environment, with a pinned source revision and reproducible fixture setup.
- All seven functional protections already identified in the audit, each tested and observable through ChakraView.
- The existing registered guarded workload and an unrelated sibling application; genuine native security observations and outcomes.
- Deterministic security rules, DRONA's bounded analysis, independent broker checks, signed local evidence, required approval, and exact-target enforcement.
- Negative cases, normal-user controls, failure states, test evidence, reproducible replay, and an official final recording **after** acceptance.

## Explicitly not claimed or required for this milestone

- Discovering an unknown exploit in an arbitrary third-party application or continuously monitoring every external application.
- Independent human authorization in the current synthetic runner; actual independent custody or production key lifecycle.
- General reversible network-only isolation and safe re-enable; current guarded-workload `quarantine_instance` and `stop_instance` both stop the exact instance.
- Standard-Linux, Kubernetes, VM, arbitrary-app integrations, adapters, HA, certification, or full locked V1 acceptance.
- A successful live DRONA/provider call, AI-led automatic shutdown, or permission for new paid provider calls.
- Claiming original-v1 G08, G12, G14 or G16 PASS; the accepted v1.2 reusable Vault leaf window remains a recorded exposure.

# 3. Architecture — who is responsible for what?

| Component | Simple job | Cannot be allowed to do |
|:--|:--|:--|
| **Seven defenses** | Enforce specific limits, expose verified events and protect resources. | Claim a general intrusion detector exists merely because rules reject a request. |
| **DRONA** | Read bounded evidence, investigate patterns and recommend a finite action. | Approve actions, change policies, register targets, execute containment, or assert its analysis is native evidence. |
| **Contain-First rules** | Recognize the already-defined signed conditions and propose action without waiting for AI. | Invent targets, bypass the broker, or claim to discover an unknown exploit. |
| **Independent broker** | Check the precise target, evidence, current authorization, policy and required approval. | Treat model prose or an unverified dashboard label as authority. |
| **Operator approval** | Supply the required authorization for disruptive response. | Be described as a real human's independent decision when generated by the demonstration runner. |
| **Enforcement + verifier** | Apply the approved action only to the registered target and independently check its effect. | Turn a command return code into an unsupported “verified containment” claim. |
| **ChakraView** | Display authenticated events, decision provenance, uncertainty and tested outcomes. | Infer success from contradictory unsigned summaries, stale data or decorative animation. |

**Decision order for current policy-triggered demonstration:** bounded signed observations → fixed rule qualifies → broker checks and refuses pre-approval → synthetic signed operator approval → exact target action → fresh native verification → DRONA analysis afterward. The model-triggered path is a separate mode, not a substitute for these safeguards.

# 4. Seven layers — plain-language guide and testable requirements

## Layer 1 — Poisoned Treasury

**In simple language:** Put believable fake information or fake credentials in a controlled location. If someone reaches or reuses them, record what happened. A fake credential must never open the real vault.

**What exists according to the audit:** Tagged synthetic data, controlled Treasury access, signed events and exact fake-token reuse recognition. This is not a universal data-leak detector; merely opening a decoy does not prove malicious intent.

**Required demonstration (L1-01 to L1-04):**

- **L1-01:** A permitted test session can receive only an explicitly authorized synthetic or mixed view; real protected data remains subject to authorization.
- **L1-02:** Reusing a known planted token produces a traceable, signed event. An unknown or unattributed token must not be promoted to a named attacker or authorized containment target.
- **L1-03:** A planted credential fails to authenticate to genuine protected resources.
- **L1-04:** ChakraView shows the test session/target, decoy-versus-real data classification, observation source, event ID and signature-check result. It labels authorized decoy access as **an observation, not proof of compromise**.

**Negative control:** A normal authorized user can continue permitted business access, and a fake credential opens no protected resource.

## Layer 2 — Escape Barrier

**In simple language:** Even if an application is compromised, it should not be free to contact anything on the network. Forbidden destinations are blocked; explicitly permitted dependencies still work.

**What exists:** Native finite nftables enforcement and guard observations for the controlled Linux/container namespace. This is not proof of arbitrary enterprise network coverage. General reversible broker-managed isolation is not yet present.

**Required demonstration (L2-01 to L2-04):**

- **L2-01:** A controlled forbidden outbound connection is denied by actual network enforcement, with an independently observed counter or readback.
- **L2-02:** An explicitly permitted connection succeeds before and after the negative test when policy permits it.
- **L2-03:** The displayed network enforcement mode reflects observed native state; a container stop must not be mislabeled as a completed reversible network-only isolation.
- **L2-04:** ChakraView displays workload identity, destination class, attempted/allowed/denied result, guard verification and source evidence.

**Negative control:** A wrong-target guard or unowned container cannot be changed by the test runner's targeted operation.

## Layer 3 — Pressure Shield

**In simple language:** Keep a burst of traffic or an overactive process from exhausting the machine. But don't make the ordinary application unusable while defending it.

**What exists:** Rate/concurrency bounds, resource budgets and container limits. Audit-retained G14 and G16 failures show that acceptable normal-user capacity and overhead are **not** established generally.

**Required demonstration (L3-01 to L3-04):**

- **L3-01:** A controlled burst or resource-pressure case reaches a defined limit and is refused, throttled or constrained as designed, with measured native/application evidence.
- **L3-02:** A concurrent ordinary user workflow remains successful **within an explicitly frozen, measured low-load demonstration envelope**.
- **L3-03:** Capture requests, successes, denials, unexpected errors, latency and resource observations; failed requests cannot be omitted from summaries.
- **L3-04:** ChakraView distinguishes **intentional throttling** from **unintended legitimate-service failure**; it never describes G14 or G16 as passed merely because the small demo works.

**Negative control:** Ordinary, below-limit requests should not trigger containment or unexplained failure. Define the exact workload and thresholds before the release rehearsal, not afterward.

## Layer 4 — Trap Chamber

**In simple language:** Put an untrusted application in a restricted room. It can perform allowed work but cannot simply read host secrets or control Docker.

**What exists:** Non-root/read-only/capability/seccomp/resource controls, isolated namespaces and signed exact-owned lifecycle descriptors. These constrain a container; they do not prove resistance to kernel exploits or hostile host administration.

**Required demonstration (L4-01 to L4-04):**

- **L4-01:** The controlled workload starts with its declared confinement profile, verified from actual runtime settings.
- **L4-02:** Controlled attempts to access a forbidden mount, privileged capability, host secret or Docker socket are denied or the sensitive resource is absent, with evidence of the attempted condition.
- **L4-03:** A reset or stop targets only the registered, exact-owned workload; stale or substituted identity is rejected.
- **L4-04:** ChakraView shows verified container identity, confinement properties, test result, and whether the workload is running, exited or unknown.

**Negative control:** A benign, authorized application operation still works within the sandbox.

## Layer 5 — Hall of Mirrors

**In simple language:** Certain test sessions enter a believable fake world of files, pages and relationships. They can explore it without gaining access to real business assets.

**What exists:** Seeded/versioned synthetic worlds, explicit session eligibility, coherent routed content and separate tagged stores. The audit did not establish general decoy believability or attacker engagement.

**Required demonstration (L5-01 to L5-04):**

- **L5-01:** An explicitly eligible test session receives a coherent synthetic view; related objects remain consistent across its bounded session.
- **L5-02:** An ineligible/ordinary session is not silently redirected to an unauthorized fake or real resource.
- **L5-03:** A broken/expired synthetic route fails safely instead of falling back to exposing genuine protected data.
- **L5-04:** ChakraView shows route eligibility, synthetic-world version, request/result and evidence; it never implies that an existing attacker shell was physically moved into another container.

**Negative control:** Real protected records remain inaccessible to the decoy session outside their authorized scope.

## Layer 6 — Rotating Gates

**In simple language:** Issue limited entry passes, check them again when needed, and revoke or rotate them. A pass for one user or resource must not open another.

**What exists:** Session scopes, family/principal epochs, expiry, revocation, renewal and bounded route/world version transitions. The owner-accepted v1.2 reusable Vault leaf can still repeat its exact internal cryptographic operation briefly if stolen; original-v1 G08 remains FAIL.

**Required demonstration (L6-01 to L6-04):**

- **L6-01:** Correct credentials and permitted resource/action combinations succeed; expired, wrong-scope or revoked credentials fail.
- **L6-02:** Rotation/renewal preserves coherent authorized behavior; old credentials cannot renew protected access outside their allowed exception.
- **L6-03:** Revocation has native/registry evidence and a protected follow-up denial; do not imply data already delivered is clawed back.
- **L6-04:** ChakraView shows scope, expiry/epoch or generation, revocation event, actual authorization result and the v1.2 exception where relevant.

**Negative control:** An unrelated valid principal continues its allowed workflow after another family's credentials are revoked.

## Layer 7 — Silent Watchman

**In simple language:** Keep a trustworthy incident diary: what happened, who reported it, when, and whether anyone changed the record later.

**What exists:** Signed and hash-chained bounded evidence, authorized producers, receipts, sequence/previous-digest checks and local replay. A signature authenticates a producer's *statement*; it does not prove that producer is honest or that a general intrusion detector exists.

**Required demonstration (L7-01 to L7-04):**

- **L7-01:** Events from the controlled tests have correctly verified source signatures, order/chain and pinned checkpoint for the published capture.
- **L7-02:** Mutating an event, presenting the wrong public key or introducing a missing/invalid link causes the verifier or display to reject/mark the evidence unverified, not declare success.
- **L7-03:** Missing, delayed, contradictory or unavailable telemetry is shown as **unknown/incomplete**, never “no attack detected.”
- **L7-04:** ChakraView displays event ID, origin/producer, relevant timestamp, signature/chain verification, source limitations and evidence download/verification reference.

**Negative control:** A valid historical signature is not treated as current live authorization or independent off-machine custody.

# 5. ChakraView requirements — the operator must see the truth

**UI-01 — Seven real layers.** Show exactly seven named functional layers and DRONA separately at the center; Vault may be represented separately. Layer animation or color must follow verified data, not fabricated transitions.

**UI-02 — Click-through evidence.** Every tested layer opens a panel with: target/workload, controlled action, source, observed result, check status, timestamp/freshness, evidence ID/checkpoint, and limitations. Do not display secrets or raw credentials.

**UI-03 — Honest statuses.** Support at least: `NOT_TESTED`, `IN_PROGRESS`, `VERIFIED_PASS`, `VERIFIED_FAIL`, `PENDING_APPROVAL`, `UNKNOWN`, `EVIDENCE_INVALID`, and `DISCONNECTED`. These represent **test or incident evidence states**, not a global guarantee of safety.

**UI-04 — No contradictory success (AUD-06).** A runner's summary cannot override a conflicting signed broker journal. Required fields, request/policy/target/incident, action and actual verification must agree. Missing/invalid/partial data must prevent `VERIFIED_PASS` and show why.

**UI-05 — Correct attribution.** Clearly label `deterministic-policy`, `DRONA recommendation`, `synthetic approval`, `offline DRONA analysis`, and `native verification`. Unknown provenance must not default to a DRONA decision.

**UI-06 — Correct containment language.** Only claim `instance terminated` when the registered runtime actually reports it stopped and the required protected follow-up checks pass. Claim `network quarantine verified` only when that specific network state was verified; the existing generalized broker gap (AUD-07) must not be hidden.

**UI-07 — Normal-user impact.** Display the sibling application's tested request status/availability and record any failed legitimate workflow. An HTTP 200 at a checkpoint does not prove all dependencies are healthy.

**UI-08 — Resilience.** On disconnected, stale, missing, partial or invalid evidence, show unknown/error and allow safe recovery; do not freeze on a previous green success.

# 6. Decision, authorization, containment and verification

**SEC-01.** DRONA can propose but cannot directly enforce, approve, register a new target, write policy, access private signing keys or reinterpret failed verification as success.

**SEC-02.** Known forbidden operations remain denied by deterministic controls when DRONA is unavailable, malformed or incorrect. This does not force automatic shutdown of an application.

**SEC-03.** A disruptive action must name one exact, currently registered target. Broker verification must check required signed inputs, proper scope, freshness, policy and approval. Wrong-target, stale, forged, replayed-for-different-target and preapproval attempts fail.

**SEC-04.** The demo's operator approval is synthetic and must always be labeled. No “human approved” claim until genuine independent enrollment/authority is implemented and tested.

**SEC-05.** Containment result is derived from actual native observations and required post-action access/handle checks, not a request submission, model output or UI claim. Keep ambiguous/partial results visibly pending or unknown.

**SEC-06.** The current `--trigger policy` sequence must visibly place DRONA's offline analysis **after** containment. `--trigger model` remains separate and does not promise an AI decision will initiate containment.

**SEC-07.** Distinguish **prevention** (denied action), **observation** (saw event), **detection** (defined predicate), **recommendation**, **authorization**, **execution**, and **verification** in code, evidence and UI language.

# 7. Reliability and demonstration acceptance

These are **proposed local demo criteria** requiring owner approval. They are deliberately separate from, and do not waive, G01–G20 locked acceptance targets. Record the source revision, host/runtime, test scripts and an agreed load envelope **before** executing acceptance.

| ID | Proposed acceptance check | Evidence / pass condition |
|:--|:--|:--|
| **ACC-01** | Seven-layer coverage | Every L1–L7 requirement is linked to a test and genuine ChakraView evidence; each layer has at least one normal-operation and one denial/fault control. |
| **ACC-02** | Repetition | **Candidate:** at least three independent executions per layer and five end-to-end containment runs across at least two freshly prepared fixtures. All named mandatory assertions PASS. Report every attempt, including failures. |
| **ACC-03** | Wrong-target safety | Zero unauthorized, wrong-target or preapproval disruptive actions in the defined negative test set. If any occur, release FAIL. |
| **ACC-04** | Unrelated service preservation | For every integrated run, registered sibling container remains running and its named protected workflow returns the expected result before and after containment. Report scope and any other affected dependency. |
| **ACC-05** | Truthful ChakraView | Contradictory signed journal versus runner summary, missing checks, invalid signature, unknown trigger source, partial native verification and stale/disconnected states **never** show verified containment. |
| **ACC-06** | Bounded stability (AUD-05) | Freeze a low-load workload/concurrency/request-rate envelope; measure normal request success, expected throttles, unexpected errors, p95 and resource limits. No unexplained legitimate-service failures in the acceptance runs; the prior G14/G16 failures remain disclosed. |
| **ACC-07** | Test-suite integrity (AUD-09) | The full suite must have an explicitly reviewed disposition of the historical plan-binding mismatch. Prefer preserving the signed artifact and correcting only the test's intended historical-vs-current invariant; never rewrite prior evidence or silently suppress the failure. |
| **ACC-08** | Reproducible evidence (AUD-10) | A fresh reviewer can verify source revision, public test inputs, event-chain/signature/checkpoints, action result, exact run/capture hashes and the chosen report through a documented redacted procedure without secret keys or undocumented local paths. |
| **ACC-09** | Cleanup | No demo-owned containers/networks/artifacts left running/leaked; pre-existing or unowned resources remain untouched. Record uncertain cleanup as unknown. |
| **ACC-10** | Review and official video gate | Independent security/QA review of current release head reports no unresolved demo-blocking issue. Only then record and verify the final video with the same pinned build and honestly labeled narrative. |

**Non-negotiable failure policy:** No averaging away an unauthorized action, incorrect success projection, evidence mismatch or unexpected sibling outage. Any mandatory failed assertion makes that run FAIL, even if a later retry passes.

## Four immediate audit blockers, translated to work

| Audit finding | Required release outcome |
|:--|:--|
| **AUD-06 — Radar contradiction** | A contradictory or incomplete signed-source projection cannot render verified success; negative tests and browser proof exist. |
| **AUD-09 — `plan_sha256`** | Reviewed historical-artifact binding decision, regression test soundness, original signed bytes preserved, and full-suite status honestly reported. |
| **AUD-10 — Reproduction** | Source-bound, redacted, independently executable verification recipe and signed-capture/hash inventory. |
| **AUD-05 — Capacity/availability** | Frozen low-load demo envelope, repeated legitimate controls, exact metrics and transparent statement that full G14/G16 still fail. |

Additional finding **AUD-07** (generic quarantine verification) must be corrected before claiming generic broker-proven network isolation; for this demo, make the more limited **exact-workload termination** claim only when the third-party native aggregate passes all required checks. **AUD-01** (v1.2 reusable leaf), **AUD-02** (synthetic approval), **AUD-08** (runner-relayed Treasury request) and **AUD-13** (WSL2-only) remain required disclosures.

# 8. What viewers will actually see — demonstration storyboard

## Part A — Seven-layer proof tour

1. Launch ChakraView showing seven layer names, DRONA in the center, test target and current capture source.
2. For each layer, trigger its **authorized controlled test**. Display real result, positive control, negative control, signed evidence where relevant, and its measured PASS/FAIL/UNKNOWN status.
3. Open the detail panel to show precisely what was prevented or observed; do not light unrelated rings merely for effect.
4. Deliberately show one harmless invalid/partial-evidence example in a separate test view so the audience sees the system refuses to claim success without proof.

## Part B — Integrated incident

1. Show guarded **test application A** and unrelated **application B**, both serving expected requests.
2. Declare a **controlled foothold** in application A; clearly label it as test setup, not autonomously discovered exploitation.
3. Relay the signed Treasury observation through the **trusted runner**; display the true observation origin.
4. Fixed Contain-First predicate qualifies the known case; broker records a proposal but **refuses execution without approval**.
5. Supply a **synthetic locally signed operator approval**, labeled as such.
6. Execute action on **exact registered application A**. Native verification confirms the stopped process/container and required protected-access follow-ups.
7. Confirm application B still runs and serves the specific expected workflow. Show any limitations honestly.
8. Present DRONA's **post-containment offline analysis**. Its narrative is not shown as the authorization or enforcement source.
9. Replay/export the signed incident evidence, capture hashes, passing checks and retained limitations in ChakraView/verification report.

## Part C — Official recording

Record the finished accepted build only. The video is **presentation evidence**, not a replacement for signed event/native verification. Show environment, source version, controlled/synthetic labels, checkpoints, final results and unresolved limitations. Verify the recorded file decodes and its digest matches the release record.

# 9. Deferred work — not a blocker for this demo claim

- General unknown-attack discovery and validated detector precision/recall across unrelated real applications.
- Production per-human approval identities, key rotation/revocation and independent evidence/backup custody.
- General reversible network-only quarantine + audited restore/re-enable.
- Enterprise load targets, HA, full G01–G20 qualification, standard-Linux portability, Kubernetes/VM support, or arbitrary app adapters.
- Full supply-chain attestations and live provider-accuracy cohorts without a separately approved budget.

These remain open risks or future milestones; they cannot be marketed as implemented. **Reusable observation/enforcement adapters come after the accepted final demo.**

# 10. Approval checklist and next handoff

- [ ] Owner confirms the demonstration scope and the distinction from locked V1 acceptance.
- [ ] Owner approves or adjusts proposed repetition count and frozen low-load envelope **before** tests.
- [ ] Reviewer checks every requirement against current source paths; mark existing/partial/missing explicitly.
- [ ] Each requirement is mapped to implementation location, evidence ID and executable test before work begins.
- [ ] Four P0 audit findings have explicit resolution or bounded release disposition.
- [ ] Implementation is split into focused PRs; no security-policy/crypto changes without separately reviewed justification.
- [ ] Acceptance is executed on a frozen release commit, with all failed runs retained.
- [ ] Independent review passes the scoped release; official recording follows.

**Recommended next action:** review and approve this requirements baseline, then issue an **implementation-planning** prompt to Codex/OpenCode to map gaps to small PRs. Do not tell the coding agent to “implement the judiciary analogy” or to invent new architecture.

# Source references

1. `docs/audits/CHAKRAVYUH_SYSTEM_AUDIT.md` — seven-layer implementation, trust boundaries, detection and evidence limitations.
2. `docs/audits/SECURITY_REQUIREMENTS_TRACEABILITY.md` — existing locked decisions D01–D15, AR01–AR12, scenarios and gates G01–G20.
3. `docs/audits/RISK_REGISTER.md` — AUD-01 through AUD-17 and PR98/PR99 residual findings.
4. `docs/audits/RELEASE_READINESS.md` — stable-demo P0 items versus production blockers.
5. `docs/audits/TEST_EXECUTION.md` — 942-test run, `plan_sha256` diagnosis, replay results and not-run scope.
6. `docs/audits/INDEPENDENT_REVIEW.md` — attributed review, contradiction/quarantine probes and limitations.
7. Locked spec and v1.1/v1.2 amendments referenced in the audit remain authoritative over this proposed document.
