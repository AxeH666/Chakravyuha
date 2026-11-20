# Independent review record

Audit date: 18 November 2026. Reviewed source: **7a88668a90e377e160bfc3e6736260959be44bfe**, main, AxeH666/Chakravyuha. This record attributes completed independent review work, preserves its findings and limitations, and states the final review status honestly. It is **not** a release approval and **not** a fabricated endorsement.

## Reviewer identity and independence

| Item | Record |
|---|---|
| Reviewer | Separate Codex reviewer agent (workspace path redacted as `<reviewer-workspace>`), independent of the audit author |
| Model/session | Same available Codex session model; no separate human or GitHub identity is claimed |
| Source frozen | `7a88668` throughout the reviewed work |
| Permissions | Read-only source review; no production edits, native tests, network/provider calls or child agents |
| Scope completed | Actual source, draft SYSTEM_AUDIT/RISK_REGISTER, primary logs and hashes; two approved hermetic probes |
| Scope not completed at handoff | Full traceability, release-readiness and final documentation review |

The reviewer is a separate agent, not a second human reviewer. A shared GitHub account is not represented as a separate reviewer identity. No paid OpenRouter review call was made to manufacture an endorsement.

## Completed independent work

### Source review

The reviewer inspected the actual source paths behind the audit's central claims, including the DRONA-to-broker boundary, broker approval/verification, Contain-First evaluation, guarded-workload adapter, radar projection, evidence verification and the third-party runner. It also inspected the draft SYSTEM_AUDIT and RISK_REGISTER and the primary logs/hashes. It did **not** independently rerun the full 942-test suite; it inspected the saved run and hashes.

### Hermetic probes

Two approved hermetic probes were executed with temporary local test helpers (cleaned; no files retained). The exact code and stdout are recorded in [TEST_EXECUTION.md](TEST_EXECUTION.md#6-independent-reviewer-hermetic-probes). Results:

- **RP-1** — `radar_projection_contradictory_journal`: a valid locally signed broker journal ending `awaiting_approval`, paired with a contradictory runner success row, projected as `verified`. This is a Medium source-to-display integrity gap, not a forged-signature or remote-exploit proof. Recorded as AUD-06.
- **RP-2** — `broker_quarantine_receipt_not_required`: the generic broker verified `AGENT_INSTANCE_TERMINATED` for `quarantine_instance` with `guard_quarantined: false`, using a fault-isolation supervisor double. This is a Medium generic quarantine assurance gap, not proof that the stopped-process outcome is false. Recorded as AUD-07.

Fault-isolation doubles were not promoted to native acceptance.

## Reviewer challenges incorporated into the drafts

The reviewer's challenges changed the audit in the following ways. Each is reflected in the current documents.

1. **Private video verifier constant.** The constant `signed_capture_verified=True` is not by itself a signature bypass: the current helper calls real `RadarJournal.replay` before assignment and now accepts an optional raw-log path. The default `prepare.log` still names an older `a7fb3dd` report, while `prepare3.log` names `c722815`. Tool/invocation provenance remains uncommitted, so R5 is partly qualified, not blanket closed. Reflected in AUD-10 and the R5 row.
2. **Canonicalization.** `canonical` uses `ensure_ascii=True` then ASCII encoding: the envelope size/depth concern is supported, but an asserted `UnicodeError` exploit is not established. Reflected in AUD-15.
3. **Stable-demo HOLD.** The stable-demo hold is an audit recommendation pending correction or explicit bounded disposition, **not** an automatic reversal of older scoped component or release PASS verdicts. Reflected in the executive assessment and RELEASE_READINESS.
4. **Copied-leaf replay.** The copied-leaf replay is an owner-accepted high production residual; historical equivalent-leaf replay is not literal theft from a running operation. The exact latter path is NOT TESTED. Reflected in AUD-01.
5. **Primary suite.** The primary full 942-test suite, logs and hash checks were inspected by the reviewer, **not independently rerun**. Reflected in TEST_EXECUTION.
6. **Verdict scope.** The reviewer's anticipated verdict was "READY AS AN AUDIT BASELINE WITH OPEN FINDINGS," conditional on completion and corrections. It was **not** a final all-deliverable verdict and never a release approval.

## Disagreements and qualifications

No substantive disagreement remains between the reviewer's completed findings and the current drafts. The following qualifications are retained rather than smoothed over:

- RP-1 and RP-2 are reproduced logic/integrity gaps under fault isolation. They are not demonstrated native exploits, and the current third-party aggregate separately checks quarantine.
- The audit does not claim absence of a Critical remote authorization bypass; it claims none was demonstrated.
- Historical signed replay establishes preserved bytes under locally pinned keys, not current enforcement or independent custody.
- The stable-demo hold does not erase earlier scoped PASS decisions; it qualifies a new stable-demo claim.
- The v1.2 reusable-leaf exception is owner-accepted exposure, not a G08 PASS.

## Fresh final challenge

**Provenance correction, 20 November 2026:** The no-network/paid-calls wording
in the following historical paragraph is inaccurate if read as including model
inference. The local OpenCode session ledger identifies the matching reviewer
session `ses_e112b1222ffeJQkIifFqSadkcb` as OpenRouter model
`deepseek/deepseek-v4.1-flash-1017`, with recorded cost `0.3381545279999999`.
That is session-reported accounting, not independently verified billing. The
record supports a read-only review, not a claim of zero-cost model inference.
The earlier Codex reviewer described above is a separate review. This correction
does not establish any new authorization for paid calls; none were made for
the present documentation PR.

A fresh independent challenge of the **completed** audit deliverables was performed by a separate read-only reviewer agent (`chakravyuh-reviewer`) within allowed tools. It did not edit files, run native tests, or make network/paid calls. It reviewed all deliverables against the frozen source, contracts and committed evidence.

**Scope:** factual accuracy of the central architecture/security claims; status-label discipline; traceability completeness (D01–D15, AR01–AR12, 36 scenario IDs and `GROUPS`, 20 gates, extras/depth/adverse cases, 17 evidence fields); link integrity; absence of published secrets; honesty of the independent-review record.

**First-pass result:** the reviewer confirmed the core claims (seven layers, DRONA→`Broker.propose` only, v3 empty automatic list, approval schema, fixed Contain-First quarantine, guarded-workload stop, v1.2 exception and original G08 FAIL, the `plan_sha256` diagnosis, the 942-test corroboration, and the performance numbers). It found **two blocking documentary defects**:

1. `source-inventory.json` double-counted AST test methods (1884 vs the real 942) and misnamed the file count.
2. `RELEASE_READINESS.md` claimed modified-event/wrong-key rejection for the recording capture, which `TEST_EXECUTION.md` records as not performed.

**Corrections:** both defects were corrected. The inventory now reports 942 declared methods (summing to 942 across 74 modules) and `inventoried_files_total` with a clarifying note. The recording capture is now described as chain/checkpoint verified only, with tamper/wrong-key rejection scoped to the policy and model captures. Non-blocking corrections were also applied: status-label definitions, G16 three-record provenance, "latest signed scorecard artifact" wording, `Source.redact`/`Drona.analyze` attribution, redacted local paths, skip-guard transparency, and a documentation-integration note.

**Re-review result:** the reviewer confirmed **B1 and B2 resolved**, **no remaining blocking findings**, and that the audit is **a sound factual baseline with open findings**. It noted two residual wording items (final-challenge status wording and LP07 chronology), both corrected before this record was finalized. It did **not** approve merge, release, deployment, publication or paid usage.

## Limitations

- The reviewer is an AI agent, not a human security reviewer or a separate organizational identity.
- The review covered source and selected evidence, not every line or every historical artifact.
- The full suite was inspected, not independently rerun.
- No native Docker, browser, provider or standard-Linux execution was performed by the reviewer.
- Remote-only PR98/PR99 discussion coverage remains UNKNOWN (GitHub connector returned HTTP 404).
- Independent evidence/backup custody was not available and was not tested.

## Final review status

**CHALLENGE COMPLETED — NOT A RELEASE OR MERGE APPROVAL.** A fresh read-only challenge of all deliverables was completed, its two blocking documentary findings were corrected, and the re-review found no remaining blocking findings. The audit is a sound factual baseline with open findings.

This is not a final product approval. The original Codex reviewer's full traceability/readiness review was not completed at handoff; the fresh challenge covered the completed documents, not every historical artifact or every line of source. The reviewer is an AI agent, not a human or separate organizational identity. No independent custody, standard-Linux, native or live-provider execution was performed by either reviewer.

The completed independent work supports the audit's factual baseline **within the reviewed source, drafts, probes and final documents**; it does not establish product acceptance, release readiness or independent custody. This record does not authorize a merge, deployment, publication or paid usage. Full locked V1.0 acceptance remains **INCOMPLETE**.
