# CHAKRAVYUH post-Package-6 remediation guide

> Historical execution guide. Later remediation, frozen-cohort failures and
> PA-29 are reconciled in the [implementation ledger](IMPLEMENTATION_PLAN.md),
> [issue register](CHAKRAVYUH_Demonstration_Issue_Register_v1.4.md#o--reconciliation-on-25-november-2026)
> and [current overview](docs/project-overview.md). The current owner request
> authorizes this documentation PR, its reviewed merge and branch cleanup.

This guide carries the approved remediation plan into an OpenCode session. Read it at startup, before opening each PR, and when resuming from a handoff. Implementation starts when the owner sends the launch prompt or otherwise authorizes it. The planning baseline was `main` at `6e11c20`, with PRs #102–107 merged. Verify the actual state at the start of each session.

## Contents

- [Start or resume](#start-or-resume)
- [Workflow for each PR](#workflow-for-each-pr)
- [Five-attempt stop rule](#five-attempt-stop-rule)
- [Remediation order](#remediation-order)
- [Characterization, acceptance and release](#characterization-acceptance-and-release)
- [Checkpoint and handoff](#checkpoint-and-handoff)

## Start or resume

1. Verify local and remote `main`, the working tree, worktrees, open remediation PRs and their exact heads. Preserve owner drafts and unmerged work. If native work is already in progress, identify the task-owned process, lease, fixture and latest attempt before acting.
2. Read the repository rules, original issue register, demonstration requirements and implementation plan, plus the owner decisions. Consult the relevant locked spec, decision log, amendments, audit and independent reviews before changing affected behavior. Treat the register as a historical intake record and check live source and retained evidence before reopening an issue. [AGENTS.md](AGENTS.md) · [Issue register v1.4](CHAKRAVYUH_Demonstration_Issue_Register_v1.4.md) · [Demo requirements v1.1](CHAKRAVYUH_Demonstration_Release_Requirements_v1.1.md) · [Demo implementation plan v1.1](CHAKRAVYUH_Demonstration_Release_Implementation_Plan_v1.1.md) · [Owner decisions](pending_answers.md)
3. Resume the first unfinished authorized component. If the verified state differs from the plan, identify the exact revision, issue and effect of the difference. Resolve routine reversible choices independently. Escalate conflicts involving locked scope, trust, authority or acceptance.
4. Report the verified baseline, active PR if any, first issue, and planned positive and negative checks. Continue authorized work after the update.

Keep runtime DRONA offline with zero provider requests. Use the repository’s pinned tooling, including `.venv/bin/python`, and only predeclared defensive cases on the exact owned synthetic fixtures. Use inert signed records or bounded doubles for unsafe negative inputs. Serialize shared native build and test resources. Shared Docker daemon changes, unapproved installations, runtime provider calls and wider scope require separate authorization. Keep secrets, raw private evidence and provider ledgers out of external model context. Check coding and review spend against the owner’s authorized route and budget before additional billable work. [Owner routing and spend constraints](pending_answers.md#20-november-2026--demonstration-release-v11-approval-and-constraints)

## Workflow for each PR

**One component, one branch, one active PR.** Start from verified `main`. After each merge, verify `main`, remove only the merged local and remote feature branches, and prune stale tracking references. Complete cleanup before opening the next PR. Protect unmerged branches and owner files.

| Step | Required output |
|---|---|
| 1. Define the issue | Original IDs, affected requirements, exact source/test locations, observed behavior, root-cause confidence and an observable done condition. Distinguish code defects, missing proof, stale records and production-only work. Keep duplicate IDs as aliases. |
| 2. Trace the behavior | Follow the input through authority, native effect, signed evidence, verifier and viewer as applicable. Identify the first divergence from the contract. Use the smallest check that distinguishes the likely causes. |
| 3. Make the correction | Reuse existing components. Preserve independent authorization, Vault, revocation, isolation, native readbacks, historical signed bytes and the original meaning of legacy records. Keep supported partial facts visible with their uncertainty. |
| 4. Verify normal entry points | Run focused positive and negative checks and applicable regression suites. Pair refusals with a valid positive control and absence-of-effect evidence. Record actual test outcomes, source revision, fixture, failures, denominators, any unrun checks and owned cleanup. |
| 5. Self-review and push | Inspect the staged change, check requirement and evidence links, scan for secrets, and push the reviewed source. Stage only files belonging to the component. |
| 6. Obtain independent review | Use the authorized separate reviewer or dedicated review capability. Freeze the pushed commit during review. Record reviewer, exact commit, verdict, findings and checked evidence. If source changes, rerun relevant checks and obtain review of the new final head. |
| 7. Merge and clean up | Verify the remote head matches the approved commit. Under the launch prompt, obtain explicit owner approval before each merge. If the owner explicitly selects automatic merges for remediation, apply `AGENTS.md` after independent PASS and merge-readiness checks. Verify the merge and finish branch cleanup. |

Give the independent reviewer the exact pushed commit, base, issue and requirement IDs, expected security and evidence boundaries, command/results, retained failures and the proposed limitation disposition, if any. Ask for a **PASS** or **BLOCKED** verdict with source references and the specific evidence checked. A self-review, unfinished review or verdict on an earlier head does not satisfy this gate.

## Five-attempt stop rule

Count an attempt when it tests a materially different hypothesis or applies a targeted correction and runs a check that can distinguish the result. Record the hypothesis, action, source and fixture, observed result, evidence digest or reference, and cleanup. An identical rerun under identical conditions does not advance the diagnosis or reset the count. Stop sooner if no useful next hypothesis remains.

After **five unsuccessful meaningful attempts on one blocker**:

1. Stop work on that issue. Preserve the branch, all attempts and the latest runnable state. Retain private failure evidence in the existing restricted storage.
2. Record expected versus observed behavior, exact head and fixture, affected requirements, remaining uncertainty, cleanup status and the precise prerequisite for another attempt. Put the component state in `IMPLEMENTATION_PLAN.md`, the limitation in `LIMITATIONS.md`, deferred prerequisites in `Future Work.md`, and any owner decision in `pending_answers.md`. Preserve the original issue ID and failure status.
3. Continue independent, authorized work within the active component if available. A new component begins only after this PR merges, or after the owner explicitly dispositions it and authorizes the next component with no competing active PR. Branch from `main` and preserve the paused work. Any dependent component waits.
4. Keep the release on **HOLD** for a wrong-target or unauthorized effect, false success, unresolved legitimate-workflow failure, uncertain cleanup, or missing mandatory proof. A bounded limitation can be merged only where the repository’s progress rule applies, the disposition is recorded, and the independent reviewer assesses it.

Stop the affected operation immediately on uncertain ownership or cleanup, suspected secret exposure, or missing authority. The five-attempt rule applies to diagnosis during remediation. A failed acceptance run stays in its original cohort, even if a retry passes.

## Remediation order

P0 covers security integrity, legitimate-workflow failures and release blockers. P1 covers missing proof, browser qualification and reproducibility. P2 covers production-only work and optional improvements. The priority of a proof task does not remove its mandatory release gate.

### 1. Containment evidence and authority · P0

**Issues:** AUD-06, SEC-RES-01–05, PR99 R1/R2, and the current-fixture parts of AUD-08/15.

- Bind the incident, selected request, target, action, generation, ordered authority history and broker terminal observation. Check the exact required trigger and terminal check sets and corroborate the native stop, guard quarantine, registry, handle fence and protected follow-up. Preserve valid idempotent retries and later unrelated journal events.
- Validate malformed inputs before projection. Keep attempted, completed and verified analysis distinct from independently authorized action. In policy mode dispatch and reconciliation precede offline analysis. In model mode advice precedes proposal. Synthetic approval precedes dispatch in both paths.
- **Done:** Both offline positive paths verify. Inert missing, mismatched, contradictory or malformed evidence cannot produce verified success. Refusal and retry checks demonstrate no unauthorized, preapproval or repeated effect. Earlier signed captures retain their recorded compatibility treatment.

[Projection](chakravyuh/threat_radar.py) · [Runner](chakravyuh/exhibition_thirdparty.py) · [Broker](chakravyuh/response_broker.py) · [Predicate](chakravyuh/contain_first.py) · [Radar tests](tests/test_threat_radar.py)

### 2. ChakraView incident and proof integrity · P0

**Issues:** AUD-16, UI-RES-01–07, PR99 R3/R4. Depends on PR 1’s evidence contract.

- Clear current state on selection and bind responses, errors and exports to the selected incident. Accept verified layer or remote claims only when the selected record is bound to trusted evidence. Treat the proof index as selection metadata.
- **Done:** The served viewer passes partial, failed, unknown, missing, stale, disconnected, tampered, switched and matching fresh-recovery cases. A delayed response from one incident cannot set another incident’s state. Both offline modes pass the strengthened checks. Replay is labeled, text is safely rendered, and the viewer stays read-only.

[Viewer server](chakravyuh/radar_demo.py) · [Browser UI](web/app.js) · [Browser probe](chakravyuh/radar_probe.py) · [Package 4 review](docs/reviews/chakraview-real-state-independent-review.md)

### 3. Owned fixture lifecycle and attempt ledger · P0

**Issues:** OPS-01, QA-ATT-01, ACC-02/09.

- Start the attempt ledger before preflight. Bind the engine, unique project and lease, loopback listeners and exact owned resource/process inventory. Emit an attempt result even if inventory or cleanup is unavailable.
- **Done:** Checked success, startup failure and interruption retain evidence and reconcile all resources covered by the fixture inventory. Uncertain ownership or cleanup blocks further affected runs. Attach the retained Package 4 attempt IDs to known source, fixture and dispositions, with unknowns explicit.

[Fixture cleanup and reporting](chakravyuh/exhibition_thirdparty.py) · [Runtime preflight](chakravyuh/runtime.py) · [Retained browser attempts](docs/evidence/chakraview-real-state.json)

### 4. Legitimate-workflow continuity · P0

**Issues:** AUD-05, REL-01/04, ACC-04/06. Use PR 3’s attempt ledger.

- Trace the four Package 2 503 cohorts and Package 4 transient against retained revisions, edge and upstream observations. Test the current bounded liveness settings. Correct the smallest demonstrated cause while preserving TLS, authorization, resource limits and deadlines.
- **Done:** Every scheduled slot is retained, actual dispatch/reconcile overlap and exact sibling identity are proved, and no unexpected ordinary failures, timeouts or missed samples occur in the required candidate runs. Keep all earlier failures. A recurring unexplained failure blocks the envelope.

[Rehearsal record](docs/evidence/bounded-rehearsal-characterization.json) · [Limitations and retained failures](LIMITATIONS.md) · [Sampler](chakravyuh/sampling.py)

### 5. Pressure Shield paired native proof · P1, mandatory

**Issues:** REL-02, L3-01–04. Depends on PRs 3–4.

- **Done:** The existing bounded native limit and the ordinary-workflow sampler run in the same trial. Evidence covers the configured limit, native effect, limit actor, overlapping ordinary work, recovery and every scheduled attempt. Missing telemetry or unexpected workflow loss fails the case.

[Pressure producer](chakravyuh/pressure_probe.py) · [Sampler tests](tests/test_sampling.py)

### 6. Complete layer proofs and card facts · P1, mandatory

**Issues:** PROOF-01–07, UI-RES-05, VAULT-01, REMOTE-01. Use the bound viewer path, owned lifecycle and PR 5 pressure evidence.

| Area | Evidence needed for closure |
|---|---|
| Treasury | Eligible synthetic view and separate normal workflow, attributable or explicitly unbound reuse event, and planted/real outcomes at the same named protected application boundary. |
| Escape Barrier | Matched allowed connectivity before and after a controlled refusal, native guard readback and exact identity, with substituted-target refusal and no effects. |
| Pressure Shield | The PR 5 paired trial, with actual resource effect, every ordinary slot and recovery evidence. |
| Trap Chamber | Inspected profile and benign operation, exact lifecycle effect, stale/substituted-target refusal and an unaffected neighbor. Record absence separately from active denial. Obtain a written scope decision before relying on a narrower L4-02 claim. |
| Hall of Mirrors | Routed eligible multi-request coherence, ineligible expected route, expired or broken route refusal, and protected genuine records. |
| Rotating Gates | Actual supported renewal, coherent state, in-scope success, expired/revoked/wrong-scope and old-session denial, native registry/handle state and legitimate continuity. |
| Silent Watchman | Correlated source and event IDs, signed domain/link/checkpoint, modified and missing-link refusals, and unknown/incomplete outcomes for delayed or inconsistent observations. |
| Independent Vault and remote outcome | Authorized and denied operations at the same reachable Vault with safe audit evidence. Separately prove protected access before revocation, loss of access after confirmed fencing, and the same client still alive. Keep the Vault v1.2 disclosure and distinct local and remote outcome labels. |

**Done:** Every clause maps to a named case, producer, exact evidence and verdict. Cards carry required aliases, observed values, timestamps, source and verifier references. Preserve partial and unclaimed clauses until supported. Rerun the source FAIL, duplicate, malformed and provenance cases against the exact candidate contract.

[Layer producers](chakravyuh/exhibition.py) · [Proof packaging](chakravyuh/proof_tour.py) · [Current evidence map](docs/evidence/seven-layer-proof-tour.md) · [Vault producer](chakravyuh/vault_probe.py) · [Remote proof](chakravyuh/exhibition_drona.py)

### 7. Candidate evidence and independent reproduction · P1, mandatory

**Issues:** AUD-10, EVID-01, QA-ATT-01, ACC-08/10A and the exact recording-input recipe. Consumes outputs from PRs 1–6.

- Bind the expected executable checkout and tested inputs, exact report/capture/checkpoint IDs, fixture and case counts, complete attempt inventory, trusted pins and explicit recording inputs. Keep primary evidence, runner observations and redacted derivatives identifiable. Correct stale records while preserving historical evidence.
- **Done:** A separate reviewer reproduces the candidate from a fresh checkout without private producer inputs. Independently obtained or cross-checked pins and expectations are used. Missing, modified, substituted, incompatible and rolled-back inputs fail verification.
- The archived Package 6 manifest passed 43/43 checks with documented pins and has independent detached-worktree review. The frozen candidate needs its own acceptance pack. AUD-09’s historical plan binding is resolved for the regression. Preserve the earlier red runs and rerun the check with authenticated history on the candidate.

[Release recipe](docs/release-manifest.md) · [Trust pins](docs/audits/RELEASE_TRUST_PINS.md) · [Verifier](chakravyuh/release_manifest.py) · [Package 6 review](docs/reviews/package6-independent-review.md) · [AUD-09 disposition](docs/audits/AUD09_DISPOSITION.md)

## Characterization, acceptance and release

1. **Characterize.** After the required PRs merge, use the approved host and fixtures. Retain every attempt. Use the provisional targets of 1 scheduled request/s per ordinary workflow, one in flight, 2 s per request, at least 60 requests, nearest-rank p95 ≤1 s, and 30 s sibling lead and tail with actual action overlap. Track 180 s cached startup, 45 s approval to verified or terminal action, 120 s owned cleanup, 5 s UI update and 6 s stale threshold. Report native action, offline analysis, final aggregate availability and UI update separately.
2. **Freeze with the owner.** Present the exact build, tested inputs, host, fixture and image identities, tools, workload, trust pins, required cases, stage clock endpoints and measured thresholds. Wait for explicit approval before running the frozen cohort. Threshold changes are decided before acceptance.
3. **Run the frozen cohort.** Three executions per layer, five local incidents across at least two fresh fixture sets, a separate Vault pair and remote proof, full regression, safety and served browser negatives, cleanup, and independent evidence reproduction. Retain failed and aborted attempts. A tested-source correction starts a new affected cohort with the original preserved. Any mandatory gap means **HOLD**.
4. **Review and release separately.** Obtain independent ACC-10A approval of the exact build and evidence. Obtain owner recording approval before producing the recording-first presentation. For ACC-10B bind the exact distributable and selected inputs, decode the full video, check chronology, captions, scope, privacy and fallback labeling, and obtain independent review. Public release requires separate owner clearance.

Keep the locked **G01–G20** obligations, thresholds, historical denominators and statuses. Preserve the original **G08, G12, G14 and G16** failures and the remaining unqualified gates. The demo receives its own verdict. Production custody, identity lifecycle, generic adapters, standard-Linux qualification and generalized detection remain with the owning backlog unless the owner changes scope. [Demo acceptance contract](CHAKRAVYUH_Demonstration_Release_Requirements_v1.1.md#5-acceptance-contract) · [Locked contract](contracts/acceptance-v1.json) · [Gate traceability](docs/audits/SECURITY_REQUIREMENTS_TRACEABILITY.md#scorecard-gates-g01g20)

## Checkpoint and handoff

Use this at each PR boundary, blocker or session change. The next session verifies live state before relying on the checkpoint.

```text
Component and original issue / requirement IDs:
Verified main / worktree / branch / exact pushed head / PR:
Expected result, observed defect and root-cause confidence:
Correction and source locations:
Positive and negative checks, actual results and evidence references:
Attempt numbers, failed denominators, fixture and cleanup status:
Independent reviewer / exact commit / verdict / outstanding findings:
Verified merge and branch cleanup, or precise blocker:
Next authorized action and any outstanding owner decision:
```
