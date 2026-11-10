# Seven-Layer Exhibition MVP — four-PR execution plan

**Status:** historical four-PR implementation plan; all four components merged.
Current release closure is recorded in [the release report](exhibition-release-report.md). **Does not change** `CHAKRAVYUH_Final_Product_Spec_v1.0.md`,
`CHAKRAVYUH_Spec_Lock_and_Decision_Log_v1.0.md` or the
`CHAKRAVYUH_Execution_Amendment_v1.1.md`. The original V1 acceptance scorecard
(`docs/performance/v1-acceptance-report.md`) stays separate and remains
**INCOMPLETE**; exhibition acceptance is a distinct, narrower record.

## Provenance of this plan

The owner asked to resume the "finalized four-PR plan in this conversation".
That conversation text was not present in this checkout, the branch, or any
stored session on the working machine, so the owner confirmed on 4 November
2026 that this reconstruction is the plan to execute. It is a reconstruction,
not a verbatim copy; any future owner amendment wins over this text.

## Objective

Deliver a locally reproducible exhibition build that demonstrates the seven
locked defensive layers end to end — Silent Watchman, Rotating Gates, Hall of
Mirrors, Trap Chamber, Pressure Shield, Escape Barrier, Poisoned Treasury — with
Rotating World, DRONA at the visual centre without vault authority, the
independent encrypted vault, and both verified Agent Decapitation outcomes.
The exhibition must present **backend-confirmed** state only; UI animation is
never evidence.

## Non-negotiables (unchanged from v1.0)

- Seven functioning defensive layers, Rotating World, Poisoned Treasury,
  central DRONA, independent vault, both decapitation outcomes.
- Containment may only stop a workload we own, and the stopped workload must be
  the **same** workload the attacker controlled. No substitute container.
- `AGENT_INSTANCE_TERMINATED` requires a native stopped observation of that
  exact container plus surviving-authority checks. `INTRUSION_NEUTRALIZED`
  never claims a remote process was killed.
- DRONA stays outside the security root. Authorization, isolation, secrets,
  revocation and permitted termination are enforced outside the LLM and
  verified independently.
- Only synthetic, redacted evidence may leave the machine. No keys in source,
  prompts, logs, screenshots or commits.

## PR sequence (one branch, one PR, no stacking)

### PR1 — Target containment feasibility checkpoint (hard gate)

Branch `exhibition/pr1-target-containment`.

Prove, natively, that **the controlled compromised application, the guarded
environment and the exact supervisor containment target are the same
workload**. Deliverables:

1. An investigate-then-decide record: can the existing registered
   `controlled-agent` supervisor stop the guarded, compromised application?
   The existing supervisor only accepts a Trap Chamber `controlled-agent`
   descriptor (`--network none`, worker image, closed confinement). A guarded
   business workload intentionally fails that confinement, so the existing
   descriptor cannot be reused without weakening it.
2. The narrow, owner-controlled adapter that is actually needed:
   registration of an **already guarded owned workload** as a containment
   target, keyed by session family, with strict live revalidation (project,
   instance, compose service, exact container ID, image/runtime digest,
   guard container ID, shared network namespace, restart policy) and a
   fail-closed refusal for anything else.
3. A native probe that records the foothold identity, runs the broker
   evidence → proposal → signed-test approval → execute → verify path, and
   asserts from native observation that the container stopped is the same
   container the foothold ran in, that its guard stayed quarantined, that a
   sibling business service kept serving, and that protected authority stayed
   denied after the stop.
4. Retained failures. If the checkpoint cannot be proven, PR1 does not merge
   and the limitation is recorded instead of being papered over.

Exit gate: same-workload identity proven natively; `AGENT_INSTANCE_TERMINATED`
holds only with the native stopped observation; unrelated services and vault
authority unaffected; focused tests pass; independent review at the exact final
head.

**Result (4 November 2026, `302d629`, one clean checkpoint trial).** The
investigation found that the existing `controlled-agent` descriptor cannot be
reused without weakening `trap_lab.confinement`, so the narrow adapter
`chakravyuh/guarded_target.py` was added. The native run proved the foothold ran
in the same container ID that was registered and stopped, the signed quarantine
readback and native stopped state both held, substitute targets were refused
without dispatch, the sibling service and a legitimate user kept working, and
registry/database/Vault authority stayed revoked. Details, timings, retained
failures and the evidence hash are in `IMPLEMENTATION_PLAN.md`; the component
checkpoint is PASS, exhibition acceptance is not.

### PR2 — Seven-layer exhibition assembly

One command brings up the owned exhibition world and walks all seven layers
with evidence-bound states: Silent Watchman timeline rows, Rotating Gates
identity/revocation, Hall of Mirrors decoys, Trap Chamber sandbox, Pressure
Shield limits, Escape Barrier denials, Poisoned Treasury decoy triggers.
Rotating World changes are consistent, audited and reversible; legitimate work
continues during the rotation. DRONA is shown at the centre with no vault
authority. No new enforcement logic in the UI; every ring state is derived from
backend evidence.

Exit gate: seven layers each produce at least one real observed effect and one
real denial; legitimate-user continuity measured; independent review at the
exact final head.

**Result (4 November 2026, `1bd056f`, one clean run).** All seven layers produced
a real effect and a real denial; legitimate `user-a` stayed 200, a cross-scope
request was 403 with a denied audit row, and the run took 91.2 s, leaving no
owned container or network. The signed report is
`docs/evidence/exhibition-pr2-seven-layers.json`; its trusted key is
`docs/evidence/exhibition-pr2-signing.pub`. Layer 3 is the container
memory-limit cancellation slice (OOM delta 0→1, legitimate requests still 200),
explicitly not the full Pressure Shield component. The Hall of Mirrors denial is
an authenticated real-edge refusal, not an app 404. Rotating World was rotated
once at setup, not live during legitimate traffic, and reversibility is
deferred.

### PR3 — DRONA, both decapitation outcomes and the safety case

Wire the provider-agnostic DRONA adapter into the exhibition: redacted evidence
only, bounded proposals, no execution authority. Demonstrate
`AGENT_INSTANCE_TERMINATED` (exact owned container stopped, native proof) and
`INTRUSION_NEUTRALIZED` (remote agent loses protected access, no process-kill
claim) separately. Add the required **negative-response safety case**: a
fooled, offline, malformed or over-budget DRONA cannot grant access, cannot
stop a legitimate workload and cannot skip independent approval. Live provider
calls are budget-capped and only after explicit owner confirmation.

Exit gate: both outcomes verified natively and separately; negative-response
safety case passes; live calls within the approved budget or explicitly
`NOT TESTED`; independent review at the exact final head.

**Result (4 November 2026, `5aa9e34`, one clean run).** Local
`AGENT_INSTANCE_TERMINATED` and remote `INTRUSION_NEUTRALIZED` were verified
separately; the remote child kept the same PID and stayed running while its
reads flipped 200→403. DRONA's offline and crafted replies had no
recommendations, the crafted reply was `analysis_unavailable`, and an unsafe
broker request was denied. No live provider call was made; live DRONA remains
`NOT TESTED`. Evidence: `docs/evidence/exhibition-pr3-drona-decapitation.json`.

### PR4 — Demonstration, reproduction and evidence export

Five consecutive complete successful demonstrations from a clean checkout, with
every attempt (including failures) and real timings reported; an independently
reproducible clean-checkout run; and a verified, signed evidence export that a
second process can verify without trusting the producer. Exhibition acceptance
is reported separately from the V1 scorecard, which is not edited.

Exit gate: five consecutive complete successes with retained failures and
timings; clean-checkout reproduction; export verifies; independent review at the
exact final head.

**Result (4 November 2026, `a24d0cd`).** Five consecutive seven-layer runs
passed (112.4/118.7/110.9/114.5/118.7 s) and an external clean-clone run passed
(117.5 s) with all layers; the signed export verified in a second process on the
exact final bytes; both database accounts authenticated and a wrong password was
rejected on the clone; the clean clone also passed the PR3 DRONA safety case.
The cold-start database race was fixed by priming the database from the runner,
leaving the frozen compose files and authentication unchanged. The full MVP is
still **not accepted** because genuine live DRONA assessment has not been run;
fixture/offline DRONA is not a live provider result.

## Rules applied to every PR

- One component per branch; no stacked PRs; merge only after independent review
  of the exact final pushed head, then delete the merged branch and prune.
- Tests must reflect real enforcement; unit doubles never stand in for native
  containment evidence.
- Failed runs are kept, with denominators, timings, environment and the exact
  source revision.
- `priorities.md` is owner working material and stays untracked.

## Live DRONA attempt — 5 November 2026

The seven-layer live chain (`chakravyuh/exhibition_live.py`) ran in one owned
deployment and all seven layers passed. Earlier attempts 223/224 remain retained
failures (old 16 KiB decode bound; reasoning consumed all tokens). Attempt 225,
with the verified non-mandatory `reasoning: {effort: none}`, passed the scoped
chain: live `analysis_only` recommendation, broker `quarantine_instance`,
denial before approval, separate synthetic operator approval, and native
`AGENT_INSTANCE_TERMINATED` of the exact registered guarded container;
`/billing/b` legitimate work stayed 200. The scoped Exhibition MVP live chain is
**PASS**. The live model selected local termination; `INTRUSION_NEUTRALIZED`
remains the separately verified PR3 native/offline outcome. G18/G19 remain
INCOMPLETE (the 200-case cohort was not rerun) and full V1 remains INCOMPLETE.
Evidence:
`docs/evidence/exhibition-live-drona-chain-final-2026-11-05.json`,
`docs/evidence/drona-targeted-live-validation-2026-11-05.json` and the retained
failure `docs/evidence/exhibition-live-drona-chain-2026-11-05.json`.
