# Performance research decision record

> **Historical narrative notice, 27 October 2026.** Later sections that
> describe PA-07 as open or pending, the product as one-use, or LP-04
> integration as unmerged are historical stages. The owner reversed PA-07;
> amendment v1.2 merged (PR51) and LP-04 integration merged (PR52,
> `dd5062d`) under the owner's PA-10(a) decision. Execution amendment v1.1
> (EA-01) remains the general progress rule, not authority for the LP-04 default. Current
> status and evidence: `docs/performance/lp04/integration.md`. Full v1.0
> acceptance remains INCOMPLETE.

| Date | Direction / decision | Authority | Effect |
|---|---|---|---|
| 26 October 2026 | Investigate the current merged source and finish detailed latency measurements; do not repeat the completed general inspection. | Owner instruction in this session | Bounded diagnostic work and evidence analysis authorized. |
| 26 October 2026 | Preserve authorization, isolation, credential revocation, encryption, durable evidence and verified containment. | Owner instruction; locked v1.0 | No weakening or threshold changes; failures remain failures. |
| 26 October 2026 | Maintain permanent research documentation in `docs/performance/`, including measurements, sources, timelines, candidate risks and future decisions. | Owner instruction in this session | This directory and redacted research extracts created. Private raw evidence retained separately. |
| 26 October 2026 | Stop after findings; review evidence, perform targeted research, compare architectures and approve direction before implementation. No new PRs. | Owner instruction in this session | No architecture selected, no production changes or PRs. Documentation is delivered for review. |

**Architecture approvals: none. Optimization implementation approvals from this investigation: none.**

Future decisions should identify the exact evidence revision, selected/rejected options, preserved security guarantees, affected locked requirements, experiments required for validation, owner approval and date. Append decisions; do not rewrite historical failures or imply that discussion constitutes approval.

## 26 October 2026 — implementation authorization (supersedes inspection-only direction)

Owner explicitly approved LP-00–03, protocol-preserving LP-05/06 and LP-07,
including sequential branches, tests, final-head designated reviews, PRs, merges
and cleanup. LP-04 research/design/isolated prototype are authorized; adoption
requires a concrete owner risk decision and designated independent assessment.
PA-06 records the answer; PA-07 records that remaining decision. Original
investigation/failed samples remain historical evidence. No target or security
boundary was relaxed. See [execution record](execution.md).

## 27 October 2026 — isolated LP-04 experiment; adoption remains open

The owner resumed the remaining latency program after LP-03 merged. Within
existing authorization, the isolated LP-04 prototype measured reusable exact
resource/action credentials against one-use Vault calls and exercised native
family inventory/recovery. [The dossier](lp04/decision.md) records benefits,
replay exposure, limits and remaining adoption conditions. This is experimental
evidence, not owner acceptance of the changed risk. PA-07 remains OPEN; PA-09
designates the OpenRouter DeepSeek route for independent review. No locked threshold or outcome was changed at that stage; LP-04 reuse later
merged as PR52.

LP-04 first designated review at `c66b2e3` was BLOCKED. Corrected native proof
at `bc96b68` adds stolen decrypt scope/replay controls, exact capacity refusal
with unchanged native mint/inventory counts, durable denial, registered-operation
drain and stricter capture checks. All 37 checks and 382 measurements passed;
a new final-pushed-head review is pending. The reviewer assesses high residual
risk conflicting with locked §17.1, §22.2/4–5, §23, §24
BO-DECRYPT-PATH/BO-ROTATED-CREDENTIAL, §25 and D06/D07. Ordinary PA-07 approval
is insufficient: reject reuse under the present scope or obtain an explicit
versioned scope decision naming the accepted exposure and affected outcomes.
The one-use default remains. See the [dossier](lp04/decision.md).

## 27 October 2026 — bounded HTTP reuse (historical heading; LP-04 later merged)

Final LP-04 research review approved PR49 only as an isolated experiment;
normal-path reuse remains DO NOT ADOPT under the locked scope. PA-07 was later reversed by the owner and amendment v1.2 merged (PR51); no
security acceptance was inferred at this point.

LP-05 keeps fresh guards/policy decisions and native one-use authority while
reusing internal TLS with explicit per-request framing/deadlines/state and
finite idle/active connection bounds. Three matched pairs show useful mixed
latency reductions but route-tail variability and failure evidence remain
visible. Shared baseline gains are included. The measured result supports
seeking independent merge review, not a 10–30 ms or G16 claim. LP-06 should
measure mixed-principal capacity with unchanged principal budgets; raising
quotas merely to eliminate expected overload 429s is not the objective.


## 27 October 2026 — owner reverses LP-04 disposition

PA-07's initial rejection was explicitly reversed: prioritize speed and pursue
the discussed 30-second scoped Vault service-token reuse. Keys remain in Vault.
The [v1.2 scope amendment](../../CHAKRAVYUH_Credential_Reuse_Amendment_v1.2.md) records
the precise stolen-bearer replay exception, original-gate conflicts and required
integration proof. Product semantics are unchanged in this documentation PR;
independent amended-contract review and final integrated-code review remain.

LP-05 PR50 merged as `6ed6d8e` after final-head approval of `5896121`.
[Final review/audit](https://github.com/AxeH666/Chakravyuha/pull/50#issuecomment-6443152888):
42 assistant messages, 37 read/25 grep, no glob, shell, edit, delegation or scope
violations. Primary executed checks; reviewer assessed supplied proof. Private
worktree archive verified 51,723 files / 2,447,549,941 bytes, one symlink and
metadata for 18 inert sockets. Merged branch/worktree removed, main verified.

LP-06 was later refreshed onto merged main and is an active PR (PR53); the
earlier preserved-unmerged statement is historical.
Its 19 focused harness tests passed. Reduced smoke at `9b72a59` failed before
any workload request because an Engine stats identity assertion rejected the
response: 0/40 planned, INCOMPLETE. Signed capture/source freeze and exact owned
container/network/build-tag cleanup passed; marker absent. Capture
`capacity-36637ef7ec444c649bc6c7f884fc6d92` and private fixture state are retained.
This is a harness failure, not a capacity measurement or product regression.
LP-06 was later refreshed and is PR53; LP-07 remains unexecuted.
G16 FAIL, LP-02 pool-margin FAILED and full v1.0 acceptance INCOMPLETE remain.
## 27 October 2026 — LP-04 decision closed; LP-05 merged; LP-06 active

Historical note: this pre-reversal PA-07 rejection is superseded by the owner's
explicit reversal and merged amendment v1.2 (PR51). LP-04 integration merged as
PR52. The former rejection text is retained only as history.

PR50 merged as `6ed6d8ee5a4f46af4b8f023425360634083d5eb7` after designated
final-head approval of `5896121aeb33f2003faa659b0c28b2c5734992b1`.
The [final review and audit](https://github.com/AxeH666/Chakravyuha/pull/50#issuecomment-6443152888)
record 42 assistant messages on the PA-09 model, 37 read/25 grep calls, no glob,
shell, edit, delegation or scope violations. The primary executed verification;
the reviewer assessed supplied evidence and accepted the bounded limitations.
The clarified V1–V4 conditions were satisfied with separate product `2c590a1`
and comparison-harness `00370e9` anchors. Earlier pending-review text is history.

Private worktree state was archived and SHA-256 verified: 51,723 regular files,
2,447,549,941 bytes, one preserved symlink and metadata for 18 inert Unix sockets.
Exact owned container/network absence was checked. Main is clean; the merged
remote/local feature branch and worktree were removed. LP-06 begins from that
merge to assess finite trusted CPU allocations against mixed-principal demand.
The finite quota comparison is now complete (PR53); no product quota change is
claimed. G16 remains FAIL, full
acceptance INCOMPLETE, and LP-02 pool-margin/LP-07 qualification remain open.
