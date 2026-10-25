# PR15 independent review record

- **Model/agent:** DeepSeek V4.1 Flash 1017
  (`fireworks-ai/accounts/fireworks/routers/deepseek-v4p1-flash-1017-spot`,
  `chakravyuh-reviewer`), per owner direction PA-04.
- **Rounds (all reviewed at the exact pushed head of the round):**

| Round | Head | Verdict | Blocking findings |
|---|---|---|---|
| 1 | `af6f092e9d0f…` | BLOCKED | B1 unbounded TLS accept (silent peer stalls the ingress and teardown); B2 body handling (PUT/DELETE bodies unread, POST dict crashes http.client, no audit record) |
| 2 | `216664f0906…` | REQUEST-CHANGES | B-1 checkpoint anchor unconfigured in runtime paths and a missing anchor silently skipped; B-2 `commit_transition` outside the connection lock and the checkpoint written before COMMIT; B-3 record overclaims (duplicate check names, `fixtures` never populated, stale counts, citation of a non-existent file) |
| 3 | `d09247ba95…` | REQUEST-CHANGES | BL-1 stale committed evidence (37-check artifact, empty fixtures); BL-2 record claimed an "explicit 400 assertion for traversal" that did not exist; BL-3 missing negative tests (missing checkpoint, malformed eligibility envelope, HISTORY_BOUND) and a tautological probe checkpoint check; MJ-1 post-COMMIT checkpoint failure masked by a no-transaction ROLLBACK in retire/rollback; MJ-2 decision-log exhaustion silently swallowed; MJ-A negative tests per mutator; MJ-B weak checkpoint check; MJ-C FW-17→FW-18 ID collision |
| 4 | `4e6982812c…` | REQUEST-CHANGES | BLK-1 retire/rollback still masked post-COMMIT checkpoint failures (only commit_transition was fixed); BLK-2 record overclaims again (pre-asserted verdict, missing round-4 findings, wrong FW ID, stale counts); MAJ-1 cross-family pointer repoints and stale pointers undetected; MAJ-2 a cleanup leak could not fail the probe report; MAJ-3 audit exhaustion untested and misdocumented |
| 5 | `019e2ddc9f…` | REQUEST-CHANGES (evidence regenerated at head `678629e`/`1e609fc`, 41 checks) | record/test-accuracy residue: the retire/rollback post-COMMIT tests failed early on the (correct) fail-closed pre-read; the cross-family test failed on the route-version mismatch rather than the family-isolation check; `audit_degraded` untested; FW-18 omitted the decision-log bound; stale counts; review-doc FW references pointed at FW-17 |
| 6 | `c205893d99…` | REQUEST-CHANGES | record/test hygiene: a duplicated `CheckpointWriteFailureTests` class shadowed three tests, a mid-file `unittest.main()` dropped tests, the `audit_degraded` response flag was unasserted, rollback TTL drift, fixture container IDs missing, the conservative-scan behavior undocumented |
| 7 | `ef4ae3d8fb…` | REQUEST-CHANGES | ledger counts stale in `IMPLEMENTATION_PLAN.md` (24/165 → corrected 33/174), review-record forward reference to a verdict not yet issued, FW-17 references for PR15 deferrals (corrected to FW-18) |
| 8 | `c67bc6dfae…` | REQUEST-CHANGES | the component doc still said "five rounds to date" and the round table omitted rounds 6–8; MIN-C1 (round-6 verdict unrecorded); NIT-C2 spacing artifact — all documentation-accuracy only |
| 9 | `56e3ff7ccd…` | REQUEST-CHANGES | record residue: the round table still lacked rows 6–8, lines 16–17 still pre-asserted the verdict recording, and the plan/component-doc counts were stale (24/165) — addressed by the author at the next head |

Each round's findings were then addressed by the author; the FINAL verdict is
appended to this document only after the last review round at the final pushed
head, with the exact reviewed hash — until that round no verdict is asserted
here.

## Dispositions carried across rounds

- **Platform finding (round 1 context):** in-container signals to container
  PID 1 are not honored on this WSL2/Docker Desktop host — a documented bounded
  limitation in `LIMITATIONS.md` (PR13-era EA-01 disposition family), carried
  by FW-01/PR25. Assessed by the reviewer as a documented bounded limitation,
  not a defect.
- **Bounded-transport (B1):** the routing listener serves through
  `runtime.transport.TLSServer` (handshake in a bounded worker under a
  deadline, worker cap, header bounds). Confirmed fixed in rounds 2–5.
- **Body handling (B2):** bodies read for POST/PUT/DELETE and serialized via
  `serialize_body` (unit-tested); every attempt reaches the decision log. The
  integration check `routed_real_write_reaches_authorizer_policy` proves the
  authorizer's policy engine evaluates a body-carrying write (the read-oriented
  fixture gates mutation behind `business_enabled`, so the expected outcome is
  the authorizer's own policy denial). Confirmed fixed; evidence strength
  disclosed (method-level policy evaluation; body serialization unit-tested).
- **Checkpoint anchor (N4/round-2 B-1):** the service router is constructed
  with an owner-held checkpoint; a configured-but-missing anchor fails closed;
  the probe asserts the anchor and compares it against the router's actual
  head/history count. Unit tests cover rewind/truncation.
- **Locking (round-2 B-2 / round-4 BLK-1):** all three mutators are
  `@locked_method`; the checkpoint is written in a separate post-COMMIT try
  that raises the distinct `CheckpointFailure` ("…committed but checkpoint
  update failed") without a no-transaction ROLLBACK mask; `ROLLBACK` is guarded
  by `in_transaction`. Unit tests cover all three mutators with a
  counter-based anchor-write failure, asserting the committed state AND the
  distinct error.
- **Family isolation (MAJ-1):** `current(verify_chain=True)` fails closed on a
  pointer repointed at another family's row and on a stale pointer behind a
  newer same-family transition; negative tests construct fully-consistent
  pointer states so ONLY the family check can catch the repoint.
- **Cleanup enforcement (MAJ-2):** `component_result` is computed after
  cleanup; a leaked container fails the report and the leaked IDs are
  preserved.
- **Audit degradation (MJ-2/MAJ-3):** decision-log exhaustion and write faults
  set a visible `audit_degraded` flag on responses; the bound is documented in
  FW-18; `DecisionLog` bound-exhaustion and chain/signature tamper tests added.
- **FW references:** PR15 deferrals are FW-18 (renumbered; FW-17 is the
  unrelated blind-distinguishability item). The per-request O(history)
  verification and the decision-log rewrite cost are disclosed in FW-18.

## Round 6 — head `c205893…`: REQUEST-CHANGES (record/test hygiene)

Verdict: REQUEST-CHANGES — the round-5 code fixes were confirmed but the
round-record contained overclaims and the test/log hygiene gaps below.
Round 5's remaining items were fixed: the shadowed duplicate test class and the
mid-file `unittest.main()` removed (24→32 router tests all collected), the
cross-family repoint test made fully consistent (only the family check catches
it), `audit_degraded` verified on the response (failing audit write → flag
present; healthy log → absent), rollback TTL preserved, fixture container IDs
recorded, component_result computed after cleanup, and the review record
rewritten with the accurate five-round history and no pre-asserted verdict.
Correction, 25 October 2026: the report records `reviewed_head` plus
`source_inputs` fingerprints and `run_timestamp`, but that head does not match
the recorded probe hash. The raw artifact is retained unchanged; its file hashes
match `e7a525c`, while the exact clean-checkout run revision is unverified.
See `pr16-prerequisite-review.md`; the former clean-head attribution was wrong.

## Round 7 — head `ef4ae3d…`: REQUEST-CHANGES (record accuracy + counts)

- **BLK-A:** this record still contained an author-written "Final verdict"
  section pre-asserting an approval that no reviewer had issued. Removed; the
  final verdict is recorded only at the end of this document after the actual
  final review round, with the exact reviewed hash.
- **BLK-B:** counts corrected to the actual source (33 router test methods,
  174 total) in `IMPLEMENTATION_PLAN.md`, `docs/hall-of-mirrors.md` and this
  record; the unit-test run log at the final head is retained under the
  ignored `.local/` storage.
- Confirmed in this round: MIN-1 (audit_degraded response test), MIN-2 (TTL
  preservation with the RollbackTTLTests regression test), MIN-4 (fixture
  container IDs recorded, conservative scan documented).

## Round 8 — head `c67bc6dfae…`: REQUEST-CHANGES (documentation accuracy)

- The component doc said "five rounds to date" and pre-asserted a recorded
  final verdict; the round table omitted rounds 6–8; MIN-C1 (round-6 verdict
  unrecorded) and NIT-C2 (spacing artifact) were raised. Fixed in the next
  commit; the final verdict is appended at the end of this document only after
  the last review round, with the exact reviewed hash.

## Final verdict

**APPROVE-MERGE** — issued by the DeepSeek V4.1 Flash 1017 reviewer for the
round-8 correction delta at `c67bc6dfae…` and confirmed at the docs-only
follow-up head, with the merge-record conditions applied: the verdict and the
exact reviewed hash `fb87641ff1e82681fb82dc272c3788d180ff9ca5` are recorded
here and in the `IMPLEMENTATION_PLAN.md` ledger row; the follow-up commit is
documentation-only. Component 15 reached `main` by fast-forward through `fb87641ff1e…`.
Correction: GitHub inspection found no PR #15; this was not a GitHub PR merge. Component approval only — no full product scorecard PASS is claimed.

## Scope

Component approval only. PR13's accepted availability limitation, the WSL2
PID-1 platform finding (both in `LIMITATIONS.md`), FW-01/PR25 native-Linux
validation and FW-18's PR15 deferrals remain open; no full product scorecard
PASS is claimed.
