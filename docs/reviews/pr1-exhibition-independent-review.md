# PR1 — target containment independent review

**Reviewer:** separate reviewer agent on the same repository account
(DeepSeek V4.1 Flash 1017). Not a human reviewer and not a separate GitHub
identity.
**Reviewed commit:** `cfc51e076a65fb857cda575477a00349100904a3`
**Source/evidence revision:** `302d62993ed70e67d41297837321c7b16bf66618`
**Base:** `main` `ceb68c0ac2c22ce315a8078eff1a8ff8ea6b97cd`
**Date:** 4 November 2026
**Verdict:** **PASS at this exact head.**

## Round 1 (3c4ff94)

The reviewer found no source-level blocking defect but blocked because its
environment is read-only and the primary had not supplied executed verification.
It recorded seven non-blocking concerns (live revalidation, null result,
clean-source gate, docstring, focused tests, traceback hygiene, action
semantics).

## Changes before round 2

- `guarded_target._observe` re-checks `CapAdd`, `CapDrop == ["ALL"]` and the
  project `Config.User` on every observation; the module documents that both
  registered actions stop the exact instance.
- `exhibition_containment` reads a null broker result defensively and makes a
  clean source a PASS gate.
- Focused tests grew to 10, covering the capability/user refusals and a
  replaced container.
- Evidence regenerated at `302d629`; the final commit is documentation/evidence
  only.

## Primary-executed verification supplied to the reviewer

```
git rev-parse HEAD (local and origin) = cfc51e076a65fb857cda575477a00349100904a3
git diff --stat 302d629..HEAD -- chakravyuh runtime tests = empty
git status --porcelain -- chakravyuh runtime tests = empty
sha256sum docs/evidence/exhibition-pr1-target-containment.json =
  5cb7cbdbc9784e371b374f8afcda85f7657c2bd688c732215f0a09dd3019bc55
source_inputs: 12/12 files OK, 0 mismatches
evidence: 15/15 checks true, source_dirty false, source_revision 302d629
tests.test_guarded_target = 10 tests OK
full suite = 739 tests OK in 114.068 s
```

## Verdict and limits

PASS. The reviewer confirmed the same-workload evidence (foothold, registered
target and stopped container are `279d6f1c…6222ab`; shared guard namespace;
native `exited`/PID 0; guard still running with the signed quarantine), the
surviving-authority checks and the legitimate `user-b` continuity, and that the
documentation keeps exhibition and V1 acceptance explicitly incomplete. It
noted that the primary executed the commands; the reviewer inspected the
committed values rather than executing them.

Non-blocking findings retained for follow-up: a direct `_observe` refusal test,
a residual docstring sentence, a wider `source_inputs` set, failure-path
traceback hygiene, a defensive `run(0)` guard, and the private retained
failures not being independently inspectable. None is a blocking security or
correctness defect and none changes the checkpoint claim.
