# PR2 — seven-layer exhibition independent review

**Reviewer:** separate reviewer agent on the same repository account
(DeepSeek V4.1 Flash 1017). Not a human reviewer and not a separate GitHub
identity.
**Reviewed commit:** `d3b98e1ba77a2d63cb0e852690c63e3b70c149b3`
**Source/evidence revision:** `1bd056f`
**Base:** `main` `ac98783`
**Date:** 4 November 2026
**Verdict:** **PASS**, with non-blocking follow-ups.

## Rounds

1. `7bbbea9` — BLOCK: unbound `world` in the failure path, failed bootstrap
   candidates not cleaned, self-signed evidence, unauthenticated Hall of
   Mirrors denial, Silent Watchman denial not in the timeline, incomplete
   source binding.
2. `6df0529` — BLOCK: residual failed-bootstrap cleanup gap (no-name port-check
   and restic containers) and a false clean claim.
3. `9bb9bc7` — BLOCK: the same residual, now proven by the instance-labelled
   no-name containers.
4. `d3b98e1` — **PASS**. `_candidate_filters`/`_candidate_ids` discover a failed
   candidate by compose project, name **and** the manifest's owned instance;
   cleanup and the leftover probe use the same filters; the cleaned check fails
   on setup cleanup errors. The source-binding failure path emits a minimal FAIL
   report.

## Primary-executed verification supplied to the reviewer

```
git rev-parse HEAD and origin = d3b98e1ba77a2d63cb0e852690c63e3b70c149b3
git diff --stat 1bd056f..HEAD -- chakravyuh runtime tests = empty
sha256sum evidence = 9a9d4ff6f386bd9da7ff57b40d36430b9068870b52a0a2950ceb6133e394d919
sha256sum key = 19d3cfaf8e4a66faba9c2e464031432cac8d03413562b959532105529488f0e5
verify with committed key = verified, run_id ebb426ff768a4383b0d8714509d73a05,
  layers [7,6,5,4,3,2,1], PASS
evidence source_revision 1bd056f, source_dirty false, six checks true
focused = 7 tests OK; full suite = 746 tests OK
native run = 91.2 s, all seven layers passed
```

## Remaining non-blocking follow-ups

- The focused tests do not yet pin the instance-label discovery path or
  `setup_cleanup_errors`; add both.
- Cleanup removes by `name=`/compose project without an `ensure_owned` check on
  each exact ID; prefer the instance filter and revalidate ownership before
  removal.
- `private_traceback` is printed in the failure report; keep it in ignored
  private storage.
- `source_inputs` could include the remaining vault/authorization modules.
- Add a `source_revision_recorded` check.
- Record the review (this file) and update `IMPLEMENTATION_PLAN.md`.

None is a blocking security or correctness defect; the PR2 component result is
PASS on one run, with exhibition and V1 acceptance still incomplete.
