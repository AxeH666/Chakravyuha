# Package 6 — independent review

**Reviewer:** separate reviewer agent (`chakravyuh-reviewer`), not the author.
**Date:** 21 November 2026. **PR:** #107.
**Base:** `main` at `3639746`.

## Round 1 — `94d12d0` — BLOCKED

The reviewer inspected the pushed head but its shell execution was denied, so
the required fresh-checkout reproduction was **NOT RUN**. The review below is
a read-only code/document inspection and is retained as the first round.

Blocking findings:

1. **B1 — external pins did not anchor completeness.** The verifier ignored a
   caller-supplied pin for an artifact absent from the manifest. A re-signed
   manifest could remove a pinned artifact and its `artifacts_required` entry
   and still pass.
2. **B2 — signed artifacts could be downgraded.** A `signed_native` /
   `primary_signed` artifact with `verify: none` was hash-checked but not
   signature/identity/checkpoint-checked.
3. **B3 — attempt and retained-failure completeness was self-referential.**
   Empty retained lists and a manifest that removed an attempt from both the
   data and its own required list could pass.
4. **B4 — artifact/configuration hashing was unbounded.** `MAX_BYTES` applied
   only to JSON/key/checkpoint reads, not included artifacts or configuration
   files.
5. **B5 — the committed manifest had no automated regression test.** All
   focused tests built synthetic manifests; the CLI PASS was recorded only in
   prose.

Non-blocking notes included path canonicalization/ancestor symlinks, summary
verification not enforcing its allowlist, unknown top-level fields, excluded
private sources counting as satisfied, fixture/count cross-checks, scorecard
identity, a stale “19 tests” line, trust-pin provenance wording, missing
negative cases, duplicate CLI pins and build-tool hygiene.

**Verdict:** BLOCKED. No merge approval at `94d12d0`.

## Resolution

Commit `7c4437b` adds external expectation sets (`--expect`), rejects unknown or
unverified pins, forbids signed-artifact downgrades, bounds every hash, enforces
canonical contained paths and exact manifest/summary fields, rejects duplicate
CLI pins, and adds the committed-manifest regression test plus focused negatives.
The manifest was rebuilt at source `7c4437b` (tree `beb309d8`) with ten
verification attempts and the reviewed expectation set.

## Round 2 — `bb04e6f` — PASS

A separate execution-capable reviewer agent reproduced the package from a
detached worktree:

- Focused suite: 27 tests OK, including the committed-manifest test.
- CLI positive with `--expect` and the five documented pins: exit 0, `PASS`,
  `product_acceptance: INCOMPLETE`, `custody: not established by this verifier`.
- CLI negatives: wrong pin, tampered artifact, altered/missing expectation
  file, duplicate pin, wrong checkpoint and wrong manifest key all failed.
- B1–B5 were confirmed fixed by code inspection and execution.

Non-blocking findings retained:

1. A trusted checkpoint pin was ignored if the artifact declared no checkpoint;
   this required the release key and a visible mode change, but was a hardening
   gap.
2. The CLI public-key read was unbounded.
3. Summary top-level fields were not exact.
4. The round-2 record was a stub at the reviewed head.
5. Excluded private artifacts, fixture/count cross-checks, scorecard identity
   and working-tree-vs-blob hashing remain bounded notes.
6. Test coverage lacked dedicated cases for an unverified-artifact pin, exact
   manifest fields and the ignored-checkpoint-pin case.

**Verdict:** PASS at `bb04e6f`, with the above non-blocking findings.

## Round 3 — `918e569` — PASS

The execution-capable reviewer reproduced the final hardening at `918e569`:

- Fresh detached worktree; clean tree; manifest source `ef91bda`, tree
  `b5b1d216`; manifest commit `93e396b`; docs commit `918e569`.
- Focused suite: 29 tests OK, including the committed-manifest,
  checkpoint-pin-without-checkpoint and summary-extra-field tests.
- CLI positive with `--expect` and the five documented pins: exit 0, `PASS`,
  `INCOMPLETE`, custody not established; all 43 checks true.
- Closed non-blocking cases: a checkpoint pin on an artifact without a
  checkpoint fails; a re-signed summary with an extra top-level field fails;
  a 33 MiB CLI public-key file fails with `artifact size`; wrong pin and
  tampered artifact still fail.

Remaining non-blocking notes:

1. The checkpoint-pin fix depends on the caller supplying the checkpoint; the
   documented pin record and command do so. Anchoring expected verify modes
   externally would close the omission case.
2. `verify_summary` enforces exact top-level fields but not their values; it is
   a derivative and always reports custody not established.
3. Excluded private artifacts, fixture/count cross-checks, scorecard identity
   and working-tree-vs-blob hashing remain bounded notes.
4. The full 1036-test suite was not re-run by the reviewer; the retained log
   hash `8c792094…` is recorded.

**Verdict:** PASS at `918e569`, with the above non-blocking notes. The PASS was
extended to the docs-only head `74d281b` after confirming that only the plan
and review record changed. PR #107 merged as `d039f2f`; the remote and local
feature branches were deleted and the remote-tracking reference pruned.

