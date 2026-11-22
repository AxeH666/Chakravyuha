# Candidate evidence and independent reproduction — independent review

**Reviewers:** two separate agent sessions — `chakravyuh-reviewer` (security
and correctness) and a separate `general` reproduction agent (fresh-checkout
execution). These are AI agents, not a human reviewer and not a separate
GitHub identity.
**Date:** 22 November 2026. **PR:** #114. **Base:** `main` at `74b16f6`.
**Final reviewed head:** `3366a56e4a1b434dbc4832dad09b3c84bc2184c4`.
**Merged as:** `72a4c67c0fe3c80cdc766a5e03a91b52b8ca8c87`.

## Verdict

**PASS at `3366a56`.** The candidate pack's core evidence-integrity function
works: signature, source/tree binding, artifact hashes, signed-identity checks,
public-key/checkpoint pins, external expectations, attempt chronology,
retained-failure binding and replay rollback checks are fail-closed. The
candidate-only, custody, key-reuse, redaction and recording limits are honestly
stated.

## Review rounds

1. **First review at `5ade7b0` — PASS with low findings.** The pack was
   accurate in structure but had count/label defects inside the signed
   artifacts:
   - `component2_served_cases: 9` was actually the recorded-event count; the
     evidence has 17 policy and 4 model served cases.
   - "15 retained candidate failures" mixed 11 candidate-stage failures with
     4 historical Package 2 cohorts.
   - `candidate_failed_attempts: 0` sat next to 15 retained failures without
     an explicit split.
   - Four non-execution failures were only in prose.
   - The reviewed pin Markdown was not machine-anchored to the pack hashes.
2. **Corrections at `914f76d`/`37a952c`.** The inventory/summary were
   corrected, four non-execution failures added, the share-safe path note
   added, the pin-record hash assertion added, and the pack rebuilt and
   re-signed. The old head remains in Git history.
3. **Final review at `3366a56` — PASS.** The security reviewer confirmed
   F1–F6 were fixed and found only non-blocking residuals (below). A separate
   reproduction agent ran the verifier from a fresh detached worktree.

## Fresh-checkout reproduction (separate agent)

The reproduction agent created a detached worktree at `3366a56` with:

- empty `git status`;
- no `.local` directory;
- no `.pem`, `.key`, `id_rsa*`, `id_ed25519*`, `.p12`, `.pfx` files;
- 1,474 tracked files.

Observed:

| Check | Result |
|---|---|
| Candidate manifest | exit 0, **PASS 52/52**, no reasons, `product_acceptance: INCOMPLETE`, custody not established |
| Package 6 manifest | exit 0, **PASS 43/43**, no reasons |
| `release-manifest.pub` SHA-256 | `678d9bb5…951b5b` (matches pins) |
| Candidate manifest SHA-256 | `2540ed69…070fb3` (matches pins) |
| Expectations SHA-256 | `0b661909…51c0b3b` (matches pins) |
| `tests.test_candidate_pack` + `tests.test_release_manifest` | **48 tests OK** |
| Worktree cleanup | removed; no registration left |

Negative spot checks performed independently by the reproduction agent:
wrong/missing pins, unsigned manifest bytes and an omitted expectation were all
rejected.

## Non-blocking residuals

- L1: the signed summary stores `component2_recorded_events: 9` as a scalar;
  the model-mode 8 is in the bound evidence and prose. A future pack should use
  a per-mode mapping.
- L2: `candidate_failed_attempts: 0` could be renamed to make clear it counts
  final candidate execution attempts, not the 11 retained candidate-stage
  failures. The 11/4 split and limits already prevent a false clean reading.
- L3: the PR's plan text cited `8e46ff0` for the 1,079-test run. The full suite
  was rerun at `3366a56` before merge and at `72a4c67` after merge with
  **1,079 tests, 0 failures**; the post-merge ledger records this.
- L4: the pin-record test anchors the manifest, expectations and public-key
  hashes but not all five artifact-pin rows. They currently match
  `candidate-pins.json` and the Package 6 record; a successor test should
  assert the full table.
- L5: the four historical Package 2 cohorts are also in the Package 6 retained
  failures. The candidate pack labels them historical/separate; totals must
  not be summed. A successor pack should bind the
  `bounded-rehearsal-characterization.json` source directly.

## Limitations accepted

- Candidate pack only; the owner-frozen cohort, required repetitions,
  host/fixture freeze and stage-clock thresholds are not set.
- Pins were cross-checked against the reviewed Package 6 record, not an
  independent trusted channel. The pack reuses the Package 6 release key.
  Independent custody remains unavailable.
- Component evidence is a redacted derivative and may retain owner-local
  paths; it is not a fully host-path-redacted public artifact.
- The fresh worktree shares the repository Git object store and the external
  `.venv`; it is not a hermetic clone or rebuilt dependency environment.
- The re-signed negative mutations were exercised by the builder and tests;
  the reproduction agent did not have the release private key and did not
  independently re-sign them.
- The recording is NOT PRODUCED; static inputs are bound for a later ACC-10B
  review. Standard-Linux, G14/G16, the 19 partial/3 unclaimed clauses, public
  release and full v1.0 acceptance remain open.

## Merge boundary

Merged only at `3366a56`; the remote head matched the reviewed commit before
merge. This review does not close the frozen cohort, custody, recording,
release or full v1.0 acceptance.
