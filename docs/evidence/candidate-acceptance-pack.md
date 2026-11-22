# Candidate acceptance pack — post-Package-6 remediation

**Status:** candidate pack built and verified; independent fresh-checkout review
is recorded separately. This is **not** the owner-frozen acceptance cohort and
does not close full v1.0 acceptance.

The pack is a second signed `release-manifest-v1` evidence set. It leaves the
historical Package 6 manifest unchanged and verifies that manifest separately.

## What the pack binds

| Item | Value |
|---|---|
| Candidate manifest | `docs/evidence/candidate-manifest.json` |
| Manifest SHA-256 | `cd34ae958779fc6a0d7a183529b08da3d124de5dccd5ed2ed44a74a173ca1f49` |
| Expectations | `docs/evidence/candidate-expectations.json` |
| Expectations SHA-256 | `0b6619095e2b84e411184b86201f2b0be0d1eb08b7fb00390c6c5789951c0b3b` |
| Pins record | `docs/audits/CANDIDATE_TRUST_PINS.md` |
| Source commit | `36b570c012db44ae74f160cf9e368116cf2c4e4f` |
| Source tree | `fcc593e6f6630c5ba292006df42d2921dfc7fb55` |
| Artifacts | 20 |
| Verification attempts | 14 |
| Retained failures | 15 (11 candidate-stage, 4 historical Package 2 cohorts) |
| Retained historical PR4 attempts | 15 (`PR4-ATT-01..15`) |
| Product acceptance | `INCOMPLETE` |
| Custody | not established |

The 20 artifacts include the five historical signed Package 6 artifacts with
their public-key/checkpoint pins, two recording inputs, the Package 6 manifest
and expectation/pin records, the post-remediation component evidence, the
attempt inventory, the layer clause matrix and the candidate summary.

The component evidence covers:

| Component | Source | Evidence |
|---|---|---|
| 1 containment authority | `390410c` | `containment-evidence-authority.json` |
| 2 incident/proof integrity | `5916fe5` | `chakraview-incident-integrity.json` |
| 3 fixture ledger | `f44e2db` | `fixture-attempt-ledger.json`, `chakraview-retained-attempt-ledger.json` |
| 4 workflow continuity | `88c04dc` | `legitimate-workflow-continuity.json` |
| 5 paired pressure | `fa7166d` | `pressure-shield-paired-native.json` |
| 6 layer facts | `3e5f80a` | `layer-proof-card-facts.json`, `layer-clause-matrix.md` |

## Case counts

- Component 1: 2 native modes (policy, model).
- Component 2: 2 browser modes; 17 policy and 4 model served cases; 9 and 8
  recorded events.
- Component 3: 1 native success attempt; 15 retained Package 4 browser attempts.
- Component 4: 4 candidate runs (2 policy, 2 model), 80–82 scheduled slots each.
- Component 5: 2 paired native pressure cases (67/68 slots, 7/8 overlaps).
- Component 6: 2 browser modes; 30 clauses with **8 verified / 19 partial /
  3 not claimed**.
- Package 6 historical manifest: 43/43 verification checks.

## Verification

At the candidate-pack commit:

```bash
.venv/bin/python -m chakravyuh.release_manifest verify \
  docs/evidence/candidate-manifest.json \
  --public-key docs/evidence/release-manifest.pub \
  --expect docs/evidence/candidate-expectations.json \
  <the five --pin arguments in docs/audits/CANDIDATE_TRUST_PINS.md>
```

Observed: **PASS**, 52 checks true, no reasons, `product_acceptance:
INCOMPLETE`, `custody: not established by this verifier`.

The historical Package 6 manifest was verified separately with its own
expectations and pins: **PASS, 43/43 checks**.

`tests.test_candidate_pack` (19 tests) verifies the committed pack, the pin and
expectation bindings, the inventory/summary counts, a fresh detached worktree
with no `.local` directory, and the required negative cases. Full suite at the
tested head: **1,079 tests, 0 failures**.

## Required negative checks

Each mutation is re-signed with the manifest key and rejected:

| Mutation | Observed rejection |
|---|---|
| required artifact removed | `required artifact missing` |
| artifact bytes/hash changed | `artifact hash mismatch` |
| signed run identity substituted | `signed identity mismatch` |
| unsupported schema | `unsupported manifest schema` |
| replay digest replaced | `replay result digest mismatch (possible rollback)` |
| trusted pin removed | `trusted pin missing or mismatched` |
| verification attempt omitted | `required retained attempt missing` |
| corrupt JSON | `invalid JSON document` |
| duplicate artifact | `duplicate artifact id` |
| contract hash changed | `configuration file hash mismatch` |
| source commit/tree rolled back | `source binding mismatch` |
| source marked dirty | `source binding mismatch` |
| expectations omit an artifact | `expected artifacts mismatch` |

## Fresh-checkout reproduction

From a fresh detached worktree at the reviewed pack commit, with authenticated
Git history and no `.local` directory, run the verification command above.
The repository `.venv` may be used by absolute path. No private producer
report, signing key, Docker fixture or provider credential is needed.

The observed fresh-worktree run returned `PASS` with no reasons. The independent
reviewer repeats this at the exact pushed head.

## Recording inputs and status

The pack binds `docs/evidence/pr26-demo-pack/desktop.png`
(`780d024b…`) and `outcomes.png` (`e5047330…`) as runner observations. The
recording itself is **NOT PRODUCED**: owner recording approval and a separate
ACC-10B distributable/decode/captions/privacy review remain required.

## Limits

- Candidate pack only; the owner-frozen cohort and its required repetitions,
  host/fixture pins and stage-clock thresholds are not frozen by this pack.
- Share-safe summaries are redacted derivatives, not primary signed producer
  evidence; originals remain in ignored local storage.
- Independent custody, a second trusted channel and standard-Linux
  qualification remain NOT TESTED.
- The candidate manifest reuses the Package 6 release key; compromise of that
  key affects both packs.
- Component 6's 19 partial and 3 not-claimed clauses are unchanged; L3-02
  remains partial under the unfrozen envelope.
- G14/G16 remain failed; recording, public release and full v1.0 acceptance
  remain separate owner gates.
