# Candidate acceptance-pack trust pins

This record is the reviewed pin and expectation source for the
post-Package-6 candidate acceptance pack. The independent reviewer must
cross-check it against the reviewed PR record and the fresh-checkout
reproduction. **A pin that exists only inside this bundle is not evidence of
origin.** If this record and the reviewed record disagree, stop and treat the
candidate pack as unverified.

The candidate pack is a second `release-manifest-v1` evidence set. It does not
rewrite, re-sign or replace the historical Package 6 manifest.

## Pack identity

| Item | Value |
|---|---|
| Candidate manifest | `docs/evidence/candidate-manifest.json` |
| SHA-256 | `cd34ae958779fc6a0d7a183529b08da3d124de5dccd5ed2ed44a74a173ca1f49` |
| Candidate expectations | `docs/evidence/candidate-expectations.json` |
| SHA-256 | `0b6619095e2b84e411184b86201f2b0be0d1eb08b7fb00390c6c5789951c0b3b` |
| Machine pin record | `docs/evidence/candidate-pins.json` |
| Source commit | `36b570c012db44ae74f160cf9e368116cf2c4e4f` |
| Source tree | `fcc593e6f6630c5ba292006df42d2921dfc7fb55` |
| Recorded source dirty | `false` |
| Artifacts / verification attempts / retained failures | 20 / 14 / 15 (11 candidate-stage, 4 historical Package 2 cohorts) |

## Manifest signing key

The candidate manifest uses the existing Package 6 release key. There is no
separate candidate private key.

| Item | Value |
|---|---|
| Public key file | `docs/evidence/release-manifest.pub` (raw Ed25519, 32 bytes) |
| SHA-256 of key material | `678d9bb50927e27c0ac18b92a302285a0cf27d0547ac6a19d424a3fa4e951b5b` |
| Private key | **not committed**; ignored `.local/release-manifest/signing.key`, mode `0600` |

Sharing the key is a recorded limit: independent custody of the private key is
not established.

## Artifact pins

The candidate pack verifies the same historical signed artifacts as the
Package 6 manifest.

| Artifact | Public key file | SHA-256 of key material |
|---|---|---|
| `exhibition-layers` | `docs/evidence/exhibition-pr2-signing.pub` (hex text) | `97969e6345e326f3f698e1ace9a45d69f36138f5fac7ca87d227afc2237589d5` |
| `exhibition-cohort` | `docs/evidence/exhibition-pr4-signing.pub` (hex text) | `375087db5f7b18c86972bdb0c56f73b0400df2e45473e4b2332c0a946ddbec58` |
| `demo-pack-manifest` | `docs/evidence/pr26-demo-signing.pub` (raw) | `cbc5e40135fac93bb2267d603d697a09c6da720b60ee87552368b415ee876b08` |
| `quantitative-scorecard` | `docs/evidence/pr23-scorecard-final.pub` (hex text) | `2f111db262809251830351733661a5606c4eeb71107a97eba1a7a3d92bc3f594` |
| `evidence-stream` | `docs/evidence/pr03-signing.pub` (raw) | `617ee153f178a4dafbb714a87eca400ac9cb5ce8c04738847f61f5608da3ac9e` |

## Checkpoint pin

| Artifact | Checkpoint file | SHA-256 of checkpoint file |
|---|---|---|
| `evidence-stream` | `docs/evidence/pr03-checkpoint.json` | `5379bca80774c2902db3bbcb7837ee8f492d66760f10b88289673067d9164c69` |

## Verification

From a fresh checkout of the reviewed candidate-pack commit with authenticated
history and the repository-pinned `.venv`:

```bash
sha256sum docs/evidence/release-manifest.pub
.venv/bin/python -m chakravyuh.release_manifest verify \
  docs/evidence/candidate-manifest.json \
  --public-key docs/evidence/release-manifest.pub \
  --expect docs/evidence/candidate-expectations.json \
  --pin exhibition-layers=97969e6345e326f3f698e1ace9a45d69f36138f5fac7ca87d227afc2237589d5 \
  --pin exhibition-cohort=375087db5f7b18c86972bdb0c56f73b0400df2e45473e4b2332c0a946ddbec58 \
  --pin demo-pack-manifest=cbc5e40135fac93bb2267d603d697a09c6da720b60ee87552368b415ee876b08 \
  --pin quantitative-scorecard=2f111db262809251830351733661a5606c4eeb71107a97eba1a7a3d92bc3f594 \
  --pin evidence-stream=617ee153f178a4dafbb714a87eca400ac9cb5ce8c04738847f61f5608da3ac9e:5379bca80774c2902db3bbcb7837ee8f492d66760f10b88289673067d9164c69

.venv/bin/python -m unittest tests.test_candidate_pack -v
```

Expected: `PASS`, `product_acceptance: INCOMPLETE`, and
`custody: not established by this verifier`. The historical Package 6 manifest
is verified separately with `docs/evidence/release-expectations.json` and the
same pins.

## Negative checks

The builder records these against the signed candidate and re-signs each
mutation:

| Mutation | Expected rejection |
|---|---|
| artifact removed while required | `required artifact missing` |
| artifact SHA-256 changed | `artifact hash mismatch` |
| signed artifact identity changed | `signed identity mismatch` |
| unsupported schema | `unsupported manifest schema` |
| replay digest changed | `replay result digest mismatch (possible rollback)` |
| trusted pin removed | `trusted pin missing or mismatched` |
| verification attempt removed | `required retained attempt missing` |
| corrupt JSON | `invalid JSON document` |
| duplicate artifact | `duplicate artifact id` |
| contract hash changed | `configuration file hash mismatch` |
| source commit/tree rolled back | `source binding mismatch` |
| source marked dirty | `source binding mismatch` |
| external expectation omits an artifact | `expected artifacts mismatch` |

## Limits

- The pack is a candidate, not the owner-frozen acceptance cohort.
- Independent custody, a second trusted channel and standard-Linux
  qualification remain NOT TESTED.
- Share-safe summaries are redacted derivatives, not primary signed producer
  artifacts.
- The recording is not produced; static recording inputs are bound only for a
  later separately approved ACC-10B review.
- G14/G16 remain failed and full v1.0 acceptance remains INCOMPLETE.
