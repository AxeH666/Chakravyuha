# Release trust pins

This record is the reviewed pin and expectation source for the offline release manifest. The independent reviewer cross-checks it against the PR record.
The manifest is signed with the key whose fingerprint is below. The verifier
requires these pins as explicit arguments; it does not trust pins copied from
the manifest itself.

**Cross-check this file against the reviewed PR record before use.** A pin that
exists only inside the release bundle is not evidence of origin. If this file
and the reviewed record disagree, stop and treat the bundle as unverified.

## Manifest signing key

| Item | Value |
|---|---|
| Public key file | `docs/evidence/release-manifest.pub` (raw Ed25519, 32 bytes) |
| SHA-256 of key material | `678d9bb50927e27c0ac18b92a302285a0cf27d0547ac6a19d424a3fa4e951b5b` |
| Private key | **not committed**; ignored `.local/release-manifest/signing.key`, mode `0600` |

## Artifact pins

| Artifact | Public key file | SHA-256 of key material |
|---|---|---|
| `exhibition-layers` | `docs/evidence/exhibition-pr2-signing.pub` (hex text) | `97969e6345e326f3f698e1ace9a45d69f36138f5fac7ca87d227afc2237589d5` |
| `exhibition-cohort` | `docs/evidence/exhibition-pr4-signing.pub` (hex text) | `375087db5f7b18c86972bdb0c56f73b0400df2e45473e4b2332c0a946ddbec58` |
| `demo-pack-manifest` | `docs/evidence/pr26-demo-signing.pub` (raw) | `cbc5e40135fac93bb2267d603d697a09c6da720b60ee87552368b415ee876b08` |
| `quantitative-scorecard` | `docs/evidence/pr23-scorecard-final.pub` (hex text) | `2f111db262809251830351733661a5606c4eeb71107a97eba1a7a3d92bc3f594` |
| `evidence-stream` | `docs/evidence/pr03-signing.pub` (raw) | `617ee153f178a4dafbb714a87eca400ac9cb5ce8c04738847f61f5608da3ac9e` |

## Expectation set

| File | SHA-256 |
|---|---|
| `docs/evidence/release-expectations.json` | `d9364e5a0c5ee83a2f683c351b3aa6010a2d201c39fff6af9254299790e8ffb5` |

The expectation file lists the exact artifact, verification-attempt and
retained-failure IDs. It is an input to the verifier, not a trusted pin by
itself; compare its hash with this reviewed record.

## Checkpoint pin

| Artifact | Checkpoint file | SHA-256 of checkpoint file |
|---|---|---|
| `evidence-stream` | `docs/evidence/pr03-checkpoint.json` | `5379bca80774c2902db3bbcb7837ee8f492d66760f10b88289673067d9164c69` |

The checkpoint is also signed and is compared with the checkpoint embedded in
`pr03-bundle.json` by `chakravyuh.evidence.verify`.

## Verification

```bash
sha256sum docs/evidence/release-manifest.pub
.venv/bin/python -m chakravyuh.release_manifest verify \
  docs/evidence/release-manifest.json \
  --public-key docs/evidence/release-manifest.pub \
  --expect docs/evidence/release-expectations.json \
  --pin exhibition-layers=97969e6345e326f3f698e1ace9a45d69f36138f5fac7ca87d227afc2237589d5 \
  --pin exhibition-cohort=375087db5f7b18c86972bdb0c56f73b0400df2e45473e4b2332c0a946ddbec58 \
  --pin demo-pack-manifest=cbc5e40135fac93bb2267d603d697a09c6da720b60ee87552368b415ee876b08 \
  --pin quantitative-scorecard=2f111db262809251830351733661a5606c4eeb71107a97eba1a7a3d92bc3f594 \
  --pin evidence-stream=617ee153f178a4dafbb714a87eca400ac9cb5ce8c04738847f61f5608da3ac9e:5379bca80774c2902db3bbcb7837ee8f492d66760f10b88289673067d9164c69
```

The expected result is `PASS` with `product_acceptance: INCOMPLETE` and
`custody: not established by this verifier`. A mismatch blocks acceptance.
