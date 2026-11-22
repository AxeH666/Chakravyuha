# Offline release-evidence manifest

The release manifest is a signed, versioned recipe for reproducing the
**committed** demonstration evidence without Docker, a provider call or access
to the producer's private directory. It binds:

- the exact Git commit, tree, branch and clean/dirty state at build time;
- the acceptance contract, `uv.lock`, `pyproject.toml` and the local image IDs
  recorded by the build host;
- every selected artifact by relative path and SHA-256;
- signed-report identity (`run_id`, `cohort_id` or evidence `stream`);
- the signature domain and public-key pin for each signed artifact;
- the pinned evidence checkpoint and its hash;
- every retained failed attempt with a stable ID and a canonical record hash;
- the build-time positive and negative verification attempts with real
  nanosecond chronology;
- fixture aliases, expected case counts, limits and the offline replay digest.

The manifest does **not** establish custody, prove that a remote process was
killed, or turn a redacted summary into a primary signed source. Product
acceptance remains `INCOMPLETE`.

## Trust model

The verifier requires pins supplied by the caller:

```
--pin <artifact-id>=<public-key-sha256>[:<checkpoint-file-sha256>]
```

The pins inside the manifest are integrity-protected by its signature, but a
pin shipped only inside the same bundle is **not** proof of origin. Obtain the
manifest public-key fingerprint and every artifact pin from the reviewed
release record or a separate trusted channel, then compare:

```bash
sha256sum docs/evidence/release-manifest.pub
```

The reviewed pin record is [RELEASE_TRUST_PINS.md](audits/RELEASE_TRUST_PINS.md).
A mismatch blocks acceptance.

## Verify

From a fresh checkout of the reviewed manifest commit, with the repository
`.venv`:

```bash
.venv/bin/python -m chakravyuh.release_manifest verify \
  docs/evidence/release-manifest.json \
  --public-key docs/evidence/release-manifest.pub \
  --expect docs/evidence/release-expectations.json \
  --pin exhibition-layers=<key-sha256> \
  --pin exhibition-cohort=<key-sha256> \
  --pin demo-pack-manifest=<key-sha256> \
  --pin quantitative-scorecard=<key-sha256> \
  --pin evidence-stream=<key-sha256>:<checkpoint-sha256>
```

Exit status is `0` only for `PASS`. The JSON report lists every check and
reason, and always reports `product_acceptance: INCOMPLETE` and
`custody: not established by this verifier`.

The replay digest is checked automatically; the reviewer does not pass a
private replay result. The expectation file anchors the exact artifact,
attempt and retained-failure sets; its SHA-256 is recorded in the reviewed
pin record. A manifest that quietly drops an item fails even if it is
re-signed. `chakravyuh.exhibition_replay` must remain runnable with
no network or subprocess access.

## Version and domain behavior

- Only `release-manifest-v1` is accepted. An unknown schema fails closed with
  `unsupported manifest schema`; there is no older-version fallback.
- Signature domains are resolved from a closed registry: `threat_radar`,
  `evidence`, `exhibition`, `exhibition_cohort`, `incident_report`,
  `demo_pack` and `quantitative_scorecard`. An unknown domain fails.
- Signed reports must not claim product acceptance; any signed
  `product_acceptance` other than `INCOMPLETE` is rejected.
- A signed artifact whose recorded identity does not match its signed value is
  rejected even if the signature itself is valid.

## Required negative checks

The package test suite exercises each of these against a re-signed manifest:

| Negative | Expected rejection |
|---|---|
| omitted report | `required artifact missing` / `expected artifacts mismatch` |
| omitted attempt | `required retained attempt missing` / `expected attempts mismatch` |
| wrong checkpoint | `trusted checkpoint missing or mismatched` |
| substituted incident/target identity | `signed identity mismatch` |
| substituted artifact bytes | `artifact hash mismatch` |
| corrupt bytes | `invalid JSON document` |
| unsupported version | `unsupported manifest schema` |
| replay rollback | `replay result digest mismatch (possible rollback)` |
| missing trusted pin | `trusted pin missing or mismatched` |
| pin for an absent/unverified artifact | `trusted pin for absent artifact` / `trusted pin for unverified artifact` |
| signed artifact downgraded to `verify: none` | `signed artifact must be verified` |
| tampered configuration | `configuration file hash mismatch` |
| tampered retained failure | `retained failure hash mismatch` |
| broken evidence chain | `evidence stream unverified` |
| oversized artifact/configuration | `artifact size` |
| missing external expectations | `external expectations missing` |

Run them with:

```bash
.venv/bin/python -m unittest tests.test_release_manifest -v
```

## Redacted exports

`release_manifest.redacted_export` produces a **separately signed**
`release-summary-v1` over an explicit field allowlist. It:

- never re-signs or rewrites an original envelope;
- skips artifacts marked `included: false` (private sources);
- records the source manifest digest, source binding, artifact count and
  retained-failure count;
- requires non-empty provenance and limits, and always states that custody is
  not established.

If only an aggregate or derivative can be checked, the summary says so and
source-level verification remains incomplete. Original signed bytes stay in
their original files; the export does not claim their signature.

## Rebuild

The signing key is never committed. It lives under the git-ignored
`.local/release-manifest/` with mode `0600`.

```bash
.venv/bin/python tools/build_release_manifest.py --init-key   # once, locally
.venv/bin/python tools/build_release_manifest.py \
  --output /tmp/opencode/release-manifest.json
```

The build refuses a dirty source. It performs the positive verification and
the negative checks above against a signed candidate, records their real
timestamps, rebuilds the final manifest with those attempts and verifies the
output. Copy the result to `docs/evidence/release-manifest.json` and commit it.

The manifest records the commit that contained the evidence and tooling; the
manifest commit itself is necessarily one commit later. Verify the reviewed
remote head and the manifest commit separately.

## Post-Package-6 candidate pack

`docs/evidence/candidate-manifest.json` is a second signed
`release-manifest-v1` evidence set for the remediation candidate. It binds 20
artifacts, 14 verification attempts and 15 retained failures (11
candidate-stage, 4 historical) to
source `914f76d`, and verifies the five historical signed artifacts with the
same key/checkpoint pins. It does **not** rewrite or replace the Package 6
manifest, which is bound and verified separately.

Verify it from a fresh checkout with:

```bash
.venv/bin/python -m chakravyuh.release_manifest verify \
  docs/evidence/candidate-manifest.json \
  --public-key docs/evidence/release-manifest.pub \
  --expect docs/evidence/candidate-expectations.json \
  <five --pin arguments from docs/audits/CANDIDATE_TRUST_PINS.md>
```

Expected: `PASS`, `product_acceptance: INCOMPLETE`, custody not established.
The candidate pack reuses the Package 6 key; independent custody and a second
trusted channel remain unavailable. See
[CANDIDATE_TRUST_PINS.md](audits/CANDIDATE_TRUST_PINS.md) and the
[candidate acceptance pack](evidence/candidate-acceptance-pack.md).

## Limits

- Offline replay verifies committed signatures, hashes and chronology. It does
  not re-run enforcement, prove independent custody or prove that a remote
  actor lost access now.
- Image IDs are build-host observations. The verifier checks the declared
  digest format, not a rebuilt image.
- The live-provider DRONA chain is an unsigned redacted summary; its original
  remains private.
- Full v1.0 product acceptance remains `INCOMPLETE`.
