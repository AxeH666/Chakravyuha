# Protected artifact lifecycle — PR10 merged

This component protects a finite synthetic application source, configuration and
build for each of two scopes. Self-review and separate AI review passed; PR10 is merged.
Full product acceptance remains incomplete. The final artifact run passed all 81 native
checks with 84 unit tests. The complete legacy backup regression passed 69 checks.
Artifact recovery took 34.30 s in the final standalone run. All owned deployments
were removed. Earlier concurrent and failed runs remain separately retained.

## Boundaries

Each scope has three independent native Vault Transit AES-256-GCM keys:
`artifact-{a,b}-{source,configuration,build}`. Builder certificate identities can
only encrypt their own scope; deployment identities can only decrypt their own
scope. Neither can export keys, change policies, rotate keys or decrypt company
records. The owner Vault operator has exact metadata-read/rotation paths for
these six keys; rotation does not grant builders/deployers wider rights. Business, backup, DRONA and decoy identities receive no artifact rights.
No artifact credential is mounted into its execution container.

The owner-operated release command encrypts source/configuration and a bounded
ZIP_STORED build entirely in memory. The archive has exactly `source.py` and
`configuration.json`; validation never extracts paths. The finite encrypted
catalog is `.local/<project>/artifacts.json`. Artifact source is generated in
memory for the synthetic demonstration, rather than written to Git or a Docker
build context. Public enforcement/loader source is not presented as confidential.

Ed25519 signs the exact release manifest, including scope, version, immutable
runtime image, ciphertext hashes, plaintext hashes and lengths. An external
pinned public key and exact allowed version/digest are stored in private owner
custody under `.local/recovery-custody/<project>/artifacts/`. The signed manifest
cannot choose its own trust key or authorize its own version. Building a release
is an explicit owner action and advances that scope by exactly one version.
A crash between catalog and authorization updates fails closed; an owner must
resolve the mismatch. The launch path does not automatically approve it.

Signing custody is outside runtime/service mounts. Local owner processes and the
Docker daemon remain trusted. These same-host directories are not independently
administered storage or protection against the host owner rolling back all files.
FW-03/04 and native Linux validation remain open. A deployer stolen within its
own explicitly authorized scope can decrypt that scope's artifact; this exposure
must be reported honestly. It does not obtain the other scope or company keys.

## Verified execution

The owner launcher verifies the pinned signature, exact schema, current allowed
version/digest, ciphertext and decrypted build integrity before creating a
container. The signed runtime image is pinned to the existing Python 3.12 Debian
base. A public, read-only loader receives verified bytes through standard input.
Protected code is absent from Docker arguments, environment, mounted files and
build contexts. No image build is needed for a private release.

Execution uses a non-root UID, network-none, read-only root, all capabilities
dropped, no-new-privileges, 64 MiB memory with equal memory+swap limit, 16 PIDs,
0.5 CPU and disabled core dumps. Docker's logging driver is `none`; output is
captured only in bounded memory (16 KiB total), with a 20-second deadline. Failure
removes the exact owned container. The runtime receives neither signing keys,
Vault certificates/tokens, backup custody nor Docker control access.

A signed launch receipt binds the actual container/image, exit status, release
and output/inspection digests. Its key is the separate owner audit signer, not
the artifact build signer. The signed local audit chain records authorization
before runtime creation and completion only after observed successful exit.
Rejected launches record a closed-schema rejection without untrusted input or
exception text. These local receipts have no off-system integrity guarantee.

The executing program can read its own plaintext source in memory; the native
probe deliberately demonstrates that access. Host/VM paging, debugger access and
privileged host compromise are outside these local observations. The container
swap/coredump observations do not prove the Windows host cannot page VM memory.

## Backup integration

Explicit backup schema v2 adds the encrypted artifact catalog to the signed
finite payload. Capture and release/version changes share the owner lock, and
capture snapshots the associated native keys. Recovery checks the catalog against
current source custody before creating the destination. It does not select a
trust pin or lower the allowed version using data from the backup. A previously
valid older backed-up release must be rejected after version authorization moves.

Before marking recovery prepared, all three objects are natively decrypted and
source/config bytes are compared with the verified build. Fresh recovery creates a new CA and artifact certificates, verifies native key
properties, resets old authentication and enrolls current scoped roles before
revoking the temporary root. It copies authorized custody from the owner's
separate source custody, never from backup payload. Backup schema v1 remains an
explicit non-artifact format and cannot claim artifact recovery; custody that
already requires artifacts rejects that format. Full G11 also
requires independently controlled storage/custody and its outstanding integration
checks.

## Local commands and evidence

Use a fresh project name. These commands operate only on owned local fixtures:

```sh
.venv/bin/python -m chakravyuh.artifact_lab bootstrap --project chakravyuh-artifacts
.venv/bin/python -m chakravyuh.artifact_lab prepare --project chakravyuh-artifacts
.venv/bin/python -m chakravyuh.artifact_lab seed --project chakravyuh-artifacts
.venv/bin/python -m chakravyuh.artifact_lab launch --project chakravyuh-artifacts --scope a
.venv/bin/python -m chakravyuh.backup_lab up --project chakravyuh-artifacts
.venv/bin/python -m chakravyuh.backup_lab capture --project chakravyuh-artifacts
.venv/bin/python -m chakravyuh.backup_lab resume --project chakravyuh-artifacts
.venv/bin/python -m chakravyuh.backup_lab down --project chakravyuh-artifacts
```

`seed` creates the initial finite synthetic release in memory. Later explicit
owner releases use the Python `artifact_lab.build` interface; there is no public
build/upload/deploy endpoint. Recovery uses the same `backup_lab recover`
interface documented in `backup-recovery.md`; launch is a separate explicit step.
Never infer a verified launch from a catalog or UI status.

The native probe is `.venv/bin/python -m chakravyuh.artifact_probe`. It records
actual ACL denials with positive controls, exact execution, signing/version
failures before create, output/deadline enforcement, runtime code access,
image-layer/private-marker checks and real backup restoration. Unit tests verify
cryptographic/format edge cases and do not substitute for native observations.
All reports retain source hashes and distinguish full product acceptance.

Official references: [Vault Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit)
for native key and operation controls; [Docker tmpfs documentation](https://docs.docker.com/engine/storage/tmpfs/)
for the warning that memory-backed mounts alone do not exclude swap. The current
artifact path uses stdin/in-memory decoding and does not rely on a tmpfs claim.

## Current native results

`docs/evidence/pr10-artifacts.json` passed 81 checks with all 62 input hashes
unchanged. Both owned deployments were removed. Excessive output was bounded and
cleaned in 1.32 s; the 20-second deadline case was cleaned in 20.84 s including
runtime teardown. All six native artifact keys rotated to version 2; old version-1
and new version-2 ciphertext both restored and decrypted correctly within their
authorized scopes. The old token was included in the snapshot and remained valid
on the source when the destination rejected it. The new server rejected the old
client leaf with `TLSV1_ALERT_UNKNOWN_CA`.

Authorized decrypt byte counts are recorded separately from denial bodies, which
had no data/private patterns. Source/config/build artifacts were natively checked
before recovery became prepared, and actual restored containers executed the
verified programs. Runtime source readability is an observed limitation.

The at-rest scan covered 4,060 fixture files (179,107,298 bytes) and 28 private
patterns; the pinned image scan covered 128,449,452 bytes. Neither found a match.
These scoped scans do not establish host-memory/paging or independent-storage
protection. Docker build-cache metadata was inspected but changed between samples;
the report does not label it identical or claim a scan of unrelated cache contents.
Artifact release uses no Docker build or protected build context. The public
business-runtime build separately uses the repository's allowlisted context.

Retained earlier reports: `pr10-smoke.json`, `pr10-artifacts-exploratory.json`
(64 checks), `pr10-artifacts-hardening.json` (69 checks) and
`pr10-artifacts-rotation.json` (76 checks, concurrent with backup regression). Two failed observer
runs remain failures: `pr10-initial-cleanup-observer-failure.json` and
`pr10-client-trust-observer-failure.json`. Their corrections did not weaken native
permissions or treat TLS server-trust failure as client-identity proof.

The final probe observes actual subprocess, socket-connect and write-open events
around the trusted owner build function, with a real subprocess/file-write
positive control. It checks for no subprocesses, only the local Vault endpoint,
and writes limited to the owner lock, encrypted catalog and external version
policy. These are measured probe observations, not a sandbox or host-wide monitor;
[Python's audit-hook documentation](https://docs.python.org/3.12/library/sys.html#sys.addaudithook)
explicitly distinguishes those roles. The [event table](https://docs.python.org/3.12/library/audit_events.html)
defines the observed events. This replaces unmeasured cache-path declarations.
Streaming scans now retain enough overlap for the longest private pattern, with
adversarial multi-buffer unit cases. The final native run observed four private builds, each with zero subprocess
starts, five Vault connection attempts and exactly three expected write opens.
The real positive control observed one subprocess and one separate file write.
No host-wide or unrelated-cache-content scan is claimed.

The complete legacy backup regression passed 69 checks, with exact 6/6/5-record
restores in 40.61/30.85/29.59 s and all six deployments removed. It overlapped the
76-check artifact run; timings are concurrent local observations. Only the
artifact probe observer changed afterward; all product enforcement/shared backup
source hashes remain identical, as verified in
`docs/evidence/pr10-regression-source-attribution.json`.

Independent PR10 review reran 84 unit, 81 artifact, 20 additional adversarial and 69 legacy backup checks. All passed; nine deployments were cleaned. It reconciled all 62 input hashes and verified 22 artifact audit signatures, four launch receipts/output hashes and 21 backup audit signatures. Reports are retained as `evidence/pr10-independent-*.json`. Recovery timings were concurrent observations: artifact 41.68 s, legacy 34.19/32.04/31.77 s. Full product and deferred gates remain unchanged.
