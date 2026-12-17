# Local executable distribution

This package installs the historical software and agent console into a private
customer-selected prefix. The payload contains the console, the exact pinned
dependency inputs and the operating guides. Protection activation remains
withheld. Distribution rights and wider deployment remain at their existing
approval checkpoints.

A release operator builds the package from a clean checkout using the pinned
project environment and an Ed25519 development signing key held outside the ZIP.
`tools/customer_distribution.py` is also a standalone bootstrap. Give the
operator the bootstrap, its separately verified digest, the signed archive,
the release public key and the expected source commit through a trusted
handoff. Verify the bootstrap's digest before using it. Use a distinct key for
the site owner and independently select the expected site setup source.

```sh
.venv/bin/python -m tools.customer_distribution build \
  --signing-key .local/development-release.key --output .local/chakra-console.zip
```

The workstation needs Linux, CPython 3.12, OpenSSL with Ed25519 support, uv
0.10.9 and a cache containing the wheels for the signed `uv.lock`. The
bootstrap verifies the detached raw 32-byte public key, expected source, every
file and the complete ZIP structure before creating the prefix. The customer must trust
the host's selected Python, OpenSSL and uv executables and the dependency
cache. Prepare and retain the cache under the customer's approved software
acquisition procedure. The signed payload covers the dependency lock. The
install receipt covers the package and startup checks. It installs
the pinned dependency versions offline from the supplied cache. It never
contacts a vendor or starts a service during installation.

```sh
python3 /trusted/install-chakravyuh.py verify --package /trusted/chakra-console.zip \
  --trusted-key /trusted/release.pub --expected-source "$EXPECTED_SOURCE"
python3 /trusted/install-chakravyuh.py install --package /trusted/chakra-console.zip \
  --trusted-key /trusted/release.pub --expected-source "$EXPECTED_SOURCE" \
  --cache-dir "$QUALIFIED_UV_CACHE" --prefix "$SITE_PREFIX"
```

To check a proposed installation, substitute `preflight` for `install` with
the same trusted inputs, cache and intended prefix. For a paired site, include
its archive and independently selected digest. The bootstrap makes a private
temporary directory on the destination filesystem, rehearses the offline
installation, runs the console and administration modules through the installed
interpreter, verifies the signed launchers and installed bytes and removes the rehearsal on normal completion. An interruption
can leave a private `.chakra-preflight-*` directory for inspection.

A result of `READY_FOR_OFFLINE_INSTALL` identifies the source, release digest,
optional site digest, tooling version and available bytes measured before the
rehearsal. A refusal exits with status 1 and identifies the phase to inspect.
The intended prefix must still be free at installation. Docker access, broker
authority, network reachability, independent custody and native protection
require their own checks on the selected deployment.

On the isolated Ubuntu guest, an offline rehearsal with 7,303,168 bytes
free stopped during installation and readback. The actual install returned
ENOSPC while copying dependencies and cleaned its incomplete prefix. A
fresh volume with 88,076,288 bytes free installed and verified the same
signed pair and kept activation withheld. Use the preflight on the intended
destination filesystem to check the selected package and its dependencies.
[Storage fault evidence](evidence/stage6-native-clock-and-install-pressure.json).

Use a new prefix under an existing directory you own. An existing prefix is
refused. A failed dependency install removes the new prefix and produces no
success receipt. After success, check `install-receipt.json` against the
independently selected commit and artifact hash. A killed or interrupted
installer may leave a directory without a receipt. Inspect it and retry with
a new prefix. No data or service is adopted automatically.

Use the trusted bootstrap's `verify-installed` command with the same archive,
public key, expected source and prefix to recheck the receipt, signed payload
bytes and private file modes. This reads the installed files without executing
their code. Runtime dependencies and current service health have separate
checks. To install and verify the site as well, supply its independently selected digest. [Standalone site installation](customer-site-package.md#install-the-signed-site-on-a-new-host) · [Twenty observation setup](customer-site-package.md#select-an-existing-twenty-registration-for-observation)

Follow the [customer investigation guide](operator-api.md#customer-software-and-agent-investigation)
to prepare the owner's signed catalogue, archives and scoped accounts in
`$SITE_PREFIX/.local/<site>`. Use the installed executable in place of the
module command. Run it as the site owner, who supplies the TLS and audit
credentials and the separately verified site bundle. The operator endpoint
listens only on loopback. Stop with SIGTERM or Ctrl-C. Remove or archive site
state through the customer's retention procedure before retiring the local
prefix. No automatic destructive removal or runtime updates are provided by
this rehearsal.

Current signed console packages also carry the local ChakraView assets. Add
`--browser` to the console's ordinary startup arguments, open the printed
loopback HTTPS origin and use the account's scoped bearer. Use the PKI selected
for that site. This presentation shows only the enrolled signed reports and
their historical observations. The installed profile grants viewer access
and offers five screens. These cover system overview, investigation, security
layers, DRONA and incident reports. Current protection remains unknown.
Omit the browser flag for the API alone. Use the separate broker workflow
for authorized actions.

This package includes selected operating guides. Evidence links and references
to other repository documents require the corresponding source checkout.

The install receipt covers this development profile on the executing host.
The Ubuntu rehearsals below covered installation, a staged replacement and
rollback with local test roles. A separate controlled Twenty trial exercised
one authorized response. Unassisted installation through first protection,
a live managed transfer, support and independent custody remain open. [External qualification checklist](qualification-infrastructure.md)

## Prepare and rotate account grants

The current bundle also ships the Twenty enrollment tool and pinned workload profile. Run the standalone installer’s `twenty select` and `twenty observe` commands from a private operator directory. Both commands require `--site-sha256` from the trusted handoff. [Signed Twenty observation](customer-site-package.md#select-an-existing-twenty-registration-for-observation)

The current bundle includes `chakra-console-admin`. Use its matching
standalone bootstrap to verify and install this version. Existing development
archives retain their own bootstraps and receipts.

Prepare a private JSON policy with `archives` and `accounts`. Archive
entries supply the selected opaque ID, kind and display label. Their bytes,
the site bundle, the certificate and the raw audit public key are pinned for
you. The input account fields are documented in the
[operator guide](operator-api.md#customer-software-and-agent-investigation).
Keep the bearer strings out of this policy and deliver them separately to
the named accounts.

Run the administration command in an owner-controlled signing environment
with copies of the private site directory's certificate and archive inputs.
It needs only the public audit key. Keep the site owner's signing key there.

```sh
"$OWNER_PREFIX/bin/chakra-console-admin" \
  --directory "$OWNER_PREFIX/.local/site-inputs" \
  --site-package "$VERIFIED_SITE_BUNDLE" --site-source "$EXPECTED_SITE_COMMIT" \
  --release-key "$TRUSTED_RELEASE_KEY" --customer-owner-key "$OWNER_SIGNING_KEY" \
  --audit-public-key "$AUDIT_PUBLIC_KEY" --policy "$PRIVATE_POLICY" \
  --output "$OWNER_PREFIX/.local/site-inputs/console.next.json"
```

To rotate an account, issue a fresh random token and replace that account's
digest and expiry in the policy. To retire an account while retaining another,
remove its row. Stop the console to retire the final account. Review the
exact source assignments before signing. Stop the site console, retain
the current signed catalogue under the customer's evidence policy, and
atomically replace `console.json` with the new private file in the same
directory. Restart with the new digest from the signing command and confirm
that the new or remaining grants work and
that the old token receives HTTP 401. The running console uses its startup
catalogue until stopped. Have the new catalogue ready before the change.

## Rehearse a staged replacement

Verify and install the candidate archive into a new prefix. Retain the
original prefix and the owner-selected current catalogue digest. Stop the
current console before copying the private site state, including its SQLite
database and any sidecars, into the candidate prefix. Verify the privately
copied certificate, site bundle, archives and catalogue. Start the candidate
on the loopback endpoint using the current trusted digest. Check the scope
of each trusted account, both original signed reports and clean shutdown
before accepting the cutover.

With a console release that supports `--check-inputs`, first run the candidate
launcher with the intended startup arguments and that flag. The check validates
the selected site and signed catalogue, archive bindings, audit key role, and
the match between the copied TLS certificate and key. It returns the selected site and catalogue
digests without starting the service or opening the operator database. Run the
same check against the currently selected catalogue when the predecessor
supports the flag. Qualify SQLite compatibility and live HTTPS readback
separately before accepting either change.

If the candidate refuses to start, keep its failed diagnostics and reopen the
original prefix using its approved inputs. This return procedure applies when
both use the same signed catalogue and authority has stayed the same. Account
rotation and other authority changes require a separate recovery procedure
before returning to an earlier executable.

For a planned change of response activation, prepare the customer roles,
custody and exact predecessor disposition before moving authority.
[Customer activation handoff](customer-activation-handoff.md)

The prepared-host rehearsal staged two independently verified executable
versions, refused a changed archive on the candidate, reopened the original,
then verified both sources on the corrected new prefix. The candidate used
the trusted catalogue digest at each launch. Both listeners stopped cleanly.
[Cutover evidence](evidence/stage6-local-cutover.json)

## Clean Linux guest rehearsal

On 9 December 2026, two builds of `b02477f0b1620080a195d9671e3c018007420dae` with a local development signing key were byte-identical. Verify the signed archive, standalone bootstrap and independently selected development public key. The package was transferred to an Ubuntu 24.04.5 LTS guest created from an unused overlay of the verified base image. The guest had no Docker socket, source checkout, app cache or install prefix at entry. It used loopback management forwarding with guest Internet egress restricted. Preparation, signing and key ownership remained separate from installed execution.

1. Acquire the exact lock inputs from an empty host cache using pinned Python and uv. Check that the packaged cache can install all seven locked dependencies offline in a separate environment. Transfer the package, bootstrap, public release key and verified cache. Keep the signing key on the build side.
2. Verify the archive and source pin in the guest. Use an empty cache first and check for refusal without a prefix or success receipt. In a separate owned prefix, pause the real installer at dependency sync and terminate its scoped process group. Confirm the partial prefix contains files without a success receipt, retry at that same prefix and check refusal. Retain the failure before cleaning the disposable partial prefix.
3. Install with the verified cache into a fresh prefix, without root. Independently verify the historical predecessor. Use the existing installed-console and staged replacement checks with separate scoped synthetic accounts, the original signed source exports and the same trusted catalogue digest on both sides of rollback. Verify account rotation, retired bearer and catalogue refusals, archive refusal, both original reports, corrected cutover and listener closure.
4. Retain the verified install receipts before removing the two synthetic prefixes. Confirm both paths are absent, the listener inventory matches and no global console launcher remains.

Fresh wheel acquisition took 62.221 seconds on the host. Transferring the staged inputs took 1.003 seconds. The candidate's successful installer invocation took 2.650 seconds in the guest. These are separate wall-clock observations and exclude VM provisioning and the operator workflows. The first cache archive attempt assumed metadata from another cache layout. The actual cache was re-archived and verified offline before the guest received it. The controlled interruption was at dependency sync entry, with archive extraction already complete.

This same-owner rehearsal covers installation, historical readback, safe refusal, same-authority rollback and synthetic-prefix removal. The receipts report `LOCAL_HISTORICAL_CONSOLE`, `activation=WITHHELD` and product acceptance incomplete. The live-protection activation and recovery path, independent customer-admin workflow, custody and full release qualification retain their own gates. [Redacted rehearsal evidence](evidence/stage6-clean-guest-historical-console.json)

The separate native Twenty launcher has now verified one exact-key response in an owned synthetic workspace on a prepared Linux VM. That result used a source checkout and staged inputs. The signed historical console continues to withhold customer activation. [Native launcher rehearsal](adapters/CONSOLIDATION_REPORT.md#prepared-standard-linux-rehearsal)

## Cold public input rehearsal

On 10 December 2026, the source checkout at `0c7db7a` produced a verified signed historical console and signed development site package. The site package used four distinct synthetic trust pins. Both packages withheld activation. The preprovisioned Ubuntu 24.04.5 LTS guest began with no fixture workload, volume, public runtime image or candidate install prefix. Its two required helper images were available and checked by exact digest.

The host acquired seven locked Python packages from an empty cache and fetched the exact Twenty Compose recipe. It fetched the five public runtime images from empty download directories and verified registry root manifests, selected Linux amd64 manifests, configs and layer bytes against the repository's pinned digests. The restricted guest stayed offline. Its daemon imported the 548,495,360-byte OCI archive and resolved all five named digest references. The import returned manifest IDs, while the content store independently verified the referenced configuration bytes. The first post-import check had compared these two distinct digest types.

As a non-root guest user, the signed console installer refused an empty dependency cache and an altered archive without leaving either prefix. With the verified acquired cache, the fresh prefix installed in 1.31 seconds and both launchers could load. The install receipt was retained and the listener inventories matched after retirement. In the separate source checkout, the existing guarded Twenty launcher performed one fixture-approved response and verified its archive in 214.141 seconds, including cleanup. The selected credential received 3/3 HTTP 403 responses with zero protected bytes. The sibling credential passed 3/3 reads and two business workflows completed. An offline verifier accepted the signed archive and refused altered trial bytes and a substituted workspace. There were zero provider calls.

The timings cover discrete acquisition, transfer, import, signed install and launcher phases. VM and engine provisioning, acquisition of the two qualified helper images, customer setup effort and time to first customer inventory remain unmeasured here. The guest returned to its entry snapshot after the rehearsal was retained. Stage 6.1 still requires a signed installed candidate that binds the customer-selected site and trust pins to an observe-only enrollment, explicit separately authorized activation, native effect readback and retirement. Independent customer operation and the cold repeat retain their approved criteria. [Redacted rehearsal evidence](evidence/stage6-cold-public-inputs.json)

## Verify a retired Twenty installation's response receipt

### Assemble a verification snapshot

An operator can assemble a verification snapshot for the signed response offline with the signed bootstrap's
`pack-twenty-receipt`. Use the verification arguments below with this command
and replace `--snapshot-sha256` with `--trust-sha256`. Supply the SHA-256 of
the independently retained `owner-trust.json` containing the seven role public
keys, broker checkpoint digest and ingress tail. Retain that trust input through
the evidence custodian's authenticated handoff.

In the private evidence directory, stage the original console and site packages,
installation receipt, selection, activation and approval. Also stage the
registered signed envelope as `registration.json`, the measured origin as
`origin.json`, and the `value` from the successful broker export as
`broker-export.json`. Supply the independently signed readback and continuity
records as `proof.json` and `business.json`, and the observed ingress entries and
tail as `ingress.json`. The command verifies their complete response chain before
creating `verification-snapshot.json`. It refuses an existing destination.
Keep the evidence directory at its selected path while publishing. If the
directory moved and the command refused after writing, a complete snapshot
may be in its original directory. Inspect and replay it there using the
trusted original inputs before recording its digest.
Record the returned snapshot SHA-256 through the trusted handoff for later
verification. The reader uses the same historical verification rules when the
registry and workloads have been retired.

### Replay a selected snapshot

Use a trusted bootstrap and signed verifier package that provide `verify-twenty-receipt`. The original install prefix and registry are unnecessary. Place the original console and site archives (`console.zip`, `site.zip`), installation receipt (`install-receipt.json`), and the four records (`verification-snapshot.json`, `selection.json`, `activation.json`, `approval.json`) in a private directory. Keep the independently retained snapshot digest, original release public key, source revision and expected site, system and workspace identifiers with the operator's trusted records. A digest obtained only from the directory being checked cannot establish which case the operator selected.

```sh
python3.12 -IB "$trusted_bootstrap" verify-twenty-receipt \
  --package "$verifier_zip" --trusted-key "$verifier_key" --expected-source "$verifier_commit" \
  --cache-dir "$verified_uv_cache" --evidence "$private_evidence_dir" \
  --evidence-key "$original_release_key" --evidence-source "$original_commit" \
  --snapshot-sha256 "$expected_snapshot_digest" --site "$site_id" \
  --system "$system_id" --workspace "$workspace_id"
```

A successful replay identifies one historical request and reports its signed target, sibling and business observations. Current protection remains unknown. The verifier checks the signed original release and site, the owner-selected registration and activation, the separate approval, and the signed broker and native observations. It reads archived paths as identifiers. No Docker daemon, active site, provider connection or private signing key is required.

To verify the owner’s signed retirement of that response registration, retain the
owner-signed `receipt` envelope returned by `twenty-registration retire` as
`successor-retirement.json` and record that file's SHA-256 in the trusted
handoff. Add `--retirement-sha256 "$expected_retirement_digest"` with a signed
verifier that supports this option. The verifier checks the selected file,
owner signature, response registration and exact signed selection. A missing
or different receipt fails verification. The result verifies the owner’s historical attestation of zero active registry
claims for that revision. Current protection still reads `UNKNOWN`.

## Run the installed Twenty approval broker

The `twenty-broker` command operates one signed Twenty installation and one site activation over local standard input. The invoking service account must have access to the current registry, the signed selection, its private inputs and a writable journal under the verified prefix’s `.local/twenty-broker`. Place the broker on the customer network where its approved TLS peer is named `writer` on port 8443. The command uses mutual TLS 1.3 and has no inbound listener.

The private inputs directory holds the broker's Ed25519 `broker.key`, public `owner.pub`, `operator.pub`, `receipt.pub`, `verifier.pub` and `witness.pub`, and its TLS files `ca.crt`, `client.crt` and `client.key`. Provision these from customer-controlled trust material. Keep the owner, approver, witness, receipt and verifier signing keys in their respective roles. Supply evidence and signed handoffs by atomic replacement at their declared filenames.

```sh
python3.12 -IB "$trusted_bootstrap" twenty-broker \
  --package "$release_zip" --trusted-key "$release_key" --expected-source "$source_commit" \
  --cache-dir "$verified_cache" --prefix "$prefix" --site-package "$site_zip" \
  --registry "$registry" --system "$system_id" --selection "$selection" --inputs "$broker_inputs"
```

The table covers the ordinary broker. The optional managed profile requires
`--activation-profile customer-handoff-v1` and the matching writer profile.
It adds `authority`, `handoff` and `archive`. A proposal also requires the
requester's signed `request.json`. Preserve each activation's original
journal. If the database or its directory is missing, keep the activation
fenced for recovery. Consult the matching checkout's
`docs/customer-activation-handoff.md` before configuring a transfer.
The managed rehearsal covered a synthetic application only.

Send one JSON command per line and read its reply before the next command. Keep the process open from challenge through dispatch. EOF closes the broker.

| Operation | Handoff and result |
| --- | --- |
| `{"operation":"epoch"}` | Returns the broker and authenticated writer challenges for a fresh owner grant. A restarted broker requires a new grant for a new dispatch. |
| `open` with `activation_sha256` | Verifies the reviewed digest against the owner-signed `activation.json`, `grant.json`, `origin.json`, installed release, selected registration and verifier. Reuse the original private journal for this activation. |
| `{"operation":"propose"}` | Reads signed `event.json` and `preflight.json`. Pass the returned intent to the separate approver for exact-request review. |
| `approve` with `request_id` | Reads the separate approver’s signed `approval.json` and records its decision. |
| `execute` with `request_id` | Invokes the finite credential broker, which rechecks live authority and any existing claim before dispatching to the registered writer. |
| `status` with `request_id` | Returns the durable request state. |
| `native-receipt` with `request_id` | Reads the writer’s signed receipt against the retained ticket, so the separate verifier can perform its own readback. |
| `export` with `request_id` | Returns the verified historical request, signed ticket, native receipt, journal and signed checkpoint while the writer is available. Keep these privately with the independently signed business, ingress and readback records. |
| `reconcile` with `request_id` | Reads the signed independent `proof.json` and asks the writer for the durable receipt. An uncertain delivery requires read-only reconciliation. |

Retain the journal with its activation. Preserve stopped state, native writer claims and externally held pins through recovery. Customer enrollment, preparation of the role-specific grant and provision of independent evidence remain part of the site handoff.

## Signed package lifecycle repeat on Ubuntu

On 12 December 2026, a non-root user in the isolated Ubuntu guest installed
two separately signed console/site pairs for the same fixture site and same
trust-role fingerprints. The cold install took 1.962 seconds and the staged
successor install took 1.940 seconds with the existing verified offline cache.
Each pair passed distinct preflight and installed-byte verification. Supplying
the predecessor site archive with the successor console was refused without
creating a prefix. Both launchers ran their startup help; the predecessor
verified again before the rollback check. Both synthetic prefixes were
archived and their two install receipts were retained.

The measured time covers the installer process with dependencies already
staged. This rehearsal exercised package placement, verification, rollback
readback and retirement with activation withheld. The earlier staged HTTPS
and installed native-response rehearsals cover their separate recorded
profiles. Customer-controlled activation, live authority transfer,
independent custody and assisted-versus-unassisted operator timing remain open.
[Native lifecycle evidence](evidence/stage6-native-offline-package-lifecycle-20261212.json)

### Stage the report reader before enabling typed admission records

An offline check used the same signed collector inputs at the predecessor
`f70e633` and successor `50dfa4b`. Both readers verified the legacy
snapshot. The successor also verified the same chain with a typed admission
record appended. The predecessor refused to project the enriched chain.
The signed chain and its checkpoint verified in both revisions.

Stage the successor reader and verify retained legacy reports before the
producer can emit typed records. After the first enriched record, plan for
the compatible reader to stay available across a producer rollback. Preserve
the original chain and checkpoint in either direction. A rollback plan that
also switches the reader to the predecessor needs a separate operating
decision and compatibility check. The test used offline signed records.
The live mixed-version cutover and same-site activation transfer remain open.
[Signed-input compatibility result](evidence/stage6-operator-reader-compatibility-20261212.json)
