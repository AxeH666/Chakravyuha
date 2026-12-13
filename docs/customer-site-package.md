# Local customer-site setup package

The Stage 6 development package carries a signed site manifest, the exact
dependency inputs and the existing operator, backup and Linux guides. It
pins one clean source commit and tree. The approved deployment target is a
customer-controlled standard Linux host or VM. The preparation package is
verified offline and leaves activation withheld.

The site input contains an opaque 32-character site ID, an explicitly selected
nonprivileged loopback operator port and SHA-256 fingerprints for four distinct
trust roles. These are the customer owner, independent Vault, evidence custodian
and native verifier. Those fingerprints are intended bindings. Independent
administration and failure separation require their own operating proof. The
development signing key is held separately from the ZIP and its role pins.

This example uses synthetic fingerprints.

```json
{
  "site_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "operator_port": 8443,
  "trust_pins": {
    "customer_owner": "1111111111111111111111111111111111111111111111111111111111111111",
    "independent_vault": "2222222222222222222222222222222222222222222222222222222222222222",
    "evidence_custody": "3333333333333333333333333333333333333333333333333333333333333333",
    "native_verifier": "4444444444444444444444444444444444444444444444444444444444444444"
  }
}
```

Release maintainers use the pinned Python environment in a clean candidate checkout. Select the
expected revision independently, set `EXPECTED_SITE_COMMIT` to that revision
and obtain the development verifier key through
the trusted local handoff.

```sh
.venv/bin/python -m chakravyuh.customer_site_package build --site .local/site.json --signing-key .local/site-signing.key --output .local/customer-site.zip
.venv/bin/python -m chakravyuh.customer_site_package verify --package .local/customer-site.zip --trusted-key .local/trusted-site.pub --expected-source "$EXPECTED_SITE_COMMIT"
```

The verifier authenticates the site manifest and every input byte without
extracting the ZIP or contacting any service. A package validates only against
the separately selected signer and revision. Distribution of executable bits,
site enrollment, entitlements, cold Linux installation and first verified
protection retain their Stage 6 acceptance procedures. Stage 5's joined case,
the live Android qualification and independent custody stay on their original
scorecards. [Stage progress](adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress)

## Install the signed site on a new host

The release handoff supplies the standalone bootstrap and its trusted digest,
the release public key, the selected source commit and the expected site ZIP
digest. Confirm these through the trusted handoff before installation. The
customer needs the offline dependencies listed in the
[distribution guide](customer-distribution.md). The signing private key stays
with the release maintainer.

```bash
release=(--package "$CONSOLE_PACKAGE" --trusted-key "$RELEASE_PUBLIC_KEY"
         --expected-source "$EXPECTED_SOURCE" --prefix "$SITE_PREFIX")
site=(--site-sha256 "$EXPECTED_SITE_SHA256" --cache-dir "$QUALIFIED_UV_CACHE")
python3.12 -IB "$TRUSTED_BOOTSTRAP" install "${release[@]}" "${site[@]}" --site-package "$DELIVERED_SITE_ZIP"
python3.12 -IB "$TRUSTED_BOOTSTRAP" verify-installed "${release[@]}" "${site[@]}"
SITE_PACKAGE="$SITE_PREFIX/.local/site.zip"
```

The installer authenticates both archives before creating the prefix. The site
receipt in `.local/site-install.json` records both digests, the selected site,
its four role fingerprints and its withheld activation status. Keep the trusted
digest for later checks. Omitting the site digest from `verify-installed`
checks only the executable distribution. First protection requires live
registration, authorization and enforcement evidence.

## Register an existing Twenty installation

The deployment owner runs this command on the dedicated Docker host after
deploying the pinned application. It uses the local daemon to read exact
native objects. Keep the Docker socket and enrollment key with the deployment
owner. The observer, console and broker do not need either for enrollment.
Use the paired install above and its trusted site digest.

Prepare a private JSON inventory from the deployer's records. Supply
`system_id` (the 32-hex deployment label), `adapter_id` (32 hex),
`owner` and `project` (the exact labels). The remaining fields are maps.

| Field | Keys | Values |
| --- | --- | --- |
| `workloads` | `server`, `worker`, `db`, `redis` | Full native container IDs |
| `networks` | `origin`, `server-data`, `worker-data` | Full native IDs of the three internal bridges |
| `volumes` | `db-data`, `redis-data`, `server-local-data` | Exact local volume names |
| `origin_peers` | Empty before response peers attach, otherwise `edge`, `writer`, `readback`, `business` | Exact native IDs from the separately provisioned response topology |

Run preview with the customer owner's **public** key. Read the proposed bindings,
configured dependencies, site, registry path and origin peer IDs. Check them
against the deployment records. Set `REVIEWED_DIGEST` to the digest of that
review. Supply the owner's private enrollment key only for publication.

```bash
registration=("${release[@]}" "${site[@]}" --system "$SYSTEM_ID"
              --registry "$REGISTRY" --inventory "$OWNER_INVENTORY")
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty-registration preview "${registration[@]}" --owner-key "$OWNER_PUBLIC_KEY"
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty-registration register "${registration[@]}" --owner-key "$OWNER_PRIVATE_KEY" --reviewed-sha256 "$REVIEWED_DIGEST"
```

Publication repeats the reads and requires the same digest. It creates revision
1 for the selected system in the private owner registry. A reused system ID,
including a retired one, is refused. An interrupted reply can be reconciled by
reading the active registration through the selection procedure below.
Registration records native configuration and membership at observation time.
The guarded origin, peer roles, workspace, approval and first protection still
require their own evidence. Activation stays withheld.

### Inspect the selected native registration

Run `twenty-registration inspect-current` with the same release, site digest,
registry and signed selection arguments used for `retire-preview`. Supply the
owner's public key, `--native-review "$PUBLISHED_REVIEW"` and
`--native-review-sha256 "$PUBLISHED_REVIEW_DIGEST"` from the original successful
registration. The deployment owner runs this on the dedicated Docker host.
The command checks the observed workload, network and volume bindings and the
recorded service endpoints where present. It checks registry continuity before
and after observation. Protection remains `UNKNOWN` until separate native
effect verification.

A native Ubuntu trial verified refusal for an extra owned volume, an extra
origin peer and a missing or replaced worker endpoint. An observer that
resumed after the selected registry was retired also refused a match. These
are point-in-time checks. [Native evidence](evidence/stage6-native-registration-drift.json)

### Retire the selected registration

The deployment owner can retire a registration through the signed release using
its retained owner selection. Run this on the machine holding the private registry
and its lifecycle lock. Export any evidence needed from the live broker and
writer before retiring the operating registration.

```bash
retirement=("${release[@]}" "${site[@]}" --registry "$REGISTRY" --system "$SYSTEM_ID"
            --selection "$OWNER_SELECTION")
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty-registration retire-preview "${retirement[@]}" --owner-key "$OWNER_PUBLIC_KEY"
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty-registration retire "${retirement[@]}" --owner-key "$OWNER_PRIVATE_KEY" \
  --reviewed-sha256 "$REVIEWED_RETIREMENT_DIGEST"
```

Check the site, system, revision, registration digest and number of claims in
the preview. Use its `reviewed_sha256` for the second command. Retain the
owner-signed receipt as evidence of observed registry state. If the reply is lost, the same selection and digest can
confirm the retirement until a successor is published. A newer revision requires
its own selection and review. Retirement serializes with native broker dispatch
and releases the selected registry claims. The deployment owner handles
application credential removal, native policy handback, workloads and storage
through their separate lifecycle procedures. Protection after retirement is unknown.

### Hand off a bootstrap registration to its successor

A deployment that uses the owner provisioner can include its full native ID
under `workloads.provisioner` in revision 1. Its image and confinement must
match the existing bootstrap profile. It can attach only to the origin bridge,
with no mounts or published ports. Keep `origin_peers` empty in that phase.

Retain the original preview's `review` object in a private JSON file, and
retain the `reviewed_sha256` from the successful registration through the
trusted handoff. Create the owner-signed selection while revision 1 is active.
The existing deployment procedure provisions the workspace, retires the
registration, removes the provisioner and replaces the original server.
The deployer separately establishes the guarded origin and response roles.

Update the owner inventory with the new server and four origin peer IDs, and
remove the provisioner entry. Use the same installation, owner, system, adapter
and registry. Pass the three handoff arguments to both preview and register.

```bash
handoff=(--retired-selection "$BOOTSTRAP_SELECTION" --bootstrap-review "$BOOTSTRAP_REVIEW"
         --bootstrap-review-sha256 "$PUBLISHED_BOOTSTRAP_DIGEST")
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty-registration preview "${registration[@]}" "${handoff[@]}" --owner-key "$OWNER_PUBLIC_KEY"
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty-registration register "${registration[@]}" "${handoff[@]}" --owner-key "$OWNER_PRIVATE_KEY" --reviewed-sha256 "$REVIEWED_SUCCESSOR_DIGEST"
```

The owner reviews the new digest before publication. The registry checks the
signed retired predecessor again inside the write transaction. The successor
preserves the three other workload instances and their native endpoints,
network and volume identities, and inherited relationships. It records the
replacement server and leaves activation withheld. Create a new owner selection
for revision 2. The guarded origin, response roles, actual workspace, fresh
grant, separate approval and verified native effect each require their existing
checks before a first-protection receipt can be issued.

## Select an existing Twenty registration for observation

Use the separately verified standalone installer for the selected release. Supply the
signed console archive, installed prefix, signed site archive, release public
key, and the current owner-signed Docker registration. The release and site
archives must bind the same source commit and tree. The verifier checks the
installed signed files, their private modes, and the install receipt against
the archive. The site pins the customer owner's key. The active registration
must name the exact deployment and all four pinned Twenty application
workloads. This checks signed configured inventory. Native availability,
coverage and protection require their own observations.

The customer owner selects the exact local prefix, site and registration, then
signs the selection in a trusted signing environment. Keep the private key
outside the installed prefix. Give the observer the selection and the owner's
public key. Set the paths and revision from the trusted handoff. Use a new
private output path for the selection and canonical private paths for the
install and registry.

```bash
scope=(
  --package "$CONSOLE_PACKAGE" --site-package "$SITE_PACKAGE"
  --trusted-key "$RELEASE_PUBLIC_KEY" --expected-source "$EXPECTED_SOURCE"
  --prefix "$SITE_PREFIX" --registry "$REGISTRY" --system "$SYSTEM_ID"
  --selection "$OWNER_SELECTION" --cache-dir "$QUALIFIED_UV_CACHE"
)
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty select "${scope[@]}" --site-sha256 "$EXPECTED_SITE_SHA256" --owner-key "$OWNER_PRIVATE_KEY"
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty observe "${scope[@]}" --site-sha256 "$EXPECTED_SITE_SHA256" --owner-key "$OWNER_PUBLIC_KEY"
```

Use the same independently selected site digest for installation, selection and observation. This prevents selecting a different signed site that happens to share the owner and release. Verify the bootstrap digest through the release handoff before either command.
Use the same trusted Python, OpenSSL, uv and offline wheel cache as for install.
The bootstrap checks the installed files against the signed archive, then runs
its packaged enrollment code in a temporary private runtime using the locked
cache. The owner supplies the signing key from outside the installation.
The observer needs only its public key. Neither command needs Docker access.
The result lists the four configured workload names and image references from
the verified registration. These describe configuration only.

The observer rechecks the selected registration and install on each call.
Retirement, revision changes, a substituted site and changed installed bytes
invalidate the selection. Success reports `OBSERVE_ONLY`,
`activation=WITHHELD` and `protection=UNKNOWN`. The command reads an existing
registration and writes the explicit selection file at the owner's request.
Activation and exact action approval remain separate operating steps.

Before retiring a response registration, run `twenty observe` with its
existing signed selection, `--site-sha256` from the trusted handoff and
`--registration-output "$PRIVATE_EVIDENCE/registration.json"`. This writes
the exact verified owner envelope to a new private file. Keep the returned
registration digest and pass the file to the
[offline snapshot packer](customer-distribution.md#assemble-a-verification-snapshot).
Keep the output directory at the selected path during publication.

## Review and sign one site activation and one request

The separately trusted bootstrap also supports `twenty-authority`. Use the
same verified package, selected source, cache, private prefix, site, system,
live registry and signed selection used for observation. The registry must
include its existing private lifecycle lock. The signing commands coordinate
with retirement through that lock. The owner and approver each need their
own controlled signing environment and independently provisioned public trust.
Keep each private key with its corresponding signer.

### Issue the exact-key owner grant

For an installed guarded successor, the owner can issue the elapsed grant through
the signed bootstrap. Use the same scope arguments as activation. In the owner's
private input directory, stage the published `successor-review.json`, the guarded
`origin.json`, its captured `guard.json` with native rules, the owner-signed ingress `binding.json` and the public role keys
listed below. The issuer needs only the signed binding, which contains identifiers
and keyed fingerprints. Keep the bearer values and ingress fingerprint key with
their existing roles.

Create `grant-request.json` with exactly seven fields. Use the native credential
IDs for `credential` and its unaffected `sibling`, and the deployed writer's
audience for `writer`. Obtain `broker_epoch` and `writer_epoch` from the active
broker's `epoch` operation. The offline signer binds those supplied values. The
broker and writer check their live challenges at use time. Set `starts_ns` and `expires_ns` to absolute Unix
nanoseconds. Both credentials must remain valid throughout the selected window,
which may last at most ten minutes.

Supply the retained successor publication digest, the independently measured
guarded-origin digest and the current enrolled ingress revision from the trusted
deployment handoff. Check the displayed workspace, resource, target, sibling,
writer, process challenges and expiry against that handoff. Use the digest from
this grant preview when signing.

```bash
grant_scope=(--registration-review-sha256 "$SUCCESSOR_REVIEW_DIGEST"
             --origin-sha256 "$MEASURED_ORIGIN_DIGEST" --binding-revision "$CURRENT_INGRESS_REVISION")
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty-authority grant-preview "${scope[@]}" \
  "${grant_scope[@]}" --inputs "$INPUTS"
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty-authority grant-sign "${scope[@]}" \
  "${grant_scope[@]}" --inputs "$INPUTS" --reviewed-sha256 "$REVIEWED_GRANT_DIGEST" \
  --signing-key "$OWNER_PRIVATE_KEY" --output "$INPUTS/grant.json"
```

Deliver the signed grant through the existing owner-controlled broker and writer
handoffs. The owner must still activate the site. The approver must separately
approve a specific request, and the writer checks its live challenge at dispatch.

### Activate the site and approve a request

Use a private inputs directory containing the raw Ed25519 public keys
`owner.pub`, `operator.pub`, `verifier.pub`, the existing owner-signed
elapsed `grant.json` and the matching guarded `origin.json`. The grant
comes from the existing application-credential authority and names the exact
credential and its unaffected sibling. Obtain the approver fingerprint through
the owner's approved handoff. Confirm the owner, approver, verifier, target,
workspace, resource, sibling and expiry displayed in the preview before signing.
Set `REVIEWED_DIGEST` to the digest of that specific reviewed preview.

```bash
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty-authority owner-preview "${scope[@]}" --inputs "$INPUTS"
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty-authority owner-sign "${scope[@]}" --inputs "$INPUTS" \
  --reviewed-sha256 "$REVIEWED_DIGEST" --signing-key "$OWNER_PRIVATE_KEY" --output "$INPUTS/activation.json"
```

For the separate request approval, the approver needs the owner's signed
`activation.json`, its trusted ingress witness key `witness.pub`, and the
existing broker's `intent.json` carrying the exact activation envelope digest
in `activation_sha256`, signed `event.json` and signed
`preflight.json`. Obtain the witness fingerprint independently of the request.
Choose an absolute Unix nanosecond expiry within the current owner grant and
at most 60 seconds ahead. Review the exact request, target, sibling, authority
fingerprints, activation and expiry before supplying the resulting digest.

```bash
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty-authority approver-preview "${scope[@]}" --inputs "$INPUTS" \
  --expires-ns "$EXPIRY_NS"
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty-authority approver-sign "${scope[@]}" --inputs "$INPUTS" \
  --expires-ns "$EXPIRY_NS" --reviewed-sha256 "$REVIEWED_DIGEST" \
  --signing-key "$APPROVER_PRIVATE_KEY" --output "$APPROVAL_FILE"
```

Each signing call revalidates the inputs and creates a new private output.
Deliver the signed envelopes to the existing scoped broker. It checks live
authority and action approval at execution time. The signing commands perform
no network or Docker action and report protection as unknown. Verified
protection requires independent native effect and sibling readback.

## Run the credential writer from the installed release

Install and run `verify-installed` with the separately trusted bootstrap, release
public key and source pin. The installed `twenty-runtime.zip` is a private copy
of the signed release. Use its verified artifact SHA-256 in the native writer
configuration. The writer uses the pinned Linux helper image, the existing
internal control and guarded origin networks, and broker-only mTLS. Mount the
archive and the separately verified bootstrap as individual read-only files.
The only other mounts are the read-only writer role directory at `/run/keys`
and its own writable private journal at `/run/journal`. The process runs as
the owning unprivileged UID with a read-only root, all capabilities dropped,
no new privileges and no published ports.

The following is the process command inside that container, after the owner
has provisioned the existing native topology and role credentials.

```sh
python -IB /opt/chakra/bootstrap.py serve-twenty-writer \
  --archive /opt/chakra/release.zip --sha256 "$VERIFIED_RELEASE_SHA256" \
  --trusted-key /run/keys/release.pub --expected-source "$EXPECTED_SOURCE"
```

Use `--check-only` to authenticate the archive, verify its source and import
the writer without opening a listener. The bootstrap seals a private in-memory
copy before loading the Python modules. The normal launch also requires the
elapsed deadline profile and `site-trust.json` provisioned from the verified
site and selected registration. Its fields are `site_id`, `site_package_sha256`,
`system_id`, `owner_sha256` and `verifier_sha256`. Include the verified release
digest in the guarded origin's writer role. Hand the actual signed selection
and activation to the writer as `selection.json` and `activation.json` in
its role directory. It rechecks them before claiming a request and immediately
before the native write. Preserve the writer journal on restart. Changing its
release or site binding requires a separately qualified authority transition.

## Qualify approval for one installed Twenty workspace

The site broker entry point accepts an owner-signed activation that binds a
verified observe-only selection to one exact elapsed credential grant. The
grant names the native workspace and its guarded origin. The activation pins
the separately held approver key and the site's pinned native verifier key.
Opening the broker and reading its active grant rechecks the signed install,
site, current registration, selection and activation. The broker journal is
bound to the selected activation digest. The site's registry lifecycle lock
serializes dispatch with cooperating enrollment and retirement operations.

The existing broker still requires a separate, current approval for the
exact revocation request. The existing native writer and verification
receipts establish the effect and legitimate continuity. The broker signs
the exact activation digest into its execution record before dispatch. The
offline verifier requires that commitment and its ordering relative to the
native writer receipt. Site activation continues to require the customer's
operating profile and authority.

Use the following command on the dedicated qualification daemon with the
verified helper images, runtime images, locked uv cache and local pinned
recipe. This mode creates signed development packages and synthetic
owner, approver and verifier roles in an owned fixture. It refuses missing
activation and a signed activation for another workspace before running the
normal exact-key response with separate approval. The offline verifier checks
both the native proof and the installed site link.

```sh
UV_CACHE_DIR="$QUALIFIED_UV_CACHE" UV_OFFLINE=1 UV_NO_DEV=1 \
  python3.12 tools/onboard_twenty.py --site-response --upstream "$PINNED_TWENTY_COMPOSE"
```

The 10 December run at `5cf6844` completed in 215.398 seconds in the
restricted Ubuntu VM with staged images and dependencies. The initial
attempt stopped after enrollment because the site flag missed the guarded
response function. Its cleanup completed before the corrected fresh run.
In the corrected run, both credentials could read before the response.
One signed approval produced one verified native writer claim. The verifier
recorded three 403 responses with zero protected bytes, three permitted
sibling reads and two completed business workflows. The offline verifier
linked the signed installed site to the exact native archive and checked
the signed activation commitment before native dispatch. The earlier
`1b9e351` case still verifies as native revocation evidence and is refused
as a site-approval proof because its journal lacks that commitment. This qualifies
the synthetic fixture path with local development signing roles. Independent
customer administration, customer-controlled cold deployment and product
acceptance remain open. [Redacted evidence](evidence/stage6-site-authorized-twenty.json)

### Restart after an interrupted approval

Retain the broker and writer journals and use the authentic old activation
to read the prior request. In the isolated Ubuntu rehearsal, a broker
interrupted before dispatch reopened its original journal and read the
approved state. An execute after restart recorded `stale` with
`dispatched: false` while the signed owner grant and separate operator approval were still in time.
The broker and writer retained zero claims and no dispatch ticket. The
target and sibling credentials retained ordinary reads through the interruption.

A newly signed activation for the same installation was refused against the
original journal binding. Preserve both journals and their authority pins
for read-only reconciliation. The Stage 6 operating path still requires a
qualified owner-authorized handoff before resuming broker dispatch. The
approved fallback is the customer's authorized native procedure with
independent readback and later reconciliation. [Restart evidence](evidence/stage6-installed-broker-restart.json)

The broker can retain a reservation even when it records that no dispatch
occurred. In the isolated inode-exhaustion trial the broker recorded one
reservation and a signed stale result before it could retain a ticket. The
writer held zero claims. Restoring the journal filesystem's capacity left
the request stale. Preserve the reservation, ticket directory and writer
journal for reconciliation. A storage recovery alone establishes neither
current protection nor eligibility for reissue.
[Live storage fault evidence](evidence/stage6-installed-broker-inode-exhaustion.json)

The installed broker also refused execution when the journal had zero writable
bytes and free inodes. The valid request remained `approved` with no
reservation, ticket or native writer claim. Ordinary target and sibling reads
continued. Restoring space left the approved state intact. An explicit execute
after the signed approval expired recorded `stale` with `dispatched: false`.
After an execute refusal, inspect both the broker and writer records before
concluding the request reached the writer.
[Live writable-space evidence](evidence/stage6-installed-broker-byte-exhaustion.json)

### Recover a completed response after the operator reply is lost

Use the original selected activation and the retained broker and writer
journals. After reopening the broker, inspect the exact request's status.
If it is `executed`, use `native-receipt` to verify the writer's receipt
against the retained dispatch ticket. Keep the result awaiting verification
until independent native readback supports `reconcile`. Export only after
the broker records `verified`.

The isolated Ubuntu trial closed the actual console output pipe before the
approved execute command. The installed broker committed the response and
exited while printing its acknowledgement. A new broker process under the
original activation read the same receipt. The repeated execute request
returned the persisted state with one writer claim. Independent readback
observed three target denials with zero protected bytes, three successful
sibling reads and two completed workflows. The receipt and final retirement
verified offline. This covers operator acknowledgement loss after native
completion under one selected activation. Follow the documented handoff
decision for any change of activation.
[Installed native result](evidence/stage6-installed-broker-operator-reply-loss.json)
