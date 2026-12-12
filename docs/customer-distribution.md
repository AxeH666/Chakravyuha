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
checks. [Twenty observation setup](customer-site-package.md#select-an-existing-twenty-registration-for-observation)

Follow the [customer investigation guide](operator-api.md#customer-software-and-agent-investigation)
to prepare the owner's signed catalogue, archives and scoped accounts in
`$SITE_PREFIX/.local/<site>`. Use the installed executable in place of the
module command. Run it as the site owner, who supplies the TLS and audit
credentials and the separately verified site bundle. The operator endpoint
listens only on loopback. Stop with SIGTERM or Ctrl-C. Remove or archive site
state through the customer's retention procedure before retiring the local
prefix. No automatic destructive removal or runtime updates are provided by
this rehearsal.

The install receipt covers this development profile on the executing host.
Cold standard-Linux preparation, installer recovery and upgrade sequences,
first verified protection, support and custody have their own qualification
criteria. [External qualification checklist](qualification-infrastructure.md)

## Prepare and rotate account grants

The current bundle also ships the Twenty enrollment tool and pinned workload profile. Use the standalone installer’s `twenty select` and `twenty observe` commands from a private operator directory. [Signed Twenty observation](customer-site-package.md#select-an-existing-twenty-registration-for-observation)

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
the copied TLS certificate and key. It returns the selected site and catalogue
digests without starting the service or opening the operator database. Run the
same check against the currently selected catalogue before reopening a
compatible predecessor. Qualify SQLite compatibility and live HTTPS readback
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
