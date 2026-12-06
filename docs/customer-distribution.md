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

If the candidate refuses to start, keep its failed diagnostics and reopen the
original prefix using its approved inputs. This return procedure applies when
both use the same signed catalogue and authority has stayed the same. Account
rotation and other authority changes require a separate recovery procedure
before returning to an earlier executable.

The prepared-host rehearsal staged two independently verified executable
versions, refused a changed archive on the candidate, reopened the original,
then verified both sources on the corrected new prefix. The candidate used
the trusted catalogue digest at each launch. Both listeners stopped cleanly.
[Cutover evidence](evidence/stage6-local-cutover.json)
