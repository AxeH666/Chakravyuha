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

Use the pinned Python environment in a clean candidate checkout. Select the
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

The separate [local executable distribution](customer-distribution.md)
installs a bounded customer console through a verified offline bootstrap.
The signed site inputs remain a separate enrollment artifact.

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
  --site-sha256 "$EXPECTED_SITE_SHA256"
)
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty select "${scope[@]}" --owner-key "$OWNER_PRIVATE_KEY"
python3.12 -IB "$TRUSTED_BOOTSTRAP" twenty observe "${scope[@]}" --owner-key "$OWNER_PUBLIC_KEY"
```

Obtain the expected site archive SHA-256 and bootstrap digest independently through the release handoff before either command. The owner selection binds the supplied site archive to that expected digest.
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
