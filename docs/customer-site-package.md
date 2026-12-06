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
