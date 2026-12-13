"""Current test-fixture hashes independently reviewed and qualified on PR 122 at 70b1248.

The V1-V3 verifiers still hash every historical blob against its signed run.
These pins apply only to the additional current-checkout comparison.
"""
QUALIFIED_FIXTURE_SHA256 = {
    "chakravyuh/authorization_lab.py": "47886d2379d40fbe3dc6fbd091ee2163e44ffbebe5e2341d21d34fd7f1bbda20",
    "chakravyuh/vault_lab.py": "85b2976a63f279fcd62f913bc3f2fe458045c43ee2b348e4ced2e050f31075a9",
}

# Preserve the PR #122 pins above. PR #197 added opt-in task forwarding and
# signature domains. The default Envoy output and legacy evidence signatures
# match the prior implementation. PR #202 separately qualified the intentional
# Compose DNS change on the native policy-recovery path. None of these results
# requalifies the historical V1–V3 native cohorts on current source.
# Dedicated admission classification adds a bounded signed field to refusals.
CURRENT_SCOPED_FIXTURE_SHA256 = {
    # Native transport handler diagnostics use stderr to preserve the probe report on stdout.
    "runtime/transport.py": "d0ddc76aa6c7526dcddfc1c848537c6077dae9aef0160c5d4ebcaff64f3bf833",
    "chakravyuh/authorization_lab.py": "f22d349f154bb9760529f5b89f63c6d36cd0414efb2707dfa6516f6d9b528a73",
    "chakravyuh/evidence.py": "1383e198fadfbaf7f4c02ad2a126504a912742718816ce14fbf4de6cfb8f7fe9",
    "runtime/authorization-compose.yaml": "4d0342d7e3acd876e3964f676ff3716287a157e2561ba9e2b7ba2f967701a3cf",
}


def current_fixture_sha256(relative, historical_digest):
    if relative in CURRENT_SCOPED_FIXTURE_SHA256:
        return CURRENT_SCOPED_FIXTURE_SHA256[relative]
    return QUALIFIED_FIXTURE_SHA256.get(relative, historical_digest)
