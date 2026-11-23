"""Current test-fixture hashes independently reviewed and qualified on PR 122 at 70b1248.

The V1-V3 verifiers still hash every historical blob against its signed run.
These pins apply only to the additional current-checkout comparison.
"""
QUALIFIED_FIXTURE_SHA256 = {
    "chakravyuh/authorization_lab.py": "47886d2379d40fbe3dc6fbd091ee2163e44ffbebe5e2341d21d34fd7f1bbda20",
    "chakravyuh/vault_lab.py": "85b2976a63f279fcd62f913bc3f2fe458045c43ee2b348e4ced2e050f31075a9",
}
