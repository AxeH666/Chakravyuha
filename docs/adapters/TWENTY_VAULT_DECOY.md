# Twenty protected asset and isolated decoy

This Package 6 component binds one synthetic Twenty Company reference to an
independent, scoped Vault fixture and builds one isolated decoy store. It uses
the existing pinned Vault image and the repository Vault fixture; the Twenty
application, upstream image and product deployment are unchanged.

## Native results

| Boundary | Native evidence | Coverage |
| --- | --- | --- |
| Protected asset | A synthetic Company is used only as an opaque reference. The secret is encrypted with Vault Transit key `config_a`; the ciphertext stays in private owner storage. | Qualified for one synthetic reference and one key. |
| Authorized use | `service-a` authenticates with its Vault certificate, encrypts, and decrypts to the exact original bytes. | Qualified for the selected service/key. |
| Wrong service | `service-b` authenticates but its decrypt request for `config_a` receives a native `403` permission denial with no plaintext. | Qualified for the tested cross-service boundary. |
| Decoy isolation | A separate internal Docker network and volume hold a synthetic canary. The decoy container can read the canary but cannot reach Vault or the Twenty origin and has no Vault credentials. | Qualified for the tested decoy zone. |
| Continuity | After the decoy is retired, the owner and Member read the exact Twenty reference, the authorized Vault decrypt still returns the secret, and an ordinary Company workflow succeeds. | Qualified for the tested continuity paths. |

The clean successor at source `277797f` recorded 23 native operations with four
explicit assertions, all passing, in 23.892 seconds. The two failed preparation
attempts and the dirty-source exploratory successor are retained separately and
excluded from the clean cohort.

## Reproduction

Start a fresh owner-managed Twenty copy and enroll the principals, then run the
Vault/decoy qualifier. It bootstraps and provisions a private Vault fixture,
encrypts the synthetic secret, creates the decoy network/volume/container,
performs the allowed and denied checks, and retires the decoy and Vault fixture.

```bash
PYTHONPATH=. .venv/bin/python tools/twenty_principal_lab.py "$directory" \
  --port "$port" --upstream "$pinned_d1_compose"
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_principals.py "$directory"
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_vault_decoy.py "$directory"
```

The Vault state, ciphertext, decoy IDs and private receipts remain in the
owner-only `.local/twenty-vault` and Vault fixture state. Public evidence
excludes plaintext, tokens, resource IDs and the Vault project name.

After the checks, retire the Twenty project with exact owner, instance and
Compose labels; confirm four containers, one network, two volumes and zero
remaining owned objects. The qualifier retires the decoy and Vault fixture in
its `finally` path.

## Remaining gates

Coherent DB/file backup and restore to an isolated copy, decoy session routing,
reconnection, Vault rotation, independent off-host custody and standard Linux
validation remain **NOT TESTED**. The Package 5 server external-egress residual
remains **BLOCKED on owner approval**. Row-level entitlement remains
**BLOCKED**, transfer confidentiality failures remain, and the Package 3
synchronous ingress p95 gate remains **FAIL**. Paperless application-security
reuse is a later package.