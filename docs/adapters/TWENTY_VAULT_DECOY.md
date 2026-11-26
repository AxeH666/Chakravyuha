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
| Decoy data/privilege profile | A separate internal network and read-only volume hold a synthetic canary. The decoy runs as UID 65534, read-only, with all capabilities dropped, no-new-privileges, a 64-PID limit and 128 MiB memory cap; it can read the canary and has no Vault mounts or environment credentials. | Qualified for the tested privilege/data profile. Network reachability is **NOT TESTED** because no reachable positive control was established. |
| Continuity | After the decoy is retired, the owner and Member read the exact Twenty reference, the authorized Vault decrypt still returns the secret, and an ordinary Company workflow succeeds. | Qualified for the tested continuity paths. |

The clean successor at source `ae57845` recorded 23 native operations with six recorded assertions: four fully passed
and two explicitly NOT TESTED (decoy network isolation and decoy business
authority), in 35.270 seconds. The failed preparation/decoy-hardening attempts, the dirty-source exploratory
successor and the prior clean cohort are retained separately and excluded from
the clean cohort.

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
remaining owned objects. The qualifier verifies decoy container/network/volume absence and Vault
container/network absence in its cleanup path.

## Remaining gates

Coherent DB/file backup and restore to an isolated copy, decoy session routing,
reconnection, Vault audit reconciliation, Vault rotation, independent off-host
custody and standard Linux validation remain **NOT TESTED**. A historical
failed postgres-image decoy attempt may have left an unlabelled anonymous image
volume; the named decoy volume is absent and the shared daemon prevents global
attribution. The Package 5 server external-egress residual
remains **BLOCKED on owner approval**. Row-level entitlement remains
**BLOCKED**, transfer confidentiality failures remain, and the Package 3
synchronous ingress p95 gate remains **FAIL**. Paperless application-security
reuse is a later package.