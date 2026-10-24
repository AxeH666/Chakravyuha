# Independent Vault component (PR07)

This component runs persistent, non-development HashiCorp Vault 2.2.1 with Raft
storage, TLS 1.3 and client-certificate verification. Vault itself enforces exact
Transit paths and parameters. The Python client transports requests; its result
is not an alternative authorization mechanism. Business data encryption and
session-bound decryption integration remain PR08. This component is not full
Vault, containment, backup or product acceptance.

The release and actual image manifest were checked before adoption. Compose pins
`hashicorp/vault:2.2.1@sha256:962a92876e168d68eaaa24b0b8b49bbce1cb63024060a67bba95cd158a366fc2`.
The actual development runtime reports Community version 2.2.1. The release fixes
a root-policy alias issue, which is included in negative privilege probes.
[Official release](https://github.com/hashicorp/vault/releases/tag/v2.2.1).
Use is confined to the owner's authorized local PoC/development scope; no
enterprise feature, commercial distribution or licensing determination is implied.

## Authority and custody

| Identity | Cryptographic authority |
|---|---|
| service-a | Encrypt/decrypt `customer_a`, `customer_b`, `config_a` |
| service-b | Encrypt/decrypt `billing_a`, `billing_b`, `config_b` |
| synthetic-admin, DRONA, decoy | No encrypt/decrypt, export or policy-writing rights |
| Vault operator | Read key properties, rotate exact keys, revoke tokens, delete exact certificate roles and remove the exact fixture entities |
| Bootstrap root / unseal custodian | Explicit high-trust owner boundary; bootstrap root revoked after provisioning |

All actors have only bounded self-token/capability introspection beyond the table.
Only `plaintext` is allowed on assigned encrypt paths and only `ciphertext` on
assigned decrypt paths. Batch input and unassigned parameters are denied by Vault
ACLs. Keys use AES-256-GCM96, with managed nonces and export/plaintext-backup flags
disabled. Applications cannot create keys, change key configuration, export keys,
modify authentication/policies, create privileged tokens or disable auditing.
[Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit).

Certificate login binds a trusted CA to an exact common name and DNS name. Tokens
have a 300-second explicit maximum lifetime and no default policy. A bearer token
remains sensitive even with mTLS: presenting it with another valid certificate
does not give it that certificate's broader permissions, but does not erase its
own permitted scope. A compromised application can disclose data within its
assigned scope. No zero in-scope exposure claim is made.

Revoking one token does not disable a valid certificate's ability to log in again.
The fixture therefore gives the operator deletion rights over exact certificate
roles and exact actor entity IDs, with no entity-update permission. Revoke the
login role first, then remove the entity; inspect actual old and untracked-token
denials before claiming completion. Re-enrollment is a separate high-trust
provisioning operation. Tests attempt recreation, re-enabling and policy widening.
Full application/session/queued-operation fencing, concurrent login races and
hostile completion verification remain FW-08/PR08/PR18. A Vault-only timing is not
full G02 acceptance.
[Certificate authentication](https://developer.hashicorp.com/vault/api-docs/auth/cert),
[token lifecycle](https://developer.hashicorp.com/vault/api-docs/auth/token).

Initialization uses three Shamir shares with a threshold of two. The owner-only
`operator-custody.json` is stored under ignored 0700 state, with file mode 0600;
none of its contents or the CA private key is mounted into Vault or applications.
The revoked bootstrap root value is retained privately for negative verification.
Holding all shares as one local owner is **not** independent multi-person custody.
Independent recovery storage/custody remains FW-03/FW-04. Restart seals Vault;
startup does not automatically read shares or unseal it. The explicit operator
unseal command does. Host/hypervisor, Vault root and unseal-custodian compromise
remain outside the locked V1 validation boundary.
[Seal/unseal](https://developer.hashicorp.com/vault/docs/concepts/seal).

## Runtime and evidence limits

Vault runs without root, Linux capabilities or a writable root filesystem, with
seccomp/no-new-privileges and bounded CPU, memory and processes. Raft uses
`disable_mlock=true`; the owned container sets equal memory/memory-swap limits,
and the probe reads the actual cgroup's `memory.swap.max`. The development fixture
reported zero. This does not prove protection against Windows/VM host memory
paging; native behavior remains FW-05/PR25. No host swap or firewall settings are
changed. The normal bridge and localhost diagnostic listener do not establish
Escape Barrier enforcement.
[HashiCorp memory-locking guidance](https://developer.hashicorp.com/vault/docs/configuration#disable_mlock).

Vault's file audit is enabled before key/auth setup. Sensitive string values and
accessors are HMACed; its default audited user-agent/correlation headers are also
explicitly configured for HMAC. Raw audit files stay private. The serialized
probe isolates the bytes appended by each actual HTTP call, requires exactly one
matching request/response pair, reconciles its success/error with the actual HTTP
status, and projects only closed semantic fields to the signed recorder. Missing,
ambiguous or contradictory proof fails the run. Status and latency come from the
client measurement: Vault audit does not supply an HTTP status, and signed audit
events explicitly mark latency as not measured rather than inventing zero latency.
The public report retains measured HTTP timings and raw-audit record digests.

This observer is a serialized verification tool, not a concurrent production audit
tailer. It does not claim complete live broker ingestion. Vault also exempts
health, init, seal/unseal and some administrative endpoints from auditing. Sealed,
stopped and deliberately unavailable-audit cases use separately labeled operator/
transport observations; missing Vault audit is not represented as an audited
success. Continuous source ingestion, concurrency and full G17 reconciliation
remain later integration work. The source-bound recorder rejects application
certificates and producer-name substitution.
[Audit guarantees and exceptions](https://developer.hashicorp.com/vault/docs/audit),
[audited-header configuration](https://developer.hashicorp.com/vault/api-docs/system/config-auditing).

The actual audit-device fault test replaces its pathname with a directory and
signals only the owned Vault process to re-open the file. The exploratory run
returned HTTP500 without plaintext while Vault stayed running, then HTTP200 after
the sink was restored. No discard sink or fabricated failure state is used.
[File audit re-opening](https://developer.hashicorp.com/vault/docs/audit/file).

The private plaintext fixture is an owner-side test oracle, outside the Vault
volume and application images. The probe scans actual Raft files, audit/server
logs and exported evidence for its values, meaningful encodings, unseal material,
issued tokens and private-key content. Those observations do not replace PR08's
business-storage encryption or PR09's independently protected backup verification.

## Commands

```bash
.venv/bin/python -m chakravyuh.vault_lab bootstrap --project chakravyuh-vault
.venv/bin/python -m chakravyuh.vault_lab up --project chakravyuh-vault
.venv/bin/python -m chakravyuh.vault_lab provision --project chakravyuh-vault
# After a later restart, explicitly unseal as the local operator:
.venv/bin/python -m chakravyuh.vault_lab unseal --project chakravyuh-vault
.venv/bin/python -m chakravyuh.vault_lab down --project chakravyuh-vault

.venv/bin/python -m unittest discover -s tests -q
.venv/bin/python -m chakravyuh.vault_probe > /tmp/vault-report.json
```

Use fresh unique fixtures for new schemas/policies. Existing state is never
silently initialized again, wiped, or unsealed by startup. Initialization/unseal
use an explicit 30-second operator timeout; normal calls retain a four-second
client timeout. An interrupted initialization with uncertain custody is not a
usable deployment; inspect its private state instead of retrying initialization
against persisted data. Bootstrap root revocation must be independently observed
before provisioning completes. Full startup/CEO instructions remain PR26 work.

## Retained development failures

The first startup lacked the configured Raft subdirectory; bootstrap now creates
it privately (`pr07-missing-raft-directory.json`). An initial short initialization
deadline timed out; a subsequent restart observed the fixture still uninitialized
and sealed, without a custody file. The bounded operator path was separated from
normal request timing (`pr07-initialization-timeout.json`). No initialized state
was overwritten or success inferred from that failure.

The first complete probe passed its 30-entry decrypt matrix and 55 escalation
checks, then failed evidence projection on a certificate-login rejection. Vault
can put logical errors in `response.data.error` without a top-level audit error.
The observer now accounts for that actual shape and still rejects contradictory
HTTP/audit results (`pr07-audit-error-shape-failure.json`). The final revised component validation is recorded below; independent review remains pending.

A subsequent full run passed 40 of 41 assertions but found that the proposed
boolean parameter constraint did not prohibit `disabled=false` on entity updates.
The failure and a separate actual diagnostic are retained in
`pr07-operator-constraint-failure.json` and
`pr07-operator-constraint-diagnostic.json`. The implementation removes that update
capability entirely and uses exact role/entity deletion. No Python-side validator
is treated as a replacement for Vault policy. The revised actual boundary passed all 41 component checks.

## Component validation

The final self-review run passed 55 unit tests and 41 actual Docker/Vault checks.
It retained the full 30-entry decrypt matrix, 55 escalation probes, 100 altered
ciphertexts and 100 revoked-token attempts, with zero observed out-of-scope
plaintext bytes. The signed evidence bundle contains 536 verified records.
Vault-only revoke-plus-denied-decrypt p95 was 61.180 ms (maximum 68.670 ms); this
includes the serialized evidence observer and does not establish full G02.
See [the source-attributed report](evidence/pr07-vault.json). All 28 shared recorder regression checks also passed; independent review passed at the exact head recorded below.
The [signed, redacted bundle](evidence/pr07-vault-bundle.json) is verifiable with
the public key and pinned checkpoint in the report.

## Independent review and merge

Separate reviewer `/root/review_pr02` approved exact head
`7c95484c5aa0a8a3deaa83d4374e6a53b179973b` after independently rerunning all 55 unit,
41 Vault and 28 recorder checks. Vault-only p95 was 57.391ms, maximum75.848ms.
Additional operator, unsafe-mount and retained-state lifecycle checks passed. A
malformed-path expectation initially failed on HTTP307; following its exact
same-origin destination returned403 with no plaintext. Both observations remain
in `evidence/pr07-independent-extra.json` and
`evidence/pr07-independent-redirect.json`. No ACL bypass was demonstrated.

[PR #7](https://github.com/AxeH666/Chakravyuha/pull/7) merged as
`51373774d7425ad0b52a6b5fe393b89f4f63dba9`; local/remote feature branches were
deleted and references pruned. Approval covers the component boundary only.
