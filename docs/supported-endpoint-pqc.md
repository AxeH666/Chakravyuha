# Supported-endpoint PQC demonstration

Two disposable containers demonstrate standardized ML-DSA-65 signatures and
ML-KEM-768 key establishment using the existing hash-pinned cryptography 50.0.2
package's OpenSSL 4.0.3 backend. The host OpenSSL installation is unchanged.
The recorded owner answer in `pending_answers.md` includes supported-endpoint PQC; this implements the bounded
endpoint interpretation of locked D12 and product §13.

Run from the repository, using the existing Docker Desktop engine:

```sh
umask 077
mkdir -p .local/pqc-reproduction
docker build -f runtime/PQC.Dockerfile -t chakravyuh-pqc:pr24 .
.venv/bin/python -m chakravyuh.pqc_probe > .local/pqc-reproduction/report.json
```

The signer generates an ML-DSA key; the recipient generates an ML-KEM key. Each
pins its peer's public key once. The owner transfers only public artifacts via
Docker exec; neither container has network access, host binds or published ports.
Private seeds stay in private tmpfs files, generated with library randomness.
There is no endpoint operation to export private keys or shared secrets. The
trusted Docker owner can inspect containers; this is not protection against that
owner. Separate wrong keys exist solely for explicit negative controls.

The recipient verifies a synthetic artifact's ML-DSA signature. Changed message,
context, signature and wrong signing key are rejected. ML-KEM encapsulation
returns a ciphertext and a standard HMAC-SHA256 confirmation tag over a fixed
domain plus synthetic message; the recipient decapsulates and verifies the tag.
ML-KEM implicit rejection means decapsulation alone cannot prove success:
corrupted ciphertext and a wrong recipient key must fail key confirmation.
Positive controls are repeated after the negative cases.

This is a key-confirmation demonstration, not a production authenticated channel.
It does not replace Vault encryption, existing Ed25519 evidence signing or TLS;
it does not claim platform-wide PQC, a hybrid protocol or FIPS validation.
Implementation follows the maintained library interfaces for
[ML-DSA](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mldsa/) and
[ML-KEM](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mlkem/),
backed by OpenSSL's standardized implementations. The native transcript records
the actual installed versions, immutable image ID and endpoint identities.

At `fb972ab`, 24 native checks passed, including actual runtime configuration,
cryptographic positive/negative controls and exact owned-container cleanup.
All 293 unit tests passed. Evidence is `evidence/pr24-pqc.json` and
`evidence/pr24-unit-verification.json`. These are owner observations bound by
source fingerprints, not independently controlled custody or a full product PASS.
Standard-Linux qualification remains unavailable under FW-01.
