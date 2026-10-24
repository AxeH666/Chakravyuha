# PR10 self-review — complete before push

Base: PR09 merge `829ee3b36654d72732ce0ce9388d921a8cc4ab44`.
Branch: `feat/10-protected-artifact-lifecycle`.
Separate AI review remains required; this is the author's review.

## Outcome and boundaries reviewed

Finite source/config/build artifacts for scopes A/B are encrypted by native Vault
Transit and signed with Ed25519. A pinned external signer and exact allowed
version/digest are checked before native decryption and container creation.
All three decrypted objects and source/config provenance are verified. Runtime
receives no signing/decryption credentials and demonstrably can read its own code.

The owner launcher bounds output and time, disables persistent container logs,
uses non-root/network-none/read-only execution with resource limits, and removes
the exact owned container on failure. Signed audit authorization precedes creation;
a signed exit receipt and completion follow observed successful exit. The receipt
uses the separate audit signer rather than the artifact build private key.

Backup v2 signs the artifact catalog. Recovery uses current external custody,
refuses obsolete authorization and missing-artifact format, resets authentication,
checks native key properties and plaintext provenance before marking prepared.
Legacy v1 remains usable only without artifact-required custody. No public
build/deploy/restore endpoint or new dependency was added.

## Findings resolved during self-review

- Unbounded subprocess capture became bounded nonblocking I/O (16 KiB total,
  20-second deadline); real excessive-output and infinite-loop trials verify
  cleanup and absence of false completion. Docker log persistence is disabled.
- Restored source/config bytes are checked against the actual decrypted build,
  not just manifest hashes. Authenticated corrupt ciphertext and unavailable
  audit storage both prevent runtime creation. A validly signed legacy backup
  cannot omit required artifacts.
- Exact owner-only native key read/rotation paths support all six artifact keys;
  builder/deployer rights remain scoped and cannot rotate/export/elevate.
- Observer corrections: issuer cleanup uses authorized revoke-accessor;
  snapshot tokens are minted before capture and remain live on the source at
  destination denial; the old client leaf is tested while trusting the new
  server CA. Negative responses are checked for data/private patterns, with
  authorized decrypt byte counts recorded separately.
- Streaming scans handle patterns spanning multiple read buffers. Real CPython
  event observation replaces unmeasured cache-path declarations; a real file
  write/subprocess positive control verifies the observer. It is test-only
  observation, not a sandbox or security enforcement mechanism.

## Actual validation

| Check | Result / evidence |
|---|---|
| Unit suite | 84 passed; `docs/evidence/pr10-unit.txt` |
| Final native artifacts | 81 passed; `docs/evidence/pr10-artifacts.json`; all 62 source hashes unchanged; both deployments removed |
| Native artifact recovery | Exact catalog, all six native keys at version 2, old/new ciphertext, actual restored execution, old token and old client leaf denied; 34.30 s |
| Runtime faults | Output limit cleaned in 1.32 s; deadline case in 20.84 s including teardown; zero remaining artifact containers and no false completion |
| Observed private builds | Four builds, each with zero subprocesses, five Vault connections and three expected write opens; real positive control passed |
| At-rest/image scans | 4,060 files / 179,107,298 bytes and 128,449,452 image bytes; 28 private patterns, zero matches; no host-memory/paging or unrelated-cache-content claim |
| Legacy backup regression | 69 passed, 3 exact restores of 6/6/5 records, all six deployments removed; `docs/evidence/pr10-backup-regression.json` |
| Regression attribution | Only artifact probe observation changed afterward; every product/shared-backup source hash unchanged; `docs/evidence/pr10-regression-source-attribution.json` |
| Staged secret scan | 33,153 actual local secret values/encodings checked across 29 files; PASS; temporary report `/tmp/chakravyuh-pr10-staged-secret-scan.json` |
| Hygiene | Diff checks and local Markdown links clean; locked hashes unchanged; no remaining owned containers after suites |

The backup regression overlapped the earlier 76-check artifact run; its recovery
measurements (40.61/30.85/29.59 s) are concurrent observations, not a matched
benchmark or a latency-gate result. The final 81-check artifact run was separate.
Earlier 64/69/76-check reports remain separately named. Two failed observer runs
are retained as failures: `pr10-initial-cleanup-observer-failure.json` and
`pr10-client-trust-observer-failure.json`; their source hashes identify their
actual candidate. The smoke report predates output/logging hardening.

No unresolved local component blocker remains from self-review. Independent
storage/custody, whole-history protection against the host owner, native Linux,
continuous audit integration and complete paired acceptance remain outstanding.
The existing G16 latency failure is unchanged. No full G11 or product PASS,
opaque-runtime-code guarantee or host-wide audit/sandbox guarantee is claimed.
