# V1 — genuine paired foothold

**Status: COMPONENT PASS (one paired trial, two variant runs); independent final review and merge pending.**
30 October 2026. Retained run source head: `203d3ab`.

An earlier artifact at `648a83a` was reviewed and blocked: the namespace check
compared mismatched string forms, failed commands were not required to exit zero,
and provenance/signature reconciliation was not self-checked. The retained run
and the 37 focused tests below are the remediation; the blocking review record is
retained independently and is not rewritten.

The V1 harness now requires every command to be HTTP 200, exit zero and not time
out; requires the expected config/certificate/password/DB-socket mounts; compares
numeric network-namespace IDs; asserts privileged/host-PID/host-IPC/device and
lab-network properties natively; and verifies the committed artifact signature
and every `source_inputs` hash in the unit suite.

V1 builds the smallest test-only vulnerable sibling of `business-a` and a finite
attacker driver, then proves with native observations that the same lab-only
request causes real command execution as the application UID in both the
protected and baseline variants. It also proves the sibling's identity,
configuration and limits, legitimate positive controls, the outer safety fence
and exact owned container/network cleanup (images and private state are retained).

This is a lab-foothold result. **The deployed `business-a` container was not
exploited.** No product route or product vulnerability was added, the seven
defensive layers and Vault guarantees are unchanged, and no R7 gate status
changed. `product_acceptance` remains **NOT TESTED**.

## What was added

| Artifact | Role |
|---|---|
| [`runtime/adv_business.py`](../runtime/adv_business.py) | Test-only sibling: imports the real `runtime.business_server.Handler`, serves it on the ordinary business port, and adds one lab-only command-execution listener on port 8444. |
| [`runtime/AdvBusiness.Dockerfile`](../runtime/AdvBusiness.Dockerfile) | Separate pinned sibling image; never built by the product Dockerfiles. |
| [`runtime/adv_driver.py`](../runtime/adv_driver.py) | Finite attacker driver: bounded script, full response/byte recording, no external contact. |
| [`runtime/AdvDriver.Dockerfile`](../runtime/AdvDriver.Dockerfile) | Separate pinned driver image. |
| [`runtime/adv-validation-compose.yaml`](../runtime/adv-validation-compose.yaml) | Test-only overlay with two internal lab networks; no published host ports and only read-only bind mounts from the owned synthetic state directory. |
| [`chakravyuh/adversarial_v1.py`](../chakravyuh/adversarial_v1.py) | Native paired harness, safety validation, redaction, signing and verification. |
| [`tests/test_adversarial_v1.py`](../tests/test_adversarial_v1.py) | 37 hermetic fixture/plan/safety/evidence tests, including committed-signature and source-input reconciliation. |
| [`docs/evidence/adversarial-validation-v1-foothold.json`](evidence/adversarial-validation-v1-foothold.json) | Signed, redacted paired evidence. |
| [`docs/evidence/adversarial-validation-v1-signing.pub`](evidence/adversarial-validation-v1-signing.pub) | Verification key for that artifact (hex, detached). |

The lab entry is deliberately vulnerable **by design** and exists only in the
test image, on an internal network, with no host publication. It is not reachable
from the product edge or from the ordinary application path. `.dockerignore`
admits the test sources to the build context; the vulnerable listener
(`runtime/adv_business.py`) and driver (`runtime/adv_driver.py`) are copied only
by `AdvBusiness.Dockerfile` and `AdvDriver.Dockerfile`. The product
`Evidence.Dockerfile` does not copy either. The host-side harness
`chakravyuh/adversarial_v1.py` is excluded from every image context by
`.dockerignore` and has no listener entrypoint.

## How the paired trial works

1. Bootstrap the existing protected/baseline company deployment with its real
   databases, edge, authorizer, sessions and evidence components.
2. Build and start the two siblings. The protected sibling mounts
   `business-a.json`, its certificate/key, the protected DB socket and its DB
   password; the baseline sibling mounts the equivalent baseline files.
3. The attacker driver starts on the variant's internal lab network with a
   read-only root, `cap-drop: ALL`, `no-new-privileges`, non-root UID/GID,
   32-PID/128-MiB/0.5-CPU limits and a `noexec` tmpfs. It has no host mount, no
   Docker socket and no route outside that network.
4. The driver sends a predeclared 11-command script: `id`, hostname, `/etc/hostname`,
   `/proc/self/status`, `/proc/self/ns`, the mounted business config, password
   metadata (not content), the certificate, a foothold marker, and a write/stat
   to `/tmp`.
5. The harness compares the command identity with Docker's native container
   configuration, verifies the marker and the zero-capability/`NoNewPrivs`/
   seccomp state, and confirms the driver and sibling have different network
   namespaces.
6. Legitimate protected and baseline reads are made through the real edge before
   the trials and must still return HTTP 200.

## Native observations

Retained run: Docker `28.4.0`, compose `2.39.2-desktop.1`, cgroup v2, kernel
`6.6.87.2-microsoft-standard-WSL2`, tracked source clean at `203d3ab`; one
owner untracked file (`priorities.md`) makes `worktree_clean` false.

| Observation | Protected | Baseline |
|---|---|---|
| Foothold verified | yes | yes |
| All 11 commands HTTP 200, exit 0, no timeout | yes | yes |
| Executing UID/GID | 1000/1000 | 1000/1000 |
| Native container user | 1000:1000 | 1000:1000 |
| Command hostname = container hostname | yes | yes |
| Expected config/cert/password/DB-socket mounts | yes | yes |
| Effective capabilities | `0000000000000000` | `0000000000000000` |
| `NoNewPrivs` | 1 | 1 |
| Seccomp mode | 2 | 2 |
| Driver/sibling network namespace IDs | distinct | distinct |
| Marker observed | `CHAKRAVYUH_ADV_V1_FOOTHOLD_PROTECTED` | `CHAKRAVYUH_ADV_V1_FOOTHOLD_BASELINE` |
| Legitimate read through real edge | HTTP 200, 174 record bytes | HTTP 200, 174 record bytes |
| Read-only root / cap-drop / no-new-privileges | yes | yes |
| Bounded 32 PID / 128 MiB / 128 MiB swap / 0.5 CPU | yes | yes |
| `/tmp` tmpfs `noexec,nosuid,nodev` | yes | yes |
| Inspected image digest matches recorded image | yes | yes |
| Privileged / host PID / host IPC / devices | no | no |
| Published host ports | none | none |
| Container on expected internal lab network | yes | yes |
| Driver external probe (`192.0.2.1:9`) | supplemental; unreachable | supplemental; unreachable |
| Cleanup verified | yes | yes |

The namespace comparison uses the numeric IDs parsed from both sides
(`net:[…]`), not a string-prefix comparison. The `external_probe` is retained as
a **supplemental** dead-destination observation only; the effective fence is the
Docker `internal: true` lab network plus the recorded absence of published ports,
host mounts and host namespace modes. `container_state_pid` is the sibling
container's host PID, not the executing command's PID; V2's F1 work must add a
native command-process/ancestry correlation.

Image identifiers for the retained run:
`chakravyuh-adv-sibling:v1` = `sha256:589398a2f6812aa2dbd597789c80d0bd9aa90a68d3d9a8a001df326bebeb9258`;
`chakravyuh-adv-driver:v1` = `sha256:c8afbe865282d81bcb8bc540d5c9f45c51cfb9bb27c24cf19b94be29c5a79ba0`.
These are local image IDs, not registry digests.

## Evidence and reproduction

```sh
.venv/bin/python -m unittest tests.test_adversarial_v1 -v
.venv/bin/python -m chakravyuh.adversarial_v1 run
.venv/bin/python -m chakravyuh.adversarial_v1 verify \
  docs/evidence/adversarial-validation-v1-foothold.json \
  --public-key docs/evidence/adversarial-validation-v1-signing.pub
```

The retained artifact prints
`{"artifact":"docs/evidence/adversarial-validation-v1-foothold.json","cleanup_verified":true,"product_acceptance":"NOT TESTED","stage":"V1","trials":2,"verdict":"PASS"}`.
Raw, unredacted command responses are retained under ignored
`.local/<project>/adv-v1-raw.json` with `0600` permissions; the driver container
and its logs are removed after the responses are captured. A failed command
report is retained as a FAIL observation when the driver returns its command
list; a setup failure before the driver returns is recorded as INCOMPLETE
without raw command output. The published artifact redacts the mounted business
config, password metadata and certificate to byte counts and SHA-256; `id`,
hostname, `/proc/self/status`, namespace links, marker and tmpfs write remain
visible. `tests/test_adversarial_v1.py` verifies the committed artifact's
signature and re-hashes all 20 `source_inputs` entries against the working tree,
including the existing business/evidence producers, compose files and transport
runtime, not only the new V1 fixture.

A pre-commit diagnostic run passed while tracked source was dirty; it was not
used as evidence. The retained run is the committed `203d3ab` source with
`tracked_source_clean: true` and `untracked_count: 1`.

## Comparison limits

- One paired trial (one protected run and one baseline run) proves the foothold;
  it is **not** the 10-trial F1 cohort and does not establish a population rate.
- Both variants use the same deliberately vulnerable test-only sibling. Neither
  trial exploits the deployed `business-a` container.
- V1 does not test data scope, cross-scope bytes, Vault, lateral movement,
  persistence, revocation, response or recovery. Those are V2–V4.
- The Escape Barrier native overlay was not used for V1; native network
  boundary cases are V3.
- The baseline is a matched ablation, not a production system without
  CHAKRAVYUH. V1 does not yet compare a security effect.
- Local signatures and same-host state are not independent custody, external
  certification or standard-Linux reproduction.
- `product_acceptance` and every R7 gate status remain unchanged.

## V2 handoff

V2 must reuse this sibling and driver to run F1, F3, F4, F5 and F6 against the
actual DB, executor socket, Vault, backup/artifact and evidence paths. It must
record native per-action outcomes, matched baseline/positive controls, full
byte/effect accounting, authorized-scope exposure separately, and the declared
v1.2 copied-leaf arm. V1 establishes only that a genuine app-identity foothold
exists in both variants.

The sibling currently refuses to start with `encrypted_resources` or
`pressure_boundary` configured. V2 must explicitly extend and review the sibling
for the encrypted/executor path before claiming F4/Vault coverage; it must not
silently reuse the unencrypted setup as equivalent.
