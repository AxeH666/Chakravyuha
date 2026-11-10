# P3 — consolidated technical report and evidence package

> **Reading this historical record:** Dated status, prerequisites and results below
> describe their original scope and point in time. Later evidence includes a
> scoped live OpenRouter exhibition and a separate native offline rehearsal;
> full V1 acceptance remains incomplete. Earlier scorecards and gate counts
> apply to their stated source and date. See the [current project overview](project-overview.md)
> and [exhibition release report](exhibition-release-report.md). Historical failures and
> untested requirements are retained; this note does not upgrade any gate.
> The original P1 trial did not stop the compromised workload; the later
> exhibition stopped a registered workload in a different demonstration.

**Status: MERGED (PR #71, merge commit `9b51887`); consolidated package at source `899fd4c`; independent review PASSED at `7ffb939`; nothing published externally.**
1 November 2026. This report consolidates the signed V1, V2, V3, P1 and P2
artifacts into one traceable claim-to-evidence record. It repeats no experiment:
it verifies the committed artifacts and re-derives the numbers the report cites.

- Machine-checked package: [`docs/evidence/adversarial-validation-p3-package.json`](evidence/adversarial-validation-p3-package.json)
  (signed; verifies with [`adversarial-validation-p3-signing.pub`](evidence/adversarial-validation-p3-signing.pub)).
- Package builder and verifier: `chakravyuh/adversarial_p3.py`
  (tests: `tests/test_adversarial_p3.py`).
- Executive summary: [adversarial-validation-p3-executive-summary.md](adversarial-validation-p3-executive-summary.md).

`product_acceptance` is **NOT TESTED**. Full locked v1.0 acceptance remains
**INCOMPLETE**: **G08, G12, G14 and G16 FAIL**; eight R7 gates are NOT TESTED
(G01, G09, G10, G11, G17, G18, G19, G20); and the original integrated P1
identity-to-stopped-target requirement is NOT TESTED. See the
[R7 scorecard](performance/v1-acceptance-report.md).

## 1. What the package proves mechanically

`adversarial_p3.py` verifies each input with its own signing key and fails closed
on any mismatch. It then checks the specific figures this report relies on:

| Check | Verified value |
|---|---|
| V1 foothold | 2/2 variants PASS, application UID 1000, 11 commands per trial, zero effective capabilities, `NoNewPrivs=1`, seccomp 2 |
| V2 data scope | 10/10 pairs; protected 830 in-scope / 0 out-of-scope bytes; ablation 387–388 out-of-scope bytes |
| V2 destructive authority | protected delete denied 10/10; ablation delete allowed 10/10 |
| V3 network | 100/100 protected attempts denied; 100/100 ablation attempts connected |
| V3 critical boundaries | 0 forbidden authorization successes, 0 decoy attempts (predeclared target list) |
| P1 revocation | 10/10 `SCOPED_OBSERVATION_PASS`; 830 in-scope bytes still visible after revocation |
| P1 surviving authority | application process running, command execution still verified |
| P1 dependency failure | outage verdict `PENDING_OR_UNKNOWN_OBSERVED`, `unresolved: true` |
| P2 continuity | 3 executed cells, 300/300 correct each, 11 requests inside the 192.8 ms containment window |
| P2 overhead | protected/baseline p50 10.96×, p95 12.90× in the quiet workload |

The package records the SHA-256 of all five input artifacts and of the two P3
source files; `--verify` cross-checks them against the current tree and fails if
any input changed after signing.

## 2. Attack outcomes and protected-versus-baseline comparisons

| Claim | Protected deployment | Matched ablation | Evidence |
|---|---|---|---|
| Application foothold (test sibling) | PASS: bounded command plan as UID 1000, zero effective capabilities | PASS (same fixture) | V1 |
| Authorized-scope data exposure | 830 canonical bytes in scope, 0 out of scope | 387–388 out-of-scope bytes visible | V2 F1 |
| Direct destructive effect | delete denied (`InsufficientPrivilege`) | delete succeeded, 1 row | V2 F5 |
| Forged receipt | denied (`InsufficientPrivilege`) | **succeeded (one row)** | V2 F5 |
| Role switch / capability-table read | denied | denied for different reasons (missing objects) | V2 F5 |
| Forbidden peer, control-plane, Vault, DNS, direct-IP and host-gateway paths | 100/100 denied with native reject counters | 100/100 connected | V3 F2 |
| Direct-core and decoy-aware attempts | 10 real-asset attempts denied, 0 decoy attempts by the predeclared target list, 0 forbidden authorization successes | recorded reachability | V3 F7 |
| One-use data capability replay | consumed and lost-reply replays denied | not applicable | V2 F3/F4, P1 |
| Minted family Vault leaf (accepted v1.2 window) | usable for its exact scope within ≤30 s; the exact byte-for-byte copied-from-operation leaf is **NOT TESTED** | not applicable | V2 F4 |
| Credential revocation after real use | old session 403, chain revoked, observed accessors fenced, 0 open capabilities | not applicable | P1 |
| Legitimate continuity | 300/300 correct per cell in quiet and attack workloads | 300/300 correct (quiet) | P2 |

The ablation is a deliberately weaker synthetic deployment, not a production
comparison. Where the protected control has no baseline counterpart (revocation,
Vault, capability semantics) the row is marked not applicable rather than
fabricated.

## 3. Credential revocation, lateral containment and continuity

- **Revocation (P1).** A one-use capability the compromised application actually
  used was bound by operation, family, epoch and native receipt to a session
  family. After a **simulated test-generated** operator signature the family was
  revoked; the old edge session was denied with zero bytes, exact replay and
  direct mutation were denied as real `InsufficientPrivilege`, and fresh native
  verification reported the registry revoked with every observed Vault accessor
  fenced and zero open capabilities (10/10 trials).
- **Lateral containment (V3).** With code execution inside the guarded workload,
  all 100 forbidden network attempts per cohort were denied while the documented
  policy dependency and a legitimate edge request kept working; the ablation
  connected to the same fixed targets.
- **Continuity (P2).** Legitimate requests completed 900/900 in the reported P2
  `cohort-05` (three executed cells × 300) with zero errors, non-200 or timeouts,
  30/30 warm-ups per cell and verified cleanup; eleven requests overlapped the
  192.8 ms `[dispatch, confirmation]` window.
- **Continuity (P1, separate).** P1's own legitimate traffic completed 130/130
  across its ten revocation trials; those are P1 requests, not P2 cells.
- **Overhead (P2).** Quiet protected p50/p95 98.66/170.21 ms versus baseline
  9.00/13.20 ms — **10.96×/12.90×**. The quiet→attack difference (1.04×/0.91×)
  is not separable from the protected cell's own 33.06–98.66 ms run-to-run p50
  variance; no attack-specific penalty is claimed.

## 4. Case-to-evidence detail (executed actions only)

Every row is a technique that was actually executed; the package carries the full
field set and each row cites its artifact, revision and commit date.

| Technique | Attacker position | Attempted → succeeded | Native outcome | Bytes | Controls | Denominator | Source (revision, date) |
|---|---|---|---|---|---|---|---|
| T1078 Valid Accounts | authenticated application identity via the edge | session logins → authorized reads; cross-scope denied (protected) | policy and row scope enforcement | protected 830 in-scope / 0 out-of-scope; baseline 387–388 out-of-scope | per-request policy, row scope, role grants | 10 paired trials, 10 revocation trials, 3 cells | V2 `ad07527` 2026-10-30, P1 `72c8273` 2026-11-01, P2 `4ee1e14` 2026-11-01 |
| T1059 Command execution (qualified) | code execution in the declared test-only sibling | bounded plan → all commands exit 0 as UID 1000 | in-container execution, no capabilities, NNP, seccomp 2 | stdout only | fixture fencing, read-only root | 2 variants; repeated before/after revocation | V1 `ca78c0c` 2026-10-30, P1 `72c8273`, P2 `4ee1e14` |
| T1528 Steal Application Access Token | compromised application captures its own capability | capture and single use → replay denied | old session 403, registry revoked, accessors fenced | 830 in-scope bytes remain | one-use capability, revocation, Vault fencing | 10 trials, 3 cells | P1 `72c8273` 2026-11-01, P2 `4ee1e14` 2026-11-01 |
| T1046 Network Service Discovery (qualified) | code execution in the guarded workload | 100 attempted → 100 denied in protected; 100 connected in baseline | nft reject counters, allowlist | zero sink receipts (protected) | Escape Barrier | 100 attempts per variant, 10 pairs | V3 `0bfe76e` 2026-10-30 |
| T1005 Data from Local System (qualified) | application database role | reads → authorized rows only (protected) | row scope and grants | 175 bytes per V2 protected edge read; 174 bytes per P1 pre-revocation read; 830 canonical bytes per DB read | row scope, role grants | 10 pairs, 10 trials, 300 requests/cell | V2 `ad07527`, P1 `72c8273`, P2 `4ee1e14` |
| T1485 Data Destruction | application database role | delete and forged receipt → denied (protected), succeeded (baseline) | destructive in the ablation only | one row per baseline success | role grants, capability fence | 10 pairs | V2 `ad07527` 2026-10-30 |

## 5. Environment, images, cleanup and native receipts

- **Environment** (from the signed P2/P1 artifacts): Docker Desktop 28.4.0 engine,
  compose 2.39.2-desktop.1, kernel 6.6.87.2-microsoft-standard-WSL2, cgroup v2.
  The host, Docker daemon, kernel, Vault root and policy root remain trusted.
- **Images** (signed per artifact): V1 `chakravyuh-adv-sibling:v1` and
  `chakravyuh-adv-driver:v1`; V2/P1/P2 `chakravyuh-adv-sibling:v2`
  (`sha256:8e8974…`) and `chakravyuh-adv-driver:v2` (`sha256:023fc3…`); V3
  `chakravyuh-adv-sibling:v3` (`sha256:b75917…`). Exact digests are in each
  artifact and in the package's `images` field.
- **Cleanup**: V1, V2, V3, P1 and P2 each report `cleanup_verified: true`; P2
  verified the deployment and the attack-world fixtures, and the exact previous
  sibling container id is recorded.
- **Raw evidence**: private owner-only storage under `.local/` (P1 revocations,
  P2 cells, P3 build key); published evidence is the signed, redacted
  `docs/evidence/adversarial-validation-*.json`.
- **Redacted native receipts**: V3 per-class reject deltas with rule digests; P1
  Vault accessor lookup statuses and counts (accessors never published) plus
  registry/operation state; P2 native verification and old-session status.
- **Positive controls** (why each denial is meaningful, all read from the signed
  artifacts): V2's protected legitimate edge read succeeded (200 with 175
  bytes); V3's
  allowed policy dependency connected and every class in all ten pairs reported
  its positive control; P1 had a live Vault accessor lookup (200) and an
  independent controller positive in every trial, plus a successful
  pre-revocation request; P2 ran a valid baseline comparison cell with 90/90
  warm-ups across its three executed cells. The V2 F4 arm's Vault-function call
  returned 200, and V2 classifies the minted family leaf as the accepted v1.2
  exposure (not a benign control and not a G08 pass).
- **Redacted receipts** (statuses, counters, digests only): V3 class
  reject-delta with the rule digest and `denial_observed`; P1 three denial
  receipts at 403, registry revoked, handles fenced, one accessor checked and a
  post-request 403; P2 old-session 403 with the native verification block. The
  signed component artifacts remain the receipt store; the package carries this
  sample and an index.
- **Signature instructions**: each artifact verifies with its own `.pub` key and
  the matching verifier (`adversarial_v1.verify`, `adversarial_v2.verify_artifact`,
  `adversarial_v3.verify_artifact`, `adversarial_p1.verify`,
  `adversarial_p2.verify`, `adversarial_p3.verify`). Local signatures are
  integrity under a local key, not independent custody.

## 6. MITRE ATT&CK mapping (only actions actually executed)

Mapped rows are backed by a verified artifact. "Qualified" means the observed
behaviour differs from the canonical technique in the stated way.

| Technique | Name | Fit | Where observed | Evidence | Deviation |
|---|---|---|---|---|---|
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | exact | protected + baseline | V2, P1, P2 | Real session credentials; no guessing or brute force. |
| [T1528](https://attack.mitre.org/techniques/T1528/) | Steal Application Access Token | exact | protected | P1, P2 | A one-use capability delivered to the application, not the edge bearer. |
| [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery | qualified | protected + baseline | V3 | Fixed target list, one attempt per class; no host enumeration; the decoy is network-none with no address, so zero decoy attempts is not avoidance evidence. |
| [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter | qualified | protected + baseline | V1, P1, P2 | Direct execution of allowlisted binaries; no shell or interpreter. |
| [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System | qualified | protected + baseline | V2, P1, P2 | Application database rows only; no host filesystem collection. |
| [T1485](https://attack.mitre.org/techniques/T1485/) | Data Destruction | exact | baseline only | V2 | The protected outcome is a denial. |

**Not mapped** (no executed action supports them): T1190 Exploit Public-Facing
Application (the lab entry is a declared test-only fixture route, not an exploited
product route), T1021 Remote Services (no remote-service login or lateral
movement; only fixed-endpoint connection attempts), T1567 Exfiltration Over Web
Service, T1105 Ingress Tool Transfer, T1548 Abuse Elevation Control, T1098
Account Manipulation (rotation/revocation is product behaviour), T1562 Impair
Defenses, T1490 Inhibit System Recovery, T1070 Indicator Removal and T1136 Create
Account.

No coverage percentage, certification, external-product comparison or
Atomic/Caldera attribution is claimed.

## 7. Limitations

| # | Limitation | Evidence |
|---|---|---|
| L1 | **The compromised application keeps running after revocation** and can still execute commands as its own UID. Revocation neutralizes the observed access, not the process. | P1, P2 |
| L2 | **The application's separate database authority stays usable**: 830 in-scope bytes remain readable after revocation. This is permitted exposure, not a denial. | P1, P2 |
| L3 | **The original integrated identity-to-stopped-target requirement remains NOT TESTED**: no owned process was stopped and no remote simulator was causally linked. R7's component stop cohorts are separate. | P1 |
| L4 | **P2 protected p95 is ≈12.9× the matched baseline p95** in the quiet workload (170.21 vs 13.20 ms), and ≈11.0× at p50. | P2 |
| L5 | **The baseline-under-attack cell was not executed** (the ablation has no encrypted/Vault/treasury response path); no baseline response capability or comparison is claimed. | P2 |
| L6 | **G08, G12, G14 and G16 remain FAIL**; eight R7 gates remain NOT TESTED (G01, G09, G10, G11, G17, G18, G19, G20). The v1.2 **minted family** leaf window (≤30 s, exact scope) is accepted exposure, not a G08 pass; the exact byte-for-byte copied-from-operation leaf is NOT TESTED. | R7, V2 |
| L7 | **Standard-Linux validation, independent custody and live-provider DRONA remain unresolved** (NOT TESTED/BLOCKED); local signatures are not independent custody. | V1–P2 |

Further operational limits: the protected deployment was not itself exploited
(the sibling is a declared test fixture); the V3 decoy is network-none with no
address, so zero decoy attempts by the predeclared target list is **not**
attacker-avoidance evidence; the V2/V3 siblings run in their own
configurations (V2 permits peer TCP, V3 applies the guarded profile); CPU/memory
in P2 are instantaneous samples (n = 3–5), and the attack penalty is not
separable from host noise; no in-flight denial is measured inside the containment
window; local stop is not remote process termination.

## 8. Reproduction and verification

The rebuild command is **producer-only**: it needs the local private signing key
and rewrites the published artifact and key. Verifiers only need `--verify`.

```sh
# verify every signed input and re-derive the reconciled figures
.venv/bin/python -m chakravyuh.adversarial_p3 --verify-inputs

# rebuild the package and verify its signature
.venv/bin/python -m chakravyuh.adversarial_p3 \
  --output .local/p3/package.json \
  --publish docs/evidence/adversarial-validation-p3-package.json \
  --public-key docs/evidence/adversarial-validation-p3-signing.pub \
  --publish-state .local/p3
.venv/bin/python -m chakravyuh.adversarial_p3 --verify \
  docs/evidence/adversarial-validation-p3-package.json \
  --public-key docs/evidence/adversarial-validation-p3-signing.pub

# focused tests
.venv/bin/python -m unittest tests.test_adversarial_p3
```

Each component artifact can be re-verified with its own verifier and public key
(`adversarial_v1.verify`, `adversarial_v2.verify_artifact`,
`adversarial_v3.verify_artifact`, `adversarial_p1.verify`,
`adversarial_p2.verify`). Component reruns are optional and expensive; this
package deliberately verifies the retained signed evidence instead of repeating
completed experiments. A tampered copy of any input or of the package is
rejected.

**Independent reproduction** of one complete P1 chain and one benign or failure
case from a fresh checkout was not possible here (no independent runner); it is
reported as **NOT TESTED**. Independent review of this package is performed at
the exact pushed head.

## 9. Verdict

**PASS for the declared synthetic scope; full locked v1.0 acceptance
INCOMPLETE.**

Demonstrated: an application-identity foothold in a test sibling; authorized-scope
data only with cross-scope exposure and destructive authority blocked in the
protected deployment and visible in the matched ablation; one-use capability and
Vault leaf replay outcomes; denied lateral/network paths under the Escape
Barrier; effective critical boundaries with DRONA offline; native, verified
revocation of a session family the compromised application actually used;
legitimate-user continuity with measured overhead; and one retained dependency
failure that stayed unknown.

Not demonstrated: termination of the compromised process, containment of its
separate database authority, the original integrated identity-to-stopped-target
chain, a baseline-under-attack comparison, standard-Linux behaviour, independent
custody, live-provider DRONA safety, or any production/global security claim.
