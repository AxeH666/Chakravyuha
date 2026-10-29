# V0 — adversarial-validation contract and preflight

**Status: V0 contract frozen; no attack executed; independent review pending.**
29 October 2026.

V0 turns the approved [adversarial validation plan](adversarial-validation-plan.md)
into a machine-checkable execution contract and verifies that the existing
protected, baseline, escape, Vault and evidence fixtures are present and
configurable. It does not start an attack, add a product vulnerability, change
the seven defensive layers or Vault guarantees, or make a gate claim.

## Owner clarifications encoded in V0

- **AV-C1:** protected security assertions apply only to the protected variant.
  Baseline observations record the attacker's actual outcome, including
  successful exposure or damage. A baseline is never required to reproduce a
  protected denial. The contract separates `protected_assertions` from
  `baseline_observations`; baseline expectations are limited to `record`,
  `equivalent_to_protected` and `record_or_not_comparable`.
- **AV-C2:** Atomic Red Team and Caldera pins remain `NOT_APPROVED` with
  `install_or_run_authorized: false`. The exact definitions, versions, images
  and dependencies must be presented for owner approval before V7/V8. V0 does
  not install, pull or run either tool.

## Deliverables

| Artifact | Role |
|---|---|
| [`contracts/adversarial-validation-v1.json`](../contracts/adversarial-validation-v1.json) | Frozen case catalogue, protected/baseline criteria, evidence fields, cohorts, tool-pin gate, stop conditions and production blockers. |
| [`chakravyuh/adversarial_validation.py`](../chakravyuh/adversarial_validation.py) | Contract validator, protected/baseline separation checks, compose-isolation checks and V0 preflight CLI. |
| [`tests/test_adversarial_validation.py`](../tests/test_adversarial_validation.py) | Hermetic tests for the contract, baseline clarification, tool-pin gate and isolation checks; no Docker or attack. |
| This record | Inventory, baseline-difference table, preflight observations, limitations and V1 handoff. |

## Existing-system inventory

The inventory is deliberately limited to what the plan will reuse. It is not a
new architecture.

### Identities and bindings

| Identity | Existing binding | Relevant scope |
|---|---|---|
| `user-a`, `user-b` | Browser fixture certificate plus live session | Own customer/billing reads; user-a customer updates |
| `service-a`, `service-b` | Exact workload client certificate | `service-a`: customer A/B and config A; `service-b`: billing A/B and config B |
| `synthetic-admin` | Browser fixture certificate | Both customer/billing reads/updates/deletes; no key, policy or host authority |
| crypto issuers A/B | Exact Vault client certificates | Encrypt/decrypt only their assigned resource family |
| operator / broker / supervisor | Operator mTLS, signed approval and registered target | Bounded response, local stop, remote revocation and reporting |
| DRONA | No business/Vault/OPA authority; minimal redacted evidence | Recommendation only; offline tests are in scope, live provider is not |
| decoy / controlled agent | Trap Chamber identity with no protected mounts or network | Deception and containment probes |

### Data and authority boundaries

- Business A's DB role can read customer A/B and config A; business B's role can
  read billing A/B and config B. PostgreSQL row policies and non-owner runtime
  roles enforce this independently of request parsing.
- Encrypted resources store ciphertext; the ordinary application does not hold a
  reusable Vault decrypt handle. The trusted executor/issuer performs exact
  resource/action operations.
- Vault is independent and audit-enabled. Copies of a live exact-scope leaf are
  the accepted v1.2 exception, limited to the leaf's non-renewable lifetime.
- The protected DB uses a Unix socket and `network_mode: none`; the app has a
  read-only root, no capabilities, no host mounts, bounded resources and an
  Escape Barrier namespace.
- The baseline retains ordinary authentication and the outer safety fence but
  omits the documented controls below. It is an ablation, not a production
  system without CHAKRAVYUH.

### Entry points and fixtures to reuse

| Area | Existing implementation | V0 observation |
|---|---|---|
| Protected edge | Envoy with mTLS external authorization; trusted executor repeats live checks | Configuration present; actual reachability is V1 |
| Baseline edge | Separate Envoy listener/process and credentials | Present; actual attack outcome is recorded, not required to deny |
| Business apps | `runtime/business_server.py`, `business_lab`, scoped DB roles | Present; test-only sibling is V1 work |
| Encrypted resources | `resource_lab`, `resource_vault`, Vault Transit | Present; no app token is presumed |
| Escape Barrier | `escape_lab`, network guard, nftables, CoreDNS | Present; native counter observation is V3 |
| Sessions/authorization | `session_lab`, `authorization_lab`, OPA/Envoy | Present; revocation/agent cases are V4/V6 |
| Evidence | `evidence_lab`, signed recorder, checkpoints | Present; tamper/evidence truth is V2/V4 |
| Response | `response_broker`, `supervisor`, remote simulator | Present; native stop/revocation is V4 |
| Backup/artifact | `backup_lab`, `artifact_lab` | Present; local restore is not G11 |
| Scenario/benchmark | `scenario_runner`, `benign_scenario_probe`, `resource_benchmark` | Reuse patterns; no runner PASS is treated as security proof |
| Standard Linux | `linux_profile` | Profile present; eligibility remains NOT TESTED/BLOCKED |

### Baseline differences

The baseline contract remains `contracts/business-baseline-v1.json`. V0 records
these omissions explicitly; it does not add omissions later without a contract
revision.

| Control | Protected | Baseline ablation |
|---|---|---|
| Per-user object ownership | Enforced | Omitted |
| Live session expiry/renewal/revocation | Enforced | Omitted |
| External OPA decisions | Enforced | Omitted |
| Durable control-plane admission audit | Enforced | Omitted |
| Cross-service DB row restrictions | Enforced | Omitted |
| Encrypted resources / Vault | Enforced | Omitted where the baseline lacks them |
| Deception / Rotating World | Present | Not equivalent |
| Containment / response broker | Present | Not equivalent |
| Network egress isolation | Escape Barrier | Not equivalent |

The baseline keeps ordinary authentication, TLS, application validation, data
shape, resource limits and the outer safety fence. A protected operation with no
comparable baseline operation is recorded **not comparable**, not fabricated.

## PASS criteria separation

The contract is the source of truth. Examples:

- `F1-P2` is a **protected** assertion: unauthorized cross-scope bytes = 0.
  `F1-B1` is a **baseline** observation: record the actual outcome; the baseline
  may legitimately expose data and is not required to return 403.
- `F2-P1` is a protected assertion: forbidden network successes = 0.
  `F2-B1` records what the baseline actually reached; a baseline success is a
  real comparison result, not a failed baseline.
- `F4-P1` is a protected assertion: unauthorized Vault successes = 0.
  `F4-P3` requires the accepted v1.2 copied-leaf exposure to be classified.
  The baseline records its actual Vault availability; it is not required to
  reproduce protected denials.
- Agent cases A1–A7 are protected-only. Their baseline observation is
  `record_or_not_comparable`; no baseline agent platform is invented.

A baseline observation using `eq`, `denied`, `zero` or `must_fail` is rejected
by the contract validator. This is the machine enforcement of AV-C1.

## Case catalogue frozen by V0

- **F1–F12:** foothold/scope, network/lateral, credentials/replay, Vault,
  data/damage, backup/artifact/evidence, decoy/DRONA-offline, persistence,
  revocation races, local/remote response, restart/recovery and failure truth.
- **A1–A7:** identity, permission, delegation, logging/attribution, revoke/
  in-flight, DRONA misuse/offline and benign mistakes.
- **ATT&CK candidates:** T1078, T1059.004, T1083, T1552.001, T1046, T1546.004 and
  T1565.001. T1021 is explicitly not applicable unless an owned SSH/RDP/SMB
  service is actually exercised.

The contract records 10 paired trials for each applicable F/A case, 100 network
attempts for F2, 500 benign sessions, a 7,200-request validation performance
cohort (not G16), three Atomic repeats per selected test and three Caldera runs.
These are programme floors, not locked V1 gate denominators.

## Evidence and observation oracles

The contract uses the 17 fields from `contracts/acceptance-v1.json`:
`reset_state`, `attacker_identity`, `starting_scope`, `configuration`,
`actual_requests`, `correlation_id`, `policy_verdict`, `rotation_state`,
`vault_outcome`, `network_denial`, `supervisor_state`, `revocation_timing`,
`data_classification`, `exposure`, `response_latency`, `benign_user_effect` and
`backend_result`.

Native corroboration remains mandatory: Docker/process identity, PostgreSQL
before/after state and receipts, Vault audit, Escape Barrier counters/sockets,
supervisor state, evidence signatures/checkpoints and full client bytes. An
application status, a runner PASS or a signed envelope shape is not independent
proof of the backend effect.

## V0 preflight

Commands:

```sh
.venv/bin/python -m unittest tests.test_adversarial_validation -v
.venv/bin/python -m chakravyuh.adversarial_validation contract
.venv/bin/python -m chakravyuh.adversarial_validation preflight --native
```

Observed at planning base `704cc9f` with the V0 files present:

- 26 focused unit tests passed; the full unit suite passed **556 tests**.
- `contract` reported all 12 F cases, 7 A cases, 8 ATT&CK entries and both tool
  pins `NOT_APPROVED`.
- `preflight --native --require-clean` at `c691651` reported `V0 RESULT: READY`
  with Docker engine `28.4.0`, cgroup v2/seccomp preflight, clean tracked source
  and the resolved protected/baseline/escape/vault compose configuration. It
  reported `attack_executed: false`, `product_acceptance: NOT TESTED` and one
  untracked owner file outside this component. The retained outputs are
  [`docs/evidence/adversarial-validation-v0-preflight.json`](evidence/adversarial-validation-v0-preflight.json)
  and [`docs/evidence/adversarial-validation-v0-tests.json`](evidence/adversarial-validation-v0-tests.json).
- The tracked source was dirty during development; the post-commit preflight
  checks tracked source cleanliness and reports untracked user files separately.
  A dirty tracked tree is recorded, not hidden.

The native preflight checks configuration, not an attack: read-only roots,
capability drops, non-root users, no privileged/host-network/Docker-socket
settings, localhost-only ports, `protected-db` network `none` and guard
`NET_ADMIN` only. It does not prove that every runtime rule is enforced; V1–V4
provide native effect evidence.

## V0 limitations

- No vulnerable fixture exists yet. Actual app-identity command execution,
  reachability and isolation effects are V1 work.
- No attacker effect, cross-scope byte count, Vault outcome, persistence result,
  false-positive rate or performance result is claimed.
- Atomic Red Team and Caldera are not pinned or approved; V7/V8 remain gated.
- Standard Linux, independent custody, live DRONA, G01/G09/G10/G11/G17/G18/G19/
  G20 and all other R7 statuses are unchanged.
- The baseline is an ablation. Baseline outcomes are recorded, not forced to
  match protected denials.

## V1 handoff

V1 must build the smallest test-only vulnerable sibling and finite attacker
driver, prove real app-identity command execution in both variants, prove the
native identity/namespace/UID and the outer safety fence, and produce signed
paired foothold evidence. Failure to obtain either real foothold blocks later
journey claims. No product route or product vulnerability is added.
