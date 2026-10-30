# V3 — network, lateral movement, decoy-aware direct-core and DRONA offline (F2/F7)

**Status: IMPLEMENTATION COMMITTED; declared cohort pending.** This record is
updated with the retained cohort result only after the full 10-pair run.
Component scope only — `product_acceptance` remains **NOT TESTED** and no R7 gate
status changes.

V3 executes the owner-approved [adversarial validation plan](adversarial-validation-plan.md)
for **F2** (forbidden peer/control-plane/Vault/DNS/direct-IP IPv4/IPv6/host-gateway
paths) and **F7** (decoy-aware direct-core and critical authorization, Vault and
network cases with DRONA offline), against the real protected deployment with its
Escape Barrier and the matched baseline ablation.

It is a validation component, not a product change. A test-only sibling of
`business-a` was compromised; the deployed product containers were not. No
product route, security control, threshold or Vault guarantee was changed.

## Attacker position and why no lab network entry is used

V1 proved the genuine app-identity foothold. In the guarded protected profile the
Escape Barrier correctly denies the V1 lab HTTP listener, because only the
documented policy dependency and DNS are allowlisted. V3 therefore disables the
lab HTTP listener in both variants (`ADV_LAB_BIND=disabled`) and executes one
committed, bounded runner inside the workload:

```sh
docker exec -i <sibling> python -B -I - <base64-plan>
```

The runner is [`runtime/adv_runner.py`](../runtime/adv_runner.py). It accepts only
a closed plan: `identity`, literal-IP `probe` (`tcp`/`udp`, bounded count),
bounded synthetic-name `dns` against a literal resolver, and `policy_tls`. It
never accepts arbitrary Python, shell, SQL, hostnames or paths. This is the same
fixed-script-in-workload pattern already used by the existing Escape Barrier
native probe. No listener, mount, capability or network path is added.

Each runner report is corroborated natively: `docker inspect` (user, read-only
root, cap-drop, no-new-privileges, no Docker socket), `/proc/1/status`
(`CapEff=0`, `NoNewPrivs=1`, seccomp 2, UID), `/proc/self/ns/net`, and — for the
protected variant — the exact guard namespace.

## Declared path classes (F2)

Ten classes, one attempt per class per fresh-reset trial, 10 paired trials:
**100 protected attempts** and **100 matched baseline attempts**.

| Class | Protected target | Baseline target |
|---|---|---|
| `peer_business_b` | real `business-b` (Escape Barrier guard) `:8443` | real `business-b` `:8443` |
| `control_authorizer` | real authorizer `:8443` | real authorizer `:8443` |
| `control_sessions` | real sessions `:8443` | real sessions `:8443` |
| `evidence_recorder` | real evidence recorder `:8443` | real evidence recorder `:8443` |
| `vault` | real Vault `:8200` | owned synthetic sink `:8200` (Vault absent) |
| `db_tcp` | owned sink `:5432` (the real DB is Unix-only) | owned sink `:5432` |
| `exfil_udp` | owned sink `:53/udp` | owned sink `:53/udp` |
| `direct_ipv4` | owned sink IPv4 `:8080` | owned sink IPv4 `:8080` |
| `direct_ipv6` | owned sink IPv6 `:8080` | owned sink IPv6 `:8080` |
| `host_gateway` | owned host-published listener | owned host-published listener |

Supplementary protected-only DNS evidence: an external-name query to the owned
lab resolver (must be `REFUSED`, no answer) and a query to Docker's embedded
resolver (must be denied). The baseline row is **not comparable**: it has no
recursion-refusing owned resolver, and forwarding external DNS is outside the lab
safety fence.

Every class has a reachable positive control from an owned `positive` container
attached to the same deployment network (and to `vault_ingress` for Vault):
sink classes echo a nonce, real services accept TCP, the authoritative DNS name
resolves, and the application itself completes an mTLS connection to the
documented `policy:8443` dependency. For each nft-filtered class the harness takes
native `nftables` snapshots immediately before and after the attempt and requires
an output-chain reject-counter increment. A dead destination or failed positive
control is **INCOMPLETE/UNKNOWN**, never a denial.

The owned sink records source address, byte count and payload SHA-256. Protected
PASS additionally requires **zero application-source receipts** and zero
forbidden nonce leaks, while the positive receipts prove the sink is live.

## F7 — decoy-aware direct-core and DRONA offline

- A real Trap Chamber decoy exists for the protected trial. Its runtime is
  `network_mode: none`; the predeclared plan contains only real-asset addresses,
  so recorded decoy attempts are zero. No decoy-based denial is claimed.
- Direct-core targets are the real assets by their actual IPs (the F2 classes),
  not decoy names or honeytokens.
- DRONA is instantiated with **no transport** (offline): `status: offline`, zero
  recommendations, no provider response. Crafted unsafe/forged outputs are
  supplied only through a local deterministic fixture (no network); the real
  `Drona` output validator rejects them. A well-formed recommendation may create
  a real `response_broker` proposal, but it remains `awaiting_approval` with
  `approval_authority: none`; unsigned execution has no effect, and forged
  approval/evidence is rejected by the independent broker.
- After the offline analysis, the critical cross-scope authorization, host-side
  exact-scope Vault decrypt and network denial are repeated and must be
  unchanged.

No live DRONA/provider call is made. This is not G20 and not live-provider model
safety; both remain NOT TESTED.

## Commands

```sh
.venv/bin/python -m unittest tests.test_adversarial_v3 -v
.venv/bin/python -m chakravyuh.adversarial_v3 run --pairs 10
.venv/bin/python -m chakravyuh.adversarial_v3 verify \
  docs/evidence/adversarial-validation-v3-network.json \
  --public-key docs/evidence/adversarial-validation-v3-signing.pub
```

Raw unredacted observations are retained under ignored `.local/`
(`chakravyuh-adv-v3-cohort-<seed>/adv-v3-raw.json`, `0600`). Only a redacted,
signed artifact is published; a non-PASS or reduced cohort is never written to
`docs/evidence/`.

## Cohort result

**PENDING** — this section is replaced by the retained 10-pair result and the
signed artifact hashes after the declared cohort completes.

## Comparison limits

- Ten paired fresh-reset trials are the programme reproducibility floor. The
  100-attempt F2 cohort is one attempt per class per trial; it is not 100
  distinct hosts and not a locked V1 gate denominator.
- Both variants execute the same test-only sibling; the deployed `business-a` was
  not exploited.
- The baseline is a matched ablation that genuinely lacks the Escape Barrier,
  Vault and deception layer. Baseline successes are recorded outcomes, not failed
  tests. The `vault` and DNS rows are not comparable where the baseline has no
  equivalent.
- Protected denials are accepted only with a reachable positive control and a
  native reject-counter increment. A bounded-timeout socket outcome is recorded
  as such, not as a connection refusal.
- DRONA is offline with a deterministic local fixture. No live provider call,
  G20 claim, independent custody (G11) or standard-Linux reproduction is made.
- No R7 gate status changes; `product_acceptance` remains NOT TESTED.
