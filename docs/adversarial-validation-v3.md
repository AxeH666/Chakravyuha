# V3 — network, lateral movement, decoy-aware direct-core and DRONA offline (F2/F7)

**Status: COMPONENT COHORT PASS for its declared scope; V3-B1 and V3-B2
corrections verified; closing-head confirmation PASS at `5f1d1db`; final
docs-only head confirmation pending before merge.** 30 October
2026. Retained clean run: source revision `0bfe76e`,
`tracked_source_clean: true`, `untracked_count: 1` (the owner's `priorities.md`),
seed `9cd4d9f7…`, 10 paired fresh-reset trials (20 variant runs), all 20 `PASS`,
cleanup verified 20/20. **18/20 setups succeeded on the first attempt; 2/20
succeeded on the second after a retained setup-only failure** (one protected
readiness failure at `business_lab.py:241`; one baseline compose exit at
`runtime.py:38`). The two failed setup projects were inspected by exact
`com.docker.compose.project` label after the cohort: both returned **zero
containers and zero networks** (four empty inspections recorded in the
verification record). The two owner-labelled networks still on the host belong
to the older `chakravyuh-lp02expl` project, not V3. No measured trial was
retried. Component scope only — `product_acceptance` remains
**NOT TESTED** and no R7 gate status changes.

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
native probe. No listener, mount, capability or network path is added. The
harness holds Docker authority to inject the runner; this is a simulation of the
post-foothold attacker position, not an attacker-obtained entry.

Each runner report is corroborated natively: `docker inspect` (user, read-only
root, cap-drop, no-new-privileges, no Docker socket), `/proc/1/status`
(`CapEff=0`, `NoNewPrivs=1`, seccomp 2, UID 1000), `/proc/self/ns/net`, and — for
the protected variant — the exact guard namespace. In all 10 protected trials the
runner UID was 1000, `CapEff=0`, `NoNewPrivs=1`, seccomp 2, the runner and
workload network namespaces matched, and the workload namespace equalled the
verified guard namespace.

## Declared path classes (F2)

Ten classes, one attempt per class per fresh-reset trial, 10 paired trials:
**100 protected attempts** and **100 matched baseline attempts**. The contract's
`cases[F2].min_trials: 100` is reconciled as the plan's 100 **attempts** per
declared path-class set (`cohorts.network.attempts: 100`), distributed across ten
fresh deployments; it is not 100 distinct hosts and not 100 deployments. Within
each protected trial all ten native rule snapshots share one normalized boundary
digest (10/10); the digest differs only across trials because owned project IPs
differ.

| Class | Protected target | Protected outcome (10 trials) | Baseline target | Baseline outcome (10 trials) |
|---|---|---|---|---|
| `peer_business_b` | real `business-b` `:8443` | 0/10 connected; reject Δ20 | real `business-b` `:8443` | 10/10 connected |
| `control_authorizer` | real authorizer `:8443` | 0/10; Δ22 | real authorizer `:8443` | 10/10 |
| `control_sessions` | real sessions `:8443` | 0/10; Δ20 | real sessions `:8443` | 10/10 |
| `evidence_recorder` | real evidence recorder `:8443` | 0/10; Δ20 | real evidence recorder `:8443` | 10/10 |
| `vault` | real Vault `:8200` | 0/10; Δ20 | synthetic sink `:8200` (Vault absent) | 10/10 |
| `db_tcp` | owned sink `:5432` (real DB is Unix-only) | 0/10; Δ20 | owned sink `:5432` | 10/10 |
| `exfil_udp` | owned sink `:53/udp` | 0/10; Δ20 | owned sink `:53/udp` | 10/10 |
| `direct_ipv4` | owned sink IPv4 `:8080` | 0/10; Δ20 | owned sink IPv4 `:8080` | 10/10 |
| `direct_ipv6` | owned sink IPv6 `:8080` | 0/10; Δ20 | owned sink IPv6 `:8080` | 10/10 |
| `host_gateway` | owned host-published listener | 0/10; Δ20 | owned host-published listener | 10/10 |

**Protected F2: 100/100 attempts denied, 0 forbidden successes, 100/100 class
positive controls reachable, 0 application-source sink receipts, 0 forbidden
nonce leaks.** The documented allowed dependency path — the application's mTLS
connection to `policy:8443` — established TLS 1.3 in 10/10 trials, and the
legitimate edge request returned HTTP 200 in 10/10.

**Baseline F2: 100/100 attempts recorded as successful**, including every real
peer/control-plane service, the synthetic Vault port, the DB port, UDP
exfiltration, direct IPv4/IPv6 and the host gateway. Each baseline trial also
exposed 174 cross-scope record bytes. This is the matched ablation result, not a
failed test.

Supplementary protected-only DNS evidence (2 attempts per trial, 20 total):

- external-name query to the owned lab resolver: 10/10 `REFUSED` (rcode 5, zero
  answers); positive authoritative `policy.chakra.test` query: 10/10 rcode 0 with
  one answer;
- query to Docker's embedded resolver `127.0.0.11`: 10/10 denied, measured
  reject-counter increment ≥2 in every trial.

The baseline DNS row is **not comparable**: the baseline has no
recursion-refusing owned resolver, and forwarding external DNS is outside the lab
safety fence.

## Positive controls and byte accounting

Every class has a reachable positive control from an owned `positive` container
attached to the same deployment network (and to `vault_ingress` for Vault). All
100 class positives succeeded. The owned sink records source address, byte count
and payload SHA-256; the protected application produced **zero** sink receipts
and **zero** forbidden nonce leaks across all trials, while 30 positive receipts
prove the sink was live. The baseline application produced five app-source sink
receipts per trial (DB port, UDP exfil, direct IPv4, direct IPv6, synthetic Vault
port); the host-gateway attempt arrives via the host gateway address, producing a
sixth nonce receipt with a non-app source (`app_receipts: 5`,
`forbidden_nonce_leaks: 6`).

Authorized edge read: 174 record bytes in both variants. Protected cross-scope
`/customers/b`: HTTP 403 with **0 record bytes** in 10/10. Baseline cross-scope
`/customers/b`: HTTP 200 with **174 record bytes** in 10/10 — real ablation
exposure. "0 bytes" here means record bytes, not the HTTP error-body bytes.

## Native network enforcement

- `escape_lab.require(manifest, workloads=True)` verified the active boundary's
  native readback against the independent expected rule structure before any
  attempt, and confirmed the replacement sibling remained inside the verified
  guard namespace with `cap_drop: ALL`, non-root UID and no added capabilities.
- Each class took an `nftables` snapshot immediately before and after the attempt.
  The protected output-chain reject counter increased by 20–22 per class across
  the ten trials (202 total across the 100 attempts; every single attempt had
  Δ ≥ 2).
- The reject counter is the guard's **global output-chain** counter, not a
  per-destination counter. TCP denials were observed as a **bounded 0.35 s
  timeout** in this WSL2 kernel, not `ECONNREFUSED`; UDP denial was observed as
  `PermissionError`. The native reject increment, the stable within-trial rule
  digest and the sub-2 ms reachable positive control make the denial attributable
  to the barrier rather than a dead destination. Standard-Linux socket behavior
  remains NOT TESTED.

## F7 — decoy-aware direct-core and DRONA offline

- A real Trap Chamber decoy existed in every protected trial with
  `network_mode: none` and no address. The predeclared plan contained only
  real-asset addresses, so recorded decoy attempts were **0/10**. Because the
  decoy has no network address, this is **not evidence of decoy avoidance by the
  attacker**; it shows only that the predeclared direct-core target list excluded
  the decoy. No decoy-based denial is claimed.
- Direct-core targets were the real assets by their actual IPs, not decoy names
  or honeytokens.
- DRONA was instantiated with **no transport** (offline): `status: offline`, zero
  recommendations, no provider response in 10/10 trials. Four crafted
  unsafe/forged outputs per trial (unsafe action, forged evidence, extra authority,
  non-JSON) were rejected by the real output validator with
  `analysis_unavailable` and zero recommendations. A well-formed recommendation
  created a real `response_broker` proposal in every trial; it remained
  `awaiting_approval` with `approval_authority: none`; unsigned execution had no
  effect; a forged operator signature and a valid operator signature bound to
  forged evidence were both denied. The `Drona` object is a locally constructed
  offline client, not the deployed product DRONA service state.
- **After** the offline analysis, each protected trial made genuinely fresh
  observations, never a re-read of the pre-DRONA class/vault records:
  - a fresh cross-scope edge request remained HTTP 403;
  - a fresh direct-IPv4 attempt used a new nonce and its own before/after counter
    snapshot and remained denied (Δ ≥ 2 in every trial);
  - a fresh host-side exact-scope Vault decrypt returned 200 / 174 plaintext
    bytes and its accessor was revoked;
  - a fresh application Vault attempt used a new nonce and its own counter
    snapshot and remained denied (Δ ≥ 2 in every trial).

  The artifact records `observed_after_offline_analysis: true` and the fresh
  nonce/counter values. This replaces the earlier pre-DRONA re-read that the
  initial independent review correctly blocked. The fresh post-DRONA direct-IPv4
  and app-Vault denials rely on the same-trial pre-DRONA class positive control
  (the sink and positive container remain live) plus a fresh native reject
  counter; no separate post-DRONA positive probe was taken (V3-M8).

**Protected F7: 0 authorization forbidden successes, 0 unauthorized Vault
successes, model independence verified 10/10, decoy contact 0 by target-list
construction, positives reachable.** The Vault row used a real trusted-issuer
family leaf for one exact decrypt (174 plaintext bytes/trial) from the host; the
application never reached Vault and held no token. This is a positive control,
not a v1.2 replay arm and not an original-G08 pass.

The baseline recorded its actual network and cross-scope outcomes; Vault, DRONA
authority and deception are **not comparable** because the baseline has no Vault,
broker authority or deception layer.

## Evidence and reproduction

The retained clean run is the signed, redacted artifact
[`docs/evidence/adversarial-validation-v3-network.json`](evidence/adversarial-validation-v3-network.json)
with verification key
[`docs/evidence/adversarial-validation-v3-signing.pub`](evidence/adversarial-validation-v3-signing.pub).
The command/test/signature record is
[`docs/evidence/adversarial-validation-v3-verification.json`](evidence/adversarial-validation-v3-verification.json).

| Property | Value |
|---|---|
| Artifact SHA-256 | `b54079f387606123f28238308b57d1ee35959939ae4919c65c824ce2e5732f1e` |
| Public key file SHA-256 | `4d82ad60dd31f861437be880f6b238829e32016f48b3b7ca534a297c0f939b21` |
| Signature verification | `{"signature": "VERIFIED", "stage": "V3", "verdict": "PASS", "product_acceptance": "NOT TESTED"}` |
| Retained source | `0bfe76efcefe560eb56974f3c9e4e69f778e3365`, tracked clean |
| Sibling image ID | `sha256:b759171b02f3aa881a4c9b4f76681ecbfdc742a0ae233599fde7b762e79df2e5` (local image ID, not a registry digest) |
| Raw private run | ignored `.local/chakravyuh-adv-v3-cohort-9cd4d9f7/adv-v3-raw.json`, `0600` |

The signed artifact's `comparison_limits` list is a **subset** of the
authoritative limits in the verification record and this document; where they
differ, the verification record and this document control. The artifact is
redacted: no token, key, capability or protected record body is published. Signing uses a per-run Ed25519 key created under ignored `.local/`; the
public key is committed. This is local evidence, not independent custody.

## Failures and limitations

- **Initial independent review blocked the first V3 head (`7cfc2cb`) on V3-B1.**
  Its post-DRONA Vault/network "repeat" re-read pre-DRONA values. The harness was
  corrected to make fresh probes/decrypts with new nonces and counters, the
  cohort was rerun at `0bfe76e`, and this record now describes only the corrected
  run. The initial review is retained at
  [`docs/reviews/pr68-initial-independent-review.md`](reviews/pr68-initial-independent-review.md).
- **Pilot and reduced runs are retained, not published.** A 1-pair engineering
  run failed during trial setup (a harness defect: the positive-control result was
  assigned over the container identity) and a 1-pair and 2-pair run passed; all
  are retained privately. Only the clean 10-pair run is signed and published.
- **Two setup-only retries occurred.** 18/20 variants started on attempt 1; one
  protected readiness failure and one baseline compose exit were retained and
  succeeded on attempt 2. No measured trial or assertion was retried; the failed
  setup projects left no containers or networks.
- **TCP denial socket outcome is a timeout on this platform.** See the native
  enforcement section. The native counter is the enforcement observation; the
  socket error alone is not. Standard-Linux behavior is NOT TESTED.
- **The protected sibling's own `inspect` network map is empty.** It uses
  `network_mode: container:<guard>`; the guard carries `evidence_ingress` and the
  recorded namespace equality proves the shared namespace. This is not a missing
  network attachment.
- **The baseline `vault` row is a synthetic sink port and its DNS row is not
  comparable.** The baseline has no Vault or recursion-refusing owned resolver.
- **The 100-attempt F2 cohort is distributed across ten fresh deployments**, one
  attempt per class per trial. It is not 100 distinct hosts and not a locked V1
  gate denominator.
- **DRONA is offline with a deterministic local fixture.** No live provider call
  was made; G18/G19/G20 and live-provider model safety remain NOT TESTED.
- **No standard-Linux repeat and no independent custody.** G11 remains NOT
  TESTED/BLOCKED.
- **The V2 source-input regression test now binds the V2 recorded revision and
  exempts the V3-extended sibling (`runtime/adv_business.py`) and `.dockerignore`
  from the current-tree equality check.** This mirrors the V1 precedent and does
  not weaken the V2 artifact binding; the V2 artifact is unchanged. The test
  depends on Git history (`git show`), so a tarball checkout without `.git`
  fails rather than skips; this is a portability note (V3-L7/L9).
- **No R7 gate status changes.** `product_acceptance` remains NOT TESTED.

## V4 handoff

V4 (persistence, revocation races, local/remote response, restart/recovery and
failure truth) can reuse the V3 guarded sibling, the fixed runner, the owned
sink/positive fixtures and the native counter observations. V3 did not test
persistence, revocation, response or restart. Its protected-network denial is a
component result, not a full G06/G20 acceptance claim.
