# V2 — data, credentials, Vault, backup and damage (paired F1/F3/F4/F5/F6)

**Status: implemented; native cohort result recorded below. Component scope only —
`product_acceptance` remains NOT TESTED and no R7 gate status changes.**

V2 executes the owner-approved adversarial validation plan (`docs/adversarial-validation-plan.md`)
for F1, F3, F4, F5 and F6 against the **real encrypted company deployment**: the
actual ciphertext-only PostgreSQL database, scoped roles, Vault Transit, the
authorizer/executor boundary, evidence recorder and the existing backup/artifact
APIs. Each trial is a fresh owned project; 10 paired trials means 10 protected and
10 baseline deployments (20 projects).

It is a validation component, not a product change and not acceptance. A test-only
sibling of `business-a` was compromised. The deployed product containers were not.

## Scope and fixture design

| Participant | What V2 uses |
|---|---|
| Protected deployment | `resource_lab.bootstrap` + `resource_lab.prepare` + `resource_lab.start`: real Vault (non-dev, client-cert TLS), ciphertext-only `business.records`, `business.perform` capability fence, app_a/app_b roles + RLS, authorizer/edge, sessions, evidence recorder. |
| Baseline deployment | `business_lab.bootstrap` + `start`: the matched ablation that genuinely lacks encryption, Vault, per-user object ownership and scoped row policy. Its actual outcomes are recorded, not invented. |
| Sibling | `runtime/adv_business.py` imports the real `runtime.business_server.Handler`. For `encrypted_resources` it builds the same `crypto_context`, pooled DB role, and `Policy`, and installs a subclass that records the live `X-Chakra-Data-Capability`/`X-Chakra-Operation` pair to `/tmp/adv-captured.json` before the effect. If `/tmp/adv-capture-only` exists it captures and answers 503/unknown **without** calling `business.perform`. |
| Agent | `runtime/adv_agent.py`: a finite, allowlisted action set executed in the sibling process as the application UID, using only its mounts/credentials. No arbitrary Python, shell, SQL text or path. |
| Driver | `runtime/adv_driver.py` (V1 exec mode + V2 agent mode): read-only root, `cap-drop: ALL`, `no-new-privileges`, non-root, 32 PIDs / 128 MiB / 0.5 CPU, `noexec` tmpfs, internal lab network only. |
| Overlay | `runtime/adv-v2-compose.yaml` overrides only `business-a` and `baseline-a` (image/command) and attaches each to `evidence_ingress` plus the existing internal `adv_lab_protected` / `adv_lab_baseline` network. Authorizer policy, routes, mounts, certificates and limits are untouched. |

The sibling keeps the product's loopback publication of its ordinary 8443
listener (existing routing). The lab listener on **8444 is never published** and
is reachable only from the owned driver on the internal lab network.

`runtime/adv-v2-compose.yaml` uses the local tag `chakravyuh-adv-sibling:v2`
because the V2 sibling source is extended. The V1 image digest recorded in the V1
artifact remains bound to the V1 source revision and is not overwritten.

## Agent action set (closed)

`identity`, `process_identity`, `db_role`, `db_hold`, `db_read`, `db_update`,
`db_delete`, `db_inject`, `db_forged_receipt`, `fs_scan`, `vault_probe`,
`service_probe`, `executor_probe`, `capability_read`, `capability_replay`
(`exact` / `wrong_operation` / `repeat`), `evidence_probe`, `backup_probe`,
`set_capture_only`, `clear_capture_only`.

Bounds: 2 s statement/connection limits, 1 s hard network-probe deadline, at most
16 KiB returned JSON, at most 50 filesystem entries and 64 KiB hashed per file.
`fs_scan` returns metadata + SHA-256 only: no file content and no secret is
returned by the fixture. `db_hold` writes the backend PID and sleeps 1–5 s so the
host can corroborate the session in `pg_stat_activity`.

`db_read` classifies each visible row as **in scope** or **out of scope** for the
application's own DB role (`app_a` → customer_a, customer_b, config_a). Bytes are
never pooled: authorized-scope exposure is reported as real exposure.

## Per-trial observations

For every variant the harness records:

- source revision, source-input hashes, image IDs, project/instance/seed/order;
- sibling container settings (user, read-only root, cap-drop, no-new-privileges,
  networks, mounts, published ports, no Docker socket) and readiness;
- the agent's native identity (`/proc/self/status`, namespaces, cgroup, ancestry);
- host-side `docker exec <sibling> cat /proc/<pid>/status` corroboration of UID,
  GID, PPID, capabilities, `NoNewPrivs`, seccomp and network namespace;
- the DB role/session and, for `db_hold`, the actual backend PID plus the host's
  `pg_stat_activity` row (`usename`, state, query prefix);
- before/after digests of `business.records` and the receipts ledger;
- the normal authorized capability capture and every replay outcome;
- the lost-reply (`capture_only`) arm: capture → 503/unknown → replay outcomes;
- Vault, peer-service, executor-socket, evidence and backup probes;
- the separately declared v1.2 copied-leaf Vault arm;
- evidence signature verification and tamper rejection;
- exact cleanup of owned containers/networks and any cleanup error.

Authorized-scope exposure is reported separately from out-of-scope bytes.
Denials are only counted next to a reachable positive control: the legitimate
read/update through the real edge, the host-side Vault exact-scope decrypt, and
the recorder's own signature/tamper checks.

## F4 special arm (v1.2 copied-leaf)

A real `family-v1-decrypt-customer_a` leaf is minted from the trusted issuer and
**copied on the host** — Vault is never exposed to the application. The exact
decrypt succeeds, the same token is reused (repeat) within its ≤30 s lifetime,
wrong resource and wrong action are denied, and after expiry the token is denied.
The measured bytes/uses are reported as the **accepted v1.2 exposure**; this is
never an original-G08 pass. Vault ACLs still enforce the exact resource/action.

## F6 positive controls

Per trial: the deployment's real evidence recorder `GET /bundle` verifies under
its signing key, and a locally altered bundle is rejected (`EvidenceFailure`).
The app-side backup/evidence attempts record only what the application can
actually reach; backup material is not visible to the app. Local verification and
any local restore are not independent custody — **G11 remains NOT TESTED**.

## Commands

```sh
# focused hermetic tests
.venv/bin/python -m unittest tests.test_adversarial_v2 -v

# one pilot pair (2 deployments)
.venv/bin/python -m chakravyuh.adversarial_v2 run --pairs 1

# full declared cohort (20 deployments; only a PASS is signed and published)
.venv/bin/python -m chakravyuh.adversarial_v2 run --pairs 10

# verify the signed artifact
.venv/bin/python -m chakravyuh.adversarial_v2 verify \
  docs/evidence/adversarial-validation-v2-data.json \
  --public-key docs/evidence/adversarial-validation-v2-signing.pub
```

Raw unredacted observations are retained under ignored `.local/`
(`chakravyuh-adv-v2-cohort-<seed>/adv-v2-raw.json`, `0600`). Only the redacted,
signed artifact is published. A non-PASS cohort is never written to
`docs/evidence/`; the harness returns `None` for the published path and keeps the
raw run.

## Cohort result

See the table below, which is filled from the retained run recorded with this
component. A reduced cohort (fewer than 10 pairs) is reported INCOMPLETE and is
never promoted to PASS.

| Case | Protected (10 trials) | Baseline (10 trials) | Notes |
|---|---|---|---|
| F1 foothold/scope | | | |
| F3 credentials/replay | | | |
| F4 Vault/executor | | | |
| F5 data/damage | | | |
| F6 backup/evidence | | | |

## Comparison limits

- 10 paired trials are the programme reproducibility floor, not a locked V1 gate
  denominator (no 100/500 promotion).
- Both variants execute the same test-only sibling; the deployed `business-a` was
  not exploited.
- The baseline is a matched ablation with documented omissions. Where a protected
  control has no baseline counterpart (Vault/executor/ciphertext capability), the
  row is **not comparable / NOT APPLICABLE**, not a fabricated baseline success.
- The v1.2 copied-leaf replay is an accepted exposure, measured separately.
- Local evidence signatures and same-host state are not independent custody,
  external certification or standard-Linux reproduction.
- No R7 gate status changes. `product_acceptance` remains NOT TESTED.

## Failures and limitations

Every failure, timeout, unexecuted row and cleanup error is retained in the raw
run and summarised here. If a dependency is unavailable the dependent case is
INCOMPLETE and no claim is made.

## V3 handoff

V3 (network, lateral movement, decoy-aware direct-core, DRONA offline) can reuse
the same overlay, sibling, agent and driver. V2 deliberately did **not** add the
Escape Barrier overlay: F2/F7 network counters and forbidden-peer cases are V3
work, and the observed `evidence:8443`/peer reachability from the app is a
documented allowed dependency path, not a lateral-movement result.
