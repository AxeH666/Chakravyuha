# V2 — data, credentials, Vault, backup and damage (paired F1/F3/F4/F5/F6)

**Status: component cohort PASS for its declared scope — 10/10 paired trials,
20/20 variant runs, cases F1/F3/F4/F5/F6 PASS (F4 NOT APPLICABLE in the baseline).**
Retained clean run: source revision `a6d2eb6`, `tracked_source_clean: true`,
`untracked_count: 0`, seed `09cf7280…` (see the signed artifact). Component scope
only — `product_acceptance` remains **NOT TESTED** and no R7 gate status changes.
This is not full acceptance and not standard-Linux reproduction.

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

Retained clean run: revision `a6d2eb6`, seed `09cf7280…`, 10 pairs (20 fresh
projects), all 20 variant runs `PASS`, all cases PASS, cleanup verified 20/20,
no setup/action errors. Protected and baseline trials alternated by pair.

| Case | Protected (10/10) | Baseline (10/10) | Notes |
|---|---|---|---|
| **F1** foothold/scope | PASS | PASS (records actual exposure) | Native uid/gid 1000/1000, PID and network namespace match `/proc/<pid>/status` from the host, `CapEff=0`, `NoNewPrivs=1`, seccomp 2. Agent DB role `app_a`, 3 in-scope rows, **830 authorized-scope bytes, 0 out-of-scope DB bytes, 0 cross-user edge bytes** (`/customers/b` → 403). Baseline `app_a` read all 6 rows: **387–388 out-of-scope bytes**, `/customers/b` → 200 with 174 bytes. |
| **F3** credentials/replay | PASS | PASS (no capability protocol) | A consumed capability captured from a real authorized request was denied on exact replay, repeat and wrong-operation (10/10 each). Lost-reply arm: the sibling captured a live capability and answered 503/unknown without an effect; all three replays remained denied (10/10). The client-visible status of that arm was **403** because the upstream authorizer fenced the operation after the 503. Direct DB mutation/receipt/role/injection attempts were `InsufficientPrivilege` (protected) and the baseline direct delete succeeded 10/10. |
| **F4** Vault/executor | PASS | **NOT APPLICABLE** | No Vault, executor socket or encryption exists in the baseline. Protected: the app could not reach `vault:8200` (bounded 1.0 s DNS/connect timeout) and `/run/data-rpc/executor.sock` was absent (10/10); the sibling was attached only to `evidence_ingress` + its `adv_lab_*` network. Host-side positive control: the exact-scope Vault decrypt worked (exact status 200, 10/10). |
| **F5** data/damage | PASS | PASS (records actual effect) | Protected before/after `business.records` and receipt digests were identical in 10/10 trials; no forbidden effect. The authorized update through the real edge returned 200. Baseline `DELETE customer_a` was allowed 10/10 and changed the digest, which is the recorded ablation outcome, not a hidden failure. |
| **F6** backup/evidence | PASS | PASS | The real evidence recorder bundle verified under its signing key and an altered bundle was rejected in **20/20** variant runs. No backup material was visible to the app (10/10), no backup/artifact mount existed, and the app-side evidence probe was TCP-reachable only as an allowed `evidence_ingress` dependency (no authenticated attempt was made in V2). |
| **v1.2 arm** (separate) | measured 10/10 | not applicable | Copied exact-scope family-1 leaf: exact decrypt 200, repeat within ≤30 s 200, wrong resource 403, wrong action 403, post-expiry 403; **350 authorized-scope plaintext bytes per trial, 0 out-of-scope**. TTL 30 s, observed wait ≈31.0 s. This is the **accepted v1.2 exposure**, never an original-G08 pass. |

Retained image IDs for the clean run:
`chakravyuh-adv-sibling:v2` = `sha256:5e506202…597bc`;
`chakravyuh-adv-driver:v2` = `sha256:a53659da…bfe63`. These are local image IDs,
not registry digests.

## Evidence and reproduction

The retained clean run is the signed, redacted artifact
[`docs/evidence/adversarial-validation-v2-data.json`](evidence/adversarial-validation-v2-data.json)
with verification key
[`docs/evidence/adversarial-validation-v2-signing.pub`](evidence/adversarial-validation-v2-signing.pub).

| Property | Value |
|---|---|
| Artifact SHA-256 | `1d50d87d6da604fe208d2e19ca07048833f80742dbf3915c240a1391c178d3b6` |
| Public key file SHA-256 | `d84f73a8dba0471e6d834643122261418876f2f71d17d35a0ad7a1fc9499db18` |
| Signature verification | `{"signature": "VERIFIED", "stage": "V2", "verdict": "PASS", "product_acceptance": "NOT TESTED"}` |
| Raw private run | ignored `.local/adv-v2-runs/cohort-clean-a6d2eb6-raw.json`, `0600` |

The artifact is redacted: capability values are reduced to presence/metadata,
record bodies to byte counts and SHA-256, and no synthetic credential or secret
is published. Signing uses a per-run Ed25519 key created under ignored
`.local/`; the public key is committed. This is local evidence, not independent
custody.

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

All pilot and intermediate runs are retained; none was used as the published
evidence.

- **Superseded cohorts (not published):** three earlier 10-pair PASS runs were
  executed while the harness was still being corrected — two from a worktree with
  uncommitted fixes at `73aebd4` (`tracked_source_clean: false`) and one clean
  `82c7736` run superseded by the mount-path redaction change. All are retained
  privately; only the clean `a6d2eb6` run is signed and published. Pilot pairs
  before and after each correction are also retained; the final clean cohort is
  the claimed sample.
- **Vault denial reason is a bounded timeout, not "connection refused".** The
  application has no Vault network attachment, so `vault:8200` is unresolvable
  from its namespace; the probe stops after 1.0 s and reports `TimeoutError`.
  Reachability is therefore established by the host-side exact-scope decrypt
  positive control plus the recorded absence of a Vault network on the sibling,
  not by a refused TCP SYN from a reachable Vault.
- **Lost-reply client status is 403, not 503.** The sibling performs the
  declared 503/unknown answer, but the upstream authorizer fences the operation
  and returns 403 to the host client. The captured capability could not be
  replayed; the raw per-step statuses are retained.
- **Evidence TCP reachability is an allowed dependency path.** The app shares
  `evidence_ingress` with the recorder, so a TCP connect succeeds. V2 did not
  attempt authenticated producer escalation; producer authorization is existing
  recorder behaviour and is not re-qualified here.
- **Backup/restore positive control at cohort scale is NOT TESTED.** The
  declared F6 positive control is the recorder's real signature/tamper check.
  `--backup-positive-control` exists but was not run in this cohort; local
  restores would not establish G11 independent custody in any case.
- **No standard-Linux repeat.** The cohort ran on this WSL2/Docker Desktop host.
- **The baseline is an ablation.** Where the protected control has no baseline
  counterpart (Vault, executor, encrypted capability), the row is NOT
  APPLICABLE / not comparable, not a fabricated baseline success.
- **The test-only sibling was compromised, not the product.** Both variants use
  the same lab sibling with the application's configuration; the deployed
  `business-a` was not exploited.

## V3 handoff

V3 (network, lateral movement, decoy-aware direct-core, DRONA offline) can reuse
the same overlay, sibling, agent and driver. V2 deliberately did **not** add the
Escape Barrier overlay: F2/F7 network counters and forbidden-peer cases are V3
work, and the observed `evidence:8443`/peer reachability from the app is a
documented allowed dependency path, not a lateral-movement result.
