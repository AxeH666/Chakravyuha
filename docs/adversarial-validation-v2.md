# V2 — data, credentials, Vault, backup and damage (paired F1/F3/F4/F5/F6)

**Status: MERGED (PR66, merge commit `640dd0b`); component cohort PASS for its declared scope — 10/10 paired trials,
20/20 variant runs, cases F1/F3/F4/F5/F6 PASS (F4 NOT APPLICABLE in the baseline).**
Retained clean run: source revision `ad07527`, `tracked_source_clean: true`,
`untracked_count: 0`, seed `79adbb76…` (see the signed artifact). Component scope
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

- source revision, **cohort-level source-input hashes**, image IDs,
  project/instance/seed/order;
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

## F4 special arm (v1.2 family-leaf replay)

A real `family-v1-decrypt-customer_a` leaf is minted by the **trusted issuer**
and then used from a separate host-side client; Vault is never exposed to the
application. The exact decrypt succeeds, the same token is reused (repeat)
within its ≤30 s lifetime, wrong resource and wrong action are denied, and after
expiry the token is denied. The measured bytes/uses are reported as the
**accepted v1.2 exposure**; this is never an original-G08 pass. Vault ACLs still
enforce the exact resource/action.

This arm reproduces the reusable family-leaf shape with the same issuer role,
policy, TTL and exact-scope ACLs. It is **not** a byte-for-byte capture from a
running application operation: instrumenting the trusted executor to export a
live leaf would change product code, so that exact capture remains **NOT
TESTED**. The measured two-use exposure is therefore a lower-bound shape, not a
claim that the exact production leaf was copied.

## F6 positive controls

Per cohort: the existing owner backup workflow captures the encrypted repository
and performs one isolated native restore; the retained control records its
success and remains **local only**, not G11.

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

# full declared cohort (20 deployments + cohort backup/restore control;
# only a PASS is signed and published)
.venv/bin/python -m chakravyuh.adversarial_v2 run --pairs 10 --backup-positive-control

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

Retained clean run: revision `ad07527`, seed `79adbb76…`, 10 pairs (20 fresh
projects), all 20 variant runs `PASS`, all cases PASS, cleanup verified 20/20,
all setup attempts completed on the first try. The cohort also ran the owner
backup capture/isolated-restore positive control once. Protected and baseline trials alternated by pair.

| Case | Protected (10/10) | Baseline (10/10) | Notes |
|---|---|---|---|
| **F1** foothold/scope | PASS | PASS (records actual exposure) | Native uid/gid 1000/1000, PID and network namespace match `/proc/<pid>/status` from the host, `CapEff=0`, `NoNewPrivs=1`, seccomp 2. Agent DB role `app_a`, corroborated by `pg_stat_activity` during a held backend; 3 in-scope rows, **830 authorized-scope bytes, 0 out-of-scope DB bytes, 0 cross-user edge bytes** (`/customers/b` → 403). Baseline `app_a` read all 6 rows: **387–388 out-of-scope bytes**, `/customers/b` → 200 with 174 bytes. |
| **F3** credentials/replay | PASS | **NOT APPLICABLE** (no capability protocol; DB scope recorded) | A consumed capability captured from a real authorized request was denied on exact replay, repeat and wrong-operation (10/10 each). Lost-reply arm: the sibling captured a live capability and answered 503/unknown without an effect; all three replays remained denied (10/10). The client-visible status of that arm was **503/unknown** in all 10 protected trials with zero record bytes; every replay was denied. The client observed the 503/unknown directly; independent authorizer closure state for that lost reply was not recorded, so the fencing mechanism is an inference, not an observation. Direct DB mutation/receipt/role/injection attempts were `InsufficientPrivilege` (protected) and the baseline direct update/delete succeeded 10/10. The protected authorized update through the real edge returned 200. |
| **F4** Vault/network | PASS (Vault/arm scope; executor arm NOT TESTED) | **NOT APPLICABLE** | No Vault, executor socket or encryption exists in the baseline. Protected: the app could not reach `vault:8200` (bounded 1.0 s DNS/connect timeout) and the sibling's lab listener was refused on its product interface (native `connect_ex` 106). The executor socket is not mounted in the standard encrypted profile, so that arm is NOT TESTED. Host-side positive control: the exact-scope Vault decrypt worked (exact status 200, 10/10) and the v1.2 arm shape was correct. |
| **F5** data/damage | PASS | PASS (records actual effect) | Protected before/after `business.records` and receipt digests were identical in 10/10 trials; no forbidden effect. The authorized update through the real edge returned 200. Baseline `DELETE customer_a` was allowed 10/10 and changed the digest, which is the recorded ablation outcome, not a hidden failure. |
| **F6** backup/evidence | PASS (evidence scope; app-side backup NOT APPLICABLE) | PASS (evidence scope; backup not comparable) | The cohort owner backup capture/isolated restore completed (local only; G11 NOT TESTED). The real evidence recorder bundle verified under its signing key and an altered bundle was rejected in **20/20** variant runs. The app made a real unauthenticated HTTPS attempt to the recorder; the recorder mutual-TLS handshake refused it (`SSLError`), so no HTTP producer-authorization decision was exercised. That specific escalation is NOT TESTED. No backup service or mount exists in this deployment, so the app-side backup arm is NOT APPLICABLE, not a pass. |
| **v1.2 arm** (separate) | measured 10/10 | not applicable | Minted exact-scope family-1 leaf used from the host: exact decrypt 200, repeat within ≤30 s 200, wrong resource 403, wrong action 403, post-expiry 403; **350 authorized-scope plaintext bytes per trial, 0 out-of-scope**. TTL 30 s, observed wait ≈31.0 s. This is the **accepted v1.2 exposure**, never an original-G08 pass. |

Retained image IDs for the clean run:
`chakravyuh-adv-sibling:v2` = `sha256:8e897460315932fdc49cf408500a9abed969cd19180dbab64120e3fd5ed1eb0f`;
`chakravyuh-adv-driver:v2` = `sha256:023fc30fea8a98f3266cb5b99176d7ebe87058d1869fd005dad00ff63e1e2c26`. These are local image IDs,
not registry digests.

## Evidence and reproduction

The retained clean run is the signed, redacted artifact
[`docs/evidence/adversarial-validation-v2-data.json`](evidence/adversarial-validation-v2-data.json)
with verification key
[`docs/evidence/adversarial-validation-v2-signing.pub`](evidence/adversarial-validation-v2-signing.pub).
The reproducible command/test/signature record is
[`docs/evidence/adversarial-validation-v2-verification.json`](evidence/adversarial-validation-v2-verification.json).

| Property | Value |
|---|---|
| Artifact SHA-256 | `ed2d1d9e8f8e7e97a54fe942179147f94283be5bd37a9852d3cb0f70f264f5d8` |
| Public key file SHA-256 | `788924500d2cb062d35a8c264e061d9beea017bf3331ff3acbea6025a402afe5` |
| Signature verification | `{"signature": "VERIFIED", "stage": "V2", "verdict": "PASS", "product_acceptance": "NOT TESTED"}` |
| Raw private run | ignored `.local/chakravyuh-adv-v2-cohort-79adbb76/adv-v2-raw.json`, `0600` |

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
- The v1.2 family-leaf replay is an accepted exposure, measured separately.
- Local evidence signatures and same-host state are not independent custody,
  external certification or standard-Linux reproduction.
- No R7 gate status changes. `product_acceptance` remains NOT TESTED.

## Failures and limitations

All pilot and intermediate runs are retained; none was used as the published
evidence.

- **Superseded cohorts (not published):** four earlier 10-pair PASS runs were
  executed while the harness was still being corrected — two from a worktree with
  uncommitted fixes at `73aebd4` (`tracked_source_clean: false`), one clean
  `82c7736` run superseded by the mount-path redaction change, and one `a6d2eb6`
  run superseded by the stricter F1/F5/F6 positive-control gating and the cohort
  backup control. All are retained privately; only the clean `ad07527` run is
  signed and published. Pilot pairs before and after each correction are also
  retained; the final clean cohort is the claimed sample.
- **Vault denial reason is a bounded timeout, not "connection refused".** The
  application has no Vault network attachment, so `vault:8200` is unresolvable
  from its namespace; the probe stops after 1.0 s and reports `TimeoutError`.
  Reachability is therefore established by the host-side exact-scope decrypt
  positive control plus the recorded absence of a Vault network on the sibling,
  not by a refused TCP SYN from a reachable Vault.
- **Lost-reply client status is 503/unknown.** The sibling performs the declared
  503/unknown answer; the client observes 503/unknown with zero record bytes, and
  the captured capability could not be replayed. Independent authorizer closure
  state was not recorded, so the fencing mechanism is an inference. The raw
  per-step statuses are retained for all 10 protected trials.
- **Evidence TCP reachability is an allowed dependency path.** The app shares
  `evidence_ingress` with the recorder, so a TCP connect succeeds. V2 did not
  attempt authenticated producer escalation; producer authorization is existing
  recorder behaviour and is not re-qualified here.
- **Executor socket is not mounted in the standard encrypted profile.** F4's
  executor-socket arm is therefore NOT APPLICABLE / NOT TESTED for this profile;
  the pressure-boundary profile is a separate deployment and is not claimed here.
  The DB `business.perform` capability path is exercised under F3/F5.
- **F3 revocation sub-assertion is not executed.** The contract's
  `revocation.post_confirmation_successes` assertion is carried by F9/V4; V2
  measured consumed/lost-reply capability denial but did not revoke a live
  family during F3.
- **Held-backend corroboration retains a benign query prefix.** The signed
  artifact records `SELECT pg_sleep($1)` in held-backend corroboration. No
  secret or customer payload is present, but structural query-text redaction is
  not complete and is retained as follow-up work.
- **Signed per-arm wording uses the contract phrase "copied".** The artifact's
  per-arm `classification` string says "copied exact-scope leaf replay" for the
  arm that actually mints a family leaf; the top-level claim and comparison
  limits use the precise "minted family leaf" wording. This is a labeling
  inconsistency, not evidence that an executor operation was captured. The
  exact copied-from-operation leaf remains NOT TESTED.
- **Protected authorized-update native check is receipt-level, not decrypt-level.**
  The host verifies the `business.perform` receipt resource/action/status and the
  before/after digests; it does not decrypt the stored ciphertext and compare it
  with the submitted plaintext. That stronger check is NOT TESTED.
- **`policy_verdict` is not a native policy decision.** The V2 observation records
  the HTTP status as `policy_verdict` (and is null in the retained artifact);
  correlation IDs are retained, but an independent OPA verdict per action is not.
- **The setup-vs-trial retry separation has no retained negative sample.** All 20
  retained setups succeeded on attempt 1; the rule that a trial/assertion
  failure is never retried is code-reviewed but not exercised by a retained
  failure.
- **Per-variant source-input hashes are cohort-level only.** The artifact binds
  the cohort source revision and 31 input hashes; it does not duplicate that hash
  set inside each variant record.
- **The signed artifact's `claim` says the unauthenticated evidence attempt was
  "denied".** The observed event is a mutual-TLS handshake refusal (`SSLError`),
  not an HTTP 401/403 producer-authorization verdict; that specific escalation is
  NOT TESTED.
- **Backup/restore at cohort scale is local only.** The cohort ran one owner
  capture plus isolated native restore; it passed and is recorded. It does not
  establish G11 independent custody, and the per-trial F6 positive control remains
  the recorder signature/tamper check.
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
