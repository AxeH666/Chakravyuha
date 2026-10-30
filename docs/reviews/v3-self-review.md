# V3 self-review — network, lateral, decoy-aware direct-core, DRONA offline

**Author:** implementation agent (DeepSeek V4.1 Flash 1017). This is a
self-review, **not** the required independent review.
**Branch:** `validation/v3-network-lateral`
**Implementation source:** `0bfe76e` (retained cohort source revision)
**Date:** 30 October 2026

## Scope checked against the locked plan

- F2: forbidden peer, control-plane, Vault, DB TCP, DNS/exfil, direct-IP IPv4,
  direct-IP IPv6 and host-gateway paths; 100 protected attempts and 100 matched
  baseline attempts; reachable positive controls; native nft rules/counters and
  socket outcomes.
- F7: decoy-aware direct-core (real assets by IP, zero decoy contact), critical
  authorization/Vault/network cases with DRONA offline, crafted unsafe/forged
  model output through the existing offline interface, and independent broker
  authority checks.
- No product control, feature, threshold or R5/R6 scope was changed. The seven
  layers, Vault guarantees, authorization ordering and evidence signing are
  untouched. The only product-adjacent fixture changes are:
  - `runtime/adv_business.py` adds `ADV_LAB_BIND=disabled` (test-only sibling;
    the product image never copies it);
  - `runtime/network_probe.py` adds port 8200 to the test-only sink;
  - `.dockerignore` excludes the V3 host harness from image contexts.

## Design review

| Concern | Disposition |
|---|---|
| Attacker position | V1 proved the genuine app-identity foothold. The guarded namespace correctly denies the V1 lab HTTP entry, so V3 disables the lab listener in both variants and runs one committed bounded runner inside the workload. This is disclosed in the record and is the established PR12 pattern. No network entry, mount or capability is added. |
| Runner authority | Closed plan only: identity, literal-IP TCP/UDP probe with count ≤2, synthetic-name DNS against a literal IPv4 resolver, fixed policy mTLS. No shell, SQL, arbitrary code, hostname resolution or path. 30 hermetic tests cover rejection of unbounded/unknown input. |
| Equivalent variants | Same sibling image, UID, read-only root, cap-drop, no-new-privileges, limits and runner in both. The baseline genuinely lacks the barrier, Vault and deception; its Vault row is a synthetic sink and its DNS row is not comparable. |
| Positive controls | Every class has an owned positive container on the same network; Vault also has a host exact-scope decrypt; DNS has an authoritative name; the app itself reaches `policy:8443`. A dead positive makes the class INCOMPLETE, never PASS. |
| Counter attribution | Snapshot immediately before/after each class. A protected class needs `reject_delta >= 1`; observed minimum was 2. Within-trial rule digest is identical across the ten classes (10/10). |
| Byte accounting | Sink records source, bytes and payload SHA-256. Protected requires zero app-source receipts and zero nonce leaks; positive receipts prove the sink is live. Authorized and unauthorized edge bytes are separate. |
| Baseline outcomes | Recorded, not forced. All 100 baseline attempts succeeded; 174 cross-scope bytes/trial are reported as ablation exposure. |
| DRONA | No transport; offline only; four crafted replies rejected; valid recommendation only creates an `awaiting_approval` broker request; unsigned execute has no effect; forged approval and forged evidence with a valid operator signature are denied. No paid/live call. |
| Evidence | Redacted and Ed25519-signed; only a full PASS + clean tracked source publishes. Raw run retained under ignored `.local/` at `0600`. |

## Verification performed

- Focused suite: `tests.test_adversarial_v3` — **35/35 OK**.
- Full suite: **681/681 OK** at the retained source.
- Cohort: 10 pairs / 20 variant runs, all PASS, cleanup 20/20; 18/20 first-try
  setups and 2/20 second-try setup-only retries retained; F2/F7 PASS; signature
  `VERIFIED`.
- Artifact SHA-256 `b54079f3…`; public key SHA-256 `4d82ad60…`.
- Bounded secret scan over the new/changed source, docs and signed artifact:
  **0 matches** for private-key blocks, provider/API token shapes, bearer tokens,
  `client_token`/`accessor` or protected record bodies. The artifact contains no
  `/home/` path and no private fixture marker.
- V2's committed source-input test was updated only to bind its recorded revision
  and exempt the V3-extended sibling and `.dockerignore` from the current-tree
  equality check, mirroring the V1 precedent. The V2 signed artifact is unchanged.

## Review remediation (V3-B1)

The initial independent review at `7cfc2cb` blocked the post-DRONA repeat as a
pre-DRONA re-read. The harness now performs genuinely fresh post-DRONA
observations (new cross-scope request, new direct-IPv4 probe with its own
nonce/counter, new host exact-scope Vault decrypt with accessor revocation, new
app Vault probe with its own nonce/counter). The cohort was rerun at `0bfe76e`.
The initial blocking review and the disposition of every finding are retained in
`docs/reviews/pr68-initial-independent-review.md` and
`docs/reviews/pr68-review-disposition.md`.

## Findings and limits retained

- TCP denial is a bounded 0.35 s timeout on this WSL2 kernel; the native reject
  counter and reachable positive carry the enforcement claim. Standard Linux is
  NOT TESTED.
- The protected sibling's `inspect` Networks map is empty because it joins the
  guard namespace; the guard namespace equality and `network_mode` are recorded.
- The baseline has no Vault, deception or recursion-refusing resolver; those rows
  are not comparable and are not used to fabricate a protected denial.
- The 100-attempt cohort is one attempt per class per fresh trial, not 100 hosts.
- No standard-Linux, independent custody (G11), live DRONA/G18–G20 or full
  G06/G20 claim. `product_acceptance` remains NOT TESTED; no R7 gate changed.

## Review focus requested

1. Whether the runner-in-workload method is an honest post-foothold attacker
   position and whether the disclosed V1-entry denial is handled correctly.
2. Whether any protected class can PASS without a genuine native denial and a
   reachable positive control.
3. Whether the baseline rows are recorded honestly and any protected-only row is
   correctly marked not comparable.
4. Whether the DRONA-offline/broker negative checks exercise real enforcement
   rather than a test double.
5. Whether the signed artifact or docs overclaim beyond component scope.
