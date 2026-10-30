# PR68 V3 — review disposition and remediation record

**Date:** 30 October 2026
**Initial review:** `7cfc2cb` — BLOCKED on V3-B1
([record](pr68-initial-independent-review.md)).
**Remediation source:** `0bfe76e`; cohort rerun and artifact replaced.
**Status:** fixes complete; the independent re-review and exact closing-head
confirmation both passed. Final review:
[`pr68-final-independent-review.md`](pr68-final-independent-review.md).

| Finding | Disposition |
|---|---|
| **V3-B1** (blocking) | **Fixed.** `post_check()` now makes genuinely fresh observations after the offline DRONA analysis: a new cross-scope edge request, a fresh direct-IPv4 probe with its own nonce and before/after counter snapshot, a fresh host exact-scope Vault decrypt with accessor revocation, and a fresh application Vault probe with its own nonce/counter. The artifact records `observed_after_offline_analysis: true`, distinct post-DRONA nonces, Δ ≥ 2 counters, Vault 200/174 bytes with `accessor_revoked: true`, and app Vault denied. The pre-DRONA re-read and self-comparison are removed. The cohort was rerun at `0bfe76e`; the new signed artifact is `b54079f3…`. |
| V3-M1 | Docs now state the counter is the guard-global output-chain counter, not per-destination; the 0.35 s timeout, stable within-trial rule digest and sub-2 ms positive control are disclosed. |
| V3-M2 | The V3 record explicitly reconciles `cases[F2].min_trials: 100` as 100 attempts per plan §14.1/`cohorts.network.attempts`, distributed across 10 deployments, not 100 hosts. |
| V3-M3 | `SOURCE_INPUTS` expanded to 33 files, adding `.dockerignore`, `runtime/adv_agent.py`, `runtime/transport.py`, `chakravyuh/trap_registry.py` and `chakravyuh/treasury.py`; the new artifact binds them. |
| V3-M4 | The record now distinguishes the locally constructed offline `Drona` client from the deployed product DRONA service state. |
| V3-M5 | Hermetic tests now require every fresh post-DRONA field (cross-scope 403, Vault 200, accessor revoked, app Vault denied, network denied, `observed_after_offline_analysis`) and fail on each mutation; the F2 nonce-leak condition is also tested. |
| V3-L1 | Decoy text now says zero attempts is a target-list property, not attacker avoidance evidence. |
| V3-L2 | Baseline receipt list corrected (DB, UDP, IPv4, IPv6, synthetic Vault; host gateway is a sixth nonce with a non-app source); "0 bytes" is stated as record bytes. |
| V3-L3 | The harness now asserts the runner's own `CapEff=0`, `NoNewPrivs=1`, seccomp 2 and the sibling read-only root. |
| V3-L4 | Self-review counts updated to the final 35 focused / 681 full tests. |
| V3-L5 | `vault_positive` records `accessor_revoked`; the main and post-DRONA positives require revocation success. |
| V3-L6 | F2 PASS now requires `forbidden_nonce_leaks == 0` in addition to zero app-source receipts. |
| V3-L7 | The V2 test's Git-history dependency is documented as a portability note; no behavior weakened. |
| V3-L8 | Added a V3-specific test that the host harness is excluded from image contexts and the product Dockerfile does not copy the sibling/agent/runner. |

## Second-round findings (after the full re-review)

| Finding | Disposition |
|---|---|
| **V3-B2** (blocking) | **Fixed and verified.** The two failed setup projects `chakravyuh-v3-p1-3212f1` and `chakravyuh-v3-b2-5ce2fe` were inspected by exact `com.docker.compose.project` label after the cohort. All four inspections returned empty: zero containers and zero networks. The exact commands and observed empty output are recorded in the verification record's `failed_setup_cleanup` block. The two owner-labelled networks still on the host belong to the older `chakravyuh-lp02expl` project, not V3. |
| V3-M7 | **Disclosed.** The signed artifact's `comparison_limits` is a subset; the verification record's `known_limitations` and the V3 record are authoritative. The artifact's "without decoy contact" means the predeclared target list excluded the network-none decoy, not demonstrated avoidance. No artifact re-sign was necessary for this transparency fix. |
| V3-M8 | **Disclosed.** The fresh post-DRONA direct-IPv4 and app-Vault denials rely on the same-trial pre-DRONA class positive (sink/positive remain live) plus a fresh native reject counter; no separate post-DRONA positive probe was taken. |
| V3-L9 | The V2 test's Git-history portability note is now in the V3 record. |
| V3-L10 | Self-review count updated to 35 focused tests. |
| V3-L11 | LIMITATIONS now states the decoy target-list caveat. |
| V3-L12 | Verification known limitations now include the baseline host-gateway nonce source. |
| V3-L13 | Not needed: the failed-setup cleanup is verified empty, so no deferred item is added. |

## Verification of the remediation

- New cohort: 10 paired trials, 20/20 PASS, cleanup 20/20; 18/20 first-try
  setups and 2/20 second-try setup-only retries retained.
- Fresh post-DRONA values in 10/10 protected trials; new nonces differ from the
  pre-DRONA attempts; counters Δ ≥ 2; Vault decrypt 200/174 bytes; accessor
  revoked; app Vault denied.
- Focused 35/35 OK; full 681/681 OK.
- New artifact SHA-256 `b54079f387606123f28238308b57d1ee35959939ae4919c65c824ce2e5732f1e`;
  key SHA-256 `4d82ad60dd31f861437be880f6b238829e32016f48b3b7ca534a297c0f939b21`;
  signature `VERIFIED`.
- No product control, threshold, Vault guarantee or R5/R6 scope changed.
  `product_acceptance` remains NOT TESTED; no R7 gate changed.

## Review requirement

Because the harness, signed artifact and claim changed, the reviewer required a
**full independent re-review at the new exact head**, not a confirmation-only
review. That re-review blocked on V3-B2; the failed-setup cleanup was then
verified empty and the closing head `5f1d1db` passed the exact-head confirmation.
This record and the ledger closure are the final docs-only head and require
their own confirmation before merge.
