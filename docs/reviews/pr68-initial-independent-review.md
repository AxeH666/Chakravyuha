# PR68 V3 — initial independent review

**Date:** 30 October 2026
**Reviewed head:** `7cfc2cbc5ed0b734c5b6a38bc8969f325f0e62e6`
**Base:** `b8a1c43`
**Reviewer:** `chakravyuh-reviewer` subagent (DeepSeek V4.1 Flash 1017; OpenRouter
`deepseek/deepseek-v4.1-flash-1017`), separate read-only session. **Not a
separate human or GitHub identity and not an external audit.** Git, Docker, Python
and Ed25519 were not executed by the reviewer; the preserved raw command record
`.local/pr68-review/raw.txt` and the worktree were assessed.

**Verdict: BLOCKED** on one evidence/claim defect (V3-B1). No hidden forbidden
success, product-image leak, secret exposure or acceptance/R7 claim was found.

## Blocking finding

| ID | Severity | Finding |
|---|---|---|
| **V3-B1** | **High** | The F7 post-DRONA repeat was not executed. `post_check()` only made a fresh `/customers/b` call; `network_denied` re-read the pre-DRONA `classes` list and `vault_status` re-read the pre-DRONA `vault` dict, and `unchanged` compared `vault_status` with itself. The signed artifact's `f7.post_drona` and `docs/adversarial-validation-v3.md` therefore claimed a post-DRONA Vault/network observation the harness did not make. Plan F7 requires repeating the critical authorization, Vault and network cases with DRONA offline; a missing action is INCOMPLETE under plan §13.1. The fresh cross-scope 403 and broker checks were real, but the F7 PASS was only partially supported. |

## Non-blocking findings

| ID | Severity | Finding |
|---|---|---|
| V3-M1 | Medium | F2 reject attribution is a guard-global output-chain counter sum, not a per-destination counter; the docs should not imply per-destination attribution. |
| V3-M2 | Medium | Contract `cases[F2].min_trials: 100` vs 10 paired trials / 100 attempts needs explicit reconciliation in the V3 record. |
| V3-M3 | Medium | `SOURCE_INPUTS` omitted `.dockerignore`, `runtime/adv_agent.py`, `runtime/transport.py`, `chakravyuh/trap_registry.py` and `chakravyuh/treasury.py`, which affect the sibling image context or F7 broker/evidence path. |
| V3-M4 | Medium | "DRONA offline" is a locally constructed client, not the deployed product DRONA service state; distinguish the fixture from the product service. |
| V3-M5 | Medium | No hermetic regression covered `drona_offline()`/`post_check()` or a fresh post-DRONA Vault/network observation; the synthetic `post_drona` could not catch V3-B1. |
| V3-L1 | Low | The decoy is `network_mode: none` with no address, so zero decoy attempts is vacuous; do not present it as decoy-avoidance evidence. |
| V3-L2 | Low | The baseline receipt list omitted the synthetic Vault port and mis-attributed the host-gateway nonce; "0 cross-scope bytes" should say 0 record bytes. |
| V3-L3 | Low | Runner `CapEff`/`NoNewPrivs`/seccomp were recorded but only `/proc/1` values asserted; sibling `read_only` was recorded but not asserted. |
| V3-L4 | Low | Self-review counts were stale (30/676 vs 33/679). |
| V3-L5 | Low | `vault_positive` swallowed revoke failure; a minted 30 s token could remain. |
| V3-L6 | Low | `forbidden_nonce_leaks` was recorded but not part of the F2 PASS condition. |
| V3-L7 | Low | The V2 source-input test depends on Git history; a tarball checkout without `.git` fails. |
| V3-L8 | Low | No V3-specific test asserted the harness's exclusion from image contexts. |

## What the review confirmed

- Protected F2: 100/100 denied, 100/100 positives, 0 app-source sink receipts, 0
  nonce leaks; baseline 100/100 connected and 174 cross-scope bytes/trial.
- Protected identity: UID 1000, `CapEff=0`, `NoNewPrivs=1`, seccomp 2, runner and
  guard namespace match; read-only root, cap-drop ALL, no Docker socket.
- Vault app-unreachable vs host exact-scope decrypt 200/174 bytes; DNS external
  REFUSED and embedded denied; allowed policy TLS 1.3.
- Real broker: crafted/forged model output rejected, valid recommendation only
  `awaiting_approval`, unsigned execution no effect, forged approval/evidence
  denied.
- The V2 source-input test change binds the recorded revision and exempts the
  V3-extended files without weakening the V2 artifact.

## Disposition at this head

**Merge not permitted at `7cfc2cb`.** Required: execute genuine fresh post-DRONA
Vault/network repeats or explicitly downgrade the claim to NOT TESTED/PARTIAL;
add a regression; rerun the cohort and full verification; and obtain a **full
independent re-review at the new head** (not a confirmation-only review) because
the harness, artifact and claim change. The component remains component scope
only: `product_acceptance` NOT TESTED, no R7 gate change, standard Linux,
independent custody and live DRONA NOT TESTED.
