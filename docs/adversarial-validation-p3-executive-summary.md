# P3 — executive summary

> **Reading this historical record:** Dated status, prerequisites and results below
> describe their original scope and point in time. Later evidence includes a
> scoped live OpenRouter exhibition and a separate native offline rehearsal;
> full V1 acceptance remains incomplete. Earlier scorecards and gate counts
> apply to their stated source and date. See the [current project overview](project-overview.md)
> and [exhibition release report](exhibition-release-report.md). Historical failures and
> untested requirements are retained; this note does not upgrade any gate.
> The original P1 trial did not stop the compromised workload; the later
> exhibition stopped a registered workload in a different demonstration.

**Bottom line.** CHAKRAVYUH is a working, locally reproducible proof of concept.
In a synthetic Linux deployment it prevented cross-scope data exposure,
destructive database effects, forbidden network and lateral paths, and the reuse
of consumed capabilities, and it revoked a session family that a compromised
application had genuinely used — with native verification. It does **not** stop
the compromised application, does not remove its separate database authority, and
has not yet proved the original end-to-end "compromise to stopped target" chain.
Full locked v1.0 acceptance remains **INCOMPLETE** (G08, G12, G14 and G16 FAIL).

This summary is derived from the signed evidence package
([technical report](adversarial-validation-p3-report.md),
[package artifact](evidence/adversarial-validation-p3-package.json)).

## What it demonstrably prevents

- **Cross-scope data access.** With code execution inside the application, the
  protected deployment exposed only its 830 authorized bytes and zero
  out-of-scope bytes, while the matched ablation exposed 387–388 out-of-scope
  bytes (10/10 paired trials).
- **Destructive effects.** A direct application-role delete and a forged receipt
  were denied in the protected deployment; both **succeeded in the ablation**.
- **Lateral movement and exfiltration paths.** 100/100 forbidden peer,
  control-plane, Vault, DNS, direct-IP and host-gateway attempts were denied
  under the Escape Barrier (100/100 connected in the ablation), and the critical
  authorization, Vault and network boundaries held with DRONA offline.
- **Capability reuse.** A consumed one-use capability and a lost-reply capture
  could not be replayed; a minted family Vault leaf stayed usable only for its
  exact scope inside the accepted ≤30 s v1.2 window.
- **Stolen-session reuse after revocation.** After a signed (simulated) operator
  response, the old session returned 403 with zero bytes, the registry family was
  revoked, observed Vault accessors were fenced and no open capability remained
  (10/10 trials).

## What it contains

- Verified fencing of the access that was actually observed: the session family,
  its Vault accessors and its one-use capabilities.
- Legitimate work continuing through the attack and the containment response:
  every measured request completed correctly (300/300 per executed cell), with
  11 requests inside the 192.8 ms containment window.
- A measured cost: in the quiet workload the protected deployment ran at
  **≈11.0× the baseline p50 and ≈12.9× the baseline p95** (98.66/170.21 ms versus
  9.00/13.20 ms). The attack-window difference was not separable from host noise.

## What it cannot yet claim

- **The compromised application is still running after revocation** and can still
  execute commands as its own UID.
- **Its separate database authority remains usable** (830 in-scope bytes).
- **The original integrated identity-to-stopped-target requirement is NOT
  TESTED.** No owned process was stopped and no remote simulator was causally
  linked; R7's component stop cohorts are separate evidence.
- **No baseline-under-attack comparison exists**, because the ablation has no
  response path.
- **No standard-Linux, independent-custody or live-provider DRONA claim** is
  made; those gates remain NOT TESTED/BLOCKED.
- **No production, global-benchmark or certification claim.** The host, Docker
  daemon, kernel, Vault root and policy root remain trusted, and the exploited
  application is a declared test fixture, not the deployed product.

## Scope of the verdict

**PASS for the declared synthetic scope; full locked v1.0 acceptance
INCOMPLETE.** The package is a demonstration of specific, locally observed
controls, not a certification. Publication, production hardening and any further
validation programme require a separate owner decision.
