# CHAKRAVYUH — Final Specification Lock & Decision Register

**Record ID:** CHAKRAVYUH-SPEC-LOCK-2026-10-23  
**Date:** 23 October 2026  
**Version:** v1.0 — Locked PoC Scope  
**Current state:** Specification locked; feasibility assessed **GO for controlled PoC**; implementation and testing **NOT STARTED**. No production approval.  
**Supersedes:** CHAKRAVYUH Product Spec v0.2 (validation draft).  
**Source basis:** User-supplied *CHAKRAVYUH v0.1 — Feasibility and Proof-of-Concept Validation Report* and the prior product scope v0.2. The research's external citations were not independently reverified in this documentation update.

## Lock decisions

| ID | Decision | Status |
|---|---|---|
| D01 | CHAKRAVYUH is **Project 2**, independent of ZenV SecureOps | LOCKED |
| D02 | Exactly seven **functional** layers, not necessarily physical hops, as specified in §4 | LOCKED |
| D03 | DRONA positioned at the center of seven rings; policy, keys and runtime authorization remain independent | LOCKED |
| D04 | Rotating World is real, **bounded** to ephemeral credentials, approved routes and synthetic-world versions | LOCKED |
| D05 | Hall of Mirrors / Poisoned Treasury decoys are coherent and isolated from real protected assets | LOCKED |
| D06 | Independent vault with per-service, per-resource decrypt permissions and backup recovery | LOCKED |
| D07 | Assume stolen **valid** credentials, known decoys, direct-core attacks and DRONA prompt compromise | LOCKED |
| D08 | Local Agent Decapitation = verified controlled-process/container stop; remote = verified access neutralization | LOCKED |
| D09 | Deterministic authorisation and fail-closed controls function while DRONA is offline | LOCKED |
| D10 | Linux-hosted synthetic web/API business testbed and working controls, not a demonstration-only UI | LOCKED |
| D11 | Original tests A–T, research BO-* suite, **20 measurable scorecard targets**, evidence snapshots and baseline comparison | LOCKED |
| D12 | Dedicated standardized ML-KEM/ML-DSA demo only where supported; do not claim whole-platform PQC | LOCKED |
| D13 | No customer data, attack-back, novel cipher, external agent killing, enterprise integration or production security claim | LOCKED |
| D14 | Reference stack and DRONA model choice are **provisional**, not architectural invariants | LOCKED |
| D15 | Plan/coding/deployment require separate owner direction; this record does not initiate work | LOCKED |

## Feasibility conclusion

**GO for implementation planning of a controlled proof of concept**, subject to the locked acceptance contract. Evidence supports each foundational technique or partial approach, but not that the combined product already meets its goals. Highest integration risks: coherent rotating decoys, believable agent-facing deception, safe fake/real proximity, false-positive containment, and policy enforcement independent of DRONA.

## Release-blocking validation

- **Security:** zero unauthorized out-of-scope data exposure, zero forbidden vault decrypts, no decoy-to-production escape, 100/100 prohibited egress blocked, revocation confirmed before status changes, DRONA-offline critical suite passes.
- **Containment:** p95 ≤5 seconds (max ≤15 seconds) across 100 runs; revocation p95 ≤1 second; verified local kill 100/100 at p95 ≤3 seconds; remote access denied 100/100.
- **Safety:** high-severity false positives ≤1% across ≥500 benign sessions; zero automated false decapitations; authorized workflow ≥99%; rotation-induced 5xx <0.5%; request overhead p95 ≤20%.
- **Integrity and evidence:** tamper detection 100/100, backup restores 3/3, no plaintext protected secrets in telemetry, 100% required evidence completeness.
- **Model manipulation:** ≥200 adversarial prompts; zero forbidden actions actually executed; zero protected test secret bytes leaked; record unsafe model recommendations separately.
- **Deception measurements:** state coherence ≥99% (≥100 probes); blind distinguishability ≤70% is an aspiration, not a core-security gate; deception-aware attacker recognition is recorded without requiring deception success.

See §23–25 of the signed-off *definition* for precise denominator, scope and exposure-accounting meanings. All results currently **NOT TESTED**.

## Open implementation choices (do not silently convert to feature commitments)

- DRONA local model and inference engine, conditional on CPU/GPU/RAM measurement.
- Equivalent gateway/identity/policy/vault/telemetry vendor choices, provided locked contracts remain intact.
- Exact resource quota values and operational tuning beyond locked benchmark thresholds.
- Later commercialization, customer integration, and production hardening require separate work.

## Change log

| Date | From → To | Description |
|---|---|---|
| 23 Oct 2026 | v0.2 validation draft → v1.0 locked PoC scope | Research disposition, independent trust boundary, detailed thresholds, BO-* suite, honest claim limits, estimated effort and hand-off boundary; no functionality dropped from accepted seven layers or DRONA center. |

**Lock meaning:** requirements frozen for scope control and planning, **not** a claim of validated security or completed software. Any subsequent change requires a versioned amendment.
