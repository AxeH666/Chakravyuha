# External reference mapping and local benchmark contract

Owner request,25 October2026: a convincing working v1 PoC with meaningful
cybersecurity benchmarking. Use the locked20-gate scorecard and matched baseline
as measured outcomes, and the primary references below as an explicit mapping.
These are our mappings of a limited synthetic lab, not certification, a global
ranking, an ATT&CK evaluation result or complete ASVS coverage. PR22/23/26 must
export denominators, failures, platform/source hashes and reproducible evidence.

| Primary reference | Local scope / owning work | Evidence needed; limits |
|---|---|---|
| [NIST SP800-207](https://csrc.nist.gov/pubs/sp/800/207/final), final2020 | Independent identity/resource authorization, scoped Vault and live revocation; PR04–08/18 | Valid stolen credentials, actual allowed/denied operations, active-operation fencing; architectural alignment is not NIST certification |
| [MITRE ATT&CK T1078 — Valid Accounts](https://attack.mitre.org/techniques/T1078/), page version3.0 | A/L/M, BO-ADMIN/OVERPRIV/REENTRY; PR04–08/18/22 | Exact initial legitimate privileges, unauthorized exposure bytes and follow-up denials; no claim of all sub-techniques |
| [T1552 — Unsecured Credentials](https://attack.mitre.org/techniques/T1552/) | B/D, BO-PLAINTEXT-DECOY/BACKUP; PR09/14/16/22 | Synthetic credential discovery/reuse and lack of genuine authority; decoy discovery is not proof of preventing credential theft everywhere |
| [T1021 — Remote Services](https://attack.mitre.org/techniques/T1021/) | G/N, BO-LATERAL; PR12/18/22 | Our network denial matrix is related lateral-access evidence only; it does not exercise SSH/RDP/SMB techniques and cannot be counted as full T1021 coverage |
| [OWASP ASVS5.0.0](https://asvs.owasp.org/), published30May2025 | Web/API validation, authentication/session, authorization, cryptographic/data-protection review; PR20–23 | Exact requirement-ID mapping and tests remain NOT TESTED until the operator API exists. Do not infer ASVS-level compliance from a few passing controls |

The CHAKRAVYUH numeric thresholds are project targets, not thresholds prescribed
by these references. Report measured local baseline/protected p95 overhead,
unauthorized bytes/decrypts,100-trial revocation/containment/termination outcomes,
≥500 benign sessions and false positives,100 network denials,3 exact restores,
100 tamper trials,≥200 live-provider prompt cases, evidence completeness and
≥100 coherence probes. Unavailable live-provider, Linux and independent-storage
cohorts stay NOT TESTED. Failed latency/availability results remain visible under
EA-01 even when component implementation advances. The evaluator must retain raw
samples and report zero-denominator/missing evidence as unknown, never100%.

Sources checked25October2026. Only primary project/standards pages were used.
