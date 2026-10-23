# CHAKRAVYUH — Repository instructions

## Source of truth
- This is CHAKRAVYUH (Project 2), separate from ZenV SecureOps.
- `CHAKRAVYUH_Final_Product_Spec_v1.0.md` defines the **locked PoC scope, functionality, evidence, and acceptance gates**.
- `CHAKRAVYUH_Spec_Lock_and_Decision_Log_v1.0.md` records binding decisions, deferrals, and change control.
- Read both in full for initial planning or architectural changes; for focused implementation tasks, read only the relevant sections. Do not silently edit or relax either locked document. Flag conflicts explicitly and request a versioned scope decision.

## Product and security boundaries
- Deliver a **working, locally reproducible Linux/web/API cybersecurity PoC**, not a cosmetic dashboard. Exactly seven functional defensive layers, Rotating World, Poisoned Treasury, Chakra View with DRONA at the center, independent vault, and both verified decapitation outcomes remain mandatory.
- Treat valid stolen credentials, an informed attacker avoiding decoys, compromised services, and a manipulated/offline DRONA as first-class adversarial cases. Authorization, isolation, secrets, revocation, and permitted termination must be enforced **outside** the LLM and independently verified.
- DRONA uses a **provider-agnostic external LLM API** for this PoC; send only redacted/minimal evidence. Never send real secrets or put API keys in source, prompts, logs, screenshots, or commits. Core defenses must work if the API fails.
- `AGENT_INSTANCE_TERMINATED` requires a verified stop of a process/container we control; `INTRUSION_NEUTRALIZED` means a remote agent lost protected access, **not** that its remote process was killed.
- Attack only isolated, synthetic test infrastructure under our control. No real customer data, destructive retaliation, malware, invented crypto, or claims of universal security. Separate actual observations from proposed targets.

## Local environment and scope discipline
- Primary development: **Windows 11 host, VS Code connected to WSL2 Ubuntu, Linux-side repository, Docker/Linux containers**. No GPU required for the API-based DRONA path. Repeat critical isolation/containment tests on standard Linux before claiming portable Linux behavior.
- Prefer established, maintainable components and the smallest implementation that genuinely meets each locked gate. No cloud deployment, Kubernetes, eBPF, enterprise extras, paid calls, or installations without a concrete need and owner approval.
- Never mistake UI state or mock attack outcomes for security evidence. Compare protected and baseline environments; retain reproducible traces, negative tests, legitimate-user tests, timings, and failure cases as required by the spec.

## Execution workflow
- **Planning-only requests:** inspect and plan; do not write code, install dependencies, run paid API calls, create branches, or deploy. A requested plan document is the only permitted file output. Wait for owner approval of the plan before implementation.
- Once implementation is approved: **one component = one branch = one PR**, sequentially; no stacked PRs. Each PR needs focused tests and evidence, a self-review before push, and an **independent review** after push. Resolve all blocking review findings and rerun relevant checks.
- **Merge and cleanup automatically when ready:** after independent review passes and the PR meets its tests, acceptance gates, and merge/deploy-readiness checks, **merge the PR into the agreed base branch**, verify the merge, **delete the merged remote feature branch and its local counterpart**, and prune stale remote-tracking references. Finish this cleanup **before** opening the next PR. Do not merge an unreviewed, failing, or unresolved PR; surface blockers to the owner.
- **Git hygiene is mandatory:** maintain a clean working tree and a minimal branch list; do not accumulate stale or unnecessary branches. Keep only the base/protected branch and genuinely active branches. Delete merged branches unless there is a documented reason to retain one. **Never delete unmerged work or protected branches.** Do not deploy to live infrastructure or incur paid usage without explicit owner approval; being deployable does not authorize deployment.
- Keep communication concise and goal-oriented. Make routine reversible implementation decisions independently within approved scope, but surface architectural risks and scope changes. Do not claim tests passed without running them.
