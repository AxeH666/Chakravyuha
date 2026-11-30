# CHAKRAVYUH
## Six-stage execution, market validation and competitive differentiation roadmap

> **Historical sequence, 29 November 2026.** The [owner’s v1.1 amendment](CHAKRAVYUH_SIX_STAGE_EXECUTION_ROADMAP_AMENDMENT_v1.1.md) governs current delivery order and stage exits. The original decision, technical scope, commercial priorities and thresholds are preserved below.

**Version:** 1.0  
**Date:** 29 November 2026  
**Status:** Owner-directed development sequence; individual designs, execution permissions and acceptance protocols remain subject to their existing review requirements.  
**Purpose:** Finish the bounded MVP, establish whether customers need it, identify evidenced gaps in competing approaches, and earn the right to expand through measured customer value.

---

## 1. Product mission

CHAKRAVYUH is a context-aware cyber-physical security platform. Its purpose is to understand how an organization's software, physical devices, identities, AI agents, networks and sensitive resources work together, then use that understanding to place and enforce precise defensive controls.

Think of the organization as a house. We need a trustworthy blueprint of its rooms, doors, access permissions and dependencies. We should fortify the relevant entrances, observe activity, restrict unauthorized movement, isolate the affected room or access path when a breach occurs, verify containment, and preserve legitimate activity elsewhere. Understanding the house is a means to defending it, not an end in itself.

**Product promise to prove:** understand connected infrastructure, prevent supported unauthorized operations, limit the impact of compromise, and independently verify the result without unnecessary disruption.

This is an objective, not a claim of universal attack prevention, production readiness or superiority to existing vendors.

## 2. Fixed development sequence

| Stage | Deliverable | Exit outcome |
|---|---|---|
| 1 | Complete the wireless Android protection experiment. | Real prevention, revocation and recovery on a physical phone at a defined enforcement boundary. |
| 2 | Close the scoped software consolidation. | Reproducible Twenty CRM and Paperless protection with verified effects and honest coverage. |
| 3 | Build the common asset registry, lightweight ontology and continuous monitoring. | Trustworthy inventory, relationships and live feed health before incidents exist. |
| 4 | Demonstrate one genuine incident connecting software and physical-device evidence. | Correctly attributed cross-system investigation and scoped verified response. |
| 5 | Qualify the multi-agent security integration. | Individual agent accountability and real tool-level enforcement, integrated with the same platform. |
| 6 | Freeze the MVP and prioritize deployment, distribution and customer pilots. | Measured adoption readiness, market evidence, competitor-gap evaluation and a commercial go/no-go decision. |

Execute in this order. Do not add new engineering workstreams to bypass a blocked milestone. Non-invasive customer discovery and market research may run in parallel without changing engineering priorities. If an existing obligation is blocked, obtain a documented owner disposition before proceeding or claiming closure. A scope decision is not a passing test.

### 2.1 Existing requirements remain authoritative

This roadmap organizes, rather than replaces:

- `CHAKRAVYUH_ENDPOINT_AND_UNIFIED_PLATFORM_PLAN_v0.1.md`
- `CHAKRAVYUH_ORGANIZATIONAL_SECURITY_INTELLIGENCE_REQUIREMENTS_v0.1.md`
- Existing adapter requirements, locked security contracts, acceptance thresholds, owner decisions and reviewed evidence in the repository.

Preserve historical failures, untested requirements, the fresh-environment onboarding obligation, native Android management requirements and independent verification. Inspect current repository state before executing a stage; do not reopen completed work without a reason. This roadmap does not authorize previously prohibited actions, privileged system changes, public deployment, paid calls or customer production access.

---

## 3. Stage 1 — Wireless physical-device protection

**Objective:** Prove that CHAKRAVYUH can prevent unauthorized external access to a protected resource on the owner's physical Android handset using one Android, one iPhone and one laptop.

**Approach:** Use a minimal signed Android endpoint application with secure enrollment and local policy enforcement. The laptop runs CHAKRAVYUH; the iPhone is a controlled external test client. Protect a harmless synthetic file held on the phone. Test direct authenticated Wi-Fi connectivity first; if unavailable, evaluate an Android-initiated authenticated connection to a controlled local gateway. Do not depend on intercepting all household traffic.

**Work to finish:**

- Verify handset compatibility, installation permissions, wireless connectivity and background/offline limits before implementation.
- Reuse registration, authorization, broker, evidence and ChakraView interfaces. Bind actions to the exact enrolled installation and resource; reject stale, replayed and wrong-target authority.
- Establish permitted access, enforce a preapproved rule locally, then demonstrate separately approved grant, revocation and recovery. Preserve the phone owner's ordinary functionality and provide safe removal.
- Independently compare client-observed results, actual resource state and enforcement evidence. Freeze test counts and thresholds before qualification; retain unsuccessful runs.

**Exit evidence:** An authorized client obtains exact expected bytes; an unauthorized iPhone request reaches the declared boundary and receives zero protected bytes; a previously authorized grant is revoked and independently retested while a separate authorized client continues; recovery and unenrollment succeed. ChakraView shows the actual policy, affected resource, evidence and verified outcome. Offline or stale state cannot create false success.

**Scope boundary:** This establishes application/resource-level protection on a physical phone. It does not establish whole-device protection, arbitrary Android exploit prevention, interception of all incoming packets or personal WhatsApp control. The earlier native app/profile restriction and recovery requirement (including PHY-03/04, Q-06 and D-OI-06) must be qualified through supported authority or explicitly dispositioned by the owner; the resource checkpoint is not a substitute. Do not root or reset the phone, expose debugging interfaces, or repeatedly reconfigure routers/hotspots. Intune, public app-store publishing, another laptop and OS migration are not prerequisites for the initial checkpoint.

**Deliverables:** Compatibility report; reviewed test protocol; signed APK and enrollment runbook; native proof, limitations and ChakraView capture.

## 4. Stage 2 — Scoped software consolidation

**Objective:** Finish the existing software demonstration without a redesign or unsupported whole-application protection claim.

Reuse the reviewed Docker, Twenty CRM and Paperless integrations. Reconcile the existing signed system inventory, exact credential or document-access responses, native readback, authorized recovery, continuity and layer-coverage evidence. Confirm Paperless response is mediated by the broker where required; verify the previously approved fresh-onboarding requirement if it remains outstanding. Report which controls are configuration-only, independently demonstrated, unsupported, blocked or failed.

The latest supplied reports describe scoped key misuse prevention and revocation in Twenty, and scoped document access removal in Paperless. Known Twenty attachment/CSV confidentiality failures, row-level entitlement, egress, backup/custody and performance findings must be checked against current evidence and retained unless valid new qualification resolves them. Paperless group/search access and credential revocation remain separate from document grant removal unless proved. Do not treat a stop as revocation or a scoped access denial as full intrusion neutralization.

**Exit evidence:** Reproducible native demonstrations for both apps; independent proof of approved exact-target effects and unaffected workflows; consolidated ChakraView evidence and coverage; documented onboarding results or explicit outstanding disposition. Maintain locked benchmarks and failures. Performance optimization can wait until the production-readiness phase; it is not waived.

**Deliverables:** Current capability matrix, reviewed consolidation report, reproducible runbook and signed evidence package.

## 5. Stage 3 — Common registry, ontology and continuous monitoring

**Objective:** Create the smallest reliable security blueprint that makes the actual organization understandable and defensible.

Before implementation, complete the architecture research required by the existing organizational intelligence requirements. Inspect reusable repository contracts. Compare Palantir's object/relationship/action model, Wiz's contextual security graph, Microsoft Defender XDR's correlation patterns, and relevant industrial discovery, identity and telemetry standards. Record **adopt, adapt, defer or reject** decisions, including complexity, licensing, deployment burden, security and privacy implications. Do not imitate proprietary internals or add infrastructure purely because established companies use it.

Build or extend the existing registry and evidence model to represent only security-relevant assets, accounts, installations, workloads, tools, permissions, resources, events and dependencies. Start with relational storage and bounded relationship traversal unless a representative experiment justifies a graph database. Each relationship must have scoped identity, source, provenance, validity and freshness. Distinguish configured relationships, observed activity, inferred exposure, stale and conflicting facts.

Collect supported observations continuously, even when no incident exists. Show coverage gaps, source health, disconnections and last successful reading. Minimize collection; protect the ontology against unauthorized access, modification and cross-organization disclosure. No relationship or model conclusion grants authority.

**Exit evidence:** Expected enrolled lab assets reconcile with native/owner inventory; supported relationships resolve to correct identities; false aliases and cross-owner joins are rejected; normal, stale, missing, duplicate and conflicting observations have explicit outcomes; ChakraView displays an accurate system-first view before an incident. Retain applicable Q-01–Q-12 obligations and predeclared measurements from the existing requirements; Stage 4 qualifies the cross-system investigation itself.

**Deliverables:** Comparative architecture dossier, design decisions and traceability; common registry/ontology contracts; monitoring implementation, tests, coverage and operator view.

## 6. Stage 4 — One genuine software-to-physical investigation

**Objective:** Prove that understanding the relationships leads to a better security decision, not just a graph visualization.

Use the enrolled Android installation and an independently registered software system/backend. Establish a genuine supported relationship, such as an authenticated identity permitted to use a specific backend operation. Exercise a harmless unauthorized request across the real controlled boundary. Record attributable observations from both sides. ChakraView and DRONA must explain what occurred, which assets and permissions were involved, what may be affected, and where evidence stops. The independent broker authorizes only a supported, exact-target response.

Include a genuinely linked event, a similar unrelated event, and a case with a missing essential feed. Independently verify the native effect and recovery and show that unrelated legitimate work continues. Compare the investigation against the existing system-by-system workflow: time to find the correct affected asset, correct/incorrect links, evidence completeness, operator steps and disruption. Use a frozen matched scenario and retain all outcomes.

**Exit evidence:** Actual source evidence supports the cross-system link; unrelated activity is not falsely merged; missing data yields unknown; authorized containment and recovery are verified. A shared network, address, site or dependency is not evidence of compromise. The demo may show a denied attempt without asserting a successful intrusion or lateral movement.

**Deliverables:** One integrated native incident report, relationship/timeline view, DRONA assessment and independently verifiable evidence export, plus the matched investigation comparison.

## 7. Stage 5 — One multi-agent security integration

**Objective:** Understand which agent is doing what, when, for whom, with what permissions, and prevent supported unauthorized operations even when an agent receives untrusted instructions.

Select one controlled framework and one tool/API boundary. Enroll distinct agent identities, tasks, delegated authority, tool/resource permissions and execution records. Use synthetic data. Exercise a controlled untrusted instruction that results in an actual harmless out-of-scope tool attempt. Enforce the authorization decision at the tool boundary rather than relying on the model to refuse the instruction. Record actual downstream effects and absence of unauthorized changes. If approved, revoke or restrict the affected identity and verify denial of a previously permitted operation; demonstrate continuity of another agent and authorized recovery. Repeat critical enforcement with DRONA offline.

Integrate the agent-to-task-to-tool-to-resource relationships, evidence and response into the same ChakraView and ontology. Do not build an agent-development platform or claim detection of every prompt injection, private model intention or unknown compromise.

**Exit evidence:** Correct attribution in all declared supported cases, no prohibited native effects in the declared test set, legitimate tasks and sibling agent continue, stale/delegated authority negatives pass, and the actual supported restriction is verified. Quantify coverage, errors, latency and limitations using the existing Q-05/Q-07–Q-09/Q-11 obligations.

**Deliverables:** One qualified agent integration, test and evidence report, unified software/device/agent demonstration package, and complete known-gap register.

## 8. Stage 6 — MVP freeze, deployment, distribution and customer pilots

**Objective:** Turn the bounded engineering result into a product that can be evaluated by external customers. Do not wait for every future adapter family.

Freeze the reviewed demonstration scope, source versions, dependencies, signed evidence, supported environments and known failures. Clearly distinguish demonstration readiness from pilot and production readiness. A customer installation must not inherit unsafe lab permissions, synthetic approval keys or simulated evidence.

### Deployment and distribution priorities

- Guided organization setup, secure asset enrollment, least-privilege observe-only preflight, clear capability inventory, separately authorized enforcement and verified removal/rollback.
- Reproducible server packages and documented connectors, version compatibility, signed updates, secure configuration and key lifecycle; measure fresh-environment install success, time to first evidence and protection, hands-on effort and configuration versus bespoke code.
- Use controlled signed Android packages during pilots; evaluate Managed Google Play and existing enterprise management integrations where customers need broader device authority. Intune is optional, and partner eligibility/API permissions must be verified. Do not build a general-purpose device-management suite.
- Resolve applicable security, reliability, performance, native-platform and custody blockers before production; conduct appropriate independent security review. Retain original target values and failures. Quantify latency, completion rate, resource usage, maintenance effort and deployment costs.

### Initial market hypothesis

Start with B2B connected-device technology companies, especially teams operating software-managed, non-safety-critical equipment (for example monitoring sensors, smart-building or warehouse equipment). The proposed buyer is the CTO, engineering lead or security lead. Such customers have both software and physical access boundaries, but this segment has not been commercially validated. Avoid live clinical, critical industrial, defence or other safety-critical actuation during initial pilots. Evaluate other segments if customer evidence indicates a better fit; do not create industry-specific editions in advance.

### Market validation: establish need and willingness to adopt

Begin non-blocking discovery now; formalize the commercial decision at Stage 6. Proposed validation targets, subject to owner review: 20 substantive buyer interviews, three qualified prospective design partners, and one paid pilot or credible documented purchase commitment. These are targets, not existing commitments or guarantees.

For each interview, record actual infrastructure, recent incidents or audit findings, how the team currently discovers relationships and controls access, time/cost of investigation, existing vendors, missing enforcement capabilities, integration constraints, budget ownership, procurement requirements and willingness to evaluate. Obtain permission before collecting non-public evidence. Do not lead respondents toward our architecture or assume a request for generic XDR/IoT security implies a request for CHAKRAVYUH.

### Competitive research: find and prove meaningful gaps

Research Palantir (organizational context), Wiz (security graph/context), Microsoft Defender XDR and Intune (security and device management), CrowdStrike (endpoint response), Armis/Claroty/Nozomi (connected-device security), and relevant AI-agent security providers and existing IoT platform controls. Evaluate the actual alternatives used by interviewees, not just large vendor names. Use dated primary technical documentation, public product limitations, independently measured evaluations where available, real procurement requirements, and authorized reproducible tests. Vendor case studies establish reported use, not independent performance superiority.

| Hypothesis to investigate — not an established competitor defect | Evidence needed | CHAKRAVYUH comparison |
|---|---|---|
| Cross-system investigation may require separate tools or manual identity joins. | Document supported cross-domain correlation; measure a matched real investigation and operator effort. | Correct affected asset, false/missed links, time and steps to reach evidence. |
| Contextual risk visibility may not lead to a supported precise response at the required boundary. | Identify documented action support, prerequisites and restrictions; compare equivalent allowed actions. | Actual denial/containment, verified target and effect, unauthorized effects and recovery. |
| Broad containment may interrupt unrelated services or equipment. | Compare response granularity and continuity on a safe, matched fixture. | Unaffected workflow completion, scope of interruption, restoration time. |
| Multi-vendor integration may demand substantial engineering effort. | Record actual deployment steps, privileges, supported versions, coverage and commercial prerequisites. | Hands-on setup time, configuration vs custom code, time to first protection and maintenance burden. |
| Agent activity may be difficult to attribute or restrict at tool execution. | Inspect agent/task identity and action governance capabilities of applicable alternatives; evaluate on controlled cases. | Attribution errors, unauthorized native effects, sibling task continuity and audit completeness. |

A competitor's undocumented internal mechanism is **unknown**, not proof that it is absent. Compare equivalent scope, versions, licensing, infrastructure and authority; never weaken a baseline to manufacture a win. If an incumbent is better, record it. If a gap is confirmed but customers do not value it or cannot deploy our solution economically, defer the feature. Do not use unauthorized probing of competitor systems.

Maintain a gap register: evidence and date; customer problem; competitor coverage and limits; severity/frequency; current workaround; buyer willingness to pay; proposed small improvement; matched acceptance measurement; engineering and operating cost; decision (**adopt / improve / integrate / defer / reject**).

### Commercial decision gate

Proceed with a focused pilot only where a specific customer problem, supported infrastructure and authorized response scope are established. Require an acceptable onboarding path, reviewed pilot safety/privacy boundaries, measured benefit against the relevant alternative, operational cost and a responsible buyer. If no meaningful paid demand or achievable differentiated value emerges, narrow the segment, change the positioning or stop the proposed expansion instead of adding features. Production rollout is a separate readiness decision.

**Deliverables:** Frozen MVP release and reproducible install runbook; production-blocker register; customer discovery dossier; competitor capability/gap matrix with sources and benchmarks; pilot scope, commercial hypothesis and go/no-go recommendation.

---

## 9. Platform boundaries and scope control

CHAKRAVYUH owns the security-specific control plane: enrollment, identity/capability registry, policy lifecycle, continuous monitoring, ontology, investigation, evidence, authorized response and verification. ChakraView is the unified operator console. DRONA supplies bounded analysis, not authority. The independent broker, policy, Vault and native verifiers preserve their trust boundaries. Use appropriate seven-layer functions where applicable; never force every layer onto every asset.

Use adapters (platform-specific operations), connectors (existing system/API integration), endpoint agents (local observation/enforcement), collectors and sensors (passive observations), gateways/proxies (communication-boundary control), SDKs/middleware (embedded execution checks), native OS/application/network security controls and configuration imports. Every integration declares what it can observe, enforce, verify and recover, and explicitly reports what it cannot. Inventory membership alone confers no action permission.

Do **not** build a full Intune replacement, general enterprise ontology engine, full SIEM, universal antivirus, custom networking hardware, or arbitrary fleet/agent administration. No dedicated CCTV, drone, iOS, WhatsApp or industry-specific adapter is a prerequisite for the six-stage MVP unless an explicit owner decision changes scope. New features must address evidenced customer needs and have a bounded integration and test plan.

## 10. Execution discipline

1. Read actual repository state and existing decisions; identify the current milestone, reviewed source, exact remaining gap and smallest safe change.
2. Prepare a bounded implementation plan and freeze acceptance predicates, expected effects, repetitions and numeric targets before qualification. Use one focused independently reviewed PR at a time according to existing repository rules.
3. Test real positive and negative outcomes, exact target binding, legitimate continuity, stale/missing evidence, safe failure and authorized recovery. Retain all attempted runs and distinguish tests, native observations, replay and claims. Do not relabel failed/unknown/unexecuted gates.
4. Record source, environment, authority, evidence and independent review; merge and clean up only as authorized. A stage exits when its bounded evidence is accepted and outstanding mandatory obligations are corrected or explicitly dispositioned, not when code exists.
5. Keep one authoritative status table with stage, PR, tested revision, result (`NOT STARTED`, `IN PROGRESS`, `BLOCKED`, `FAIL`, `SCOPED PASS`), remaining obligations and next action. Verify latest status rather than infer it from this document. Escalate infrastructure blockers before widening scope.

**Immediate next action:** Codex should inspect the current Android compatibility status and the endpoint plan, return the smallest wireless resource-protection preflight and proposed exact acceptance protocol, and proceed only under the established owner approval rules. Do not begin software consolidation, ontology or agent implementation ahead of the agreed sequence.

## 11. Research starting references

Use these as starting points for the evidence dossier, not as findings about market demand or competitor deficiencies. Verify current versions, limitations, terms and commercial availability when researched.

- [Palantir Foundry Ontology](https://www.palantir.com/docs/foundry/ontology/overview) — objects, links and governed actions.
- [Wiz documentation and product materials](https://www.wiz.io/) — contextual cloud security and attack paths.
- [Microsoft Defender XDR correlation](https://learn.microsoft.com/en-us/defender-xdr/alerts-incidents-correlation) and [Intune mobile threat defence](https://learn.microsoft.com/en-us/intune/device-security/mobile-threat-defense/overview) — integrated investigations and delegated management.
- [Android Enterprise](https://developers.google.com/android/work/overview) — platform-supported management and provisioning.
- [NIST Zero Trust Architecture SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) and [OT Security SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final) — resource-focused authorization and operational safety.
- [OCSF](https://github.com/ocsf/ocsf-schema) and [OpenTelemetry](https://opentelemetry.io/docs/) — event normalization and telemetry.
- [OWASP GenAI Security Project](https://genai.owasp.org/) — AI and agentic application security.

**Planning limitations:** The six-stage sequence is the owner's selected direction. Stage-specific details are reconciled with the supplied endpoint plan and organizational intelligence requirements. The initial market segment, interview/pilot targets, comparative hypotheses and proposed evaluation method are advisor recommendations. This is not a fresh repository audit, a market research report, a competitor benchmark or evidence of customer commitments. No implementation, device qualification, competitive testing or customer discovery was performed in preparing this roadmap.

**Success is not building more features. Success is demonstrating that understanding the organization allows us to defend it more effectively, and establishing that customers value that improvement enough to adopt the product.**
