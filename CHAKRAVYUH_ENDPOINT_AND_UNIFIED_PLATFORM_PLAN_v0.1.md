# CHAKRAVYUH — Wireless Endpoint Protection and Unified Security Platform Plan

> **Execution update, 30 November 2026.** The [six-stage amendment](CHAKRAVYUH_SIX_STAGE_EXECUTION_ROADMAP_AMENDMENT_v1.1.md) governs sequencing. P1 and P2 map to Stages 1 and 2. The native agent work in P4/D6 moves to Stage 3. P3/D5 research and monitoring move to Stage 4. P3 correlation and final P4/D6 ontology-integrated agent qualification belong to Stage 5. P5/D7 feeds Stage 6. The P numbers and the dated direction below identify the original proposal.

**Version:** 0.1  
**Date:** 29 November 2026  
**Status:** Proposed implementation plan for owner review; not an implementation or qualification report.  
**Scope:** Complete the immediate Android protection pilot, consolidate software protection, then implement the approved organizational intelligence and AI-agent milestones before shifting the primary focus to deployment and distribution.

## 1. Product decision

CHAKRAVYUH is the common security platform. **ChakraView is its unified operational console**, not the security engine, device-management authority or ontology database. DRONA is the bounded investigation and analysis component. The independent broker, policy boundaries, Vault, evidence pipeline and native verifiers remain responsible for their existing security functions.

Build the security-specific control plane: enrollment, trusted asset identity, capability registration, policy lifecycle, observations, cross-system context, authorized responses and verification. Reuse established enterprise device management (MDM/UEM/EMM) for mass installation, OS-supported management permissions, application updates and routine administration. Do not build an Intune replacement merely to deploy an Android agent.

### Relationship to existing requirements

This is an additive execution proposal to the adapter requirements and `CHAKRAVYUH_ORGANIZATIONAL_SECURITY_INTELLIGENCE_REQUIREMENTS_v0.1.md`. The latest owner direction prioritizes physical-device protection, then software consolidation, then ontology and AI-agent integration. It changes the proposed sequence, not the underlying acceptance criteria. The initial Android resource-protection checkpoint does **not** automatically satisfy PHY-03/04, Q-06 or D-OI-06, which also require the defined native app restriction and independently verified recovery. Any change to those requirements needs explicit owner disposition. Historical failures, existing review gates, the fresh-onboarding obligation and locked V1 thresholds remain intact.

## 2. The common platform

```mermaid
flowchart TD
    U[ChakraView: operator console] --> API[Authenticated operator API]
    API --> CP[CHAKRAVYUH security control plane]
    CP --> REG[Enrollment, identity, capability and policy registry]
    CP --> E[Verified evidence and source health]
    E --> O[Lightweight security ontology: later phase]
    REG --> O
    O --> D[DRONA: bounded investigation]
    D --> B[Independent response broker and policy]
    API --> B
    B --> X[Scoped executor and independent verifier]
    X --> A[Android endpoint adapter]
    X --> S[Software and runtime adapters]
    X --> G[AI-agent adapters: later phase]
    X --> M[Enterprise management connector: later phase]
    A --> E
    S --> E
    G --> E
    M --> E
```

The diagram is a logical responsibility map, not a requirement for new microservices. Reuse existing contracts and deployments first. The independent Vault remains a separate protected trust boundary; neither the ontology nor DRONA nor the UI obtains general decryption or execution authority. Local enforcement may continue without an interactive request to the central console, within its approved policy and freshness limits.

| Responsibility | Own or integrate? |
|---|---|
| Security-specific enrollment, identity, scope, policy versions and revocation | Own; reuse existing signed registration and broker contracts |
| Continuous monitoring and evidence-backed security relationships | Own; obtain observations through supported adapters |
| Investigation, scoped response and verification | Own coordination; execute only through qualified native controls |
| General-purpose phone fleet management, email configuration, OS updates | Integrate with customer-approved UEM/MDM; do not implement initially |
| Managed application installation, updates and removal | Use enterprise-managed distribution when qualified |
| Native device or application administration | Obtain explicit supported authority from Android or an approved management provider; no privileges from inventory membership alone |

## 3. Immediate phase P1 — one wireless Android protection checkpoint

### P1.0: Inspect and establish compatibility before coding

Read the current repository, including the latest Android inbound protection record, current registry/adapter contracts, broker and software consolidation results. Preserve PR #168 and the prior failed topology experiments. Determine the available Android/ColorOS version, package installation permissions, laptop reachability, local network behavior and feasible background execution. Record supported capabilities and limitations. Use only the owner-authorized phone, iPhone and laptop. No second laptop, router administration, OS migration, root, reset, public listener, permanent debugging access or personal-data collection is a prerequisite.

Test a small owner-controlled wireless connectivity fixture first. Prefer Android-initiated authenticated connectivity to a narrowly exposed, local laptop service if direct phone-to-phone connectivity is unreliable. Do not assume that sharing an SSID establishes reachability. Do not open an Internet-facing port, bypass client isolation or reconfigure the household network. If neither local route is possible, return the blocker and a reviewed alternative; do not restart the failed hotspot loop.

**Deliverable:** compatibility report, chosen topology, proposed exact scope and measurable protocol; review before privileged changes or implementation beyond the authorized fixture.

### P1.1: Enroll the Android agent

Create a minimal signed Android test application, not a full mobile security suite. Provision a unique revocable installation identity, preferably using Android Keystore for its private key, after an explicit owner enrollment. Establish authenticated encrypted communication and bind the installation, registered resource and permitted capabilities to the current owner-approved registration revision. Reuse the existing registry, evidence and role boundaries. Do not use IP addresses, MAC addresses, or unauthenticated device names as security identities.

Enroll through a short-lived one-use setup invitation and verify the expected server identity. Use bounded transport, minimal permissions, scoped policy data and explicit health/freshness indicators. Document what can work when the app is in the foreground, background, offline or terminated; do not claim continuous device monitoring from a single foreground test.

**Deliverable:** reproducible signed APK, secure enrollment and unenrollment procedure, installation identity, connectivity/health evidence and capability manifest.

### P1.2: Prove actual external access protection

Store a harmless synthetic file in the test application's private storage on the actual Android phone. Expose only the deliberately controlled, authenticated test-resource operation. The Android agent enforces the relevant permission **before releasing protected bytes**. The laptop coordinates policy and verifies outcomes; the iPhone acts as an unauthorized and, later, explicitly authorized client. Never attempt to exploit Android or personal WhatsApp.

Two candidate paths, selected by the compatibility results:

- **Direct wireless:** the iPhone and authorized laptop test client reach the controlled Android service. Use authenticated encrypted transport and explicit scope; a reachable listener is not an enrollment or identity proof.
- **Outbound connection:** the Android agent initiates an authenticated connection to a controlled local gateway on the laptop. The gateway relays only the finite registered resource operation; Android still checks the active authorization. The gateway must not retain or independently serve protected plaintext or provide arbitrary proxy access. Verify there is no alternate exposed listener in the declared fixture. In this variant, describe the observed effect as access control through the enrolled service, not arbitrary unsolicited inbound packet blocking.

Register the rule before the unauthorized attempt. The first forbidden request should be denied without requiring the phone owner to approve a popup during the attempt. A separate broker-authorized policy change/revocation exercise demonstrates response to previously authorized access. Keep the approved policy version, current identity, audience, resource, expiry and replay protection bound at the point of enforcement. A stale or disconnected agent must not silently continue permitting access beyond the declared grant; test its bounded offline behavior and preserve an honest unknown state when evidence cannot be obtained. Do not weaken existing time or freshness predicates.

**Deliverable:** actual on-device policy enforcement and a narrow broker response integration, not a dashboard-only denial.

### P1.3: Native qualification and ChakraView

Freeze exact scenario counts, numeric timing/freshness/resource targets, expected bytes and source/version before the final run. The following are minimum scenario classes, not population-level performance estimates.

| Case | Required observed result |
|---|---|
| Authorized positive control | Laptop retrieves the exact synthetic file from the real phone; independent client checks digest and size |
| Unauthorized iPhone request | Reaches the supported access boundary and is refused; independent client observes zero protected bytes; native service and enforcement evidence agree |
| Permission grant | Explicit owner-approved grant allows the iPhone to retrieve the same exact resource |
| Revocation | Separate exact-target approval and dispatch; prior grant is denied on fresh request; laptop's independent permitted identity still works |
| Untrusted/stale authority | Wrong target, forged/replayed/stale policy and unenrolled identity cannot produce a protected effect |
| Disconnect and restart | Stale or unavailable state is visible; no silent fail-open; old policy cannot be substituted; safe reconnection demonstrated |
| Recovery and removal | Explicit authorized recovery restores the intended test access; enrollment and listener can be safely removed; no unrelated phone change |
| Evidence integrity | Distinct producer/reader roles, source-pinned receipts, native resource result and external client observations reconcile; missing evidence cannot produce a verified label |

Use the existing operator API and ChakraView system view to show the handset, app installation, protected resource, latest observation, applicable layers, rule, decision, exact observed result, approval/dispatch/verification stages and recovery. Keep other layers untested where appropriate. A logged refusal is insufficient without external client evidence; an HTTP success code alone is insufficient without exact content checks. Repeat the critical positive/negative scenario on frozen source and retain all attempts, including failures.

**Checkpoint claim:** CHAKRAVYUH prevented unauthorized access to a defined resource hosted on an enrolled physical Android phone and verified a scoped revocation/recovery, wirelessly, under the declared test conditions. This is neither an Android exploit-prevention claim nor proof of full-device protection. Existing native-app/profile restriction requirements remain open until a supported native effect is actually qualified or explicitly re-scoped by the owner. Consider a bounded work-profile/management connector qualification after this checkpoint; do not require WhatsApp, a commercial MDM subscription or full-device enrollment simply to run P1.

## 4. P2 — close software consolidation

Use the current reviewed Twenty CRM and Paperless-ngx integrations and existing evidence. Reconcile all remaining scoped demonstration requirements, including application-native responses, unaffected legitimate workflows, signed ChakraView reports and fresh-onboarding proof. Reuse completed work and do not substitute a scoped pass for comprehensive software protection. Keep Twenty attachment/CSV confidentiality, row-level entitlement, network coverage, backup/custody and latency findings visible according to current evidence. Reassess current repository status rather than assume every historical gap remains unchanged. Performance optimization may be deferred until before production; failed thresholds are not waived.

**Exit:** reviewed, reproducible software and physical-device checkpoints with a consolidated coverage/limitations record. If P1's native management obligations are still blocked, record them and obtain the owner's explicit scope decision before claiming the original physical-device stage complete.

## 5. P3 — lightweight ontology and continuous monitoring

Implement the approved Organizational Security Intelligence requirements after their research/design review. Reuse the existing registered-system and evidence contracts; extend them across owner-authorized systems. Prefer relational storage and bounded graph-like queries until representative performance or correctness evidence justifies a graph engine.

The model should cover organizations, sites, users, accounts, devices, apps, workloads, AI agents, tools, networks, data resources, policies and events only where security questions require them. Every relationship carries source, provenance, time, validity, ownership and uncertainty. Distinguish configured dependencies, observed actions, possible exposure paths, conflicting facts and stale/unknown observations.

ChakraView must show enrolled inventory before incidents exist, monitoring health, applicable layer coverage, relationship exploration and evidence-linked investigations. Demonstrate a genuine attributable cross-system event, a similar unrelated event that stays separate, and a missing-source case that remains unknown. A shared IP or dependency is not proof of common identity, causal spread or compromise. The ontology never grants response authority.

**Exit:** evidence-backed organizational understanding that improves protection or investigation in the bounded pilot; no requirement for a full Palantir-scale stack. Research Palantir, Wiz, Microsoft Defender XDR, OCSF, OpenTelemetry, NIST and OWASP as directed in the existing requirements. Compare mechanisms, security/privacy risks, operational burden and alternatives; avoid copying proprietary internals or importing unnecessary complexity.

## 6. P4 — multi-agent protection and unified MVP

Select one controlled agent framework/tool boundary. Register distinct agent and task identities, authority, tool access, delegation, execution and observations. Exercise an untrusted external instruction that attempts an out-of-scope tool action; verify actual refusal, scoped restriction, unaffected sibling agent and recovery. Do not claim that all manipulation or private model reasoning is detectable. Keep DRONA advisory and enforcement independent of model availability. Present the result through the same ChakraView inventory, ontology, incident and evidence interfaces.

**Exit:** a bounded and reproducible demonstration of software, connected-device and agent protection, supported cross-system intelligence, independent verification and documented residual gaps. No additional camera, drone, iOS or WhatsApp adapter family is a prerequisite for this commercial transition without a separate owner decision.

## 7. P5 — deployment and distribution

Design for this phase now; make it the main engineering priority after the bounded milestones. The user journey is: IT administrator installs/configures the platform, enrolls an owned organization and supported systems, deploys approved adapters, verifies coverage in observe-only mode, then authorizes selected enforcement. The operator uses **one ChakraView** for security workflows even if a customer's existing management console handles installation and native administrative configuration.

| Stage | Distribution approach |
|---|---|
| Current lab | Signed Android APK installed with owner consent and secure one-use enrollment. No public app listing required. |
| Early design partner | Controlled signed package, documented supported-device matrix, guided enrollment, secure updates/rollback/removal, organization-specific keys. Explicit pilot authority and privacy terms. |
| Enterprise Android | Evaluate Managed Google Play private app distribution and one existing EMM/MDM provider. Use supported managed configurations and permissions; personal phones use an authorized work profile where applicable. Company-owned devices may have broader supported management. |
| Enterprise iOS, later | Evaluate Apple Business-managed custom app distribution and MDM; qualify platform-specific capabilities separately. No assumed Android parity. |
| Servers and agent runtimes | Reproducible supported package/container deployment, scoped connectors, capability preflight, guided configuration and documented rollback. |

Intune is one possible integration, not a mandatory customer prerequisite. Its Mobile Threat Defense partner interfaces are not automatically available to arbitrary vendors; verify commercial eligibility, API permissions, licensing, deployment prerequisites and actual supported effects before promising a connector. Consider alternatives only when customer demand establishes the need. Do not implement a general-purpose device management suite just to avoid one integration. For organizations without MDM, initially offer only explicitly supported self-enrollment and application-level controls; broader management may require a separately approved enrollment solution.

Prioritize identity and tenant isolation, secure package signing, update integrity, installer UX, monitored connectivity, least privilege, offline policy behavior, operational support and recovery. Measure elapsed/hands-on onboarding time, manual steps, privileges, time to first inventory/evidence/protection, upgrade/removal success, integration effort, latency, resource overhead and cost. Complete required security/performance/platform qualification before production; recruit design partners and conduct customer discovery without waiting for every future adapter.

## 8. Deliverables and execution gates

| Deliverable | Exit evidence |
|---|---|
| D1 — Wireless feasibility report | Actual available hardware/version and working path or explicit blocker; reviewed scope |
| D2 — Android agent and enrollment | Signed package, authenticated identity, scoped policy, health, safe removal |
| D3 — Physical-device proof | Actual file access/denial, verified revocation, sibling access and recovery; signed evidence and limitations |
| D4 — Software consolidation | Existing application controls integrated and reproducible, unresolved gates visible |
| D5 — Ontology design and implementation | Reviewed research and bounded relationship/monitoring/correlation qualification |
| D6 — Agent and common-console proof | Native tool enforcement, multi-agent attribution and integrated ChakraView investigation |
| D7 — Distribution plan and pilot readiness | Supported install/deployment matrix, measured onboarding, customer management integration feasibility and production blockers |

Codex should inspect the latest actual repository and propose the smallest sequential PRs for P1 first. Each PR requires scoped tests, native evidence as applicable, independent exact-head review and authorized merge/cleanup. Do not start P2–P5 implementation automatically from this plan. Do not make privileged changes, public deployments, paid calls or collect personal content without appropriate owner authorization. Record blockers, failures, and any proposed scope changes explicitly. Existing security and acceptance thresholds remain binding.

## 9. Public technical references

- [Microsoft Intune — Mobile Threat Defense integration](https://learn.microsoft.com/en-us/intune/device-security/mobile-threat-defense/overview): separates threat reporting and supported compliance/enforcement decisions.
- [Google — Android Enterprise overview](https://developers.google.com/android/work/overview) and [feature requirements](https://developers.google.com/android/work/requirements): work profiles, managed devices, provisioning, managed configuration and application distribution.
- [Microsoft — Android MTD role](https://learn.microsoft.com/en-us/defender-endpoint/android-mobile-threat-defense-role): enhanced permissions have supported enrollment and integration prerequisites.
- [Microsoft Defender XDR — unified portal](https://learn.microsoft.com/microsoft-365/security/defender/microsoft-365-defender-portal): common security investigation and action experience across supported products.
- [Palantir — Ontology overview](https://www.palantir.com/docs/foundry/ontology/overview) and [backend architecture](https://www.palantir.com/docs/foundry/object-backend/overview): shared object/link/action context and separated storage/query/write responsibilities.
- [Apple — device management deployment guide](https://support.apple.com/guide/deployment/welcome/web): reference for later supported Apple deployment evaluation.

These are publicly documented mechanisms, not proof of CHAKRAVYUH compatibility, vendor partnership eligibility, product parity or measured effectiveness. The latest live repository, actual phone permissions and wireless compatibility have not been independently inspected in this plan; Codex must verify them before implementation. Proposed module boundaries, phase names and test protocol are planning decisions subject to owner review.
