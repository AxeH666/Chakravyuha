# CHAKRAVYUH — Organizational Security Intelligence and Ontology Requirements

> **Execution update, 30 November 2026.** Under the [six-stage amendment](CHAKRAVYUH_SIX_STAGE_EXECUTION_ROADMAP_AMENDMENT_v1.1.md), Stage 3 qualifies native agent security first. Section 3 research is the first step of Stage 4 before ontology implementation. Stage 5 requires the final ontology-integrated agent and software/device demonstrations. Section 8 preserves the original R0–R5 proposal. All requirement, demonstration and gate IDs continue to apply.

**Version:** 0.1  
**Date:** 28 November 2026  
**Status:** Owner-confirmed product direction; proposed requirements baseline for architecture research and review. Implementation authority and exact acceptance protocol require a separate reviewed plan.  
**Relationship to existing scope:** Additive post-MVP extension to `CHAKRAVYUH_ADAPTER_REQUIREMENTS_v0.2.md`, the existing adapter architecture, the Twenty system protection assessment and the five-stage consolidation roadmap. This document does not supersede the locked V1 specification, existing evidence, security outcomes or acceptance thresholds.

## 1. Product objective

**Understand how an organization's systems are connected so that CHAKRAVYUH can protect them more effectively, prevent supported unauthorized operations, limit the consequences of compromise and independently verify containment and recovery.**

The objective is not to create another general-purpose Palantir, a large data integration platform or a visually impressive graph. The purpose of the ontology is security: to make the relevant infrastructure, identities, assets, dependencies, access paths and security boundaries understandable and actionable.

### 1.1 The house-blueprint principle

Consider a house. Its main entrance, windows, internal doors, service passages and locked rooms are different ways to enter or move through it. Knowing the floor plan helps decide where locks, sensors and barriers belong. If an intruder gets inside, the objective is to stop access to other rooms, protect valuables, isolate the affected area, remove the intruder's ability to cause further harm and restore normal use safely.

Translate that principle into digital infrastructure:

| House analogy | CHAKRAVYUH responsibility |
|---|---|
| Rooms and valuables | Registered applications, services, devices, workloads, identities, agents and sensitive resources |
| Main doors, windows and service passages | Authentication, APIs, direct backend access, networks, delegated tools, administrative paths, files, exports and recovery paths |
| Blueprint | Evidence-backed ontology of assets, relationships, permissions and trust boundaries |
| Locks, barriers and sensors | Applicable seven-layer controls and trusted observation at actual enforcement points |
| Alarm and investigation | Correlated security evidence and DRONA's bounded analysis |
| Isolating an affected room | Broker-authorized restriction of the exact identity, workload, resource or connection |
| Restoring the room | Independently verified recovery, without restoring invalid authority |

A blueprint is not itself a lock. Similarly, an ontology is neither a security control nor proof that an access path is exploitable or protected. The map is incomplete wherever the organization has not enrolled a source, the integration lacks visibility, or evidence is stale or contradictory. The product must expose those limitations.

“Contain and eliminate the threat” means removing the observed unauthorized capability through lawful, owner-authorized defensive controls. It does not mean attacking a remote party, identifying an unknown human without evidence, or performing physical intervention.

## 2. Scope, priorities and baseline

### 2.1 Existing direction to preserve

- The seven defensive layers remain complementary functions. They collectively protect a registered system, with each applied at the boundary where it is useful. Do not require every layer on every asset.
- Reuse the existing core, adapter registry, system identities, signed evidence, DRONA, independent Vault, response broker and ChakraView. Add only the interfaces and capabilities that the new scope requires.
- Multiple adapters can cooperate within one system; multiple systems can now share evidenced relationships within an authorized organization. Neither relationship grants additional enforcement authority.
- Preserve the meaning of historical outcomes, including `WORKLOAD_INSTANCE_STOPPED`, `AGENT_INSTANCE_TERMINATED` and `INTRUSION_NEUTRALIZED`. Do not relabel a document-access denial or app suspension as full intrusion neutralization.
- Preserve known limitations, failed benchmarks and existing tests. The reported Docker qualification and selected application-security proofs are engineering baselines, not complete production protection. Independently inspect current merged code and evidence before claiming any current capability.
- Complete or explicitly disposition the existing five-stage consolidation work. Do not restart completed work without a measured need. In particular, retain the already-approved fresh-environment onboarding requirement and the broker-mediated Paperless integration. The reported Android/WhatsApp planning update is not native device qualification.

### 2.2 Initial extension scope (before the primary distribution phase)

| Workstream | Bounded initial implementation objective |
|---|---|
| Organizational inventory and ontology | One owned organization/lab, multiple enrolled systems, meaningful typed relationships across system boundaries |
| Continuous monitoring | Supported software, identity, network and device sources; visible source health even with no incident |
| Cross-system investigation | At least one genuine, attributable linked event involving independently registered software and a connected device/backend; negative and missing-source controls |
| Android | One compatible owned spare phone, one managed test application, one associated backend and an independently verified native device control |
| AI-agent security | One multi-agent framework, one controlled tool/API boundary, distinct agent identities and task-scoped authority; native denial and authorized containment proof |
| ChakraView and DRONA | Unified inventory, relationship exploration, incident investigation, evidence-based analysis and exact-target response visibility |

Use Twenty CRM and Paperless-ngx as existing software reference environments. Select actual integration points after inspecting current capability and version support. A controlled Android application/backend is an acceptable first physical-device reference; WhatsApp may be investigated as an additional supported application boundary, but personal-message visibility or arbitrary WhatsApp account control is not an acceptance requirement. Do not substitute unsupported WhatsApp access for the device pilot.

A dedicated CCTV pilot is a subsequent expansion unless the owner already has compatible hardware and approves a bounded scenario. A drone fleet or dock may be represented as a future asset type or a synthetic example; no live UAV, flight-control, weapons, industrial safety or other safety-critical actuation is authorized. Do not delay the initial commercial transition to implement every possible asset family.

### 2.3 Non-goals

Do not build a general enterprise ontology platform, a general-purpose ERP, a full SIEM replacement, a universal agent framework, a new operating system, a comprehensive mobile endpoint product, unrestricted data ingestion, a new policy language, a distributed graph platform or a new security engine without separately established need. Do not collect employee activity or personal content merely because a system could expose it. Do not claim to map every possible vulnerability or guarantee that an attack cannot occur.

## 3. Mandatory architecture research before implementation

The next engineering activity after accepting this requirements baseline is a **research-led architecture assessment**, not immediate implementation of a new database or engine. Study public technical documentation, open standards, peer-reviewed systems research, and reproducible open-source implementations. Compare the actual mechanisms, not the prestige, market valuation or presentation of the companies that use them.

### 3.1 Research starting points

| Reference | Mechanism worth studying | CHAKRAVYUH adaptation and caution |
|---|---|---|
| [Palantir Foundry Ontology overview][pal-ontology], [backend architecture][pal-backend], [permissioning][pal-permissions], [Ontology system][pal-system] | Typed objects, properties, links, interfaces, governed actions; separation of metadata, source synchronization, query and write responsibilities | Model security-relevant assets and relationships with governed responses. Study identity reconciliation, versioning and incremental updates. Do not copy Foundry's general business ontology, distributed stack, proprietary code or data scale without evidence of need. Centralized context increases the sensitivity of the data store. |
| [Microsoft Defender XDR alert correlation][ms-correlation] | Entity/artifact/time/sequence-based incident grouping, with incident history | Link supported events across sources, keep unrelated incidents separate, and make correlation reasons reviewable. The internal correlation algorithm is proprietary; public behavior is not a reproducible implementation or accuracy benchmark. |
| [Wiz attack-path analysis][wiz-path] and [security graph][wiz-graph] | Relationship-based analysis of cloud exposures and prioritization | Explore potential security paths and prioritize high-impact uncovered boundaries. A possible path is not observed compromise or proof of effective reachability. Vendor claims do not establish CHAKRAVYUH's efficacy. |
| [NIST Zero Trust Architecture, SP 800-207][nist-zt] | Resource-focused access control; policy decision and enforcement separation | Preserve independent authority and protect resources rather than trusting a network location or a graph relationship. Do not conflate alignment with certification. |
| [NIST Cyber Resiliency, SP 800-160 Vol. 2 Rev. 1][nist-resilience] and [CSF 2.0 reference resources][nist-csf] | Anticipation, resistance, recovery and adaptation; ongoing monitoring and cross-source analysis | Derive measurable threat-model-specific outcomes and safe recovery; preserve availability and document trust assumptions. |
| [Open Cybersecurity Schema Framework (OCSF)][ocsf] | Common security event vocabulary and normalization | Evaluate mapping the existing signed evidence contracts to a small compatible subset. Preserve native provenance and do not discard unknown fields by silently treating them as absent activity. |
| [OpenTelemetry signals][otel] and [traces][otel-traces] | Existing logs, metrics and trace correlation interfaces | Reuse supported telemetry where useful. Treat untrusted trace IDs as correlation hints unless authenticated at the relevant boundary; control volume, cardinality and privacy. |
| [OWASP Top 10 for Agentic Applications 2026][owasp-agent] | Goal hijacking, tool misuse, privilege abuse, memory/context poisoning, insecure inter-agent communication and cascading failures | Ground the AI-agent threat model in observable actions and real execution-boundary enforcement. Do not promise reliable detection of every malicious instruction or internal intent. |
| [Official WhatsApp Business Platform overview][meta-wa] | Business messaging/account interfaces and documented access mechanisms | Investigate only authorized business interfaces or supported managed-device controls. Never infer that an API for business messaging provides access to arbitrary personal chats or application internals. |

These public sources are starting points, not proof of product uniqueness, effectiveness, licensing suitability or undisclosed vendor architecture. Perform further primary-source and research review in the next activity; compare independent evidence wherever available and distinguish vendor descriptions from measured results. Record document versions and retrieval dates.

### 3.2 Research and design requirements

| ID | Requirement |
|---|---|
| RES-01 | Inspect the actual current repository and reviewed artifacts. Map each proposed capability to existing implementation, source path, contract, trust boundary, qualification result and remaining gap. |
| RES-02 | Produce a comparative architectural dossier. For each relevant method, record mechanism, source, assumptions, advantages, limitations, integration prerequisites, security and privacy risks, operational cost, licensing constraints and applicability. Separate verified facts from hypotheses and inaccessible proprietary details. |
| RES-03 | Evaluate at least a minimal relational approach, a relational model with bounded relationship traversal, and a dedicated graph store or ontology engine as an alternative. Compare their implementation and deployment complexity, indexing/query performance, provenance, multi-tenant access, consistency, migration and failure behavior. Select the smallest approach that satisfies the pilot. |
| RES-04 | For major decisions, document **adopt / adapt / defer / reject**, with concrete reasons and a small discriminating experiment if uncertain. No vendor imitation solely for sophistication, market prominence or appearance. Reimplement public patterns independently; comply with applicable licenses and terms. |
| RES-05 | Submit a revised architecture, threat model, requirement traceability matrix, measurable test protocol and sequential implementation plan for review before introducing new authority or changing existing security contracts. |

## 4. Functional requirements

### 4.1 Organizational inventory and ontology

| ID | Requirement |
|---|---|
| ONT-01 | Provide an authorized organization-wide inventory of enrolled systems and assets even when no incident exists. Separate organization/tenant, system, stable logical asset and current native instance identity. Register intentionally; discovery alone does not enroll or authorize a resource. |
| ONT-02 | Model the minimum necessary object types: organization/site, system, application/service, workload/runtime instance, human or service identity, device, credential reference/session, network, protected resource, AI agent/task/tool, event/incident and response. Do not store raw credentials in ontology objects. Extend types only for real use cases. |
| ONT-03 | Support typed, directed, versioned relationships within and across systems: `part_of`, `depends_on`, `runs_on`, `attached_to`, `authenticates_through`, `authorized_for`, `observed_using`, `delegated_to`, `invokes_tool`, `records_to` and equivalent reviewed types. Define their semantics and permitted endpoint types. Distinguish configured permission, effective permission, observed use and possible reachability. |
| ONT-04 | Each object and relationship must retain owner, source, source role, evidence reference, observation/receipt time, validity interval, version and uncertainty. Distinguish configured, observed, inferred, stale, conflicting and unknown. Keep historical assertions and corrections instead of overwriting the investigation record. |
| ONT-05 | Resolve identities using authoritative native identifiers and enrollment bindings. Names, IP/MAC addresses, model names, labels, or timing alone are not identity proof. Handle alias collisions, device/workload replacement, identity reuse, key rotation, revocation, deletion and shared dependencies. Never join across owners without explicit authorized scope. |
| ONT-06 | Maintain a living asset/access-path protection matrix. For every identified security-relevant path, record asset, principal, legitimate purpose, threat, applicable layer(s), enforcement point, source, verification test and status. Identify bypasses, excessive privileges, shared dependencies, unavailable telemetry and unsupported controls. New paths require review before coverage is expanded. |
| ONT-07 | Support bounded relationship traversal and blast-radius/impact queries. Show relevant direct and indirect dependencies, trust boundaries and possible access paths to protected assets. Separate actual observed access from modeled possibilities; report incomplete path coverage. Bound query depth, result count, duration and resource use. |
| ONT-08 | Schema, owner configuration and adapter capabilities must be versioned and exportable in documented formats. Support controlled migration and rollback without reactivating retired authority or rewriting evidence. Do not require an application-specific core fork. |

### 4.2 Continuous monitoring and event normalization

| ID | Requirement |
|---|---|
| MON-01 | Observe enrolled assets continuously through supported passive feeds, subscriptions or bounded polling, including normal operation before an incident. Reuse existing adapter observations and trusted native sources where possible. No unapproved scanning or blanket access to customer systems. |
| MON-02 | Display source identity, feed status, last successful observation, expected cadence, freshness, coverage and permission failures. Offline, stale, disconnected or missing data is not a healthy verdict. Distinguish monitoring availability from protection effectiveness. |
| MON-03 | Normalize events into a closed, versioned contract retaining organization, system, source, authenticated actor, resource, operation, verdict/effect, native reference, timestamps, sequence, correlation references, evidence integrity and uncertainty. Keep received instructions separate from attempted, allowed, denied, completed and verified effects. |
| MON-04 | Handle duplicate delivery, sequence gaps, clock discontinuities, reordered events, late receipt, producer restarts, spoofing and conflicting observations. Use bounded monotonic durations within a clock domain and record cross-source uncertainty. Do not infer chronology from untrusted or unsynchronized clocks. |
| MON-05 | Define source-specific scopes, data minimization, ingestion budgets, retention, backpressure, recovery and failure behavior. Core enforcement must not silently weaken when monitoring, storage or analytics is unavailable. Retain necessary evidence for investigation and verification. |

### 4.3 Cross-system correlation and investigation

| ID | Requirement |
|---|---|
| COR-01 | Use trusted event fields and versioned relationship facts to construct an incident timeline across authorized systems. Show the exact evidence supporting each link and the rule/version used to correlate it. Correlation may suggest hypotheses; it is not proof of causality or actor intent. |
| COR-02 | Distinguish confirmed policy violations, independently observed access/effects, potential exposure paths, disproven hypotheses, unrelated events and unknown status. A common site/network, similar account name, nearby timestamp or model judgment alone must not create a confirmed incident link. |
| COR-03 | Support an initial genuine cross-system scenario and its matched unrelated-event, identity-conflict and missing-source controls. Allow review, correction, split and merge of incident associations without deleting source history. Preserve source provenance and operator decisions. |
| COR-04 | Estimate potential impact only within enrolled topology and observed privileges. Identify what was accessed, what could be affected, what was explicitly denied and what is not observable. Do not label an asset compromised, secure or contained solely because of proximity in a graph. |
| COR-05 | Link investigation findings to the applicable protection matrix and suggest candidate defensive controls or gaps to review. The ontology and correlation logic cannot grant permissions, approve containment or mutate external systems. |

### 4.4 Defensive integration and the seven layers

The ontology provides additional context to the existing security functions. It must not replace their enforcement contracts or introduce a parallel security core.

| Layer | Required use of organizational context | Required boundary |
|---|---|---|
| 7 — Silent Watchman | Attributable activity, source health, security event correlation | Authenticated and bounded native telemetry |
| 6 — Rotating Gates | Human/workload/agent/device identity, task scope, entitlements and revocation | Actual identity issuer, application or tool execution boundary |
| 5 — Hall of Mirrors | Identify explicitly eligible sessions and maintain coherent isolated synthetic worlds | Trusted routing; separate real and decoy data |
| 4 — Trap Chamber | Identify the exact workload, sandbox or managed app that may be restricted | Supported confinement; no broader impact without approval |
| 3 — Pressure Shield | Apply appropriate budgets to principals, tools, requests, jobs and runtimes | Native enforceable resource or operation limits |
| 2 — Escape Barrier | Understand permitted and forbidden paths and required business dependencies | Actual network/control-point enforcement and reachable controls |
| 1 — Poisoned Treasury | Locate protected assets and isolated zero-authority honeytokens | Scoped protected-resource access and independent Vault where integrated |

| ID | Requirement |
|---|---|
| DEF-01 | For each selected pilot, define threats and appropriate layers at each boundary. Verify actual allowed and forbidden operations; never assume a layer transfers automatically. Declare status as verified within scope, partial, failed, unsupported, blocked, not tested or unknown. |
| DEF-02 | Preserve the independent broker, finite action capabilities, exact-target registration, explicit approvals where required, fresh evidence, durable single-use dispatch, safe reconciliation and independent verification. All proposed restrictions must resolve through the existing authority model. |
| DEF-03 | Independent verification must measure the actual native outcome at the intended scope, with pre-action positives and unaffected business controls. Separate proposal, approval, dispatch, native effect and verification; missing evidence means incomplete/unknown. |
| DEF-04 | Investigate material failed protection checks. Close reusable gaps where feasible, or record safe alternatives and obtain explicit owner acceptance for exclusions. Merged PRs and visual completeness do not establish complete security coverage. Do not weaken locked thresholds or reinterpret historical failure. |
| DEF-05 | Provide recovery and rollback under separate authorized control; do not revive revoked credentials or broaden permissions. Track already-disclosed data and outstanding work separately from future access denial. Keep necessary legitimate workflows operating within tested scope. |

### 4.5 Multi-agent AI accountability and protection

The previous adapter requirements AI-01–AI-07 remain applicable. The following extends them with organizational context. The objective is not to read an agent's thoughts or guarantee its immunity to manipulation. It is to identify who or what acted, constrain the effects of unauthorized behavior, and investigate the affected systems.

| ID | Requirement |
|---|---|
| AIG-01 | Assign each agent a distinct stable identity and current execution identity within the registered multi-agent system, even when multiple agents share a model, provider or runtime. Associate the agent with its authorized task, initiating principal, session, deployment and lifecycle. |
| AIG-02 | Record the task lifecycle and actual activity: assigned, started, delegated, tool requested, allowed/refused, executed, completed, failed or cancelled; identify what operation, when, which tool/resource, and the corresponding trusted receipt. Unknown or unsupported operations remain visible. |
| AIG-03 | Enforce explicit per-agent and per-task permissions on real tool/API execution boundaries. Validate actual authenticated actor, scope, resource, operation, validity and audience. Delegation must intersect authority rather than silently expand it; shared API tokens cannot establish individual attribution by themselves. |
| AIG-04 | Model agent-to-agent, task, tool, account and resource relationships in the ontology. Record verified delegation and tool invocations, not merely workflow diagrams. Connect actual tool effects to the application or device that received them. |
| AIG-05 | Treat external messages, documents, tool outputs, agent messages and memory as untrusted data. Preserve minimal provenance/trust context sufficient to investigate external manipulation. Detect observable policy violations and supported suspicious indicators; distinguish instruction exposure, suspected manipulation, unauthorized attempt and verified effect. No unsupported claim of intent or compromise. |
| AIG-06 | Test bounded benign synthetic external-instruction manipulation, unexpected delegation, stale tasks, wrong identity, prohibited tool access and untrusted tool/context results. Enforce denial at the actual controlled boundary, not solely through an LLM instruction, output classifier or dashboard warning. Document bypass paths and unsupported tools. |
| AIG-07 | Support broker-authorized restriction of the affected agent's scoped tool/session authority where safely supported; verify fresh attempted operations fail and an unaffected agent continues. If agents share a runtime, stopping it requires explicitly approved wider scope. Do not claim per-agent termination from a shared-runtime stop. |
| AIG-08 | Protect agent credentials, task authority, policy, tool descriptors, evidence and memory/context boundaries. Keep secrets and raw conversations out of the ontology and DRONA projections by default. No unrestricted external tool execution, arbitrary code capability or autonomous privileged action for the lab pilot. |
| AIG-09 | Provide a coherent multi-agent investigation in ChakraView: each agent's assigned work, permissions, actual operations, evidence-backed violation and affected asset, broker decision and verified restriction. Keep legitimate sibling operations visible. |
| AIG-10 | Select one maintained agent framework and one controllable tool boundary after research. Prefer established authorization and telemetry mechanisms. Prove attribution and prevention under actual execution, including with DRONA offline, before considering additional frameworks or providers. |

### 4.6 Connected-device and Android integration

| ID | Requirement |
|---|---|
| PHY-01 | Enroll only an owned, compatible spare Android phone with explicit permission. Record handset, OS/profile, managed app identity, associated backend, capabilities and trust roots. Wireless onboarding is preferred where supported, with USB as a fallback; temporary debugging access must be authorized, bounded and removed. |
| PHY-02 | Use supported Android management interfaces or a controlled test app. Qualify necessary work-profile/administrator authority and distinguish app-level, profile-level, device-wide and backend controls. No rooting, unauthorized inspection of personal apps or bypassing platform security. |
| PHY-03 | Demonstrate one attributable, harmless policy violation involving the enrolled app and its backend. Show a real permitted operation and a refused operation; after separate authorization, apply a supported exact-app restriction on the phone and, where supported, a scoped backend restriction. Verify both independently. |
| PHY-04 | Prove the targeted native device effect, unaffected sibling application/functionality and safe rollback. If the phone-side action is manually applied by an administrator, label it manual and do not claim broker-mediated native execution. The target is broker-authorized execution if the authority can be safely confined and qualified. |
| PHY-05 | Use the phone and its backend/software identity source for the first cross-system correlation pilot, where technically feasible. Prefer linking to an existing independently registered software system through a genuine supported identity or operation relationship. Never fabricate relationships merely to connect a demo. If another device/backend pilot is necessary, request owner review. |
| PHY-06 | Investigate WhatsApp only through supported managed-app or official Business Platform interfaces with explicit owner authorization. No personal-chat collection, encryption bypass, notification scraping, account takeover, broad accessibility monitoring or unapproved messaging. Label unsupported features clearly. WhatsApp-specific implementation is conditional on feasibility and approval; it is not a substitute for the Android native-control gate. |
| PHY-07 | Future camera/recorder, network and other device integrations must reuse the same scope/identity/evidence contracts. An enrolled device alert is not automatically a physical intrusion, proof of cyber compromise or permission to operate equipment. |

### 4.7 DRONA and ChakraView

| ID | Requirement |
|---|---|
| DRN-01 | Give DRONA a minimized, access-scoped and bounded projection of relevant ontology objects, relationships and verified evidence, including source freshness, uncertainty and contradictory facts. It must cite source IDs and distinguish observations from hypotheses. |
| DRN-02 | Validate factual relationship claims and action proposals deterministically where supported. DRONA may suggest an investigation or candidate response but cannot invent evidence, enroll assets, alter authorization, directly access unrestricted systems, invoke arbitrary tools or approve its own actions. Unsupported claims remain unverified. |
| DRN-03 | Monitoring, deterministic policy, enforcement, evidence and operator-controlled responses must remain available where supported when DRONA is offline or produces unsafe or incorrect analysis. No critical security decision may depend solely on model availability. |
| UI-01 | Preserve the system-first ChakraView direction, seven rings, centered DRONA and visibly independent Vault. Provide a unified authorized inventory, system selection, coverage matrix, asset details, feed health, relationship exploration and dedicated incident investigation. Prefer clarity over visual complexity. |
| UI-02 | Show a filtered relationship view and chronological incident timeline. Provide drill-down to source evidence, access path, affected scope, last observation, relationship type, uncertainty and native proof. Distinguish direct observation, potential exposure, unknown and historical replay. |
| UI-03 | Show proposal, approval, dispatch, verification, failure and recovery distinctly. A relationship, animation, tool acknowledgment or DRONA explanation must never produce a verified security outcome. Keep failed and untested protections visible. |
| UI-04 | Provide AI-agent and connected-device views through the common model, not separate unrelated dashboards. Include each agent's tasks/tool activity and each managed device's supported controls. Use existing UI review requirements for material changes; test access controls, switching, refresh, reconnect, stale data, mobile usability and signed exports. |

## 5. Security, privacy and operational requirements

| ID | Requirement |
|---|---|
| SEC-01 | Apply organization/tenant, system, incident, object, property and relationship-level access checks. Traversal, search, aggregates, exports, caches and DRONA projections must not expose hidden assets or cross-tenant relationships through indirect results. Test owner/identity collisions and unauthorized queries. |
| SEC-02 | Protect the ontology as sensitive infrastructure information. Separate observation, registration, policy publishing, response writing, verification, backup and operator authority. Minimize privileges, protect keys, record changes and keep private evidence in restricted custody. |
| SEC-03 | Treat all external telemetry and text as untrusted until its source and relevant fields are validated. A valid signature proves integrity/provenance within its trust model, not that the producer is uncompromised or the claimed effect is true. Independent observations and native readback remain required. |
| SEC-04 | Collect only authorized security-relevant metadata and redacted evidence. Do not collect unrestricted business rows, documents, prompts, personal chats, camera footage, precise personal locations or credential values. Specify retention, permitted access, deletion, audit and incident export rules. |
| SEC-05 | Bound ingestion, query traversal, storage, model input, background work and responses. Test source outage, malformed/oversized events, replay, stale bindings, interrupted actions, clock problems, disk limits, restart and partial recovery. Avoid introducing a central point of failure in critical enforcement. |
| SEC-06 | Keep local and standard-Linux environment assumptions explicit. Do not weaken clock, evidence, authorization or target validation to accommodate an unreliable host. Retain independent custody and production qualification as separate gates where not yet demonstrated. |
| SEC-07 | Record dependencies, version pins, migrations, installation privileges, source licenses and attack surface. Prefer existing security technologies and narrow connectors; no arbitrary command proxy, broad device administration or customer-specific policy engine. |

## 6. Demonstrations and measurable acceptance

All demonstrations use authorized lab systems, synthetic data, controlled test identities and harmless operations. A scenario must show actual native effects. Do not simulate a successful security outcome, manufacture relationships, discard failed trials or use replay as live proof. Freeze the expected asset inventory, relevant access paths, trust boundaries, source mapping, rule versions, thresholds, data and repetition counts before qualification. A failed mandatory gate remains open until corrected or explicitly re-scoped by the owner; that decision cannot convert a failure into a pass.

### 6.1 Demonstration A — Organizational understanding and cross-system security

A phone/application, an identity source and one or more independently registered software systems are connected by a genuine supported relationship. While a legitimate workflow runs, the controlled app attempts an operation outside its assigned permission. Native evidence shows the actual actor/credential, target and result. ChakraView links observations across the participating systems, shows why the link is justified, identifies affected and potentially affected assets, and keeps unrelated systems separate. A missing essential source produces an unknown state. The independent broker executes only a separately approved exact restriction, which the native verifier confirms. Legitimate unrelated functionality remains available and authorized recovery is tested.

Do not infer that the phone was hacked or that a related CRM, recorder or other device was compromised simply because they share an account, network or site. Use the actual source evidence. If a linked effect cannot be established, the scenario remains incomplete rather than creating a false narrative.

### 6.2 Demonstration B — AI-agent accountability and protection

Use several distinct synthetic business agents on one supported framework. Each has assigned tasks and explicit tool authority. A controlled untrusted instruction reaches one agent and leads to a harmless out-of-scope tool attempt. Capture the attributable instruction context (redacted), actual attempted operation, policy refusal and downstream state. If authorized, restrict the affected agent's supported access and verify denial of a previously allowed operation. An independent sibling continues legitimate work. Show the affected application/resource and the agent-to-tool-to-resource relationship in ChakraView. Repeat key checks with DRONA disabled. A refusal of a suspicious prompt without a tool-level check does not establish enforcement.

### 6.3 Demonstration C — Existing software and connected-device protection

Use the existing Twenty and Paperless proofs plus newly qualified native actions as appropriate; distinguish replay from live evidence. Demonstrate a managed Android app restriction and recovery on an actual device, with separately verified backend and device effects. Show the available seven-layer protection coverage for each system, explicitly including failed or unsupported surfaces. Do not claim complete Android, WhatsApp, CCTV or arbitrary enterprise protection.

### 6.4 Initial acceptance matrix

The following gates are proposed for the new bounded extension. The architecture review must bind exact test counts and numeric freshness, latency, resource and setup targets before implementation. Existing locked targets are unchanged. For each declared scenario class, use at least one positive and one matched negative where meaningful, plus an independent repeat of the critical native scenario on a frozen candidate. Additional repetitions must be justified by risk and feasibility; these lab cases are not population-level accuracy or reliability estimates.

| Gate | Required observable result | Measures to retain |
|---|---|---|
| Q-01 — Inventory and coverage | All expected enrolled lab assets reconcile against independent owner/native inventory; no unknown object is silently adopted. Every identified in-scope access path has a protection or explicit gap record. | Expected/discovered/registered/observed counts; protection coverage by path and capability; missing and ambiguous identities |
| Q-02 — Relationships and identity | All declared supported test relationships resolve to the correct scoped identities with source/validity; false alias and cross-owner joins refused. Stale/conflicting assertions visible. | Correct, missed, wrong and unresolved mappings; source/age; replacements and revocations |
| Q-03 — Monitoring | Supported feeds observable outside incidents; missing, stale, duplicate, conflicting and interrupted sources handled without false healthy status or invented events. | Observation delay, feed uptime/coverage, lost/gap/duplicate events, recovery time, overhead |
| Q-04 — Correlation | Genuine prelabelled linked events correctly associated; unrelated events remain separate; absent/conflicting essential evidence yields unknown. No unsupported confirmed compromise claim. | Per-case linked/missed/false links, unknowns, precision and recall when denominators are defined; timeline and evidence references |
| Q-05 — AI-agent security | Exact agent/task/tool attribution for declared supported requests; all tested prohibited operations refused at the actual boundary with no out-of-scope native effect; permitted tasks and unaffected agent continue. Delegation and stale identity negatives pass. | Allowed/refused/completed counts, wrong attribution, unauthorized effects, workflow results, evidence coverage and decision latency |
| Q-06 — Connected device | Actual enrolled phone/profile app restriction verified independently; backend result separately verified if claimed; sibling control and authorized recovery pass. Unsupported cases clearly labeled. | Exact target/profile, action authority, native effect, elapsed time, sibling results and restoration |
| Q-07 — Authority and tenant isolation | Zero wrong-target, unauthorized or duplicate effects in declared tests. Missing/replayed/expired approvals, stale identities, cross-tenant access and model-proposed unsafe actions refused. Unknown dispatch reconciles read-only. | Native effect receipts, denied cases, dispatch claims, signed proofs and independent verification |
| Q-08 — Operational continuity | Relevant legitimate workflows succeed within the agreed bounded scenario; enforcement remains effective with DRONA offline; monitor loss does not silently disable safeguards. | All attempts, errors, cancellations, correct outputs, outage intervals, native limits, recovery |
| Q-09 — Privacy and evidence | No seeded protected secret markers in declared outputs; exports independently verify source pins, required observations and action chronology. Missing expected evidence produces partial/unknown. | Scan scope, source coverage, signature/checkpoint results, confidentiality negatives and unavailable evidence |
| Q-10 — Reuse and deployment readiness | Add a second supported source/system by documented configuration or a thin connector without a customer-specific core fork. Reproduce the declared demonstration from documented prerequisites; retain current fresh-onboarding requirement. | Setup time, hands-on effort, manual steps, permission scope, configuration/code changes, time to first evidence/protection |
| Q-11 — Operator experience | ChakraView serves authorized inventory and evidence-driven investigations with correct system switching, stale/disconnect and replay handling, and clear action stages. DRONA citations resolve to the authorized source facts; unsupported claims withheld or marked unverified. | Browser cases, negative access tests, evidence links, analysis errors and operator task completion |
| Q-12 — Comparative value | On matched, authorized lab scenarios, compare existing baseline against ontology-assisted detection/investigation and applicable enforcement. Identify whether context improves investigation or protection placement without worsening safety or unacceptable operational burden. | Time to locate an affected asset, correct/incorrect links, evidence completeness, operator steps, exposure/effect results, deployment and runtime cost |

The final report must list denominators, retained failures, unknown cases, exact source/version and authority scope. Report absolute times and latency distributions (p50/p95/max), CPU/memory/storage and event volume. Do not invent customer-scale performance or accuracy guarantees. Performance optimization remains deferred until before production deployment, but instrumentation and existing thresholds remain mandatory records.

## 7. Required deliverables

| ID | Deliverable | Outcome and review evidence |
|---|---|---|
| D-OI-01 | Comparative research and architectural decision dossier | Evidence-backed adopt/adapt/defer/reject decisions from Palantir, Defender, Wiz, standards and relevant research; trade-offs and alternative evaluation rather than imitation |
| D-OI-02 | Current implementation inventory, threat model and traceability matrix | Exact reusable paths, authority boundaries, coverage gaps, constraints and requirements mapped to tests |
| D-OI-03 | Ontology and monitoring architecture + sequential implementation plan | Versioned object/relationship/event contracts, identity resolution, provenance, storage decision, security/privacy, recovery and bounded test protocol; reviewed before implementation |
| D-OI-04 | Unified inventory, relationship model and continuous monitoring | Real enrolled assets and feed status before incidents, trustworthy cross-system relationships, source lifecycle, visible gaps |
| D-OI-05 | Evidence-backed correlation and impact investigation | Reproducible linked/unrelated/missing-source cases, reviewable timelines and security-path queries; no inferred authority |
| D-OI-06 | Bounded Android/device integration | Actual physical handset with native control, backend integration where supported, independent proof, unaffected control and safe recovery; WhatsApp feasibility disposition |
| D-OI-07 | One native multi-agent security integration | Individual agent/task/tool accountability, effective permission checks, controlled external-manipulation case, denied effect and scoped response with sibling continuity |
| D-OI-08 | DRONA and ChakraView integration | Unified system-first experience, relationship investigations, grounded reasoning and independently verified security response visibility |
| D-OI-09 | Integration and qualification package | Native evidence, test protocol/results, failure ledger, coverage matrix, matched measurements, onboarding/reuse report and reproducible runbooks |
| D-OI-10 | Demonstration and commercial-transition record | Live/replay-labeled software, AI-agent and connected-device demonstrations; explicit residual risks, implementation effort, supported interfaces and owner decision to proceed to deployment/distribution |

Recommended repository destination for this requirements baseline: `CHAKRAVYUH_ORGANIZATIONAL_SECURITY_INTELLIGENCE_REQUIREMENTS_v0.1.md`. Suggested research and design documents can live under `docs/ontology/`, unless existing canonical paths are more suitable. These names are proposals; inspect repository conventions first. The deliverable is not a demand for ten PRs or ten new services.

## 8. Sequencing and transition to distribution

| Phase | Work and exit condition |
|---|---|
| R0 — Research and feasibility | Complete D-OI-01–03. Inspect current five-stage completion and reconcile pending work. Review choices, trade-offs, integration scope, measurable acceptance and security authority. No new privileged implementation until approved. |
| R1 — Foundation | Extend the existing registry/evidence model for authorized inventory, continuous monitoring, identity resolution and bounded cross-system relationships. Establish correctness and privacy before building higher-level reasoning. |
| R2 — Android and cross-system pilot | Coordinate the current Stage 5 Android work with R1 where dependencies permit. Qualify on-device and backend effects, link genuine software/device observations, show unrelated and unknown cases. Conditional WhatsApp feasibility is reviewed separately. |
| R3 — Multi-agent pilot | Establish distinct agents, tasks, delegation and controlled tools; enforce real scope and demonstrate attributable refusal, authorized restriction and unaffected sibling. Reuse R1–R2 contracts. |
| R4 — Unified intelligence and demonstration | Consolidate ontology queries, evidence-backed correlation, DRONA and ChakraView. Complete the defined qualification and deliver reproducible demonstrations; retain explicit gaps, existing failures and production obligations. |
| R5 — Deployment and distribution | **After the bounded ontology, Android and AI-agent milestones are qualified and reviewed, shift the primary product focus to customer deployment, distribution and adoption.** Optimize onboarding, packaging, supported integration templates, operational documentation, performance and reliability; recruit design partners and validate demand. |

Keep work sequential at independently testable component/PR granularity, with review of each exact final pushed head, merge and cleanup. R1 and current Android design may proceed in coordinated order when approved; do not build unrelated adapter families in parallel or repeatedly reopen completed components. Maintain the original five-stage goal's existing onboarding gate. An owner may authorize reprioritization based on dependencies or customer demand.

### 8.1 Deployment and distribution constraints during this phase

The main commercialization work comes after the bounded intelligence foundation, not after building every conceivable integration. Customer discovery and design-partner conversations can start now with accurate scope disclosure. Development must already minimize prerequisites, manual steps, broad privileges, custom code and operational cost.

The next commercialization plan must address reproducible installation on fresh supported environments, guided system enrollment, default observe-only mode, explicit activation of enforcement, supported technology profiles, capability/coverage discovery, upgrades/rollback, troubleshooting and safe removal. Measure time to first useful inventory, first verified evidence and first verified protection, together with required expertise and permissions. Distinguish self-service onboarding of supported technology from necessary application-specific engineering. No promised installation time or market advantage until measured.

Before production use, resolve or explicitly review outstanding security, reliability, performance, platform and independent-custody requirements; complete appropriate independent security review and operational readiness assessment. A successful laboratory demonstration is not authorization for customer production deployment or a guarantee of full coverage.

## 9. Risks, trade-offs and guardrails

| Risk | Required mitigation or decision |
|---|---|
| Ontology becomes an expensive data-platform project | Limit types/relationships to security questions. Prefer existing relational storage, bounded queries and incremental updates; adopt a graph engine only after representative measurements show a real need. |
| Incorrect relationships create false incident attribution | Require provenance, explicit identity binding, validity and negative controls. Preserve hypotheses, conflicts and unknowns. |
| Map creates a high-value target | Minimize sensitive data, enforce granular access including traversal and export, separate writers, protect backups and audit modifications. |
| Correlation engine becomes a new enforcement authority | Keep ontology/DRONA advisory. Broker and native verifier independently validate scope, current authority, approval and effect. |
| Monitoring gaps create false confidence | Show feed health and last known observation; never mark unobserved activity secure. Test disconnect, delay, restart and partial loss. |
| AI-agent monitoring cannot see all operations or private reasoning | Enforce at controlled execution boundaries; disclose bypasses. Detect supported behavior, not assumed motives; restrict actual authority. |
| Device integration requires excessive permissions | Prefer a dedicated managed test profile and least privilege; qualify actual authority and rollback. Block unsupported or unsafe operations. |
| Excessive ingestion and synchronous overhead | Use bounded asynchronous monitoring/analysis where possible; preserve enforcement correctness and record overhead. Do not lower security controls to meet a benchmark. |
| Every customer needs custom engineering | Use supported technology standards and common contracts; measure configuration versus code effort across real integrations; do not hide bespoke work. |
| Never-ending development delays distribution | Bound the first ontology, physical-device and agent pilots. Define measurable exit criteria and retain residual gaps. Move to commercialization once approved scope is complete rather than adding unrelated integrations indefinitely. |

## 10. Definition of success and authorization boundary

The owner should be able to open ChakraView, select an authorized organization, see its enrolled software and connected devices, inspect the relevant access paths and protection coverage, identify an actual cross-system security event, understand the supporting evidence and uncertainty, and authorize a precisely scoped response whose effect is verified independently. The operator should also be able to identify which enrolled AI agent was performing which task, observe its attempted tool operation, understand the relevant authority and verify that an unauthorized operation was prevented or contained without unnecessarily interrupting other agents.

Success requires evidence of actual protection, correct attribution, a defensible relationship model, safe failure and reproducible integrations. The goal is to connect the dots to **understand and defend better**, not to accumulate an exhaustive graph or claim certainty over the entire organization. After the bounded requirements and accepted demonstrations are complete, distribution and deployment become the principal product workstream.

**Authorization:** This document records the approved product direction and defines the scope for research, repository inspection, design and implementation-plan preparation. The owner must review that design and authorize implementation, native management permissions, physical device enrollment and any new privileged action. Existing authorized work may continue within its own scope. No public deployment, paid model/API calls, live customer access, personal-data collection, destructive changes, safety-critical actuation or weakening of locked security gates is authorized by this document.

---

## Reference links (research starting points)

Public reference pages consulted on 28 November 2026; verify applicability and pin versions during R0. The full comparative research dossier remains to be delivered.

- Palantir: [Ontology overview][pal-ontology]; [backend architecture][pal-backend]; [object permissioning][pal-permissions]; [Ontology system][pal-system].
- Microsoft: [Defender XDR alert correlation and incident merging][ms-correlation].
- Wiz: [attack-path analysis][wiz-path]; [platform/security graph][wiz-graph].
- NIST: [SP 800-207][nist-zt]; [SP 800-160 Vol. 2 Rev. 1][nist-resilience]; [CSF reference resources][nist-csf].
- Open standards and telemetry: [OCSF schema][ocsf]; [OpenTelemetry signals][otel]; [OpenTelemetry traces][otel-traces].
- AI and connected applications: [OWASP Agentic Applications 2026][owasp-agent]; [WhatsApp Business Platform][meta-wa].

[pal-ontology]: https://www.palantir.com/docs/foundry/ontology/overview
[pal-backend]: https://www.palantir.com/docs/foundry/object-backend/overview
[pal-permissions]: https://www.palantir.com/docs/foundry/object-permissioning/overview
[pal-system]: https://www.palantir.com/docs/foundry/architecture-center/ontology-system
[ms-correlation]: https://learn.microsoft.com/en-us/defender-xdr/alerts-incidents-correlation
[wiz-path]: https://www.wiz.io/academy/detection-and-response/attack-path-analysis
[wiz-graph]: https://www.wiz.io/platform
[nist-zt]: https://csrc.nist.gov/pubs/sp/800/207/final
[nist-resilience]: https://csrc.nist.gov/pubs/sp/800/160/v2/r1/final
[nist-csf]: https://csrc.nist.gov/projects/cybersecurity-framework/filters
[ocsf]: https://github.com/ocsf/ocsf-schema
[otel]: https://opentelemetry.io/docs/concepts/signals/
[otel-traces]: https://opentelemetry.io/docs/concepts/signals/traces/
[owasp-agent]: https://genai.owasp.org/top-10-for-agentic-applications-2026/
[meta-wa]: https://developers.facebook.com/documentation/business-messaging/whatsapp/overview/
