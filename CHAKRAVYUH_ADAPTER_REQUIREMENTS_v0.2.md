# CHAKRAVYUH — Reusable Adapter Requirements

**Version:** 0.2 — revised owner requirements for architecture review  
**Date:** 25 November 2026  
**Status:** Requirements draft; not an approved technical architecture or implementation authorization  
**Supersedes:** `CHAKRAVYUH_ADAPTER_REQUIREMENTS_v0.1.md` for proposed post-MVP adapter scope. Preserve the earlier version as history.  
**Scope:** Reusable protection of independently deployed software, multi-agent AI and connected physical systems. Preserve the demonstrated MVP baseline and its documented limitations.

## 1. Product objective

CHAKRAVYUH must evolve from protection of controlled demonstration fixtures into protection of independently deployed, interconnected systems. The unit of protection is a registered system with its services, workloads, identities, devices and resources—not merely an isolated container, process or AI agent.

Reuse the existing seven-layer security core, DRONA, independent policy and response broker, Vault, evidence pipeline and ChakraView wherever their existing contracts and security boundaries permit. The existing core is the foundation, not proof that every protection transfers to every new environment.

The next product milestone should establish three credible protection capabilities:

1. **Software systems:** complete multi-service applications running on Docker and, subsequently, Kubernetes.
2. **AI systems:** a multi-agent application whose individual agents, delegated tasks, permissions and tool operations can be accounted for and restricted at supported boundaries.
3. **Cyber-physical systems:** connected physical devices and their supporting software, beginning with an owned CCTV installation and its recorder/management application.

The five adapter families in Section 3 define the intended roadmap, not five simultaneous implementation commitments or prerequisites for speaking to customers and investors. Prioritize demonstrated protection and reusability over the number of integrations. Begin customer and investor discussions after the reusable Docker capability is validated on two distinct applications; use real demand to review the order of subsequent families.

## 2. What an adapter means

An adapter is an environment-specific integration that translates observations, resource identities, supported security operations and verification results between a protected environment and CHAKRAVYUH. It is not a separate security engine or a new source of enforcement authority.

Prefer reusable technology-specific adapters with customer-specific configuration: registered systems, permissions, policies, endpoints and supported actions. Build a new adapter or extend an existing one when a real environment requires a capability that is not supported. A customer deployment should not ordinarily require a fork of the security core.

An integration may provide observation, enforcement, verification, or a combination of those capabilities with properly separated permissions. It need not implement every operation. Multiple adapters may protect different aspects of the same system. For example, an agent application can use Docker for workload protection and an AI-agent adapter for tool-level accountability; a CCTV installation can combine network, camera and software adapters.

The intended logical relationship is:

```text
                   CHAKRAVYUH core
        policy | DRONA | broker | Vault | evidence
                            |
         Common, capability-aware adapter contracts
           /                |                \
     Software systems    AI systems      Cyber-physical systems
     Docker, Kubernetes  Agent tools     Network, CCTV
           \                |                /
       Registered systems, components and relationships
```

This is a conceptual requirements sketch, not an approved module layout, process topology or data-flow design. In particular, privileged actions follow the existing independent authorization boundary; adapters and the system map cannot authorize their own actions.

## 3. Adapter families and scope

| Family | Initial scope | Demonstration objective |
|---|---|---|
| Docker | One local Docker engine; independently deployed Compose applications; explicit system registration | Protect Twenty CRM and reuse the same adapter on Paperless-ngx. |
| Kubernetes | One owned local cluster; a bounded multi-service application; supported namespace and workload controls | Identify changing workload instances and demonstrate an authorized, verified containment outcome that accounts for controller reconciliation. |
| AI-agent security | One multi-agent framework and a controlled tool/API interface; individual agent and task identities | Show which agent attempted an unauthorized operation, block it at the supported execution boundary, and verify the result. |
| Network security | One owned test network; device/flow observation; one supported network-enforcement mechanism | Observe connected devices and independently verify a narrowly authorized network restriction. |
| CCTV | Two compatible IP cameras, a recorder and management software on an isolated lab network | Correlate software and device events, show an unauthorized access attempt or refusal, and demonstrate an authorized cyber restriction without claiming unsupported device-level protection. |

Docker is the only immediate implementation priority. Kubernetes, AI-agent, network and CCTV families must influence the extensibility review but are implemented in subsequent, individually qualified stages. Network observation and network enforcement are separate permission boundaries even though they are grouped into one family.

**Deferred:** dedicated cloud-provider integrations, Windows/Linux endpoint agents, virtualization platforms, broader identity/database/secrets integrations, other agent frameworks, industrial control protocols, UAVs and safety-critical equipment. Add a dependency integration earlier only when the selected pilot genuinely requires it. A full ontology engine, graph database, broad UI redesign and new security engine are not part of this roadmap.

## 4. Common architectural requirements

The following IDs retain the meaning of ADP-01 through ADP-12 from v0.1. New requirements extend, rather than replace, the security boundaries. Codex must inspect the actual repository and propose the smallest architecture meeting these properties. Reuse existing runtime interfaces and security mechanisms where appropriate; do not assume a new abstraction is required.

| ID | Requirement |
|---|---|
| ADP-01 | Register an explicitly authorized system and distinguish its resources from other systems on the same host or cluster. Preserve stable logical identities and bind actions to the exact current instance; handle unknown, ambiguous and changed identities safely. |
| ADP-02 | Separate observation from privileged enforcement. Observation must not grant broad control of the Docker daemon, cluster or equipment. Document actual permission boundaries; a read-only socket mount alone is not an authorization mechanism. |
| ADP-03 | Normalize observations and outcomes into consistent, versioned contracts compatible with the existing evidence pipeline. Preserve source identity, observation time, provenance, verification status and uncertainty. |
| ADP-04 | Discover or explicitly register components and necessary relationships. Distinguish observed, configured, inferred, stale and unknown relationships. Use the smallest relationship model needed; no full ontology or dedicated graph database is required. |
| ADP-05 | Declare which protections and actions each adapter actually supports and under which prerequisites. Unsupported, untested and unknown capabilities remain visible as such; never imply all seven layers automatically apply. |
| ADP-06 | Preserve existing policy, independent broker authorization, DRONA's non-authoritative role and exact-target checks. No adapter, agent, system map or UI may bypass the broker or authorize its own enforcement action. |
| ADP-07 | Verify actual native effects independently of an action's success message. Distinguish local workload termination, remote access loss, operation refusal, failure and unknown outcomes. Verify the selected target and authorized scope. |
| ADP-08 | Define safe behavior for unavailable sensors, stale observations, changed identities, unsupported actions, duplicate requests, interrupted operations and cleanup. Never affect resources outside the authorized scope. |
| ADP-09 | Prefer configuration and supported external integration over application-specific code modifications. Identify separately deeper application or identity-provider integration required for particular layers. |
| ADP-10 | Measure overhead using matched baseline and protected runs. Record response latency (including tails), CPU/memory, throughput, error rates and containment timing. Define thresholds from evidence and owner requirements rather than inventing production guarantees. Preserve all failed attempts. |
| ADP-11 | Make onboarding, configuration, permissions, supported versions and verification reproducible. Preserve the existing MVP baseline and historical evidence. |
| ADP-12 | Support future physical-system integrations without treating physical devices as ordinary containers. Safety-critical controls require separately approved interfaces, safety requirements and qualification; such controls remain out of scope. |
| ADP-13 | Support multiple adapters for one registered system without conflicting identity assignments, duplicated incident claims, privilege expansion or conflicting enforcement. Define ownership of observations and actions and report unsupported or inconsistent mappings. |
| ADP-14 | Separate the protected system's configuration from reusable adapter code. Document deployment effort, supported versions, permissions, and required changes. Provide an integration contract and conformance tests sufficient for future engineers to add an adapter without relying on undocumented demo assumptions. |
| ADP-15 | Limit collection and access to what is needed for the declared protection. Do not unnecessarily collect secrets, raw agent conversations, customer records or camera footage. Use redacted evidence and scoped access; preserve verification provenance and disclose unavailable evidence. |
| ADP-16 | Keep the current viewer's evidence and freshness semantics. Show adapter and system identity, supported capability, source, status and verified outcome. Allow only minimal viewer changes needed for the new integration; no redesign or simulated success. |

### 4.1 Common contract questions for architecture review

Astra should establish which of these concepts already exist, then propose how to express them with minimal changes:

- System registration, resource identity and current-instance binding.
- Source-aware observations, timestamps, freshness, provenance, error and unknown states.
- Capability declaration and prerequisites, including actions that an adapter cannot support.
- Authorization and enforcement handoff, idempotence and exact-target verification.
- Independent outcome readback and evidence export; distinction between an observed refusal and an inferred restriction.
- Multiple adapter composition, health, permission boundaries, configuration lifecycle and compatibility.

Do not force every adapter to implement all functions or build a universal plug-in runtime merely because future integrations are envisioned. An explicit, versioned internal interface may be sufficient. Do not choose a storage engine, framework or transport before inspecting current implementation needs.

### 4.2 Shared system understanding

Maintain enough information to know which applications, agents, identities and devices belong to a registered system, and their important dependencies. Begin with a minimal explicit asset/relationship model, possibly using the existing registry and ordinary tables. Add only the relationships required by actual use cases.

A communication link is not proof of a compromise, reachability, permission or ownership. Record the source and validity of each relevant relationship and represent conflicting or missing observations explicitly. The model provides context for investigation and impact assessment; it cannot broaden enforcement authority. The broker independently validates the current target, action and authorization.

Do not start a separate ontology project. Consider richer semantic modeling only if measured integration results show a specific gap that simpler models cannot address.

## 5. Initial software protection: Docker and Kubernetes

### 5.1 Docker — first implementation

- **First system:** [Twenty CRM](https://github.com/twentyhq/twenty), independently deployed using a pinned stable official Docker Compose configuration. Treat it as a customer application. Use synthetic business data, local-only access and an owned lab. Keep it separate from the CHAKRAVYUH repository and demonstration fixtures.
- **Second system:** [Paperless-ngx](https://github.com/paperless-ngx/paperless-ngx), or a reviewed genuinely different multi-service Docker application if there is a documented reason to change the selection.
- Verify normal functionality and establish a matched performance baseline before attaching CHAKRAVYUH. Record deployment, versions, dependency relationships, service identities and expected operations.
- First validate registration and observation, then authorized native enforcement and independently verified outcomes, then failure behavior and performance.
- Test correct instance selection, refusal of unauthorized actions, stale/substituted identities, idempotence and appropriate cleanup using controlled fixtures. Preserve unrelated resources.
- Demonstrate reuse of the same adapter across both applications. Record configuration differences and any additional application integration required, and whether the second deployment required generic adapter or core changes. Necessary generic improvements are acceptable if reviewed; application-specific core forks are not the objective.

Docker alone does not know application-level data permissions, session semantics or agent intentions. Establish the capability matrix for each layer. If deeper application, identity, database, or routing integration is required, label that prerequisite and propose only what the chosen scenario needs.

### 5.2 Kubernetes — subsequent software integration

Limit the initial scope to one owned local cluster and a defined namespace or equivalent explicitly registered boundary. Reuse the established common contracts and software protection tests wherever possible.

| ID | Requirement |
|---|---|
| K8S-01 | Identify logical workloads, controller relationships and current instances. Account for replacement and rescheduling; names alone do not establish instance identity. |
| K8S-02 | Use narrowly scoped permissions. Separate read-only observations from broker-mediated enforcement. Document the actual cluster and networking prerequisites. |
| K8S-03 | Define containment semantics with controller reconciliation in mind. A deleted or replaced pod is not by itself proof that protected access remains denied. Verify the authorized outcome using supported native controls. |
| K8S-04 | Validate supported positive, refusal, stale-target, recovery and performance cases against a multi-service application. Do not claim network policy enforcement unless the selected networking implementation supports it and the actual effect is verified. |

Multi-cluster deployments, managed-cloud support, broad admission control and enterprise availability guarantees are deferred unless an actual pilot justifies them.

## 6. AI-agent system protection

**Objective:** Protect an entire multi-agent system while maintaining accountability for each agent. Detect observable policy violations and suspicious activity, prevent supported unauthorized operations, and contain or revoke the appropriate agent's access when authorized. Do not claim the ability to read intentions or guarantee that no agent can ever be manipulated.

Start with one agent framework, one controlled tool interface and a small set of agents performing distinct legitimate tasks. Prefer existing model/runtime capabilities and reuse Docker or Kubernetes protection for their workloads. Select the framework after inspecting available integrations; do not build support for every model provider or agent framework.

| ID | Requirement |
|---|---|
| AI-01 | Assign each agent a distinct, attributable identity within the registered system. Record task/session and execution context, parent/delegated activity when available, and actual tool identity. Avoid conflating all agents using the same model or runtime. |
| AI-02 | Define explicit per-agent, per-task permissions for supported tools and resources. Validate effective permission at the execution boundary. Delegation must not silently broaden permissions; attribution alone does not authorize an action. |
| AI-03 | Observe supported tool requests, tool results, delegation and security-relevant events. Distinguish an instruction received from an operation attempted, permitted, refused or completed. Preserve trustworthy evidence without unnecessary prompt or secret collection. |
| AI-04 | Test bounded, harmless external-instruction manipulation and unexpected out-of-scope actions in owned synthetic workflows. Detect what available evidence supports; a suspicious prompt alone is not proof of compromise, and prompt-injection detection is not guaranteed. |
| AI-05 | Enforce restrictions at a real controlled tool/API boundary and verify refusal or effect independently. Document bypass paths and unsupported interfaces. Do not claim protection of operations that can bypass the controlled interface. |
| AI-06 | Support broker-authorized restriction or revocation of the affected agent's scoped access, or exact-runtime containment where supported. Distinguish tool restriction from stopping a shared runtime, and verify scope and effect. DRONA remains non-authoritative. |
| AI-07 | Test normal operations, prohibited requests, incorrect identity, unexpected delegation, stale task/session context and unavailable enforcement. Report per-agent attribution, actual blocked operations, legitimate workflow impact, latency and evidence coverage. |

**Initial demonstration:** A multi-agent business workflow with a controlled, harmless malicious-instruction test. Show the affected agent, the attempted unauthorized tool operation, an actual enforced refusal and corresponding evidence. Include legitimate allowed operations and an unrelated agent or task as controls. No real secrets, uncontrolled external tools, public systems or paid inference without separate approval.

## 7. Network and CCTV protection

Physical-system protection in this phase means cybersecurity of connected equipment and the software/network infrastructure surrounding it. Physical intrusion or tampering alerts may be collected when supported, but they are not automatically cyber incidents. CHAKRAVYUH is not a physical intervention or safety-control system.

### 7.1 Network security

| ID | Requirement |
|---|---|
| NET-01 | Collect security-relevant device and communication observations through a bounded, authorized network integration. Prefer existing telemetry and passive observation where appropriate; disclose what the sensor cannot see. |
| NET-02 | Associate observations with verified device/service identities and registered systems. Do not equate an IP address, MAC address or observed flow with authoritative ownership or authorization. Account for stale and incomplete mappings. |
| NET-03 | Keep observation separate from privileged enforcement. Use one supported network-control interface and the existing broker for explicitly authorized restrictions. Independently verify permitted and refused traffic at the appropriate boundary. |
| NET-04 | Test matched allowed/refused operations, identity ambiguity, unavailable telemetry, unsupported actions and owned cleanup. Measure observation and enforcement overhead and document limitations, including encrypted traffic and incomplete coverage. |

Use a dedicated owned test network. No scanning, enforcement or collection on unrelated networks. Do not introduce broad firewall authority or unrestricted cross-network access merely for integration convenience.

### 7.2 CCTV and combined software/physical protection

| ID | Requirement |
|---|---|
| CCTV-01 | Integrate two compatible owned cameras, a recorder and its management application. Prefer standard interfaces (e.g. ONVIF) and existing supported device audit/health events rather than writing camera firmware or video analytics. |
| CCTV-02 | Identify which devices and software belong to the installation and associate relevant account, recording and communication observations with their actual sources. Distinguish supported camera events from claims inferred by CHAKRAVYUH. |
| CCTV-03 | Demonstrate an observable unauthorized access attempt or protected-operation refusal using synthetic accounts and owned equipment. Where supported, correlate device and management-application evidence and verify a broker-authorized cyber restriction. Do not claim detection of every camera compromise. |
| CCTV-04 | Check legitimate recorder/device functionality and the impact of restrictions. Preserve unrelated equipment and distinguish connectivity loss, device tampering and cyber compromise. Avoid unnecessary video collection. |
| CCTV-05 | Reuse the common core, network integration and software adapter where applicable. Document what is genuinely device-specific, which of the seven layers apply, what is unsupported and what would require additional qualified integrations. |

Do not issue commands that control safety-critical equipment or physically intervene. No operational UAV, flight-control, weapons, industrial-control or life-safety system integration in this milestone. Future physical-system work requires separate scope and safety validation; simulation or an authorized lab comes first.

## 8. Layer applicability and claim boundaries

The following is a **candidate integration mapping**, not a verified capability matrix. Astra must trace the actual seven-layer implementation and prerequisites for every selected environment. Vault remains separately identified.

| Existing layer | Candidate integration areas to assess |
|---|---|
| Poisoned Treasury | Application, identity, data and secrets boundaries; no assumption synthetic data is supported by arbitrary applications. |
| Escape Barrier | Docker, Kubernetes, supported network restrictions and authorized reachability controls. |
| Pressure Shield | Native workload resource controls, application/agent operation limits where supported. |
| Trap Chamber | Supported disposable runtime isolation and exact-instance lifecycle control. |
| Hall of Mirrors | Application routing and controlled deception; likely additional integration prerequisites. |
| Rotating Gates | Supported credential/session renewal and revocation with native verification. |
| Silent Watchman | Source-aware telemetry, event provenance, integrity and verified outcome evidence. |

For each family and selected system classify each layer as **supported and verified**, **supported but unverified**, **additional integration required**, **unsupported**, or **unknown**. A planned integration is not a working capability. Do not weaken the existing architecture to make a layer appear available.

## 9. Validation and measurable results

Use controlled, authorized scenarios with explicit expected positive and negative outcomes, synthetic data and reproducible configurations. Record the exact source, adapter and application versions, environment, permissions, targets and every attempt. Retain original failed tests and limitations. A later successful result does not erase an earlier failure.

| Measure | What the plan must establish |
|---|---|
| Integration effort | Time and manual steps to register a system; required configuration and code changes, particularly for the second application. |
| Coverage | Registered components and supported protections; observation blind spots and prerequisites; distinguish direct observations from inference. |
| Protection effectiveness | Which declared prohibited operations are actually refused or contained; exact scenario, denominator, native effect and independent verification. |
| Attribution and containment accuracy | Correct system, resource and agent identity; distinguish actual selected effects from unrelated outcomes. Zero wrong-target or unauthorized effects is required in the declared tests. |
| Availability and correctness | Legitimate expected responses and disruption during response; report failures, including successful transport with incorrect content. Do not claim uninterrupted service without evidence. |
| Performance overhead | Matched baseline vs protected runs: latency (including p95 and maximum), throughput, CPU/memory and errors; record observation, approval, enforcement and verification times separately. |
| Evidence quality | Traceability to actual observations and native effects, independent verification, and explicit partial/unknown states. |
| Safe failure and recovery | Behavior with stale data, permission refusal, missing telemetry, unavailable enforcement and interruption; verify owned resources and cleanup. |

Propose bounded repetition counts, workload definitions and measured thresholds before implementing acceptance tests. Do not invent customer-scale throughput or production SLAs. Retain the original MVP acceptance conditions and unresolved limitations as historical facts; define new adapter-specific acceptance criteria separately. In particular, the reported intermittent HTTP 503 must not be silently reclassified as resolved. New adapter testing should characterize reliability without reopening unrelated MVP development.

## 10. Development sequence and investor milestone

| Stage | Deliverable / exit evidence |
|---|---|
| 1 | Architecture review: inspect the existing core and adapter-like code, identify fixture coupling, propose a minimal common contract and prioritized implementation plan. Owner approves before implementation. |
| 2 | Docker: deploy Twenty independently; establish baseline; implement/reuse observation and authorized enforcement; validate on Twenty and Paperless-ngx with a measured reuse report. This is the first substantive customer/investor milestone. |
| 3 | Kubernetes: one local cluster and registered multi-service application; verify scoped containment and workload identity/reconciliation semantics. |
| 4 | Multi-agent AI: one framework and controlled tool boundary; demonstrate per-agent attribution, restricted permissions and a verified denied operation. |
| 5 | Network: owned-network observation and separately authorized enforcement, with verified allowed/refused operations. |
| 6 | CCTV: two real cameras and their recorder/management software, demonstrating combined software and connected-device cybersecurity. |
| 7 | Consolidate investor evidence: show verified outcomes, integration effort, performance, limitations and future supported expansion paths. This is not a mandatory deadline for beginning commercial discussions. |

Proceed sequentially and qualify each stage before expanding. Review prioritization against actual customer demand; stages 3–6 may be reordered with owner approval where dependencies permit. Do not build all five families in parallel, and do not delay the first customer discussion until all five are complete.

Target three concise investor demonstrations once the corresponding capabilities are verified:

- **Enterprise software:** same reusable core/adapter approach protecting real independently deployed applications, with Docker and Kubernetes claims limited to tested environments.
- **Multi-agent AI:** several agents, individual accountability, and a verified refusal of an out-of-scope operation after a controlled external-instruction test.
- **Cyber-physical security:** real cameras and supporting software, correlated observations and verified authorized cyber restrictions.

Present only demonstrated capabilities as working. Distinguish a live result, historical replay, scoped lab validation and planned integration. State limitations and required customer-specific integrations plainly. A customer's requirement for another technology should lead to a scoped feasibility assessment, not a promise that all protections can immediately be delivered.

## 11. Required design review deliverables

Before implementation, Astra/Codex must inspect the actual repository, architecture records, runtime adapters, Docker integration, broker, registry, policy, evidence pipeline, tests, issue records and MVP constraints. Identify reusable code and fixture-specific coupling with exact source references. Do not assume the earlier demonstration had no adapter functionality or that its implementation is already a reusable adapter.

Prepare two concise Markdown documents, using existing canonical records where appropriate:

1. **`docs/adapters/ARCHITECTURE.md`** — current architecture, what can be reused, proposed minimal interfaces and security boundaries, registration/configuration, capability declaration, common evidence and verification contracts, system relationship model, and compatibility with the five future families. Include a seven-layer capability matrix for the initial Docker scope and a clearly provisional mapping for later families.
2. **`docs/adapters/IMPLEMENTATION_PLAN.md`** — staged work, exact source changes proposed, independently deployed Twenty and Paperless-ngx baselines, positive/negative cases, benchmarks, native qualification, review points and measurable exit criteria. Cover future families at roadmap/interface level; plan immediate implementation in detail only for Docker.

Identify required owner decisions, dependencies, risks and trade-offs. Estimate relative effort and explain any proposed core changes. Prefer existing interfaces and tools, and avoid building an extensive abstraction before it has two real integration users. Keep requirements, design decisions and evidence distinct.

### Reference starting points for the design review

Use current official documentation and relevant technical standards. These links are research starting points, not mandates to adopt any particular tool or architecture. Verify version applicability and actual enforcement behavior during design and implementation.

| Reference | Why it matters |
|---|---|
| [Docker Engine security](https://docs.docker.com/engine/security/) | Daemon access and runtime trust boundaries. |
| [Protect access to the Docker daemon](https://docs.docker.com/engine/security/protect-access/) | Privileged interface and access separation. |
| [Docker Compose documentation](https://docs.docker.com/compose/) | Independent deployment and multi-service identity/configuration. |
| [Twenty CRM](https://github.com/twentyhq/twenty) / [Paperless-ngx](https://github.com/paperless-ngx/paperless-ngx) | Official application repositories and deployment documentation. |
| [Kubernetes RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) / [Network policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/) | Scoped permissions and networking implementation prerequisites. |
| [OpenTelemetry Collector](https://opentelemetry.io/docs/collector/) | Reusable observation integrations; not enforcement authority. |
| [OWASP GenAI Security Project](https://genai.owasp.org/) | Agentic threats, prompt injection, tool misuse and permission risks. |
| [Model Context Protocol specification](https://modelcontextprotocol.io/specification/) | Candidate controlled tool integration; not a guarantee of authorization coverage. |
| [ONVIF profiles](https://www.onvif.org/profiles/) | Camera interoperability and supported device capabilities. |
| [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final) | OT security, operational reliability and safety constraints. |
| [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework) | Asset and risk-management context. |

**Authorization boundary:** This brief authorizes architecture inspection, relevant research and preparation of the proposed architecture and implementation plan only. It does not authorize deployment or implementation, changes to security authority boundaries, new broad remediation, public hosting, paid runtime inference, physical hardware testing or full ontology development. Subsequent implementation starts with separately approved Docker work. Preserve the completed MVP recording and demonstrated baseline; do not reopen them for speculative integrations.
