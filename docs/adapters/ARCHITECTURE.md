# Reusable adapters for registered systems

**Working architecture approved by owner · 25 November 2026. Scoped Docker reuse MVP measured on two apps.** One local Docker Engine integrates independently deployed Twenty CRM and Paperless-ngx through whole-system registration, signed observation and one explicitly authorized workload stop. D1–D6 component results show three native stop/recovery trials per app and complete paired read cohorts on the same production/shared build. [Two-app evidence and effort](PAPERLESS_REUSE.md) records qualification limits and final PR review/merge. Genuine intrusion detection, larger proposed application cohorts and full product acceptance remain open. The layer table retains its original design-baseline classifications; current qualified primitives are reported separately.

The design baseline is repository commit `f2e03769bcc890628aaff5d8297b9b15aa662ce4` and the supplied v0.2 brief, SHA-256 `14a671698fb447a8dcb228270f60634b37f57ff1db01fc973cb48a93c3f3230d`. The brief proposes post-MVP capabilities. The locked PoC, seven layers, independent Vault, two containment outcomes and original acceptance denominators retain their own contract. [Adapter requirements](../../CHAKRAVYUH_ADAPTER_REQUIREMENTS_v0.2.md) · [Locked specification §§4, 9, 22–25](../../CHAKRAVYUH_Final_Product_Spec_v1.0.md) · [Decision register](../../CHAKRAVYUH_Spec_Lock_and_Decision_Log_v1.0.md) · [Docker implementation plan](IMPLEMENTATION_PLAN.md)

The same Chakravyuh core serves software and connected physical systems. The
owner sets the access rule. An adapter observes access or carries out an
approved action where it can take effect. A separate check verifies the
result before ChakraView shows a verified block. For software that point can
be an application permission. For the physical pilot it is the network path
to one service on the OPPO. Each additional device needs its own evidence.

The [consolidation report](CONSOLIDATION_REPORT.md) tracks the later guarded
Twenty and Paperless broker integrations. The current Stage 5 phone
demonstration uses the network adapter boundary below. The phone is the
destination for an inbound connection from a separate test source. Gateway
enforcement and independent observation remain unqualified.
[Stage 5 scope](ANDROID_INBOUND_PROTECTION.md)

## Owner decision on 25 November 2026

The owner approved this working architecture, the six-package Docker plan,
`WORKLOAD_INSTANCE_STOPPED`, the opt-in broker policy and restricted Docker
host integration for owned labs. The existing authority and historical outcome
contracts retain their predicates. The initial suspension exercise demonstrates
reusable authorized containment. Real-intrusion detection remains unqualified
by that exercise. A genuine, evidence-backed security event and
verified response on an independently deployed application is the next
functional objective after two-application Docker reuse. Its signal and
attribution will need a separate, concrete scenario and qualification.

Qualification should stay proportionate to the MVP. Prefer focused automated
checks for parsing, state transitions and deterministic refusals. Retain native
verification of security effects, exact identity, authorization boundaries,
failure handling and performance. Kubernetes, multi-agent AI, network and CCTV
compatibility remains part of the interface review. D1 is authorized now, with
deployment results and baseline measurements returned before D2 begins.

## What transfers from the existing system

| Existing path and entry point | Reuse | Coupling that matters to a new system |
|---|---|---|
| [runtime.py](../../chakravyuh/runtime.py), `preflight`, `load_manifest`, `ensure_owned`, `compose` | Linux/cgroup checks, subprocess deadlines, private manifest and ownership-check patterns | Bootstrap owns a checkout-local project, instance labels, UID and Compose files. Its command runner has broad daemon access. An independently managed stack needs its own enrollment and lifecycle owner. |
| [supervisor.py](../../chakravyuh/supervisor.py), `Supervisor.validate/execute/verify`; [guarded_target.py](../../chakravyuh/guarded_target.py), `register`, `GuardedWorkloadSupervisor` | Finite action surface, immutable descriptor, fresh native identity and state checks | Trap requires its controlled-agent slot. Guarded workloads require an Escape Barrier namespace, exact guard/workload identity, restart disabled, dropped capabilities and expected UID. Both guarded actions can stop the workload. Neither implements general network-only isolation. |
| [Third-party overlay](../../runtime/thirdparty-compose.yaml), [thirdparty_lab.py](../../chakravyuh/thirdparty_lab.py), [exhibition_thirdparty.py](../../chakravyuh/exhibition_thirdparty.py) | Native readback, sibling workflow checks, controls and cleanup evidence | Juice Shop occupies `business-b`, uses image-specific writable mounts and a readlink shim. `business-a` serves the protected synthetic records. The runner relays the Treasury request. This qualifies an existing guarded slot, with no deployment discovery or native identity integration for a customer application. [Native evidence and retained failures](../thirdparty-containment.md) |
| [response_broker.py](../../chakravyuh/response_broker.py), `register_target`, `ingest`, `_context`, `approve`, `execute`, `reconcile` | Policy-bound intent hash, separate expiring operator signature, durable claim before side effect, signed journal, reconciliation after a lost reply | Policy v3 accepts finite Treasury event kinds, checks family/principal/epoch against the live session registry, and revokes the family even on a runtime stop. Verification checks revocation, denied protected access and fenced resource handles. An ordinary Docker service has none of those session semantics. [Policy v3](../response-approval-policy-v3.md) |
| [authorization.py](../../chakravyuh/authorization.py), [authorization.rego](../../policy/authorization.rego), [sessions.py](../../chakravyuh/sessions.py), [resource_access.py](../../chakravyuh/resource_access.py) | Deterministic per-operation authorization, server-side revocation and independent handle-fencing contracts where integrated | Routes, subjects, resource grants, database operations and Vault issuers belong to the testbed. A CRM login or document token cannot be mapped to a CHAKRAVYUH family by matching names. |
| [evidence.py](../../chakravyuh/evidence.py), `Recorder.append` and `verify`; [evidence_server.py](../../runtime/evidence_server.py); [decision_log.py](../../chakravyuh/decision_log.py), `DecisionLog` | Canonical encoding, pinned Ed25519 keys, ordered signed entries, private transactional storage, checkpoint/tail checks. Collector authenticates producers by mTLS. | Collector fields require known HTTP statuses, resources and subjects. An Engine lifecycle transition cannot truthfully fill that schema. A separately validated, domain-bound stream fits the existing incident export. |
| [incident_report.py](../../chakravyuh/incident_report.py), `Source/build/verify`; [operator_native.py](../../chakravyuh/operator_native.py), `NativeReport`; [dashboard.py](../../chakravyuh/dashboard.py), `DashboardView`; [web/app.js](../../web/app.js) | Signed multi-source reports, pinned keys/tails, incident-scoped viewer and action history | NativeReport constructs collector and Trap sources unconditionally. The legacy dashboard maps stream names to layers. At the design baseline its action card had two outcome explanations; D4 now supplies AdapterReport with its own source set and the explicit third workload-stop mapping. |
| [drona.py](../../chakravyuh/drona.py), `Source`, `Drona`, `request_actions`; [contain_first.py](../../chakravyuh/contain_first.py), `evaluate` | Bounded redacted evidence projection, offline operation, advisory proposals | Recommendation and source vocabularies are finite. The contain-first predicate consumes specific signed fixture facts. External lifecycle events enter the viewer directly. Any DRONA summary needs a reviewed allowlisted projection. |

The PA-29 presentation used a live operator exercise with offline DRONA and a labeled historical seven-layer replay. At merged `5ec496f`, the first of three rehearsals returned 62/63 correct ordinary responses, including one HTTP 503 before containment. The two diagnostic repeats returned 64/64 and 63/63. The issuing service remains unknown. The existing recording and replay stay historical. Both the frozen Juice Shop acceptance and full v1.0 remain open. [Presentation decision](../../pending_answers.md#pa-29--public-mvp-presentation-format-v1-24-november-2026) · [Availability record](../../LIMITATIONS.md#ordinary-request-availability-in-the-pa-29-presentation) · [Issue register §§M–N](../../CHAKRAVYUH_Demonstration_Issue_Register_v1.4.md)

## Registration, identity and composition

An owner-controlled, versioned registration is the root of scope. Use private configuration and small relational records in the broker's existing SQLite technology. Keep mutable inventory separate from protected owner bindings. A registration names a local engine identity and endpoint, system ID, allowed logical components, declared relationships, pinned source keys and roles, eligible capabilities, verification controls and configuration revision. Store credential references only. Validate a bounded schema and provision through a local owner entry point. The dashboard, observer and protected application have no registration interface.

| Record | Required binding and example |
|---|---|
| System and component | Generate a stable system ID once. Component keys are system-scoped, e.g. `twenty / server` and `paperless / webserver` as display aliases. Inventory may include a database, queue, network or storage reference without granting an action on it. |
| Current instance | Bind engine identity, full native object ID, owner-issued deployment ID, Compose project/service, image ID and pinned image digest, generation, native start identity and a digest of the approved non-secret runtime fields. Record replica count and any replacement. IP, hostname, PID, tag and service name individually confer no authority. |
| Relationship | Store subject, a finite relation, object, source/evidence ID, provenance (`configured`, `observed`, `inferred`), observed time and valid-until. Begin with `part_of`, `depends_on`, `attached_to`. A Compose dependency is configured. An inspected network attachment is observed. Neither proves traffic, permission or compromise. Mark expired, missing and conflicting facts stale, unknown and conflicted respectively. |
| Ownership of an operation | Exactly one registered writer per physical target and effect. Index the native identity across registrations, so aliases and two adapters cannot claim the same workload independently. Overlap is observation-only until an owner resolves it. An agent tool restriction can coexist with Docker workload control; a request that would stop other agents on the same runtime needs its own explicit scope. |

For Docker, the deploying owner supplies a scoped manifest of exact IDs from the owned project, a distinct owner label and the expected services. The host verifies IDs against Engine and checks the manifest against the owner's signed registration. Labels help detect mismatch. Copying them cannot enroll a new object. Unknown replicas and replacements remain observable only after scoped owner inventory refresh. Replacement, restart, scale, reconfiguration, rekey or unenrollment retires affected bindings and invalidates pending authority. New grants require explicit owner binding with a monotonically increasing revision. Retain old bindings, keys and journals for verification. Use one transaction for an active-revision change and stale-intent marking. A shared dependency stays read-only unless separately and unambiguously registered.

## Common internal contract

Use closed versioned Python records and explicit constructor wiring. An observation-only adapter implements only the first two rows. The operational boundary follows the existing supervisor method names. There is no dynamic plug-in loader, central relationship engine, new queue or general command transport. Customer variation belongs in validated configuration and application-level test workflows.

| Contract | Inputs and result |
|---|---|
| Registration and capabilities | `describe(registration)` returns schema/adapter version, technology versions, scope, observe/execute/verify roles, finite capabilities, required evidence, allowed resources, prerequisites, health and qualification evidence reference. Distinguish implemented support, native qualification and current availability. Unknown versions/fields or absent prerequisites disable the affected operation. |
| Observation | `observe(binding)` emits a closed event with system, adapter, component, current binding digest, source role/key, native event or sample ID, sequence, source and receive times, correlation, provenance, measurement and uncertainty. Record gaps, duplicates, future clock values and permission failures explicitly. The native source and the process signing its projection are identifiable separately. |
| Broker intent and dispatch | An intent references the registration revision, exact target, named effect and evidence digest. Only the broker validates eligibility and approval. The executor implements `validate` and `execute` against an owner-resolved descriptor and a one-use broker dispatch. It accepts no arbitrary endpoint, selector, executable, Docker arguments or caller-supplied verification code. |
| Independent verification | A read-only verifier implements `verify`. It returns the exact binding, request ID, independent checks with expected/observed values, time, source and receipt references, observed scope and residual uncertainty. The broker checks the complete required fact set for that action and owns the result label. Missing receipts cannot be represented by an empty set of passing checks. |

Each capability has an evidence owner and one broker action owner. Multiple observers can corroborate a single occurrence. Identical redelivery under the same authenticated source and sequence counts once. Different content at that sequence marks the stream conflicted. Bind corroboration to an incident and one broker request. Matching time, IP, correlation or model inference alone cannot join two incidents or expand scope. The registered writer holds one durable in-flight mutation per canonical native target across all aliases and overlapping windows. An unresolved dispatch holds that reservation through reconciliation. A consumed rule/window cannot dispatch twice, even when a new request cites different evidence.

For example, an owner can register the Paperless webserver as eligible for a stop, and its database as observable only. An inspected attachment and a configured dependency may both point to the database. Neither authorizes a database stop. If a second adapter sees the same webserver, it cites the existing component ID. A conflicting assertion about its owner suspends action eligibility until resolved.

## Docker privilege and action boundary

**One privileged integration point.** Run a small owner-controlled host helper against the explicitly pinned local Docker endpoint. Docker daemon access has host-level consequences. Only this helper and the existing trusted deployment owner have daemon access in the pilot. Observer, broker, verifier client, UI, DRONA and applications have no Docker socket, Docker-group membership, daemon credentials or fallback host endpoint. A socket mounted read-only still permits sending API requests. Use local Unix sockets with OS-separated identities and peer checks, or equivalently isolated clients with distinct credentials tested on the actual host. [Docker Engine security](https://docs.docker.com/engine/security/) · [Docker daemon access](https://docs.docker.com/engine/security/protect-access/)

The read interface accepts enrolled binding references and returns allowlisted state, restart policy, timestamps and scoped counters. The verifier takes its own fresh read through that interface. Only the broker identity can deliver a signed, short-lived dispatch to the mutation interface. The helper checks issuer, audience, expiry, revision, full target, effect and single-use claim, then permits only stop-by-full-ID with the registered grace period. Limit input size and rate. Reject raw API paths, generic proxies, inspect dumps, arbitrary event filters, logs, exec, create, removal, host networking and volume access. Avoid ambient Docker contexts. The helper's underlying credential is broad: compromise of it, the daemon or deployment owner exceeds this lab guarantee. Native readback shares Engine as a trust root; the external application probe adds a distinct source.

**Approved pilot policy, implemented in D3.** The independent broker has one opt-in profile, `stop_registered_workload`. Exercise a declared operating rule: a specified instance of the owned test application must be stopped during an owner-registered suspension window. A trusted, fresh observation of that exact instance still running inside the window supplies evidence of the policy mismatch. The rule, evidence and separate operator approval must all match. This demonstrates response to an observable workload-policy violation. It supplies no attribution of compromise or application-user activity. The default is observe-only. The owner approved the opt-in profile as working direction on 25 November. D3 implemented it after D1; D5/D6 qualified owned application grants in the scoped MVP cohorts.

1. Broker checks the active owner binding, finite rule, window, signer role, source domain, evidence freshness and absence of competing claims. It binds policy ID, system, revision, effect, binding digest, window and evidence into the request ID. Recheck at approval and dispatch. The signature covers the request, policy and expiry. A changed owner policy or clock uncertainty closes eligibility.
2. Persist the dispatch claim before calling the helper. At the helper, durably consume the same ticket once, including across restarts. Serialize with owner lifecycle changes. Reinspect the running object, image, start identity, restart policy and membership immediately before acting. Docker stop addresses a container object and has no compare-and-stop condition on its process generation. Qualify only a disposable target with restart disabled, one lifecycle writer, one replica and no reconciling controller during the window. If exclusive lifecycle cannot be established, keep observation only. [Engine stop API, tagged Moby schema](https://github.com/moby/moby/blob/v28.4.0/api/swagger.yaml#L7992-L8029) · [Docker restart behavior](https://docs.docker.com/engine/containers/start-containers-automatically/)
3. The verifier requires a pre-action running/reachable control, a broker-linked dispatch and native lifecycle transition for the same container, fresh inspection showing `exited`, `Running=false`, PID zero, and a failed formerly successful direct operation. Check a reachable independent positive control, selected siblings and replacement inventory over the declared sample window. Bound the result to that instance and time. A timeout, missing object, HTTP failure or zero exit status from the tool alone gives insufficient evidence.
4. Emit `WORKLOAD_INSTANCE_STOPPED` only for the complete proof. Preserve `refused`, `failed`, partial and `unknown` with dispatched/effect facts separately. A refused broker proposal is evidence of a refusal. A remote credential cutoff still needs v3's real revocation and positive-control denial/fencing evidence. The existing `AGENT_INSTANCE_TERMINATED` and `INTRUSION_NEUTRALIZED` labels keep their original predicates.

Use a distinct policy hash, database namespace/file, signing domain and outcome validator for external intents. Share the broker's request/approve/claim/journal lifecycle, with explicit policy-specific context, dispatch and reconciliation. Preserve v3 storage and source verification byte-for-byte. Do not synthesize Treasury observations, invent session families, waive handle fencing on v3, or let a manifest select a validator. On timeout or crash after a durable claim, reconcile from readback only. If the effect or its attribution cannot be reconstructed, preserve the attempt as unknown. A later authorized recovery gets its own identity. Stop-only capability confers no start, reset or cleanup authority.

## Evidence, privacy and presentation

Use a dedicated `DecisionLog` stream per enrolled source role and incident with a new signing domain and closed, bounded payload. A source key is pinned out of band at enrollment. Sign only allowlisted fields after redaction. Preserve source sequence, previous hash, key ID, registration revision and immutable event references. Record wall time for correlation and local monotonic intervals for elapsed time. On a gap or reconnect, label the interval unknown and obtain a new exact-ID snapshot. Docker returns only a bounded history of events. A snapshot can establish current state but cannot reconstruct a missing transition. [Docker events](https://docs.docker.com/reference/cli/docker/system/events/)

Compose a report from these streams through `incident_report.Source/build/verify`. The writer exports signed entries and a signed count/head. The report reader gets only public keys and read access. Pin the expected role/domain/key per incident and the count/head outside the downloaded artifact. Existing incident registration rejects overlapping source scopes, so give active incidents distinct source keys and register their `scope_ids`. An absent expected stream makes a complete export unverifiable. A partial view identifies the missing source. Attach signed records of proposal, approval authority, dispatch and verification. Distinguish observed upstream refusals, inferred restrictions and independently verified effects. Local signatures establish provenance and integrity within the known custody boundary. Independent off-system custody remains open. [Evidence format](../evidence-format.md) · [Existing report and incident access controls](../operator-api.md)

Raw environment variables, arbitrary labels, full Compose expansion, arguments, headers, tokens, CRM rows, document bytes, prompts and camera footage are outside the event schema. Use opaque IDs and exact-match booleans/digests of **synthetic test fixtures** for application checks. Credentials stay in private role-specific storage. Omit arbitrary provider text on failed redaction. Scope readers and exports to registered incidents. Record retention, capacity, access and expiry in the deployment manifest. Keep failed attempts and anchored redacted proofs through review. A full journal or unavailable signer prevents new dispatch. An OpenTelemetry Collector could later supply scoped observations if a pilot has a real feed. [OpenTelemetry Collector](https://opentelemetry.io/docs/collector/)

D4 supplies read-only system/component, source, evidence time and outcome rows through the incident view. Use explicit outcome-to-label mappings. Display live readback with its age and observe-through time. When stale, disconnected or contradicted, show the last verified event as historical and current state as unknown. Replays, offline DRONA and any test-signed approvals retain their labels. Keep unseen rings and Vault evidence unknown. Rendering a fresh page or receiving a broker acknowledgment cannot advance a ring.

## Layer applicability

These retain **capability classifications at the design baseline**, not a current acceptance scorecard. D2–D6 native lifecycle/evidence results are recorded in the component reports. **U** = supported but unverified by a pilot, **I** = additional integration required, **X** = unsupported within this family/scope, **?** = unknown until inventory or device interrogation. **V** = supported and verified for the exact system/version and evidence reference. No cell was V at that baseline. U identified a native primitive or interface selected for testing. Qualified Docker lifecycle primitives do not qualify the broader layer or application intrusion detection.

| Layer | Twenty / Docker | Paperless / Docker | Kubernetes | AI tools | Network | CCTV device | Qualifying boundary |
|---|---|---|---|---|---|---|---|
| 7 Silent Watchman | U | U | U | U | U | ? | Docker state/health and lifecycle only. API audit needs its own trusted source. Future sources are cluster objects, tool-server receipts, authorized flow metadata or device events. |
| 6 Rotating Gates | I | I | I | I | X | ? | Real session/issuer binding, task-scoped grants, renewal and verified revocation. Docker stop and an IP filter provide no account semantics. [Session registry](../../chakravyuh/sessions.py) |
| 5 Hall of Mirrors | I | I | I | I | X | X | Coherent synthetic worlds need a supported application route and isolated backend. No decoy CRM records or documents in pilot business storage. [Router](../../chakravyuh/router.py) |
| 4 Trap Chamber | I | I | I | I | X | X | Exact stop is one response primitive. A disposable, confined decoy, tested filesystem and isolation profile are additional requirements. [Trap registry](../../chakravyuh/trap_registry.py) |
| 3 Pressure Shield | I | I | I | I | X | X | Reading native resource counters is observation. Effective cgroup/namespace or tool-service budgets and measured enforcement under load are additional integrations. [Budgets](../../chakravyuh/pressure.py) · [Pressure qualification](../pressure-shield.md) |
| 2 Escape Barrier | I | I | I | I | U | I | Docker membership does not prove blocked egress. The fixture has a specific namespace/rule set. Kubernetes needs an enforcing network plugin. The network pilot would verify a permitted/refused path pair. CCTV may reuse that capability. [Escape policy](../../chakravyuh/escape_policy.py) |
| 1 Poisoned Treasury | I | I | I | I | X | X | Separate real/synthetic stores, trusted attribution, application mediation and scoped protected access are prerequisites. [Treasury](../../chakravyuh/treasury.py) |

**Independent Vault and Rotating World.** Vault protects resources integrated with its scoped policy and audited decrypt/fence paths. Neither app's database, backup, secrets nor camera storage acquires that protection on enrollment. Rotating World requires real session, route and coherent synthetic-world bindings in addition to a runtime instance. Carry both as additional integration required for the Docker systems. [Vault](../vault.md) · [Hall of Mirrors](../hall-of-mirrors.md)

## Interfaces for subsequent families

| Family | Registration, least privilege and later native proof |
|---|---|
| Kubernetes · K8S-01–04 | Register one local cluster, namespace UID, controller owner chain and current workload UIDs. Separate namespace read/watch RBAC from a broker-only, narrowly scoped effect. Verify one approved restriction survives controller replacement with denied and allowed traffic on a qualified CNI. Capture replacement UID, denied permissions, recovery and overhead. [Object IDs](https://kubernetes.io/docs/concepts/overview/working-with-objects/names/) · [Controllers](https://kubernetes.io/docs/concepts/architecture/controller/) · [RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) · [NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/) |
| AI-agent · AI-01–07 | Evaluate one framework such as LangGraph with one controlled tool server. Register distinct agent identities, delegated task/session, parent grant and actual tool. Intersect grants at delegation and enforce at tool execution. Keep instruction, attempt, refusal and verified effect distinct. Test a harmless out-of-scope request, stale task, bypass paths and a concurrent allowed agent. Broker-mediated agent restriction needs an issuer and readback. Report refusal, downstream state and attribution with no raw conversations. [LangGraph workflows](https://docs.langchain.com/oss/python/langgraph/workflows-agents) · [MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization) · [OWASP agent security](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html) |
| Network · NET-01–04 | One isolated lab network with routed test and protected segments, enrolled devices and a bounded flow feed. A separately permissioned controller owns one narrow ACL on a dedicated lab gateway. Check policy readback, fresh allowed/refused traffic, stale address mappings, cleanup and blind spots including encrypted traffic. No general host firewall grant. The Stage 5 phone test covers one connection initiated by a separate test source. [Stage 5 scope](ANDROID_INBOUND_PROTECTION.md) · [Zeek connection records](https://docs.zeek.org/en/current/reference/logs/conn.html) · [nftables reference](https://netfilter.org/projects/nftables/manpage.html) |
| CCTV · CCTV-01–05 | Register two owned cameras by verified device/firmware identity, recorder and management application. Correlate supported ONVIF/audit events with synthetic-account access checks and recorder health. Choose a capability from the actual conformance listing. The network adapter owns any approved network restriction, the software adapter owns workload telemetry. Independently check allowed recording on the other camera. Signal loss, a tamper event and access refusal are separate observations. Physical actuation and safety-critical equipment are outside this interface. [ONVIF profiles](https://www.onvif.org/profiles/) · [Conformant products](https://www.onvif.org/conformant-products/) · [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final) |

Owner review centers on the host helper trust boundary, the external broker profile and exactly which target may be interrupted. The trade-off is deliberate: one local privileged helper and a point-in-time workload effect make two-app qualification achievable. Broader identity, deception and network protection each require a separately verified integration.


## D3 implementation detail — owned lab policy

The [workload-stop component](WORKLOAD_STOP.md) uses an explicit `WorkloadBroker`
subclass with its own static policy, domains, storage and outcome. The existing
`Broker` remains v3. Small protected policy/domain properties and payload
projection reuse its durable approval and journal code. The original policy
constants, signed formats, intent hashes and revocation/fencing predicates keep
their contracts. This is one finite additional profile, with no dynamic plug-in
registry or ontology engine.

The owner signs a separate exact-target window. Six distinct signing keys bind
owner, observation, operator, broker, helper receipt and independent verifier.
The optional helper mutation route checks all authority again, serializes with
cooperating owner lifecycle changes and persists a target/window claim before
fixed-ID stop. Default startup stays read only. Native and application proof
is independently signed and current-state reconciliation never redispatches.
Unknown effects retain their claims and require owner recovery onto a new
container identity. The Docker API lacks atomic process-generation stop, so
exclusive cooperating lifecycle control remains a prerequisite.

D3 qualification first uses disposable native containers. It creates no Twenty
action grant. D4–D6 retain their component boundaries. The next genuine security
event objective and the other four adapter families keep their approved scope.


## D4 evidence integration

[Adapter reports](EVIDENCE_VIEWER.md) use actual native/broker streams and a
separate closed capture journal, with no unrelated fixture streams. Public
readers reconstruct the original verifier-signed proof and independently check
its authority, chronology and effect against pinned keys/tails. The existing
Operator API retains incident/role grants. Native component rows display source
times and unknown current state after staleness. Workload-stop labels preserve
their separate meaning. The other adapter families retain their interfaces and
individual qualification roadmap.


## D5 application evidence boundary

[Twenty qualification](TWENTY_QUALIFICATION.md) uses unchanged D2–D4
production code. The owner deployment/workflow/recovery recipes are test
tooling. The generic adapter still has no Twenty-name, API-token or company
record branch. Three native trials verified the authorized instance effect;
a real replacement on its published endpoint invalidated the current proof.
Three matched performance pairs met the scoped read budget, with observation
and an idle broker active. This does not qualify application intrusion
detection, credential revocation or the seven layers on Twenty. Synthetic
operator/verifier signers share the trusted owner qualification process;
separate keys/transport roles do not establish separate OS trust domains.


## D6 demonstrated reuse and remaining boundary

Paperless-ngx reused all sixteen D5 production/toolchain and five shared
harness hashes unchanged. Only owner deployment/business/recovery recipes and
the qualification driver were added. Ten native assets, 30 normal workflows,
three real stop/recovery trials, 17 refusal/control assertions and all matched
read limits passed. Twenty source and both apps' production code are unmodified.
Per-app test API semantics and fixtures remain outside the runtime adapter.
The [two-app result](PAPERLESS_REUSE.md) publishes exact builds, failed attempts,
effort, native controls and capability scope.

The separate outcome, opt-in policy and privileged helper retain their approved
boundaries. Synthetic operator/verifier keys share the trusted owner process;
OS domain independence, larger app cohorts, person-signed approval, standard
Linux and independent custody remain unqualified. A genuine attributed security
event and response was the next objective at the D6 checkpoint. The subsequent
[consolidation report](CONSOLIDATION_REPORT.md) records the scoped outcomes.
Kubernetes, multi-agent AI, network and CCTV retain the
interfaces above; no ontology engine or additional family implementation was
introduced. The locked v1.0 authority/outcome/acceptance contracts remain intact.
