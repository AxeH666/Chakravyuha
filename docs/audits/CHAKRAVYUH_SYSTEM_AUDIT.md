# CHAKRAVYUH system audit

Audit date: 18 November 2026 (Asia/Kolkata). Audited source: **7a88668a90e377e160bfc3e6736260959be44bfe**, main, AxeH666/Chakravyuha. PR98 merge **80597e4405cf78f809630eb5bb131d3b7e7562ab** and PR99 merge **7a88668** are present. Initial working tree was clean; remote main matched. Audit outputs are documentation only. No implementation, policy, cryptographic protocol, locked requirement, historical artifact or failing test was changed. No branch, PR, merge, dependency installation, external attack or paid provider call was made for this audit.

**20 November 2026 provenance correction:** The last sentence above describes
the original Codex audit session, but its paid-call claim does not cover the
later OpenCode final audit review. The local session ledger records that
reviewer's OpenRouter inference and a cost value; see the attributed correction
in [the review record](INDEPENDENT_REVIEW.md#fresh-final-challenge). No paid
calls were made for the present documentation PR.

## Executive assessment

CHAKRAVYUH is a substantial, functioning local synthetic security PoC. Its enforcement is more than dashboard animation: the source implements independent authorization, scoped encrypted resource access, actual container confinement and firewall control, credential and operation fencing, coherent decoys, signed evidence, broker-mediated containment and operator views. Retained native evidence demonstrates controlled local termination and remote protected-access cutoff, with an unaffected sibling in specified cases.

It is **not fully V1 accepted or ready for production**. The new third-party demonstration starts from an owner-declared foothold and relays a Treasury request through the runner. It does not discover a Juice Shop exploit, detect arbitrary malicious code, or prove reliable unfamiliar-attack detection. Contain-First qualifies signed statements about that controlled scenario; its existence does not close the locked 100-run latency gate. Operator approval in this demonstration is synthesized by the same trusted runner using a separate key.

The highest-impact known exposure is the owner-accepted v1.2 reusable Vault bearer window: a stolen internal leaf plus Vault reachability can repeat its exact cryptographic action without new application authorization until native expiry or verified revocation. Original-v1 G08 remains failed. Availability/performance failures, incomplete independent custody and recovery qualification, limited detector coverage, and absent production identity/key operations are also material. Two additional fault-isolation probes reproduced gaps in radar source-to-result binding and generic broker quarantine verification; neither proves an unauthenticated remote exploit or native isolation escape.

For a narrowly described local demonstration, retained checkpoints are credible evidence of specific functions. A **stable demonstration release should remain on hold** until the evidence/test failure is dispositioned, contradictory-success projection is addressed or explicitly excluded from its claim, reproducible evidence packaging is established, and a fresh bounded end-to-end rehearsal is reviewed. This is an audit recommendation, not a change to existing release contracts. Previously merged component PASS verdicts and the earlier exhibition release decision remain historical, scoped results.

## Evidence rules and audit coverage

The locked [product specification](../../CHAKRAVYUH_Final_Product_Spec_v1.0.md), [decision register](../../CHAKRAVYUH_Spec_Lock_and_Decision_Log_v1.0.md), [execution amendment v1.1](../../CHAKRAVYUH_Execution_Amendment_v1.1.md) and [credential amendment v1.2](../../CHAKRAVYUH_Credential_Reuse_Amendment_v1.2.md) were read. v1.2 and PA-10 expressly permit the reusable component default with adoption items 3 and 6 incomplete; that permission does not convert original-v1 failures into PASS.

Labels in this audit:

| Label | Meaning |
|---|---|
| Verified PASS — audit execution | The identified check actually ran during this audit and met its limited assertion. |
| Verified PASS (inspection) | The audit read the named source/docs and confirmed the stated property; no native test was run. |
| Verified FAIL — audit execution | A check ran and failed, or a stated invariant was contradicted by an executed probe. A fault-isolation double does not prove native exploitability. |
| Retained PASS / FAIL | A historical result at the stated source/environment; inspected or replayed here, not a new native run. |
| Component PASS | A historical probe group or component met its own checks at the stated source; it is not a full gate, scenario or product acceptance. |
| Partial | Some named sub-checks or evidence exist, but the full claim/denominator/current source is not qualified. |
| NOT TESTED | No qualifying execution for the exact claim/current source/full denominator. |
| NOT IMPLEMENTED | The inspected implementation lacks the capability; distinct from missing validation. |
| UNKNOWN | Evidence is absent, inaccessible, contradictory or insufficient to decide. |

Critical source paths, contracts, test modules, policies, Compose files and the cited documentation were traced. The supporting source inventory records file hashes and top-level symbols; it is not a claim of exhaustive line-by-line review or measured code coverage. No CVE scan, arbitrary exploit campaign, new native Docker fixture, browser run, full acceptance cohort, standard-Linux run or live inference was executed. Unit tests include local TLS fixtures and cryptographic operations. Historical signature replay establishes preserved bytes under locally pinned keys, not current enforcement or independent custody.

The connected GitHub tool returned HTTP404 for PR98 and PR99 discussions. Committed initial/final reviews and Future Work were examined; uncommitted/remote-only discussion coverage remains UNKNOWN. No external report was sent. Source was frozen throughout review. Independent reviewer scope, probes, disagreements and partial review status are in [INDEPENDENT_REVIEW.md](INDEPENDENT_REVIEW.md); the final all-deliverable challenge is recorded there and remains separate from release approval. Executed commands/results are in [TEST_EXECUTION.md](TEST_EXECUTION.md).

## Actual architecture inventory

| Component | Implementation and function | Authority and trust boundary |
|---|---|---|
| Linux/container foundation | runtime.py; runtime/*.yaml; digest-pinned upstream images and locally built images; unique project/instance labels, cgroup v2, TLS bootstrap and exact-owned cleanup | Host user, Docker daemon, image supply chain and kernel are trusted. No protection against their compromise is established. |
| Edge and policy | authorization_lab.py, runtime/authorization_server.py, policy/authorization.rego and api.rego; Envoy external authorization, OPA finite subject/workload/resource/action grants | Edge-sanitized certificate forwarding, mTLS peer check and fresh execution authorization; caller role headers and model text are not grants. |
| Live identities/sessions | sessions.Registry; session_server.py; PostgreSQL credential digests, family/principal epochs, expiry, active-operation records, cookie/CSRF and stream fencing | Fixed synthetic principals; business admin is not policy/Vault admin. Registry/DB authority must remain trusted. |
| Synthetic business and matched baseline | business.py; runtime/business_server.py; business_lab.py; contracts/business-baseline-v1.json | Six finite customer/billing/config resources, exact service roles and bounded CRUD. Baseline uses the same business handler with explicitly different enforcement. This is not a general application integration. |
| Native resource boundary | resource_access.py, resource_vault.py, credential_inventory.py, credential_archive.py; runtime/data_executor.py and resource-init.sql | One-use DB capabilities and durable effect receipts bind operation/action/payload. Trusted executor owns scoped Vault issuers. Reusable crypto authority has the v1.2 exception below. |
| Independent Vault | vault.py/vault_lab.py and vault-compose.yaml; persistent non-dev Raft Vault, TLS, non-exportable AES256-GCM96 Transit keys, audit | App/decoy/DRONA do not receive master keys. Local operator keeps CA/unseal custody; this is not independently administered hardware custody. |
| Decoys and rotation | world_lab.py, runtime/world_server.py, router.Router and Eligibility, router_lab.py, treasury.Treasury | Owner-approved eligible families see seeded, versioned synthetic worlds or authorized mixed views; broken/expired decoy routes deny rather than fall back to real data. No shell relocation. |
| Workload and network controls | trap_lab.py/trap_registry.py; escape_lab.py/escape_registry.py/escape_policy.py; pressure.py and transport.py | Exact workload identity, native runtime observations, namespace nftables and finite resource budgets. Privileged guard/controller is distinct from confined app. |
| Monitoring and evidence | evidence.Recorder, evidence_server.py, transactional registry outbox, router/Treasury/runtime journals | Authenticated producers supply closed event facts; signatures authenticate their statements. A compromised trusted producer can lie. Delivery receipt is not proof of actual client effect. |
| DRONA | drona.Drona/Source/output/request_actions, drona_transport.ChatCompletions/Budget; receipts/cost/cohort/reasoning modules | Receives bounded verified projections; returns untrusted analysis/proposals. No shell/tools/policy-writing/approval/target-registration authority. |
| Response and verification | response_broker.Broker, response_lab.RevocationVerifier, supervisor.py, guarded_target.GuardedWorkloadSupervisor | Finite action/registered target, fresh signed Treasury evidence, live epoch and operator approval; runtime/network effects through trusted adapters; fresh verification after dispatch. |
| Third-party exhibition | thirdparty_lab.py, thirdparty-compose.yaml, exhibition_thirdparty.run and contain_first.evaluate | One pinned Juice Shop workload in a guarded slot; declared bounded native code via Docker exec. Runner is trusted orchestrator and synthetic approver. |
| Operator and ChakraView | operator_api.OperatorAPI, operator_native.NativeReport, incident_report.py, dashboard.py, threat_radar.py, web/app.js | Loopback TLS bearer roles/incident grants; radar is viewer-only. Server verifies streams, frontend renders projections. Export wrapper signatures do not create new source facts. |
| Backup/artifacts/PQC | backup_store.py/backup_lab.py, artifact_store.py, pqc_endpoint.py/pqc_probe.py | Encrypted restic repositories and signed manifests, finite artifact/version policy, separate endpoint ML-DSA/ML-KEM demonstration. Local owner remains trusted. |
| Evaluation/reproduction | scenario_runner.py, quantitative.py, scorecard.py, contracts/*.json, exhibition_replay.py and demo_pack.py | Finite scenario catalogue and historical evidence validation; result arithmetic and runner success are not automatic product acceptance. |

Existing flow (not a proposed redesign):

~~~mermaid
flowchart TD
  C[Client with synthetic credential] --> E[Envoy and mTLS edge]
  E --> A[Live registry and OPA checks]
  A --> X[Trusted execution guard]
  X --> B[Scoped business service and native DB capability]
  X --> V[Scoped Vault Transit]
  A --> O[Transactional observations and signed journals]
  B --> O
  R[Decoy router and Treasury] --> O
  N[Native workload and network observations] --> O
  O --> P[Contain-First fixed predicate]
  O --> D[DRONA bounded analysis]
  P --> Q[Broker proposal checks]
  D --> Q
  Q --> H[Required operator signature]
  H --> F[Revocation and exact workload adapter]
  F --> Z[Fresh native and access verification]
  Z --> U[Signed record and ChakraView projection]
~~~

In policy mode, analysis runs after dispatch/reconciliation; it does not authorize that containment. The generic diagram does not imply every producer emits continuously or that seven rings are sequential network hops.

## Seven-layer findings

### 1. Poisoned Treasury

Intended: protect genuine assets and detect controlled decoy access/reuse. Actual: treasury.Treasury.request re-enters the live registry and real authorization, checks explicit eligibility and exact synthetic-world provenance, and joins only a permitted real-test projection with tagged synthetic data. It commits a dedicated signed event before delivery. Treasury.reuse recognizes exact pre-generated synthetic token hashes; an unattributed reuse stays principal unknown and cannot become broker family authority. Fake tokens have no real privilege.

Native enforcement exists in upstream authorization/Vault and decoy separation; deception content is deliberately synthetic. tests/test_treasury.py and retained pr16/exhibition evidence cover composition, signatures and denial. Missing: generic leaked-record tracking outside the fixture, universal honeytoken recognition, malicious-intent inference from allowed access, and independent proof that the third-party foothold initiated the Treasury connection. An authorized user can encounter a decoy; access alone is not proof that killing its application is safe. Treasury failure can return 503 without delivering the projection. See AUD-04 and AUD-08 in the risk register.

### 2. Escape Barrier

Intended: restrict lateral movement and egress. Actual: escape_policy.rules compiles finite active/quarantine nftables rules; escape_lab binds exact guard/workload/network identities and verifies native readback. A shared guard namespace restricts the application, external DNS and IPv6; allowlisted dependencies remain reachable. Quarantine replaces the table in one transaction and verifies established-socket teardown, with an explicitly pre-authorized exact-workload stop fallback on this environment.

This is native Linux enforcement, not a mocked network deny. tests/test_escape_registry.py, test_guarded_target.py and retained pr12 network/fault evidence include positive controls, counters, target substitution and fail-closed transitions. Guard NET_ADMIN/control-plane authority is trusted. Current fixed rules do not provide arbitrary enterprise application dependency discovery or protocol coverage. Standard Linux behavior is NOT TESTED; Windows/Docker Desktop socket-destruction behavior influenced the fallback. Guarded-target broker quarantine also stops the workload; a network-only quarantine/recovery workflow is NOT IMPLEMENTED there.

### 3. Pressure Shield

Intended: limit resource abuse without disrupting ordinary work. Actual: pressure.Budgets uses fixed-principal token buckets/concurrency; transport/server code bounds request/response bytes, threads/connections, deadlines and DNS work; containers enforce CPU/memory/PID/tmpfs limits and DB calls have bounded waits. Exhaustion cannot authorize a kill. Tests include test_pressure.py, test_transport_budget.py, test_pressure_failure_evidence.py and resource lifecycle tests.

Native cgroup and overload probes exist. The exhibition's Layer3 proof is a memory-cancellation slice, not the full Pressure Shield acceptance suite. Retained machine-speed and offered-load failures show legitimate 503/drop risk. Unknown identities cannot create unbounded principal buckets, but legitimate users sharing one principal compete for its budget. Capacity at larger loads and all overload/recovery races are incomplete. A quota setting is not proof of adequate availability; G14/G16 remain failed.

### 4. Trap Chamber

Intended: isolate decoys and disposable controlled agents. Actual: trap_lab verifies non-root UID, read-only rootfs, dropped capabilities, no-new-privileges, default seccomp, finite resources, private namespaces and no secret/Docker-socket mounts. The base trap has network none; the guarded business workload uses a separate supported adapter/namespace profile. Immutable signed descriptors bind generation, full container/image/runtime/worker identity and authorized lifecycle transitions.

Native denial/lifecycle/fault evidence and tests/test_trap_registry.py/test_supervisor.py demonstrate bounded functions. Reset retires before replacement; stale descriptors cannot target a replacement. No guarantee against kernel vulnerabilities, trusted Docker-owner abuse, interpreter use of a noexec-mounted script, or host swap exposure. Unsupported images cannot simply be registered as safe. Signed local checkpoints do not resist rollback by the same owner holding custody.

### 5. Hall of Mirrors

Intended: coherent synthetic exploration content. Actual: world_server.generate derives finite files/APIs/relationships from owner-bound seeds/versions; world_lab verifies exact responses/provenance and mutable disposable state. Router eligibility is explicit membership, not an AI score. Backend tags and separate stores prevent synthetic rows becoming business truth.

tests/test_world.py/test_router.py and retained world/router evidence cover deterministic generation, coherence, stale versions and fault handling. This is actual served synthetic content, not a real compromised process moved elsewhere. General decoy believability, blind indistinguishability and unfamiliar-agent engagement are not established. A deception-aware intruder can bypass decoys and still encounters the separate real authorization boundary. Rotating broken worlds can deny legitimate sessions if incorrectly made eligible.

### 6. Rotating Gates

Intended: scoped access, expiry/renewal/revocation and bounded routing rotation. Actual: sessions.Registry checks credential digests, family/principal epochs, expiry and fresh locks; OPA grants exact subject/workload/action/resource combinations at edge and execution. Renewal closes previous authority; revocation must fence/drain registered operations and native crypto inventory. Router CAS and signed history change only coherent temporary routing/world versions.

tests/test_authorization.py, test_operation_lifecycle.py, test_credential_refresh.py, test_target_epoch.py, test_response_verification.py and retained session/resource/rotation cohorts establish component behavior. Reusable Vault leaves do not encode native family/epoch authorization; stolen-leaf replay is the explicit v1.2 exception. The six-path synthetic authorization vocabulary is NOT a general JWT/BOLA filter for arbitrary apps. Continuous reauthorization at the HTTP boundary does not revoke bytes already delivered, nor automatically close every external job/DB/Vault handle.

### 7. Silent Watchman

Intended: collect relevant activity and identify defined warning signs. Actual: evidence.Recorder sanitizes finite authenticated producer events, sequences/hash-chains/signs them and provides receipts/checkpoints; session mutations/outbox preserve committed audit context; Treasury recognizes exact token use, authorization records denials, network probes observe rejects and native controllers record lifecycle events.

tests/test_evidence.py, test_drona.py and retained recorder/native reports prove source authentication, tamper/gap checks and some redaction. This is meaningful observation and defined-event detection, not general EDR, IDS, application exploit recognition or continuous host surveillance. Missing telemetry is not equivalent to no attack. Compromised authorized producers can submit false finite facts. Off-system anchors and full G17 action-field completeness remain incomplete. Capacity exhaustion can block protected work rather than silently drop required audit records.

## DRONA and AI security

Provider support is a callable analysis interface plus an explicit HTTPS chat-completions adapter, not a model allowlist or local inference implementation. Owner configuration supplies provider/model/endpoint, data-policy reference, call/token/byte/deadline and currency bounds. Generic Bearer authentication and Sarvam's additional subscription header are implemented. Historical configured routes include OpenRouter deepseek/deepseek-v4.1-flash-1017, Sarvam deepseekv4.1-flash-1017 and Fireworks accounts/fireworks/models/glm-5p3-flash. These are repository-recorded interfaces/history; present provider availability, pricing or interchangeability was not tested. Offline fixtures and localhost protocol fixtures are distinct from live models.

Source.redact verifies owner-selected key/domain and projects a signed observation into finite kind/outcome/status/checks/time and hashed aliases, evidence IDs and equal-field groups; Drona.analyze bounds the observation set to 1–16 before calling transport. Raw documents, logs, real records, credentials and arbitrary tool parameters are discarded. Context can represent any layer if a source is registered, but this is not automatic continuous telemetry ingestion from every layer. Drona.analyze snapshots evidence before calling transport. The direct adversarial model-challenge harness intentionally supplies synthetic hostile text; that is a different input path from production redaction.

output/decode reject duplicate keys, nonfinite JSON, excess fields, unsupported actions, unbound citations and some credential-shaped text. ChatCompletions rejects tools/function calls, redirects, truncated/incomplete completions and credential echoes. Per-attempt budget/receipts reserve before network, retain failures, bound worker lifetime and provide no blanket retry. Currency accounting is rate-derived from provider-reported usage, not audited billing.

Validation establishes structure and selected attribution prerequisites; it cannot prove free-text analysis is factually true. Explicit relationship claims are checked for equality/contradiction/unknown against signed fields; the narrative may omit structured claims, misread evidence or recommend unnecessary disruption. Signatures do not make producer assertions true. assess_recommendations rejects unrelated or unattributed evidence for disruptive family actions; request_routing_review has no containment effect. The six-case reasoning evaluation and historical prompt cohorts do not establish detection sensitivity/specificity for unfamiliar real attacks.

No inspected DRONA path grants shell, policy-write, key export, target registration, approval or direct runtime authority. request_actions can call Broker.propose only. Evaluation orchestration may attempt broker execution to challenge the boundary, but cannot mint its required operator approval from model output. Model recommendations are not execution receipts.

Unavailable/slow/invalid model response yields unavailable analysis with no recommendation; transport deadlines limit waiting. Deterministic authorization/Vault/network controls continue independently. In --trigger model, review-only/no recommendation means no containment is dispatched; PR97's retained one-call review-only outcome demonstrates this failure-to-contain branch. In --trigger policy, the fixed predicate and broker/operator path act before analysis; post-containment analysis failure need not undo containment. The policy+live aggregate PASS check currently accepts calls 0/1 without requiring verified live analysis (PR98 N1). No live policy run was executed in this audit; live quality/full G18/G19/G20 remain NOT TESTED or incomplete for full acceptance.

## Cryptography, identity and evidence

| Mechanism | Actual implementation | Claim boundary / missing work |
|---|---|---|
| Signatures | cryptography Ed25519 generate/sign/verify over fixed domain prefix plus deterministic canonical JSON; SHA256 identifies envelopes, sources, policy and chained predecessors | Authenticity under the pinned key and message integrity, not truth, observer independence or malicious intent. No custom cipher introduced. |
| Key files | Fresh library-generated keys; raw private bytes in ignored owner-local custody; private files/directories, symlink/owner/mode checks and exclusive/atomic writes in relevant stores | Raw keys are unencrypted at rest at the owner filesystem boundary. A single owner can control producer keys, approval and checkpoints. General signer rotation/revocation/enrollment is NOT IMPLEMENTED. |
| Transport | TLS1.3/mTLS on controlled internal links, local CA and short fixture certificates; provider TLS certificate validation | Fixture certificates usually expire in two days; no production CA operations, automatic rollover or comprehensive certificate revocation demonstrated. Does not secure arbitrary third-party links. |
| Data at rest | Vault Transit aes256-gcm96, non-exportable keys; encrypted records/artifacts and encrypted restic repositories | Not blanket full-disk encryption. Metadata/plaintext authorized output remain accessible to their approved processes; trusted runtime compromise exposes permitted plaintext. |
| Key lifecycle | Vault rotate/revoke/seal, entity/role removal, native handle inventory and positive-controlled accessor absence checks | Rotating encryption key does not automatically make old ciphertext undecryptable; claims must name key version/minimum-version policy. Backup/restore inventory closure under v1.2 remains incomplete. |
| Approval | Separate configured Ed25519 public key; exact request_id, policy and expires_ns schema; short expiry; reverified at dispatch | Binds exact intent digest/policy and time, not a named human/role. Demonstration runner generates the private key and signs automatically. No production approval independence established. |
| Evidence replay/order | Source domains, envelope IDs, ordinal/sequence, previous digest, stream/incident, pinned tails and freshness where authorizing action | Broker/trigger evidence age ≤120s and approval remaining validity ≤60s. Wall-clock trust is required. Displaying historical signed evidence is not reauthorizing it. Source statements can still be false. |
| Rollback/custody | Caller-held checkpoints, separate local trap/escape custody, exclusive protected-copy filenames, retained source revision/hash maps | If attacker/owner replaces both history and local anchor, local verification cannot establish an independent timeline. Local protected_copy explicitly reports local_only. |
| Artifact/PQC | Finite scope/version/build hashes and Ed25519 artifact signatures; separate ML-DSA-65/ML-KEM-768 endpoints with HMAC-SHA256 key confirmation | Endpoint demonstration only, not platform-wide PQC, production authenticated channel, FIPS certification or executable-memory secrecy. |

Installed audit environment: Python3.12.3, cryptography50.0.2 with OpenSSL4.0.3 backend, psycopg3.3.6, psycopg-pool3.3.3, Playwright1.64.1. Lockfiles/runtime hash-pinned requirements exist; installed-version observation is not a dependency vulnerability assessment. The primary [cryptography Ed25519 documentation](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/) confirms raw serialization is unencrypted; [Vault Transit documentation](https://developer.hashicorp.com/vault/docs/secrets/transit) describes its cryptographic service. Neither source validates this deployment or its custody. Docker's [security model](https://docs.docker.com/engine/security/) also retains daemon/kernel/configuration trust.

Broker startup verifies policy/request-intent bindings, not an independently anchored full journal history before every action. Its effect path rechecks stored evidence, intent, approval and live target, so journal-chain trust gaps must not be inflated into a demonstrated remote authorization bypass. General anti-rollback assurance and independent operator provenance remain open.

## Decision and containment path

1. Owner registers immutable family/principal/epoch/runtime instance and adapter; model/network requests cannot register it.
2. Treasury observations are signature/domain/shape/size/freshness checked at ingest; stored envelopes are hash/signature checked again when used. Wrong family/principal/epoch/target or inactive live registry context refuses.
3. Model mode requests one finite action through request_actions and select_action. Policy mode calls contain_first.evaluate on signed foothold plus signed Treasury and fixed target. It always proposes quarantine_instance, never an arbitrary target or new privilege.
4. Broker v3 automatic list is empty. Proposal awaits approval. approve and execute verify exact request digest, policy, signed expiry and current context. Replays are idempotent for the same request, not new authority for another target or policy.
5. Broker atomically claims executing, revokes the family, invokes only registered runtime adapter and preserves ambiguous failures as executing/pending. No success is inferred solely from a return code.
6. Reconcile requires registry_revoked, protected_denied and resource_handles_fenced; local actions also require runtime_stopped. The third-party runner additionally requires exact stopped container/PID/state, guard_quarantined and native follow-ups. Sibling positive controls and wrong-target refusals are retained.

Contain-First checks signatures, fixed facts, target/family/principal/epoch/correlation and ≤120s freshness. Its target_registered check validates a caller-supplied target shape; the real owner registration authority is enforced by the broker/runner, not proved by that boolean. The foothold contains a runner-relayed flag and nonce, not proof of an application-originated network request. Resource value, strict numeric types and envelope size/depth bounds remain precision gaps. Its decision/trigger identity is not in the durable broker request/approval payload.

Verified native local stop applies only to defender-owned instances. Remote access neutralization is registry/DB/Vault/API fencing; the remote process may continue. No mechanism kills an external agent/model. Partial dispatch can revoke access yet fail runtime stop: state remains uncertain and availability can be impaired. Generic Broker.reconcile does not require guard_quarantined even for quarantine_instance; a fault-isolation probe proved verified termination with that field false. The current third-party aggregate compensates, so no native false-quarantine PASS was demonstrated. See AUD-07.

Recovery supports disposable reset/replacement, owner-controlled route rollback and tested local backup restoration in specified fixtures. It does not provide a production third-party reversible quarantine/re-enable transaction. Original family credentials remain revoked; restarting a workload alone must not restore authority. Unaffected sibling success does not mean every endpoint remains available: stopping a service intentionally affects its real dependent routes; historical /customers/b 503 versus /billing/b200 remains relevant.

## Detection and observation limits

Observable now: permitted/denied synthetic API requests, credential lifecycle, exact honeytoken discovery/reuse, world requests/rotation, selected Vault operations, native process/container state, guard counters and bounded controlled execution. Deterministic denial prevents defined forbidden scope independent of attack classification. Exact honeytoken detection is meaningful but possession/reuse does not establish a person's real-world identity or malicious intent.

Test-runner introduced: stolen test credentials, known hostile request sequences, finite command probes, memory stress, synthetic hostile model replies, declared Docker-exec foothold and runner relay. Some native receipts/counters are independently read from the component under test; orchestration and observation custody still share the local owner. A signed observer claiming compromise is not an independent intrusion detector.

An unfamiliar attack can be restricted if it attempts an operation already governed by the finite authorization, egress, resource or Vault boundary. It enters analysis only if an existing trusted producer emits a recognized bounded fact and the orchestration supplies it. Automatic general log ingestion, exploit recognition across arbitrary apps and behavior-learning detection are NOT IMPLEMENTED by this path. There is no executed unfamiliar-attack benchmark establishing recall, precision or false-containment rates. Authorized-scope abuse can look legitimate; a valid in-scope plaintext read cannot be undone.

## ChakraView and operator safety

The frontend uses textContent/escaped JSON, memory-only bearer state, explicit connection/unknown labels, seven functional rings and a separate Vault representation. API validates bearer digest/expiry, role, incident grants, Host/Origin/framing, finite operations and mutation idempotency; CSP and no-store headers reduce browser exposure. The radar attaches a viewer account and cannot approve or execute. General operator accounts can submit an already signed approval and execute registered requests; they cannot upload policy, choose arbitrary Docker arguments or mark a success.

Source signatures/order/tails are verified server-side. Signed integer JSON is preserved as text for evidence details to avoid JavaScript precision damage; timestamps used for presentation are rounded by browser numeric conversion. Streams order themselves, but wall-clock ordering across independent producers is not a causal proof; delayed outbox delivery and missing timestamps/telemetry remain possible. incident_report exposes coverage UNKNOWN where absent and explicitly marks historical snapshots.

The current producer's policy capture replays with nine ordered events; model capture has eight; recording capture has nine. Audit replays passed, and modified-event/wrong-key refusals passed for the policy and model captures; the recording capture's chain/checkpoint verified without a modified-event/wrong-key test. This is not a new browser run. PR99's fresh summary correction stops facts appearing before events. Remaining projection gaps include circular foothold-digest comparison, incomplete required-check-set enforcement, fallback misattribution of an unknown policy event to DRONA, and the separately reproduced contradiction between signed broker journal and runner success row. Synthetic approval and offline analysis labels remain essential.

A failed refresh clears current claims. Radar polling runs every two seconds only while a view exists; failure sets view null, so a manual refresh may be necessary to recover. Ordinary non-radar screens are snapshots rather than continuous health monitoring. The signing/verification service and local producer remain trusted; frontend green states cannot prove all protected assets are safe. Partial/failed summary combinations and missing/disconnected cases need broader browser regression coverage.

PR99 R5 was re-examined rather than copied as fact: current private verify_video.py calls RadarJournal.replay before assigning signed_capture_verified=True and now accepts an optional raw-log argument. Constant assignment alone therefore does not demonstrate a signature bypass. Its default prepare.log still names an older a7fb3dd report, while prepare3.log names c722815; the tool is uncommitted and no invocation-to-report binding is published. The actual recording capture independently replays with verification state verified and video bytes match the published hash. Full video decode/visual overlay review was not rerun in this audit. R7's early overlay caption remains a presentation risk from retained review, not security evidence.

## Reliability, tests and release state

The source has unit/fault-isolation, real local TLS, signed-artifact, native Docker, browser, adversarial and quantitative harnesses. Native source hashes/failed attempts often remain retained; tests validate many negative paths, including forged/stale/wrong-target evidence, approval replay, stored-intent tamper, resource fencing, old epochs, container substitution and missing source tails. Unit counts are not coverage percentages and fault doubles cannot establish native security acceptance.

The full audit suite and exact failures are recorded in TEST_EXECUTION.md. Historical exhibition replay and three local radar captures were verified without action replay. No native builds/suites were overlapped or rerun. Docker info reported Linux/cgroup2 Engine28.4.0 on a WSL2 host; this establishes availability metadata only, not full image/build health. No owned containers were listed at the audit observation; two pre-existing lp02expl networks existed and were left untouched. They were not audit-owned resources, so this audit neither removed them nor certified their cleanup.

Known reliability limits include bounded 100000-record collector, 16384-event broker journal, bounded router/decision logs, operator/runner history and credential slots/archive capacity; fail-closed refusal preserves integrity but can cause outages. There is no established production retention/archival/HA/SLO program. Fixture startup timeouts, transient port/helper/build issues, pressure-run legitimate503s and partial cleanup histories remain evidence, not noise to discard. Native fixture cleanup verifies exact ownership; controller crashes/unknown cleanup require reconciliation rather than broad Docker prune.

The retained V1 report records G08, G12, G14 and G16 as failed. Eight gates remain unqualified, and the eight PASS entries apply within their stated local, component and source limits. Later G17 and provider evidence covers specific components.

Three separate measurements exceed the unchanged 20% p95 overhead target. The V1 report's resource cohort measured **58.934 ms protected / 7.125 ms baseline** (**8.27×**). LP07 measured **48.956658 ms / 6.347474 ms** (about **671% overhead**) in a separate resource cohort. The business component measured **35.779 ms / 6.679 ms** (**435.729% overhead**). Earlier capacity failures at 50 requests per second and the policy-v2 benign mistake remain recorded. Policy v3 requires separate approval for disruptive actions, and the prior G12 safety finding remains in the record. [Gate traceability](SECURITY_REQUIREMENTS_TRACEABILITY.md#scorecard-gates-g01g20).

### plan_sha256 failure investigation

The signed adversarial-V1 artifact SHA256 is **f9099c0058b8eff2584638079d74d9867f413240336ef424a275200a011dbae5**. Its signature verifies against the committed pin. Its source revision is **ca78c0ce4cc2e57b2caf0e72c4aa29335a062814**.

| Binding | Observed SHA256 |
|---|---|
| Recorded plan and plan blob at recorded revision | 79c0aa3208244e8c146428cc0c09e16c70255f5cf6b612b787688bab3efcec3f |
| Current plan and plan at533c5cb | 0cb334655b399fd4d3c35223f8d76c433aec73f37922c7a342a3aef1f05c6f4a |
| Recorded/current contract | 4dc3bf7c89134a6636a052af2299eb3cef235d2f298ff2afdb4d75efa30dbb7e |

Commit533c5cb6ccc2a88d71fd4c6dc593e7d87a947856 added eight lines to the plan on10November. tests/test_adversarial_v1.py::CommittedEvidenceTests.test_committed_artifact_binds_contract_and_plan compares the historical digest with today's file. That invariant fails; the artifact still binds its original plan exactly. This supports historical-document drift, not evidence that the artifact was altered. No test, plan or artifact was repaired. Future correction must choose and state historical versus current-plan binding, preserve the signed artifact and obtain review. It cannot claim the historical run tested the newer plan. See AUD-09.

## Limitations and next decision

The [traceability matrix](SECURITY_REQUIREMENTS_TRACEABILITY.md) preserves existing decisions, all36 scenario IDs, all20 gates and outstanding acceptance work. The [risk register](RISK_REGISTER.md) separates demonstrated exposures, reproduced logic gaps, validation gaps and operational risks. [Release readiness](RELEASE_READINESS.md) separates a bounded local demonstration from full locked acceptance and future production needs.

Use this audit as the factual input to the requirements-document phase. Reconcile owner decisions and original-v1 versus v1.2 exposure explicitly; distinguish prevention, observation, detection, authorization, execution and verification; define evidence scope before selecting new engineering work. This audit does not write a new requirements baseline, redesign the architecture, waive locked gates or authorize implementation.
