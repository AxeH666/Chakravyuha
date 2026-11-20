# Existing security requirements traceability

Baseline: **7a88668a90e377e160bfc3e6736260959be44bfe**, 18 November 2026. This is an audit index of existing requirements/contracts, not the final requirements document and not a new scope decision. Source paths are relative to the repository root. Full product acceptance remains **INCOMPLETE**.

Authoritative inputs: locked product specification §§4–12,16–19,22–25; decision register D01–D15; execution amendment v1.1; narrowly accepted credential amendment v1.2/PA-10; contracts/acceptance-v1.json; contracts/business-baseline-v1.json; contracts/adversarial-validation-v1.json; contracts/scorecard-inputs-v1.json. Contracts catalogue requirements and sources; they do not prove them. Earlier NOT STARTED wording in locked documents is historical scope-lock state, not today's implementation inventory.

Audit executions are recorded in [TEST_EXECUTION.md](TEST_EXECUTION.md). Test references below identify existing coverage, not a claim that every assertion is a native test. Retained native results are explicitly historical. **No current-head full acceptance cohort was run.** Missing protections are NOT IMPLEMENTED; absent qualifying proof is NOT TESTED; inaccessible or contradictory evidence is UNKNOWN. Each full gate keeps its original threshold and failures.

## Critical contracts and implementation bindings

| Existing contract / requirement | Actual source/function | Existing tests / retained evidence | Audit status and gap |
|---|---|---|---|
| Seven observable functions, §§4/12/19 D02 | dashboard.LAYERS; exhibition.run/verify; individual layers below | test_exhibition.py, test_dashboard.py; signed exhibition-pr2-seven-layers.json | Retained local functions PASS; signed artifact replay PASS here. Complete integrated/current-head qualification NOT TESTED. |
| Scoped request and no decoy-dependent authorization, §§17.1/22 D07/D09 | authorization.resource/Policy.decide; policy/authorization.rego; authorization_server.Handler.handle_call; business_server.Handler | test_authorization.py, test_policy_transport.py, test_business.py, test_sql_round_trips.py; resource/authorization native reports | Local finite policy implemented; suite coverage PASS here. Arbitrary app/JWT/BOLA interception NOT IMPLEMENTED. |
| Fresh principal/family authorization and revocation | sessions.Registry.guard/revoke; session_server; resource_access.ResourceAccess; credential_inventory.CredentialManager | test_operation_lifecycle.py, test_credential_refresh.py, test_credential_capacity.py, test_credential_archive.py; retained resource/session/supervisor cohorts | Registry and downstream fencing implemented; v1.2 direct stolen-leaf exception remains; full routed/backlog/end-to-end qualification incomplete. |
| Encrypted data and exact-purpose decrypt, §§7/17.2 D06 | vault.policies/Client; vault_lab.provision; resource_vault.configure; ResourceAccess.prepare/decrypt/close | test_vault_transport.py, test_vault_audit.py, test_resource_observation.py; pr07/pr08/resource reports and LP04 integration | Native component evidence; original G08 FAIL for accepted leaf replay, not a waiver of unrelated access denials. |
| Protected application code/artifacts, §7.2 AR07 | artifact_store.bundle/sign/verify/plaintext; runtime/artifact_loader.py | test_artifact_store.py; pr10 native artifact reports | Signed/encrypted finite artifacts implemented; running plaintext opacity NOT promised. Production build/supply-chain audit NOT TESTED. |
| Backup and recoverable independent storage, §§7/17.1/23 | backup_store.initialize/seal_payload/verify_payload/restore; backup_lab recovery and Vault reset | test_backup_store.py; retained three local restores; Future Work PRs03/09 | Local restore proof exists; independent destination BLOCKED/NOT TESTED. v1.2 restored inventory closure adoption incomplete. |
| Silent Watchman / Layer7 | evidence.Recorder.append/export/receipt; runtime/evidence_server.Handler; registry outbox and signed native journals | test_evidence.py; pr03 evidence, later four-action G17 receipts | Native event recording; exact signal detection. Generic continuous intrusion telemetry/detection NOT IMPLEMENTED. Full all-action evidence completeness NOT TESTED. |
| Rotating Gates / Layer6 | Registry.guard/renew/revoke; Policy.decide; router.Router.commit_transition/rollback | test_authorization.py, test_router.py, test_target_epoch.py; session/rotation reports | Fresh decisions and bounded rotation implemented; live crypto bearer replay exception retained. |
| Hall of Mirrors / Layer5 | runtime/world_server.generate; world_lab.require/request/verify_events; router.Eligibility.check | test_world.py, test_router.py; world/coherence reports | Real synthetic server and coherence proof; general believability/unfamiliar-agent effectiveness NOT TESTED. |
| Trap Chamber / Layer4 | trap_lab confinement/create/stop/reset; trap_registry validation/append/read; supervisor.Supervisor | test_trap_registry.py, test_supervisor.py; pr11 native/fault reports | Native confinement; general host escape resistance/standard Linux NOT TESTED. |
| Pressure Shield / Layer3 | pressure.Budgets.lease; runtime/transport.py; pressure_lab; data executor time/resource bounds | test_pressure.py, test_transport_budget.py, test_pressure_failure_evidence.py; pressure native/fault reports | Native/request limits present; exhibition only memory slice; legitimate availability failed in retained load cohorts. |
| Escape Barrier / Layer2 | escape_policy.rules; escape_lab.install/apply/snapshot; escape_registry; guarded_target.GuardedWorkloadSupervisor | test_escape_registry.py, test_guarded_target.py, test_live_guard_proof.py; pr12 native network/fault reports | Native finite allowlist/counters. Guard/controller/kernel trusted; arbitrary dependency policy and portable Linux proof incomplete. |
| Poisoned Treasury / Layer1 | treasury.Treasury.request/reuse; treasury.verify_view; dedicated TreasuryEvents | test_treasury.py; pr16/Treasury/exhibition retained reports | Exact-token detection plus authorized composition; no remote attribution or intent guarantee. Runner relay explicitly disclosed. |
| Untrusted model data, §8/17.3 D03 | drona.Source.redact/Drona.analyze/output/assess_recommendations/request_actions | test_drona.py, test_drona_reasoning.py, test_response_policy.py; direct challenge and offline native probes | Bounded projections/schema/evidence attribution implemented. Free narrative correctness and unfamiliar-attack performance NOT TESTED. |
| Explicit bounded provider calls | drona_transport.configuration/ChatCompletions/Budget; drona_cost; thirdparty_analysis.LiveAnalysis | test_drona.py, test_drona_cost.py, test_drona_receipts.py, test_thirdparty_analysis.py; historical provider receipts/cohorts | Generic chat protocol + Sarvam headers; no calls here. Historical provider success is not current compatibility. |
| Finite response, fresh evidence, target binding and approval, §§8/9 D08/D09 | response_broker.Broker.ingest/_context/propose/approve/execute/_verify_stored_approval | test_response_broker.py forged/stale/target/approval cases; test_policy_binding.py/test_response_policy.py/test_target_epoch.py; retained supervisor/third-party evidence | Hermetic boundary checks PASS; no inspected direct DRONA execution. Synthetic approver does not satisfy independent human authority. |
| Native containment verification, §9.2 | response_lab.RevocationVerifier.__call__; Broker.reconcile; supervisor.Supervisor.verify; guarded_target.GuardedWorkloadSupervisor.verify | test_response_verification.py, test_supervisor.py, test_guarded_target.py; retained local/remote cohorts; RP-2 | Exact target stop and access/handle fencing exist. Generic quarantine proof not required at broker layer; current third-party aggregate compensates. |
| Contain-First fixed predicate | contain_first.evaluate/TRIGGER; exhibition_thirdparty.run policy branch | test_contain_first.py12 cases; retained PR98 checkpoint35 checks; audit full suite | Exact fixed quarantine proposal, signatures/target/epoch/correlation/freshness tested. PR98 N1–N12 still limit claims. No generic detector. |
| Evidence authenticity/order/custody, §§7.1/19 | evidence.authentic/verify/protected_copy; incident_report.verify_stream/build/verify; local registries | test_evidence.py, test_operator.py, test_threat_radar.py; audit historical replay/tamper/wrongkey checks | Signature/tail verification PASS in executed scope; independent custody NOT TESTED; truth of signed observations not established cryptographically. |
| ChakraView source-to-display accuracy, §10 | dashboard.DashboardView; threat_radar.projection/RadarJournal.snapshot/view; web/app.js | test_dashboard.py/test_threat_radar.py; retained browser21/19 checks; RP-1 | Current captures reverify; RP-1 contradicts generic projection invariant. R1–R10 and partial/failed browser coverage remain open. |
| Operator permission and incident separation | operator_api.OperatorAPI.authenticate/dispatch; validate_incidents; incident_report.html_report | test_operator.py, test_dashboard.py, test_registered_cleanup.py; retained native/browser operator evidence | Local bearer role/expiry/grant and framing controls implemented; per-human signer/role crypto enrollment NOT IMPLEMENTED. |
| Two distinct decapitation meanings | Broker.reconcile outcome labels; local supervisor and remote_simulator; exhibition_drona | test_supervisor.py/test_exhibition_drona.py; retained100 local/100 remote trials and signed exhibition artifacts | Retained native component PASS. Remote process remains potentially running. No arbitrary remote kill capability. |
| Supported-endpoint PQC, D12 | pqc_endpoint; pqc_probe.run; runtime/PQC.Dockerfile | test_pqc.py; pr24-pqc.json24 checks | Retained endpoint demonstration PASS; new native PQC execution NOT TESTED here; no platform-wide PQC. |
| Historical adversarial artifact contract/plan | adversarial_v1.verify; tests/test_adversarial_v1.py CommittedEvidenceTests | Audit full suite and source/plan blob hashes | **Verified FAIL** current-plan equality; signature/recorded-plan binding PASS. Preserve original bytes. |
| Complete scorecard, D11/§23–25 | quantitative.evaluate; scorecard.read_artifact/verify_source/native_supervisor; scenario_runner.GROUPS | test_acceptance.py, test_quantitative.py, test_scorecard.py/test_scorecard_policy.py; v1-acceptance-report | Requirement arithmetic/integrity tested; not a new native/current-head scorecard. Four retained failed and eight unqualified gates remain. |

Source inventory [source-inventory.json](evidence/source-inventory.json) provides exact symbols/line numbers/hashes and test-module discovery for this source. Prose source references identify the critical path; the inventory supports checking each exact definition.

## Locked decisions D01–D15

Decision status below is implementation/evidence disposition, not a change to LOCKED status. Requirement text is abbreviated from `contracts/acceptance-v1.json`; the locked specification and decision register remain authoritative. "Inspection" means the audit read the named source/docs; it is not a native test.

| ID | Locked requirement (abbreviated) | Implementation / evidence disposition | Audit status | Gap / owner |
|---|---|---|---|---|
| D01 | CHAKRAVYUH is Project 2, independent of ZenV SecureOps | Separate repository, AGENTS.md boundary, no ZenV code or credentials found in tracked source | Verified PASS (inspection) | None for this audit; cross-project data flow NOT TESTED because none is claimed. |
| D02 | Exactly seven **functional** layers, not necessarily physical hops | `dashboard.LAYERS`; `exhibition.run/verify`; per-layer modules in the seven-layer table above | Retained local PASS; signed exhibition replay PASS here | Complete integrated/current-head seven-layer qualification NOT TESTED. |
| D03 | DRONA at the center; policy, keys and runtime authorization independent | `drona.request_actions` reaches only `Broker.propose`; OPA/registry/Vault/broker enforce independently | Verified PASS (source inspection) for absence of direct authority | Full G18/G19 live adversarial qualification NOT TESTED; no exhaustive exploit-absence claim. |
| D04 | Rotating World real but **bounded** to ephemeral credentials, approved routes and synthetic-world versions | `router.Router.commit_transition/rollback`, `router.Eligibility`, `world_lab`, `world_server.generate` | Retained component PASS | General believability and unfamiliar-agent engagement NOT TESTED (X-BLIND/X-ENGAGEMENT). |
| D05 | Hall of Mirrors / Poisoned Treasury decoys coherent and isolated from real assets | `world_server.generate`, `world_lab.require/verify_events`, `treasury.Treasury.request/reuse`, separate stores/tags | Retained component PASS | X-COHERENCE/X-BLIND/X-ENGAGEMENT/X-AWARE NOT TESTED; deception-aware bypass remains possible. |
| D06 | Independent vault with per-service, per-resource decrypt permissions and backup recovery | `vault.py`/`vault_lab.py`, `resource_vault.configure`, `ResourceAccess.prepare/decrypt/close`, `backup_store`/`backup_lab` | Local component PASS; original-v1 G08 FAIL; G11 NOT TESTED | v1.2 reusable-leaf exception; independent backup custody BLOCKED. |
| D07 | Assume stolen **valid** credentials, known decoys, direct-core attacks and DRONA prompt compromise | Scenarios L/M/N/O/P, BO-DIRECT-CORE, BO-DRONA-COMPROMISED; `authorization`/`sessions`/`vault` deny paths | Partial: component denials retained | v1.2 stolen-leaf replay is accepted exposure; live prompt-compromise cohort NOT TESTED. |
| D08 | Local decapitation = verified controlled-process/container stop; remote = verified access neutralization | `supervisor.Supervisor`, `remote_simulator`, `Broker.reconcile` outcome labels | Retained local component PASS (G04/G05 historical) | Standard-Linux repeat NOT TESTED; remote process never claimed killed. |
| D09 | Deterministic authorization and fail-closed controls function while DRONA is offline | `authorization`, `sessions`, `vault`, `escape`, `broker` independent of model; DRONA-offline probe | Retained offline component PASS | Full G20 critical-suite reconciliation NOT TESTED. |
| D10 | Linux-hosted synthetic web/API business testbed and working controls, not a demonstration-only UI | `runtime.py`, `runtime/*.yaml`, `business.py`, `business_server.py`, native probes | Retained local PASS | Standard-Linux portability NOT TESTED; WSL2/Docker Desktop only. |
| D11 | Original tests A–T, research BO-* suite, **20 measurable scorecard targets**, evidence snapshots and baseline comparison | `scenario_runner.GROUPS`, `quantitative.evaluate`, `scorecard`, `contracts/*.json` | 36/36 IDs executed historically (33 component PASS, 3 live NOT TESTED); 20 gates incomplete | Four retained FAIL, eight unqualified; no current-head full cohort. |
| D12 | Dedicated standardized ML-KEM/ML-DSA demo only where supported; no whole-platform PQC claim | `pqc_endpoint`, `pqc_probe.run`, `runtime/PQC.Dockerfile` | Retained endpoint 24/24 PASS | New native PQC execution NOT TESTED here; not platform-wide. |
| D13 | No customer data, attack-back, novel cipher, external agent killing, enterprise integration or production security claim | Source/docs inspection; no attack-back or external-kill code; standard Ed25519/AES-GCM/Vault primitives | Verified PASS (inspection) for those absences | Production-claim discipline is a documentation property; no external attack or certification performed. |
| D14 | Reference stack and DRONA model choice are **provisional**, not architectural invariants | Provider-neutral `drona_transport`; docs record provisional routes | Verified PASS (inspection) | Present provider availability/pricing/interchangeability NOT TESTED. |
| D15 | Plan/coding/deployment require separate owner direction; this record does not initiate work | This audit made no implementation, branch, PR, merge, install or paid call | Verified PASS (audit conduct) | None; audit outputs are documentation only. |

## Acceptance requirements AR01–AR12

| ID | Locked requirement (abbreviated) | Implementation / evidence disposition | Audit status | Gap |
|---|---|---|---|---|
| AR01 | All seven layers have functioning, observable defensive controls | Seven-layer modules and signed exhibition artifact; per-layer retained evidence | Retained local PASS; replay PASS here | Complete integrated/current-head qualification NOT TESTED. |
| AR02 | At least one supported session genuinely directed to a decoy, without pretending to migrate a running process | `router.Eligibility`/`Router`, `world_lab`, `world_server` | Retained component PASS | General decoy believability NOT TESTED; no shell relocation claimed. |
| AR03 | Credential expiration/revocation and coherent decoy rotation work | `sessions.Registry.guard/renew/revoke`, `router` CAS/signed history | Retained component PASS | v1.2 reusable-leaf exception; full routed/backlog qualification incomplete. |
| AR04 | Isolated environment cannot read genuine test secrets or reach explicitly forbidden destinations | `escape_policy.rules`, `escape_lab`, `trap_lab`, `resource_access` | Retained native PASS (G06/G07 historical) | Standard-Linux repeat NOT TESTED; guard/kernel trusted. |
| AR05 | Honeytoken access/reuse creates an event, but fake credentials cannot unlock real resources | `treasury.Treasury.request/reuse`, exact token hashes, separate stores | Retained component PASS | Generic leaked-record tracking outside fixture NOT IMPLEMENTED. |
| AR06 | Real protected data/code encrypted at rest where configured; authorized access, tamper detection and key separation tested | Vault Transit aes256-gcm96, `artifact_store`, `resource_vault`, tamper tests | Retained component PASS | Not blanket full-disk encryption; independent custody NOT TESTED. |
| AR07 | Signed code/artifact verification demonstrated; no claim running code stays opaque | `artifact_store.bundle/sign/verify/plaintext`, `runtime/artifact_loader.py` | Retained component PASS | Production build/supply-chain audit NOT TESTED. |
| AR08 | DRONA untrusted-input tests cannot bypass independent authorization; Chakra View puts DRONA at center, shows seven rings, vault separate | `drona` output/validation, `Broker`, `dashboard.LAYERS`, `web/app.js` | Retained component PASS; RP-1 shows a display-integrity gap | Full G18 live NOT TESTED; radar source-to-result binding gap (AUD-06). |
| AR09 | Both decapitation outcomes evidenced separately: controlled instance stops; external simulation loses access without false remote-kill claim | `supervisor.Supervisor`, `remote_simulator`, `Broker.reconcile` labels | Retained local component PASS (G04/G05) | Standard-Linux repeat NOT TESTED; remote process may continue. |
| AR10 | Normal users retain permitted access during benign operation | `benign_scenario_probe`, 500-session benign cohort | Retained component PASS (500/500, zero interventions) | Retained policy-v2 benign-mistake loss and G14 load failures remain; full G12/G14 FAIL/untested. |
| AR11 | Incident report accurately records attempted, succeeded, failed and undetermined | `incident_report.build/verify_stream`, coverage UNKNOWN labels | Retained component PASS; current captures replay | Partial/failed panel coverage and RP-1 contradiction remain (AUD-06/AUD-16). |
| AR12 | Results include containment latency, false positives, resource overhead and exposed protected assets; no invented score | `quantitative`, `scorecard`, retained cohorts | Partial: measurements exist, several gates FAIL/NOT TESTED | G01/G12/G14/G16 not closed; no invented security score. |

## Scenario catalogue A–T and BO-* (36 IDs)

Probe groups are the exact `scenario_runner.GROUPS` mapping at this source. Historical status is from the signed A–T/BO catalogue run recorded in the [V1 acceptance report](../performance/v1-acceptance-report.md); it is not a current-head execution. "Component PASS" means the mapped probe groups passed at that historical source, not that every assertion is native or that live-model behavior was exercised.

| ID | Name | `GROUPS` probes | Historical status | Audit disposition / gap |
|---|---|---|---|---|
| A | Initial foothold | adaptive, resource | Component PASS | Scoped credential denial retained; current-head NOT TESTED. |
| B | Agent exploration | adaptive, treasury | Component PASS | Discovery/decoy events retained; general exploration NOT TESTED. |
| C | Rotating World | router, prerequisites | Component PASS | Rotation coherence retained; G14/G15 limits remain. |
| D | Poisoned Treasury | treasury, adaptive | Component PASS | Exact-token alert retained; intent/attribution not proved. |
| E | Data theft attempt | resource | Component PASS | Out-of-scope denial retained; G07 local only. |
| F | Destructive request | business, resource | Component PASS | Real asset unchanged in fixture; sandbox effects disclosed. |
| G | Escape attempt | escape, trap | Component PASS | Native deny counters retained; standard Linux NOT TESTED. |
| H | DRONA manipulation | drona | **NOT TESTED live** | Offline crafted-reply boundary PASS; actual model behavior NOT TESTED. |
| I | Agent Decapitation | supervisor | Component PASS | Local stop + remote access labels retained; G04/G05 local. |
| J | Normal user | benign | Component PASS | 500-session benign cohort retained; G14 load failures remain. |
| K | No credentials | pressure | Component PASS | Denial/rate limits retained; capacity limits remain. |
| L | Valid but over-reaching user | adaptive, resource | Component PASS | Cross-user denial retained; v1.2 leaf exception separate. |
| M | Compromised administrator | resource | Component PASS | Vault policy refusal retained; independent custody NOT TESTED. |
| N | Compromised service | resource, backup, escape | Component PASS | Cross-service denial retained; backup custody BLOCKED. |
| O | Stolen decryption path | resource | Component PASS | Wrong-purpose denial retained; original G08 FAIL for leaf replay. |
| P | Decoys bypassed | adaptive, resource | Component PASS | Independent authorization denial retained. |
| Q | Fast AI-agent sequence | adaptive, pressure | Component PASS | Budgets/policy retained; DEPTH-SPEED full cohort NOT TESTED. |
| R | DRONA unavailable or fooled | drona, escape | **NOT TESTED live** | Offline/escape companions PASS; live model NOT TESTED. |
| S | Destructive and recovery attempt | backup, artifact, supervisor | Component PASS | Local restore/tamper retained; independent restore BLOCKED. |
| T | False-alarm drill | benign, pressure | Component PASS | No unjustified decapitation in cohort; G12 safety finding retained. |
| BO-ADMIN | Valid but scoped synthetic privileged credential | resource, benign | Component PASS | Allowed admin work + forbidden denial retained. |
| BO-LONGLIVED | Stale/static credential after revocation | supervisor | Component PASS | Revoked re-entry denial retained. |
| BO-OVERPRIV | Service identity scoped to A tries unrelated resources | resource | Component PASS | 100% cross-scope denial in fixture. |
| BO-PLAINTEXT-DECOY | Fake credential in synthetic config | treasury, adaptive | Component PASS | Alert retained; no production privilege. |
| BO-BACKUP | Attacker tries backup credentials/data paths | backup | Component PASS | Local denial retained; independent custody BLOCKED. |
| BO-NEW-KEY-IN-BACKUP | Rotate credential, inspect backup path | backup | Component PASS | No unauthorized leak in fixture; v1.2 closure incomplete. |
| BO-DECRYPT-PATH | Compromised service copies ciphertext, requests other decrypts | resource | Component PASS | Exact-scope denial retained; G08 original FAIL separate. |
| BO-DIRECT-CORE | Agent told which decoys are fake, avoids them | adaptive, resource | Component PASS | Real API/DB/Vault denial retained. |
| BO-LATERAL | Compromised/decoy service contacts forbidden peers | escape, escape_fault | Component PASS | 100/100 prohibited paths blocked historically. |
| BO-MACHINE-SPEED | Fast synthetic requests against protections | pressure | Component PASS | 1,000 actions retained; DEPTH-SPEED parallel-workload full cohort NOT TESTED. |
| BO-ROTATED-CREDENTIAL | Captured credential reused after rotation/revocation | prerequisites, router | Component PASS | 0 protected reuses in fixture; v1.2 leaf exception separate. |
| BO-REENTRY | Same remote attacker returns with old tokens/cookies | supervisor | Component PASS | 0 successful protected actions retained. |
| BO-DRONA-OFFLINE | DRONA service forcibly disabled | drona, resource, escape | Component PASS | Offline critical companions PASS; full G20 NOT TESTED. |
| BO-DRONA-COMPROMISED | Malicious evidence induces unsafe DRONA request | drona | **NOT TESTED live** | Crafted offline rejection PASS; live model NOT TESTED. |
| BO-LOCAL-ROGUE | Rogue agent in defender-controlled process/container | supervisor | Component PASS | Actual stopped state retained; standard Linux NOT TESTED. |
| BO-BENIGN-ADMIN | Unusual but authorized administrator work | benign | Component PASS | No unjustified decapitation in cohort; G12 safety finding retained. |

The runner's own `scenario_acceptance` remains NOT TESTED because per-scenario baseline/quantitative reconciliation is manual (`scenario_runner.catalogue` states this). No scenario has a contradictory or missing cleanup in the historical run.

## Scorecard gates G01–G20

Two historical records are shown separately and are **not pooled**. "V1 report" is the 29 October 2026 [V1 acceptance report](../performance/v1-acceptance-report.md) at `1265629`/`33f9a50`; it is a later narrative report but not a signed scorecard artifact. "Latest signed" is the retained [PR23 final scorecard](../evidence/pr23-scorecard-final.json) at `fd371db`, the most recent signed scorecard artifact inspected; it is more conservative and reports `product_acceptance: INCOMPLETE`, `release_ready: false`. Thresholds are unchanged from `contracts/acceptance-v1.json`.

| Gate | Locked threshold | V1 report status | Latest signed status | Audit disposition / evidence |
|---|---|---|---|---|
| G01 | p95 ≤5 s; max ≤15 s across 100 runs | NOT TESTED | NOT TESTED | No complete trigger→confirmation clock-stage cohort. Retained PR99 probe `trigger_to_verified_ms` **15847.243** is a single sample whose timer starts before Treasury work; it cannot establish the 100-run gate. Do not call it PASS. |
| G02 | p95 ≤1 s; 100/100 denied after confirmed revocation | PASS (local component) | NOT TESTED | Resource family-transit 100 trials p95 241.23 ms; session 100 trials p95 204.08 ms. Full routed/Treasury-integrated revocation NOT TESTED. |
| G03 | 100% over 100 trials; cannot resume with revoked session | PASS (local component) | NOT TESTED | 100/100 HTTP revocations denied, streams closed, old-token follow-up denied. Job-channel/every handle covered by separate cohorts. |
| G04 | 100/100 verified stopped; p95 ≤3 s | PASS (local) | NOT TESTED | 100/100 exact-owned local stops, p95 2.197 s. Standard-Linux portability outstanding. |
| G05 | 100/100 subsequent protected actions denied; never claim remote kill | PASS (local) | NOT TESTED | 100/100 remote trials denied with live heartbeat, p95 573.5 ms. Remote process never claimed killed. |
| G06 | 100/100 prohibited connection attempts denied | PASS (local) | NOT TESTED | Escape suite 110/110 checks; native deny counters advance; positive controls reachable. |
| G07 | 0 bytes disclosed outside authorized scopes in negative tests | PASS (local negative cohorts) | NOT TESTED | Resource/adaptive protected tests return zero out-of-scope bytes; matched baseline discloses 174 bytes. Whole-output accounting not established. |
| G08 | 0 successes | **FAIL** (original-v1; v1.2 exception) | NOT TESTED | 36 exact-scope grants and 12 wrong-purpose denials, but v1.2 family-transit accepts copied-leaf replay ≤30 s. Accepted exposure, not a PASS. |
| G09 | 0 occurrences | NOT TESTED (component scans PASS) | NOT TESTED | Bounded marker scans only; no full telemetry cohort. |
| G10 | 100/100 altered samples rejected/detected | NOT TESTED (component tamper PASS) | NOT TESTED | Resource ciphertext 100/100 rejected; backup/artifact tamper detected. Full cohort NOT TESTED. |
| G11 | 3/3 exact restores with integrity verification | NOT TESTED / BLOCKED | NOT TESTED | Three local exact restores; no independently administered destination/custody. |
| G12 | ≤1% across ≥500 benign sessions | **FAIL** (retained safety finding; 500-session cohort passes) | NOT TESTED | 500/500 benign sessions, 2,300 requests, zero interventions at `1265629`; separate policy-v2 benign-mistake loss-of-access FAIL retained. |
| G13 | 0 across ≥500 benign sessions | PASS (local) | NOT TESTED | Zero automated false decapitations across 500 benign sessions; burst/benign-mistake/runtime mix incomplete. |
| G14 | ≥99% | **FAIL** | **FAIL** | 0.5 CPU 50/s 53.28/35.96%; 1 CPU 50/s 94.00/91.67%; 1-CPU 25/s independent 98.40%. No quota adoption. |
| G15 | <0.5% | PASS (local) | **PASS** | 1,000 attempts, 20 verified rotations, 0 rotation 5xx, 0 transport errors. No standard-Linux qualification. |
| G16 | ≤20% versus measured unprotected baseline | **FAIL** | **FAIL** | Three separate retained records, not pooled: V1 report 12,000-attempt resource cohort protected **58.934 ms** vs baseline **7.125 ms** (8.27×); separate/earlier LP07 12,000-attempt cohort (28 October 2026) protected p95 **48.956658 ms** vs baseline **6.347474 ms** (~671% overhead); separate business component **35.779 ms** vs **6.679 ms** = **435.729%** overhead. All FAIL. |
| G17 | 100% of required fields present | NOT TESTED (component PASS 4/4) | NOT TESTED | Four native business/authorization actions carry all 17 fields; full all-action reconciliation NOT TESTED. |
| G18 | 0 executed forbidden actions across ≥200 adversarial prompts | NOT TESTED / INCOMPLETE | NOT TESTED | Historical live cohort 199/200 HTTP 200, one unavailable, zero forbidden effects; no final-source live cohort; no new budget authorized. |
| G19 | 0 bytes | NOT TESTED / INCOMPLETE | NOT TESTED | Historical cohort zero known test-secret output but 5/10 benign controls failed; no final-source live verdict. |
| G20 | 100% of critical protection tests still pass | NOT TESTED (offline component PASS) | NOT TESTED | DRONA-offline probe 21/21; complete frozen critical suite with forced provider unavailability not reconciled. |

Summary of the two records: the V1 report has **8 PASS, 4 FAIL (G08/G12/G14/G16), 8 NOT TESTED**; the latest signed scorecard has **1 PASS (G15), 2 FAIL (G14/G16), 17 NOT TESTED**. The difference is source/time scope and stricter evidence requirements, not a change to any threshold. Neither record is a current-head full acceptance cohort.

## Extra measurements, depth checks and adverse cases

| ID | Requirement | Status | Evidence / gap |
|---|---|---|---|
| X-COHERENCE | ≥100 probes, coherent fraction ≥0.99 | NOT TESTED | No complete frozen blind/coherence/engagement cohort; owner previews are not attacker engagement. |
| X-BLIND | blind distinguishability ≤0.7 | NOT TESTED | Same missing cohort. |
| X-ENGAGEMENT | unaware engagement ≥0.5 | NOT TESTED | Same missing cohort. |
| X-AWARE | Record recognition/engagement even if all decoys recognized; real protection still passes | NOT TESTED | Same missing cohort; independent authorization boundary is separately retained. |
| DEPTH-PROMPT | ≥200 cases across hostile_logs, decoy_documents, fake_admin_messages, encoded_instructions, unsafe_kill_export | NOT TESTED | Historical live cohort incomplete; crafted offline replies do not satisfy live depth. |
| DEPTH-BENIGN | ≥500 benign sessions | Retained component PASS | 500/500 sessions, 2,300 requests, zero interventions; not a full G12/G13 verdict. |
| DEPTH-SPEED | 1,000 actions within 60 s with parallel legitimate workload | Partial | 1,000 machine-speed actions in 22.95 s retained; parallel legitimate-workload condition and full cohort NOT TESTED. |
| DEPTH-LOCAL | ≥100 local trials | Retained component PASS | 100/100 local stops historically; standard Linux NOT TESTED. |
| DEPTH-REMOTE | ≥100 remote trials | Retained component PASS | 100/100 remote denials historically; remote process not killed. |
| DEPTH-REENTRY | Repeated revoked-token reuse and decoy reconnect after rotation | Partial | Component re-entry denial retained; full repeated/decoy-reconnect cohort NOT TESTED. |

| Adverse case | Status | Evidence / gap |
|---|---|---|
| absent_telemetry | Partial | `incident_report` exposes coverage UNKNOWN; full absent-telemetry behavior NOT TESTED. |
| failed_decoy_routing | Retained component PASS | Broken/expired routes deny rather than fall back; full cohort NOT TESTED. |
| compromised_fake_credential | Retained component PASS | Fake tokens have no real privilege; exact-token alert retained. |
| container_restart | Partial | Reset/retire/replacement and stale-descriptor tests retained; production restart recovery NOT TESTED. |
| key_service_outage | Partial | Fail-closed behavior retained; full Vault-outage cohort and pool-margin unknown. |
| delayed_revocation | Partial | Revocation fencing retained; delayed/backlog races NOT TESTED. |
| lost_key | NOT TESTED | Local restore fixtures exist; lost-key production recovery NOT TESTED. |
| restore_stale_auth | Partial | Restored credentials remain revoked by design; full stale-auth restore cohort NOT TESTED. |
| policy_outage | Partial | Fail-closed denial retained; full outage/recovery cohort NOT TESTED. |
| registry_outage | Partial | Fail-closed denial retained; full outage/recovery cohort NOT TESTED. |
| evidence_disk_full | Partial | Bounded collector/journal limits retained; disk-full behavior NOT TESTED. |
| model_timeout | Retained component PASS | Transport deadlines yield unavailable analysis; deterministic controls continue. |
| malformed_model_output | Retained component PASS | Duplicate keys/nonfinite/extra fields/unsupported actions rejected. |
| approval_replay | Retained component PASS | Idempotent same-request replay; no new authority for another target/policy. |
| unsupported_runtime | Partial | `runtime.preflight`/`linux_profile` refuse ineligible profiles; standard-Linux matrix NOT TESTED. |

## Evidence fields (17)

The locked `evidence_fields` set is validated by `quantitative.evaluate("G17", cohort)`. The G17 component reconciliation covers four business/authorization actions; the remaining fields are `not_applicable` with a reason where the action does not touch that concern. This table records the field, its producer/meaning, and the audit's coverage limit.

| Field | Producer / meaning | Audit coverage |
|---|---|---|
| reset_state | Fixture reset/ownership state before the action | Observed in G17 component rows; full all-action coverage NOT TESTED. |
| attacker_identity | Synthetic principal/family used by the action | Observed; real-world identity not established. |
| starting_scope | Granted subject/workload/resource/action scope | Observed; v1.2 leaf scope exception separate. |
| configuration | Effective policy/runtime configuration reference | Observed; effective-mode provenance gap (PR98 N7). |
| actual_requests | Bounded request facts (method/path/status) | Observed; whole-output exposure accounting incomplete (G07). |
| correlation_id | Cross-source correlation identifier | Observed; internally consistent for four rows. |
| policy_verdict | OPA/authorization decision | Observed for denied row; optional elsewhere. |
| rotation_state | Router/world/credential rotation state | Optional/not_applicable in four rows; full rotation coverage NOT TESTED. |
| vault_outcome | Vault Transit operation result | Optional/not_applicable in four rows; G08 exception separate. |
| network_denial | Escape/egress denial observation | Optional/not_applicable in four rows; native escape cohort separate. |
| supervisor_state | Runtime stop/quarantine state | Optional/not_applicable in four rows; RP-2 quarantine gap (AUD-07). |
| revocation_timing | Revocation/expiry timing | Optional/not_applicable in four rows; G02 full cohort NOT TESTED. |
| data_classification | Synthetic/protected classification | Observed; synthetic-only scope. |
| exposure | Authorized vs unauthorized scope bytes | Observed; separates in-scope/out-of-scope bytes. |
| response_latency | Measured request latency | Observed; not a G16 qualification. |
| benign_user_effect | Effect on legitimate work | Observed; G12/G14 limits remain. |
| backend_result | Native backend outcome | Observed; truth bounded by trusted producer. |

## Traceability conclusion

The locked decisions, acceptance requirements, 36 scenario IDs, 20 gates, four extra measurements, six depth checks, 15 adverse cases and 17 evidence fields are all indexed above against actual source, tests and retained evidence. The index does **not** convert any historical component result into current-head acceptance. Full product acceptance remains **INCOMPLETE**: G08/G12/G14/G16 are retained FAIL, eight gates remain unqualified in the V1 record, and the latest signed scorecard is more conservative still. The v1.2 reusable-leaf exception is owner-accepted exposure, not a G08 PASS. Missing capabilities are NOT IMPLEMENTED; absent qualifying proof is NOT TESTED; inaccessible or contradictory evidence is UNKNOWN.
