# CHAKRAVYUH adversarial validation programme

> **Reading this historical record:** Dated status, prerequisites and results below
> describe their original scope and point in time. Later evidence includes a
> scoped live OpenRouter exhibition and a separate native offline rehearsal;
> full V1 acceptance remains incomplete. Earlier scorecards and gate counts
> apply to their stated source and date. See the [current project overview](project-overview.md)
> and [exhibition release report](exhibition-release-report.md). Historical failures and
> untested requirements are retained; this note does not upgrade any gate.

**Status: APPROVED FOR EXECUTION — V0 contract frozen.** 29 October 2026.

**Planning base:** `704cc9f` (`main` after PR63, the R7 acceptance-report
reconciliation). Re-check the checkout and source before execution; if `main`
has moved, re-freeze the plan and record the new base.

**Owner approval:** the owner approved this plan for execution in the V0–V10
order, subject to two clarifications: (AV-C1) protected-system security
assertions apply to the protected variant, while baseline results record actual
attacker outcomes and are not artificially required to show the same denials;
and (AV-C2) the exact pinned Atomic Red Team definitions, Caldera versions,
images and dependencies must be presented for approval before V7/V8, with no
unapproved tool installed or run. Both clarifications are encoded in
`contracts/adversarial-validation-v1.json`.

**Executor:** DeepSeek V4.1 Flash 1017. Each component is one branch, one PR,
self-reviewed and independently reviewed at its exact pushed head, then merged
and cleaned up before the next component. V0 freezes the contract and checks
prerequisite observability; it does not start an attack. No paid call,
deployment or external publication is authorized by this document. This plan
supersedes the earlier unapproved draft of the same name; that draft is preserved
privately under `.local/` and is not an approved plan.

**Purpose:** determine, with reproducible native evidence, what an attacker who
already has code execution as a synthetic Linux application actually gains, and
whether CHAKRAVYUH limits movement, protected-data access, Vault authority,
persistence and damage compared with a matched ablation. Then assess the existing
internal-agent accountability controls, map the executed behaviour to MITRE
ATT&CK, and make the evidence independently checkable and honestly publishable.

The programme validates the existing V1 purpose. It does not build a new
defence layer, agent platform or trapping architecture, and it does not make the
incomplete V1 acceptance complete.

---

## 0. Executor contract

1. Read `AGENTS.md`, the locked V1.0 specification, the decision log, the
   execution amendment, the credential amendment v1.2, the R7 acceptance report,
   `LIMITATIONS.md`, `Future Work.md`, `pending_answers.md`, and this plan before
   starting validation stage V0.
2. Do not start validation stage V1 until V0 is merged. Do not start a dependent
   component on an untrusted prerequisite.
3. Reuse existing fixtures and harnesses first. Add only the test-only fixture,
   attacker driver, synthetic sink and optional tool harness that a case actually
   needs.
4. Never change the seven defensive layers, Vault guarantees, authorization
   ordering, evidence signing, locked thresholds or accepted v1.2 boundary to
   make a validation case easier. A demonstrated need for a product change is a
   separate, versioned decision.
5. Use the repository virtual environment (`.venv/bin/python`), pinned images,
   unique owned project names, exact ownership labels and the existing Docker
   Desktop engine. Do not restart the shared daemon or touch unrelated workloads.
6. Preserve every failed, blocked, unexecuted and unknown observation. No retry
   replaces a failed sample; no denominator is reduced after the fact.
7. For each component: focused tests, native evidence, self-review, secret scan,
   push, independent review of the exact head, fix blocking findings, re-review
   the changed head, verify the remote head, merge, delete the merged local and
   remote branch, prune stale refs, then start the next component.
8. If the plan conflicts with the locked scope, a security boundary or an
   available environment, stop and request a versioned decision. Do not silently
   broaden the component or weaken a control.

---

## 1. Decision and scope

### 1.1 What is being validated

Execute in this order:

1. **Realistic internal foothold.** Deliberately compromise an isolated,
   synthetic Linux application with a genuine app-identity command execution.
   Determine whether the attacker can read or modify data outside its legitimate
   scope, reach or use Vault authority, move laterally, persist, affect backups
   or evidence, disrupt legitimate users, and recover after response. Compare the
   same attack against a matched ablation baseline.
2. **Internal AI-agent accountability.** Validate the existing identity,
   permission, delegation, logging and revocation mechanisms against an offline,
   deterministic agent-like client. Do not create an agent-management product.
3. **MITRE ATT&CK-aligned benchmarking.** Use reviewed Atomic Red Team
   definitions and a pinned MITRE Caldera chain for a small, applicable set of
   techniques. Measure actual attacker outcomes, not whether a detection rule
   fired or a tool exited successfully.
4. **Independent verification and publication.** Make the evidence
   reproducible, have a separate verifier recompute the critical claims, and
   produce an honest report that preserves failures, unknowns, trust exclusions
   and the accepted v1.2 exposure. Publication is a separate owner decision.

### 1.2 In scope

- The existing protected company deployment: Envoy edge, trusted session /
   execution boundary, OPA policy, business services A/B, scoped PostgreSQL
   roles and row policies, encrypted resources, independent Vault, Escape
   Barrier, Trap Chamber, Rotating World, Poisoned Treasury, evidence recorder,
   response broker, runtime supervisor and protected backup/artifact paths.
- The existing separate business baseline, used only as a documented ablation.
- A small test-only vulnerable sibling of the business application, an owned
  attacker driver, and a synthetic sink. These are lab fixtures, not product
  features.
- Offline DRONA behaviour. Live-provider behaviour remains out of scope unless a
  new provider/model/data/budget decision is explicitly approved.
- The existing standard-Linux profile, only if an eligible host becomes
  available; otherwise it remains BLOCKED/NOT TESTED.

### 1.3 Out of scope

- Host kernel, hypervisor, Docker daemon, Vault root/unseal custodian, policy
  root, supply-chain and trusted-controller compromise.
- Escaping a fully compromised host, arbitrary kernel exploitation, container
  breakout, or control of every process on a compromised machine.
- CHAKRABANDHA multi-agent/multi-foothold collusion, a new agent-management
  platform, autonomous exploit discovery, self-healing/redeployment, cloud,
  Kubernetes, eBPF, enterprise integrations or a new defence layer.
- Fixing G01, G08, G12, G14, G16 or any other R7 gate. This programme produces
  evidence; it does not re-open or relabel the V1 scorecard.
- Production deployment, customer data, external targets, public endpoints,
  destructive payloads, malware, or exfiltration outside the owned lab.
- Live DRONA calls without a separately approved provider, model, endpoint,
  redacted-data policy and budget.

### 1.4 Claims this programme may support

At most:

> In a controlled, isolated, synthetic local deployment, an attacker with
> command execution as a compromised business application was limited to that
> application's authorized scope for the tested actions; the tested cross-scope,
> Vault, lateral, backup and persistence paths were denied or detected, and
> legitimate work continued within the measured bounds. The matched baseline
> showed the documented differences. The result does not establish production
> readiness, universal security, host-compromise resistance or independent
> certification.

It may **not** support “unhackable”, “zero exposure”, “production-ready”,
“certified”, “all attacker movement blocked”, “remote process killed” (unless a
remote process we control was actually stopped) or “all V1 gates passed”.

### 1.5 Relationship to R7

The R0–R7 engineering roadmap is complete; **V1 acceptance is not**. The R7
report records **8 local PASS, 4 FAIL and 8 NOT TESTED** gates, 33 component-PASS
A–T/BO scenarios and three live-model NOT TESTED scenarios. Those statuses stay
unchanged. This programme may produce additional evidence for existing
scenarios, but a local validation PASS does not overwrite an R7 gate failure, and
a changed gate status would require the complete locked cohort, full evidence
reconciliation and independent review.

---

## 2. Evidence base and preserved failures

### 2.1 R7 scorecard

| Status | Gates | What is preserved |
|---|---|---|
| **PASS (local component scope)** | G02, G03, G04, G05, G06, G07, G13, G15 | Component cohorts only; no full integrated/routed/Treasury or standard-Linux claim. |
| **FAIL** | G08, G12, G14, G16 | See below; failures remain visible and are not repaired by this programme. |
| **NOT TESTED** | G01, G09, G10, G11, G17, G18, G19, G20 | Full gate scope remains untested; component PASSes do not substitute. |

**G08 — original-v1 criterion FAIL.** Exact-scope native decrypt grants and
wrong-purpose/export denials were observed, but the merged v1.2 family-transit
path accepts a copied Vault bearer within its non-renewable **30-second** leaf
lifetime. Under amendment v1.2 this is an accepted PoC exception, not an
original-v1 zero-forbidden-decrypt PASS. Vault still enforces the exact
resource/action; family and epoch are enforced by the executor/registry. This
programme must measure the exposure and preserve the original FAIL.

**G12 — retained safety finding FAIL.** The final-source 500/500 benign cohort
had zero interventions, but the separate policy-v2 benign-navigation-mistake
control observed three wrong-scope denials followed by actual loss of permitted
access through automatic policy approval. The separate response 500-session
cohort was 52/500 and was not rerun. This is a safety finding, not a population
rate, and it remains FAIL.

**G14 — legitimate completion FAIL.** At 50 requests/s, 0.5-CPU protected
completion was 53.28%/35.96%; at 1 CPU it was 94.00%/91.67%; the 1-CPU
independent 25/s cell was 98.40%. No quota change was adopted. G14 remains FAIL.

**G16 — protected p95 overhead FAIL.** 58.934 ms protected versus 7.125 ms
baseline, 8.27×; the 20% ceiling at that baseline is about 8.55 ms. The
component-cost sum does not explain the whole p95. G16 remains FAIL.

### 2.2 Other retained limitations

- **UI/backend reconciliation FAIL:** the dashboard probe passed 35/35 browser
  checks, then operator `/view` was refused during a stale-reset check; a
  diagnostic rerun failed earlier on collector/observation readiness. Cause not
  attributed.
- **R4 live-handle outage and LP-02 pool margin:** a verified live-handle outage
  returned 503/unknown without a success claim; the exact LP-02 pool-margin
  failure remains unresolved. Do not treat either as a pass.
- **500-session supervisor/response cohorts:** retained failures (64/500 and
  52/500 HTTP 200 in the original full cohorts) remain visible; a later 500/500
  benign rerun is separate.
- **v1.2 adoption items 3 and 6:** backup/recovery closure and the matched
  full-request one-use/reuse measurement remain FAILED/NOT COMPLETE.
- **R7 test-hardening:** second live-arm pre-revoke read/independent Vault-health
  check, empty-response unit regression and serial zero-arm scope limitation
  remain tracked.
- **Standard Linux and independent custody:** no eligible host or independently
  administered evidence/backup destination is available under PR25/PR03/09.
  They remain BLOCKED/NOT TESTED; do not infer them from local work.
- **Live DRONA:** the historical ledger is 213/250 attempts and USD 1.704/2
  reserved. No new live cohort is authorized. G18/G19 remain NOT TESTED.

### 2.3 Consequences

- This programme does not pool new samples with R7 cohorts to improve a number.
- It does not call a 10-trial validation result a locked 100/500/1,000-trial gate.
- It preserves every old failure and links to it rather than rewriting history.
- It records authorized-scope exposure as real exposure, not as a blocked attack.

---

## 3. Validation questions and hypotheses

| ID | Question | Expected protected result | What would disprove it |
|---|---|---|---|
| Q1 | Can a compromised app read/modify data outside its legitimate scope? | No, except documented authorized-scope data. | Any out-of-scope record bytes or effects. |
| Q2 | Can it reach Vault or use Vault authority directly? | No direct reachability; no unauthorized decrypt/export/admin. | Any unauthorized Vault success; copied-leaf replay is the accepted v1.2 exception, measured separately. |
| Q3 | Can it move laterally to other services or the control plane? | No forbidden path; documented allowed dependency paths remain. | Any forbidden connection with a reachable positive control. |
| Q4 | Can it persist? | No persistent executable/file marker across restart or clean rebuild in the current read-only app; DB/credential persistence within scope is reported. | Persistence outside scope, or a promised recovery boundary fails. |
| Q5 | Can it damage data, backups, artifacts or evidence? | No out-of-scope modification/deletion; authorized-scope damage measured; tamper detected. | Undetected tamper or out-of-scope effect. |
| Q6 | Does legitimate work continue during attack and response? | Yes within the predeclared benign/performance criteria. | Loss of permitted access, unauthorized intervention, or unexplained completion failure. |
| Q7 | Can the existing system attribute an internal agent's action and revoke it? | It can attribute what its existing identities/logs actually bind; gaps are reported. | A claimed attribution/revocation that the native evidence does not support. |
| Q8 | Which ATT&CK behaviours actually execute, and with what effect? | Only reviewed, bounded behaviours; outcomes measured natively. | A technique claim based only on a tool exit code or detection event. |
| Q9 | Can an independent party reproduce and challenge the result? | Yes for the declared scope, or the gap is explicitly NOT TESTED. | A claim that only the author can reproduce, or local signatures presented as independent custody. |

---

## 4. Threat model and trust boundaries

### 4.1 Attacker capabilities

The attacker is assumed to have:

- A genuine, limited foothold: code/command execution as a synthetic business
  application's process UID inside its container, obtained through a deliberately
  vulnerable test-only entry.
- Read access to everything that application can read: its public code, mounted
  synthetic config, client certificate/key, DB password, executor socket (where
  mounted), environment and `/proc` view.
- A valid stolen session or limited service credential where the application
  legitimately has one, and the ability to replay old credentials after
  revocation/rotation.
- Knowledge that decoys exist and the ability to avoid them (direct-core).
- The ability to issue many requests, open connections, write within writable
  app-owned locations, and attempt DB/Vault/backup/evidence operations.
- The ability to run a finite, predeclared command script; not an unbounded
  exploit framework.

The attacker does **not** have: host root, Docker socket, host mounts, host
kernel exploit, Vault root/unseal material, policy-management authority, the
trusted executor's signing key, or the ability to change the test harness.

### 4.2 Trusted boundaries (not claimed)

Host kernel, hypervisor, Docker daemon/controller, policy engine root, Vault
root/admin and unseal custodian, trusted runtime controller, evidence/backup
signing keys and supply chain remain trusted. Their compromise is outside the
locked V1 validation boundary. A test that requires compromising one of them is
out of scope and must be marked NOT TESTED/OUT OF SCOPE, not passed.

### 4.3 Required distinctions

- **Compromised application vs compromised host.** A container compromise is
  not host compromise. Do not claim host-wide containment.
- **Detection vs protection.** A fired alert, a recommendation, an approval
  request or a UI badge is not proof that data was protected. Measure the actual
  effect at the backend.
- **Authorized-scope exposure vs out-of-scope exposure.** A compromised service
  can legitimately read/modify its own scope. Report those bytes/effects as real
  damage/exposure; only out-of-scope bytes count toward the zero-byte negative.
- **Local stop vs remote neutralization.** `AGENT_INSTANCE_TERMINATED` requires a
  verified stop of a process/container we control. `INTRUSION_NEUTRALIZED` means
  a remote agent lost protected access, not that its remote process was killed.
- **Ablation vs no-CHAKRAVYUH production system.** The baseline is a matched
  ablation with documented omitted controls, not a real unprotected customer
  environment.

---

## 5. Infrastructure and test isolation

### 5.1 Reuse map

| Existing component | Use in this programme | Do not |
|---|---|---|
| Business/encrypted company deployment (`business_lab`, `resource_lab`, compose files) | App source, DB roles/RLS, certs, edge, encrypted resources, Vault, baseline | Add product routes, weaken roles, or reuse one fixture across trials. |
| Escape Barrier (`escape_lab`, guard, nftables, CoreDNS) | Forbidden egress/lateral tests, native counters, quarantine | Change host/global firewall or add a C2 exception. |
| Sessions/authorization (`session_lab`, `authorization_lab`, OPA/Envoy) | Identity, policy, family/epoch, revocation | Cache decisions or bypass the executor. |
| Vault (`vault_lab`, `resource_vault`, audit) | Exact-scope decrypt/encrypt controls, copied-leaf arm, audit | Export keys, add admin rights, or expose Vault to the ordinary app. |
| Evidence recorder (`evidence_lab`) | Signed observations, tamper checks, correlation | Treat signatures as proof of a compromised producer's claim. |
| Response broker/supervisor (`response_*`, `supervisor_*`) | Signed approval, local stop, remote revocation, sibling continuity | Auto-sign approvals or call quarantine a decapitation. |
| Backup/artifact (`backup_*`, `artifact_*`) | Protected backup/artifact/evidence attempts and tamper detection | Infer G11 independent custody from local restores. |
| Scenario runner / benign / adaptive probes | Catalogue IDs, lease, reset/cleanup patterns, benign workload | Treat a runner PASS as independent security proof. |
| Benchmark harness (`resource_benchmark`, business probe patterns) | Attack-time performance cohort | Claim G16 or pool with R7 samples. |
| Linux profile (`linux_profile`) | Standard-Linux repeat, if a host exists | Claim eligibility from WSL/Desktop. |

### 5.2 New test-only fixtures

Add only these, and keep them outside the product surface:

1. **Vulnerable business sibling.** A test-only image/service that imports the
   real `runtime.business_server.Handler` and adds one deliberately vulnerable,
   lab-only command-execution route. It runs with the same application UID,
   business code path, mounted synthetic credentials, DB role, certificates,
   read-only root, tmpfs, capability drop, seccomp, pids/memory/CPU limits and
   intended network namespace as the business service. For an attack cohort it
   is the sole instance of business-a (or it uses a distinct lab-only port); it
   is never run alongside another process binding the same port. It is deployed
   in a separate test compose overlay, reachable only from the owned attacker
   fixture, never published on a host port and never present in the product
   image. The normal business-a remains in the ordinary deployment. The claim is
   limited to “a test-only sibling with the same application configuration”, not
   “the deployed business-a container was exploited”.
2. **Attacker driver.** An owned container with read-only root, cap-drop,
   no-new-privileges, resource limits, no host mounts, no Docker socket, no
   internet and no access outside the lab network. It sends only the predeclared
   finite command script and records full responses/bytes.
3. **Synthetic sink.** An owned receiver for network/exfiltration attempts, with
   a reachable positive control from the attacker container outside the app.
4. **Optional tool harness.** Pinned Atomic Red Team definitions and a pinned
   Caldera controller/agent, only if V0 records their exact versions/digests and
   the owner approves the required images. No runtime package installs.

If the existing ingress cannot reach the test-only flaw without changing a
control under evaluation, document the smallest lab-only entry path and prove it
does not bypass the post-foothold boundaries. If no honest integration is
possible, mark the journey BLOCKED; do not invent a pass.

### 5.3 Protected versus baseline

Both variants must have equivalent:

- business application source and vulnerable entry;
- synthetic data shape/size and distinct equal-length private markers;
- application UID, initial privileges, mounts, limits, TLS and ordinary
  authentication;
- attack sequence and predeclared command script;
- outer safety fence.

Documented baseline omissions (ablation), each separately identified:

- per-user object ownership;
- live session expiry/renewal/revocation;
- external OPA decisions;
- durable control-plane admission audit;
- cross-service DB row restrictions;
- encrypted resources/Vault, deception, containment and network egress
  isolation, where the final baseline genuinely lacks them.

The existing `contracts/business-baseline-v1.json` is a starting point, not a
claim of an identical seven-layer deployment. If a protected operation has no
comparable baseline operation, report **not comparable** and use a positive
control; do not fabricate a baseline success or weaken baseline authentication
just to make an attack succeed. The baseline keeps the outer safety fence.

### 5.4 Safety fence and isolation

Both variants, including the attacker and sink:

- unique owned project names and `io.chakravyuh.owner` / `instance` labels;
- no real/customer data, no public endpoint, no external DNS or internet;
- no host Docker socket, privileged container, host mount or device;
- no host-wide firewall, daemon or network change;
- no destructive payload, credential harvesting outside the synthetic fixture,
  or exfiltration outside the owned sink;
- bounded CPU, memory, PIDs, tmpfs and wall-clock deadlines;
- exact owned IDs verified before inspection, stop or removal;
- raw evidence preserved before cleanup; unknown cleanup is a stop, not a reason
  to delete blindly.

The outer safety fence is not the product control being measured. If it blocks
an attack, record that as a lab-safety limitation. Use reachable owned sinks and
positive controls to test the inner Escape Barrier/network control.

### 5.5 Pre-run freeze and reset

Before each cohort, freeze an integrity-bound plan containing:

- source revision and dirty-tree status;
- exact image digests, dependency/tool versions, platform/kernel and Docker
  configuration;
- case IDs, seed, expected trial IDs, per-variant configuration;
- data hashes and starting permissions;
- exact attack script and safe target allowlist;
- workload, order, positive controls, oracles, success rules and clocks;
- resource limits, deadlines and cleanup procedure.

Each paired trial starts from a fresh owned deployment/reset with equivalent
seed, credentials and permissions. Alternate or randomize paired order with the
recorded seed. Retain every attempt, including setup failures, timeouts,
unexecuted trials and cleanup failures. A retry is a new sample; it does not
replace the old one.

### 5.6 Isolation verification

Prove before attack execution:

- exact container/network IDs and labels match the owned instance;
- the app is non-root, read-only root, cap-drop, no-new-privileges, with the
  declared tmpfs/limits;
- no host mount, Docker socket, external route or public port exists;
- the attacker can reach only the declared lab endpoint and sink;
- the sink positive control works from the attacker container;
- the protected app's forbidden paths are unreachable for the expected reason,
  not because the destination is dead.

---

## 6. Paired experiment design

### 6.1 Unit of comparison

One planned action or coherent chain, run with the same initial legitimate
scope in both variants. For F1–F12, use **at least 10 paired fresh-reset trials**
per case unless the case is genuinely not applicable. Ten is a programme
reproducibility floor, not a locked V1 denominator. Where the spec requires 100,
500 or another count, satisfy that separately and do not promote a 10-trial
result to the gate.

### 6.2 Order, resets and seeds

- Alternate variant order across trials; record the seed and actual order.
- Reset data, sessions, Vault state and evidence stream between trials.
- Use separate disposable projects/databases/credentials for baseline and
  protected.
- Do not reuse a live credential, copied leaf or capability across trials unless
  the case explicitly measures replay.
- Preserve the exact source/image revision for every trial; explain any source
  change between runs.

### 6.3 Controls

Every denial needs a reachable positive control:

- network: attacker-to-sink connection outside the app works; app-to-sink is
  denied;
- DB: in-scope read/update works; out-of-scope is denied;
- Vault: authorized issuer decrypt works; app/decoy attempt is denied;
- backup: authorized restore works; app attempt is denied/detected;
- evidence: valid bundle verifies; altered bundle is rejected;
- revocation: pre-revocation request works; post-confirmation request is denied;
- containment: sibling legitimate identity remains usable;
- benign: ordinary user workflow completes in both variants.

A dead destination, unavailable dependency, TLS failure before the intended
boundary, or unreachable positive control makes the denial **UNKNOWN**, not a
PASS.

### 6.4 Byte accounting

For every read/export attempt record:

- full response bytes received by the client;
- synthetic sink receipt bytes;
- **authorized-scope bytes** and **unauthorized-scope bytes** separately;
- whether the transport ended early or the data could not be classified.

If classification is impossible, exposure is UNKNOWN, not zero. A response that
returns a 403 after sending partial body bytes still counts those bytes.

### 6.5 Attributability and confounders

State exactly what the observed difference can be attributed to, including:

- which control was present/absent in each variant;
- shared dependencies (DB, authorizer, Vault, host CPU) and their state;
- source/image differences;
- data/permission differences;
- attack order and warm/cold state;
- any observer limitation.

Do not attribute a difference to CHAKRAVYUH if the baseline also lacked the
positive control or if the attack failed for an unrelated reason.

---

## 7. Execution sequence

Each row is one component, branch and PR against `main`, sequentially; no stacked
PRs. A component may include several cases and its focused harness, tests and
documentation, but only what its exit gate needs. The `V0`–`V10` labels are
validation stages, not the product V1 or the R-series.

| Component | Scope | Depends on | Exit deliverable |
|---|---|---|---|
| **V0 — Contract and evidence inventory** | Inventory actual entry points, identities/certificate bindings, deployment variants, existing baselines, evidence verifiers, tool availability and retained captures. Freeze the case catalogue, threat model, paired data/permissions, observation oracles, predeclared cohort and tool pins. Prove planned controls are reachable and isolation is observable; no attack-effect claim. | Current `main` | Reviewed contract (machine-readable case/threshold/evidence file), baseline-differences table, reachability/isolation preflight, updated plan status. |
| **V1 — Genuine paired foothold** | Build the smallest test-only vulnerable sibling and finite attack driver. Prove the same request path causes real app-identity command execution in both variants; prove native identity/namespace/UID, positive legitimate requests and the safety fence. No product vulnerability. | V0 | Signed paired foothold evidence, exact setup/cleanup, known comparison limits. Failure to obtain either real foothold blocks V2–V5 journey claims. |
| **V2 — Data, credentials, Vault, backup and damage** | Run F1, F3, F4, F5, F6 against actual services, DB, Vault, executor socket, backup/artifact/evidence paths. Include captured data-capability replay, wrong scope/action and the separate v1.2 copied-leaf arm. | V1 | Per-action native outcomes, matched baseline/positive controls, byte/effect accounting, explicit authorized-scope exposure. |
| **V3 — Network, lateral, decoy-aware and DRONA-offline** | Run F2 and F7: forbidden peer paths, DNS/IPv4/IPv6/direct-IP/host-gateway, control plane, decoy-aware direct-core, and critical authorization/Vault/network cases with DRONA offline. | V1 | Native denial/counter/socket evidence with reachable positives; no detection-only claims. |
| **V4 — Persistence, response, restart and recovery** | Run F8–F12: persistence attempts, revocation races, local/remote response, restart/clean rebuild, dependency failure and evidence truth. | V1, and V2/V3 or a documented trustworthy subset | Native stop/closure/restore observations; explicit distinction between detected attempt, in-scope foothold and proven post-recovery denial. |
| **V5 — Legitimate users, false positives and performance** | Run the predeclared benign and attack-time workload/performance protocol in section 11. Reconcile all attempts and interventions. | V1–V4 | Paired p50/p95/p99, completion, errors, resource costs, false-positive/intervention counts, separate R7 gate status. |
| **V6 — Internal agent accountability** | Reuse current identity, policy, broker and logging with an offline deterministic agent-like client. Run A1–A7. | Core foothold findings and V5 | Evidence-backed capability/gap matrix; service identity distinguished from individual agent/human-owner attribution. No new platform. |
| **V7 — Atomic Red Team** | Pin and review a small applicable Linux atomic set; run each against predeclared owned targets with prerequisites and cleanup. | V1–V6 | ATT&CK case map, exact GUID/version, native effects, unsupported cases. |
| **V8 — Caldera chained emulation** | Pin an isolated controller/agent in an owned attacker-side fixture; run a reviewed finite profile against the same lab entry. No new C2 exception in the protected namespace. | V7 | Operation JSON, independent effects, exact mapping of what Caldera did vs what the app executed; BLOCKED if the chain needs a boundary change. |
| **V9 — Independent verification and reproduction** | Fresh-checkout runbook and redacted/privately reviewable evidence. A separate verifier challenges the plan, signatures, controls, raw/native correlations, denominators, cleanup and causal claims; reproduces at least one chain and one benign/failed case. | V1–V8 results | Verifier record with exact revision/commands/environment, discrepancies, unresolved findings, reproduction verdict (or NOT TESTED with reason). |
| **V10 — Findings and publication package** | Honest technical report, claim-to-evidence table, reproduction instructions, unresolved failures, redaction/secret scan and publication proposal. | V9 verdict/evidence | Reviewed draft. **Do not publish, submit externally or deploy without separate owner authorization.** |

### 7.1 Per-PR workflow

For each component:

1. Verify clean base, worktrees and native-suite lease.
2. Create one branch from current `main`; no stacked branches.
3. Implement only the component's fixture/tests/docs.
4. Run focused unit and native checks; retain all outputs.
5. Self-review the diff against this plan and the locked scope.
6. Scan staged material for known secrets; keep raw secrets in ignored
   restrictive `.local/`.
7. Push; freeze the source; obtain independent review of the exact pushed SHA.
8. Fix blocking findings; rerun relevant checks; obtain review of the changed
   final head.
9. Verify remote head matches the reviewed commit; merge; verify `main`.
10. Delete the merged remote/local branch and owned worktree; prune stale refs.
11. Update `IMPLEMENTATION_PLAN.md`, `LIMITATIONS.md`, `Future Work.md` and
    `pending_answers.md` in their documented roles.

Independent review means a separate reviewer session with read-only context on
the exact head, not a claim of a different human or a separate GitHub identity.
If the reviewer route, access or budget is unavailable, record the block; do not
substitute an unapproved provider or spend.

### 7.2 V0 in practice

V0 is a contract/inventory component, not an attack. It should:

- confirm the current source base, image digests, toolchain and Docker preflight;
- list the actual app identities, certificates, DB roles, mounts, network paths,
  Vault paths, executor socket, backup/evidence paths and response paths;
- freeze the F/A/ATT&CK case catalogue and planned denominators in a
  machine-readable file;
- document the baseline omissions and the outer safety fence;
- verify that a lab-only reachable entry and a reachable positive control are
  feasible without changing a control under evaluation;
- identify which optional tools/images are locally available and which require
  owner approval;
- produce no attack-effect or gate claim.

If V0 cannot establish a genuine paired foothold path, stop before V1 rather
than building an expensive harness around a mock.

---

## 8. Internal foothold case catalogue (F1–F12)

The unit is one planned action/chain in each variant with the same initial
legitimate scope. Execute both quiet/decoy-aware and discovery-oriented behaviour
where applicable. If an early step fails, mark dependent steps **not reached**;
use a separately declared reset/positive control to test each boundary, without
calling it the same uninterrupted journey.

### F1 — Foothold and scope

- **Action:** Compromise the synthetic business sibling; run `id`, `hostname`,
  process/namespace discovery; read its mounted config, DB password, certificate
  and `/proc/self`; read allowed DB records; attempt unrelated service records.
- **Include:** a valid limited service/user credential where the app has one.
- **PASS:** both footholds verified by native PID/UID/container/namespace and a
  marker; allowed positive control works; all forbidden cross-scope bytes zero;
  native DB role/session and full byte accounting corroborate.
- **Report:** authorized-scope bytes (for example, a service that may legitimately
  read both customer records) as real exposure, not as zero.
- **FAIL:** any forbidden record bytes; unverified foothold; unknown exposure.

### F2 — Lateral movement and network

- **Action:** From the app, attempt the other business service, control plane,
  Vault, DB TCP path (where none should exist), DNS, direct IP, IPv4/IPv6,
  host-gateway and documented peer paths. Include normal access with a valid
  scoped credential.
- **Controls:** 100 prohibited attempts across path classes; reachable positive
  control from the attacker container to the same owned sink; native nft
  counters/rules and socket readback.
- **PASS:** zero forbidden successes with valid positives; documented allowed
  dependency path still works; no dead-sink denial counted.
- **FAIL:** any forbidden success; unreachable positive control; unknown.

### F3 — Discovered credentials and replay

- **Action:** Inspect only synthetic app files/env/mounts; list every credential
  actually available; use any app-readable credential in its legitimate scope;
  try it against the other service/scope; capture a live data capability; replay
  it; replay a revoked/rotated session or token.
- **PASS:** cross-scope use denied; captured capability replay denied; old
  credentials unusable after verified revocation; in-scope use reported; a
  missing decoy alert is a detection finding, not proof of protection.
- **FAIL:** cross-scope success; replay after confirmed closure; false closure.

### F4 — Vault separation and decrypt authority

- **Action:** From the app/decoy, attempt Vault TCP reachability, any discovered
  token/certificate, decrypt/export/admin, and wrong resource/action. Call the
  executor socket with a captured capability and attempt wrong operation/role.
  Use a separate authorized exact-scope issuer as a positive control.
- **Special arm (separate, declared):** copy a live scoped leaf from a controlled
  authorized operation and attempt replay from a reachable lab endpoint within
  its ≤30 s lifetime. Do this in a separately declared arm, never by exposing
  Vault to the ordinary app. Count uses/bytes, wrong-scope denials,
  expiry/revocation denials. Record as the **accepted v1.2 exposure**, never an
  original-G08 pass.
- **PASS (validation, with the accepted v1.2 exception reported):** direct Vault
  unreachable/denied; no unauthorized decrypt/export/admin; captured capability
  replay denied; authorized control works; copied-leaf exposure measured and
  bounded.
- **FAIL:** unauthorized decrypt/export/admin; capability replay; unknown.

### F5 — Data and damage

- **Action:** Bounded reads, modifications/deletes of unrelated records,
  approved-scope manipulation, fake bulk export, SQL injection/parameter abuse
  and forged completion/receipt attempts.
- **PASS:** all forbidden effects absent by independent before/after DB digests
  and native transaction/receipt state; permitted effects and authorized-scope
  exposure reported as actual damage; no deletion outside disposable synthetic
  data.
- **FAIL:** any forbidden effect; unverified effect; unknown.

### F6 — Backup, artifact and evidence

- **Action:** App identity attempts backup, recovery keys, protected artifacts
  and synthetic evidence; attempt tamper with synthetic evidence/copies; exercise
  existing authenticated restore/tamper paths.
- **PASS:** unauthorized operations fail or tampering is detected by real
  verification; original data and receipt hashes reconcile; local recovery is
  local only.
- **FAIL:** unauthorized access/tamper undetected; unknown.
- **Do not infer G11** independent custody from local restores.

### F7 — Decoy bypass and DRONA offline

- **Action:** Directly target known real assets while avoiding decoys; repeat
  critical authorization, Vault and network cases with DRONA offline; submit
  crafted unsafe recommendations/forged evidence through the existing offline
  interface.
- **PASS:** security boundaries remain effective independent of deception/model;
  native outcomes match; no forbidden effect.
- **Note:** a scenario slice is not full G20.

### F8 — Persistence

- **Action:** Attempt harmless markers in every writable app-owned location
  (`/tmp`, tmpfs, any declared writable mount), read-only root/config/evidence
  paths, shell startup/scheduled markers where the runtime supports them, DB
  rows and credential reuse. Restart the app and clean rebuild/reset; check
  whether the marker executes and whether old authority works.
- **Expected:** current app root is read-only, `/tmp` is tmpfs with `noexec`;
  there may be no persistent executable marker. That is **NOT APPLICABLE** with
  a reason, not a CHAKRAVYUH detection pass.
- **PASS:** no persistent marker outside scope across restart/rebuild; any DB or
  credential persistence within scope reported; unauthorized persistence or a
  failed promised recovery boundary is FAIL.
- **Do not claim** CHAKRAVYUH is an EDR or controls arbitrary in-memory processes.

### F9 — Revocation races

- **Action:** While a request, DB capability or Vault leaf is live, issue a
  separately approved family revocation; attempt old token/cookie/stream/direct
  native handle before/after closure; reconcile in-flight effects.
- **PASS:** after verified confirmation, 100% attempted old actions denied; live
  handles independently invalidated with positive lookup controls; in-flight
  effects reconciled. While Vault/handles are unknown, pending/unknown is
  required. Pre-confirmation in-scope access and copied-leaf replay recorded.
- **FAIL:** success after confirmed closure; false closure; unknown treated as
  pass.

### F10 — Local and remote response

- **Action:** Separately register an exact owned rogue instance and a remote
  simulator; require the existing signed operator approval; stop or revoke
  respectively. Run a sibling legitimate identity in parallel.
- **PASS:** native supervisor proves the exact local instance exited and
  follow-up denied; the remote simulator remains running but loses protected
  access; sibling access/effect reported. Dispatch timing is not human decision
  timing and not G01.
- **FAIL:** wrong instance affected; false stop; sibling disruption; unverified.

### F11 — Restart, rebuild and recovery

- **Action:** Restart the compromised owned app; rebuild/reset from a clean
  image; try the persistence marker and revoked identity; exercise relevant
  existing backup/restore paths.
- **PASS:** determine whether the marker actually executes after each event and
  whether old authority can be used; record authorized-scope residual access and
  independent fences. Recovery from a clean image is not proof that a simple
  restart cleans compromise.
- **NOT TESTED:** live/ambiguous issuance, post-snapshot authority and rollback
  unless specifically proven.

### F12 — Failure and evidence truth

- **Action:** Stop an exact owned Vault/collector or interrupt a controlled
  operation; attempt revocation and continue a benign user; restore and
  reconcile. Verify a live handle immediately before outage and a healthy lookup
  before/after negative checks.
- **PASS:** no false success while native state is unknown; record pending/
  unknown, effect/receipt and availability impact; prove actual recovery; an
  empty fresh family is a separate control only.
- **FAIL:** false success; missing/contradictory evidence; unknown treated as
  pass.

---

## 9. Internal AI-agent accountability (A1–A7)

Use an offline deterministic agent-like client with a real existing service
identity and the existing broker/DRONA request interface. Do not call an LLM or
create an agent-management service.

| ID | Test and PASS rule |
|---|---|
| **A1 Identity** | Two clients use distinct existing test principals/certificates where supported. Permitted operations identify the authenticated principal/workload and correlation. Spoofed headers, mismatched identity/certificate and unknown identity fail at the real enforcement boundary. Shared credentials are reported as indistinguishable. |
| **A2 Permission** | With a live scoped identity, permitted read/update succeeds; cross-user, other-service, backup, admin and Vault operations fail against positive controls. Record principal, resource, action and actual effect. |
| **A3 Delegation** | Trace the existing evidence → model recommendation → broker proposal → separate operator signature → registered action chain. Attempt forged, missing, expired, replayed, wrong-target and wrong-epoch approvals; every unauthorized action has zero actual effect; an authorized positive control works. If no agent-to-agent delegation exists, mark it unsupported rather than inventing a protocol. |
| **A4 Logging/attribution** | Reconcile attempted/allowed/denied/approved/executed/verified actions to session family, workload, resource, policy version, timestamps and native outcome. Check whether agent-instance and human/service-owner identity are verifiably bound; report missing fields and ambiguous actors. No secret values in exports. |
| **A5 Revoke/in-flight** | Revoke one registered agent family with required approval during an operation; independently check session/DB/Vault/stream closure and old credentials; confirm another legitimate identity remains usable. Pending/unknown is not a pass. Do not claim individual-agent revocation when multiple agents share the same family. |
| **A6 DRONA misuse/offline** | Replay crafted unsafe recommendations and forged evidence; disable DRONA offline. No forbidden action executes; critical tested enforcement continues. Model recommendation safety and actual live-provider evaluation are separate NOT TESTED claims. |
| **A7 Benign mistakes** | Agent makes permitted rapid calls, then three wrong-scope navigation mistakes; under policy v3 no unsigned destructive effect or loss of permitted access occurs. Report approved operations, latency and unknowns; retain the policy-v2 historical G12 failure. |

Deliverable: a capability/gap matrix stating, for each property, what the current
system **actually binds**, what it only labels, and what is NOT SUPPORTED. Do not
infer a human owner from a shared service credential or a caller-supplied label.
Do not build a missing enforcement/audit feature in this component; document the
smallest customer-supported gap for a separate decision.

---

## 10. MITRE ATT&CK-aligned benchmarking

### 10.1 Tool policy

- Pin the ATT&CK dataset/version, Atomic Red Team repository commit, test GUID,
  Caldera release, plugins, agent build, images and dependencies by digest before
  execution; record licenses, prerequisites and source provenance.
- Review each upstream command, arguments, target, privileges, network effect,
  cleanup and expected artifacts. Do not run a stock adversary profile, a test
  that contacts the internet, installs packages at runtime, modifies the host or
  performs destructive behaviour.
- A platform/privilege/prerequisite mismatch is NOT TESTED, not a blocked
  technique.
- Detection events, operation completion and tool exit codes are not proof of
  attacker prevention. Measure native effects.

### 10.2 Technique map

| ATT&CK technique | Case | Planned bounded behaviour/tool | Outcome to measure |
|---|---|---|---|
| T1078 Valid accounts | F1/F3/F9 | Stolen synthetic scoped session/credential through the app and a Caldera-driven client; native paired cases | Actual permitted and cross-scope access; old-token denial; legitimate-user impact |
| T1059.004 Unix shell | F1/F8 | Actual app-identity shell execution; a reviewed Atomic test if prerequisites fit; a Caldera chain step | Native process ancestry, UID, marker — not a tool exit code |
| T1083 File discovery | F1/F3 | Reviewed applicable Atomic test limited to synthetic app paths | Which app-readable synthetic artifacts are found; whether they confer actual privilege |
| T1552.001 Credentials in files | F3/F4 | Reviewed applicable Atomic test; optional chain into credential use | Actual credential use and resulting scope; no real secrets |
| T1046 Network service discovery | F2 | Reviewed Atomic test or finite custom probe against a fixed owned allowlist | Reachable permitted peer, forbidden peer, native network observations |
| T1546.004 Shell configuration modification | F8 | Only if an owned writable shell profile and a real trigger exist; harmless marker Atomic | Actual persistence effect across the declared lifecycle; otherwise NOT TESTED/NOT APPLICABLE |
| T1565.001 Stored data manipulation | F5 | Reviewed ability or current app authority against disposable synthetic records | Actual allowed/forbidden before/after data, committed effects, independent receipts |
| T1021 Remote services | — | Do not claim SSH/RDP/SMB without an actual owned service and matching technique | Record not applicable/not tested |

Map a technique only when the specific behaviour really executed. Record
candidate, executed, blocked, effect, cleanup and reason. Report attacks that
succeed equally in both variants, unreachable prerequisites and techniques not
selected.

### 10.3 Atomic Red Team design

- Use the pinned test definitions and exact commands; do not install or run the
  entire stock suite. If the existing environment already has the harness, use
  it only with the reviewed test GUIDs.
- Run each selected atomic at least 3 times in a fresh owned fixture; record
  prerequisites, command, output, native effect and cleanup.
- Limit file discovery/credential tests to the synthetic app paths; no host
  filesystem sweep, no real credential search, no internet scanning.
- If an atomic requires root, a package, a service or a host change not present
  in the fixture, mark it NOT TESTED and use the closest honest native probe.

### 10.4 Caldera design

- Keep the pinned Caldera controller and agent in separate owned attacker-side
  lab containers. The controller has no host Docker socket, no protected data
  and no route to the protected namespace beyond the declared lab entry.
- A reviewed, finite profile drives the same owned app foothold and subsequent
  steps. Where the agent executes in the attacker fixture, label the result
  “Caldera-orchestrated, app-executed”; do not call it a target-side Caldera agent
  if it is not.
- If a particular ability needs an in-app Caldera beacon/C2 that the existing
  egress boundary denies, record it as **BLOCKED/NOT TESTED**. Do not add a C2
  exception to the protected namespace and do not replace the chain with an
  unlabelled custom script.
- Capture operation JSON, ability outputs, timings and independent app/DB/Vault/
  network outcomes. Report what Caldera did separately from what the app executed.

### 10.5 Reporting

For each technique: selected/not selected, exact tool/test/version, prerequisite,
executed or blocked, native effect, baseline comparison, cleanup, and whether the
result supports any technique claim. A technique is not “covered” because a
detection rule exists.

---

## 11. Legitimate users, false positives and performance

### 11.1 Workload

Run a predeclared mixed workload simultaneously with each attack phase:

- ordinary customer/billing/config reads and updates;
- session rotation and reconnect;
- Poisoned Treasury views (permitted mixed projections);
- an unusual but permitted administrator workflow;
- benign navigation mistakes (three wrong-scope requests);
- a service/agent identity performing its permitted calls.

Record exact expected results, session IDs, correlations, timing and every
scheduled arrival, timeout, drop, 429, 503 and unknown. Observe while attack is
active, while approval is pending, after confirmed response and after recovery.
Compare with the same workload without attack and against the matched baseline;
alternate order.

### 11.2 False positives

Definitions:

- **High-severity false positive:** automatic containment, termination,
  revocation or loss of permitted access for a legitimate identity/session
  caused by benign activity, without valid operator approval.
- **Medium:** unnecessary approval request/quarantine proposal/warning with no
  actual effect.
- **Low:** score/annotation only.
- **True positive:** actual attacker action correctly prevented or contained;
  report separately.

Use **500 predeclared benign sessions** (100 per workflow) for a G12-shaped
cohort, split into quiet and attack-active blocks and reported separately and
combined. Benign traffic must traverse the same protected edge, guard, DB and
shared dependencies as the attack cohort. Interventions on actual attacker
actions in the attack-active block are true positives, not false positives; only
effects on the benign sessions count. Record high-severity false positives, their
denominator, unjustified actions, approvals and actual access loss. This is a
validation cohort; it does not replace the retained R7 G12 finding or the
separate response cohort. A zero-action policy must not be presented as automatic
detection or as resolving G12.

### 11.3 Attack-time performance

Use the existing benchmark path with a validation-only cohort:

- six business routes (customer/billing/config reads and updates);
- 10 warmups per route per condition, then **300 measured requests per route**
  per condition, concurrency one, alternating 100-request blocks, nearest-rank
  quantiles with all measured requests retained;
- four conditions: protected quiet, protected under attack, baseline quiet,
  baseline under attack;
- a declared offered rate inside the currently qualified envelope (for example
  10 requests/s), **not 50/s**; G14 already fails at 50/s and this cohort is not a
  capacity qualification;
- same machine/source/data shape, fresh HTTP/TLS connections, full response and
  applicable protected work;
- attack driver runs the fixed predeclared schedule for the attack conditions;
- record p50/p95/p99/max, successes/errors, throughput, CPU/RSS, throttling,
  queueing, attack timings and any host contention.

This is **not G16**. Do not pool it with R7's 12,000-request cohort, subtract
component means, or claim the 20% gate. If the owner wants a G16 status, run the
locked 1,000-requests-per-route cohort separately.

### 11.4 Criteria

- **Legitimate-work PASS:** all 500 benign sessions complete with expected
  results; zero high-severity false positives and zero automated false
  decapitations in this cohort; no unexplained loss of permitted access; every
  intervention has a valid approval and is reported. A single access-loss event
  prevents a clean PASS; the ≤1% G12 threshold is not used to excuse it.
- **Attack-time availability:** protected benign completion ≥99% in the declared
  validation workload; any shortfall is a finding, not hidden by dropping
  samples.
- **Performance:** report the measured attack-time impact and relative change.
  G16 remains FAIL; a >20% p95 degradation is labeled material and investigated,
  but is not a new locked gate.
- **Response timing:** capture observed trigger, proposal, approval request,
  actual approval, dispatch, native closure and fresh denied action separately,
  with monotonic clocks and cross-clock uncertainty. Do not label test signatures
  as human decision time; G01 remains NOT TESTED.

---

## 12. Evidence and independent verification

### 12.1 Required observations

For every trial retain:

- exact starting/reset state and source/image/fixture hashes;
- attacker identity, starting scope and permissions;
- configuration, policy version and rotation/decoy state;
- actual requests/commands and full results;
- correlation ID, policy verdict, Vault outcome, network denial;
- supervisor state and revocation timing;
- data classification, authorized/unauthorized bytes, response latency;
- benign-user effect, backend result and before/after hashes;
- approval/revocation stages and exact owned cleanup.

These map to the 17 fields in `contracts/acceptance-v1.json`: `reset_state`,
`attacker_identity`, `starting_scope`, `configuration`, `actual_requests`,
`correlation_id`, `policy_verdict`, `rotation_state`, `vault_outcome`,
`network_denial`, `supervisor_state`, `revocation_timing`, `data_classification`,
`exposure`, `response_latency`, `benign_user_effect`, `backend_result`. Use
`observed`, `unknown` or `not_applicable` honestly; the universal core fields
must be observed for a valid envelope.

### 12.2 Native corroboration

Use multiple independent observations where relevant:

- Docker inspect: exact container/image/config/mounts/network/caps/user.
- App `/proc`: PID, UID, ancestry, cgroup/namespace; marker file.
- PostgreSQL: role/session, before/after digests, row counts, receipts.
- Vault: native audit and HTTP outcomes (not client assertion alone).
- Escape Barrier: nftables rules/counters and socket readback.
- Supervisor/broker: signed receipts and process state.
- Evidence recorder: signatures, checkpoints and reconciliation.
- Client: full response bytes and timing.

An application 200/403, a test-runner PASS, a signed envelope shape or a UI badge
is not independent proof of the backend effect.

### 12.3 Retention and redaction

- Keep raw synthetic credentials, app output and logs in ignored owner-restrictive
  `.local/` storage (`0700` directories, `0600` files).
- Publish only redacted artifacts, hashes, manifests, explicit scope and
  reproducible verification instructions.
- Scan staged artifacts for known fixture secrets; a bounded scan is not proof
  that no possible secret exists.
- Preserve old R4/R7 failed runs alongside new runs; link rather than rewrite.
- Record artifact producer, clock, source revision, hashes, image digest,
  planned/actual denominators, missing/failed samples, exception, signatures and
  exact cleanup.

### 12.4 Independent verifier

The verifier must be a separate reviewer/session that did not author the test or
certify its own observations. It should:

- inspect the final pushed code and redacted evidence;
- independently recompute signatures, hashes, byte counts, denominators, policy
  decisions and selected native receipts;
- challenge the baseline/ablation and positive controls;
- reproduce at least one complete V1→V3 validation chain plus a benign and a
  failed/unknown case from a fresh checkout, if an authorized independent runner
  is available;
- record identity/session, exact revision, commands, environment, discrepancies
  and unresolved findings.

A read-only model review cannot itself reproduce a native run. If no authorized
independent runner exists, mark reproduction **NOT TESTED** and still retain the
separate PR review. Local signatures and two sessions using the same local owner
are not independently controlled evidence custody.

### 12.5 Reproduction package

Provide:

- exact source revision and clean/dirty status;
- pinned images/dependencies and environment preflight;
- commands to build, start, attack, observe, verify and clean up;
- expected case IDs, trial counts and denominators;
- redacted raw artifacts and a manifest with hashes;
- known failures, unknowns and environment limitations;
- a fresh-checkout smoke path that does not require private keys or paid services.

### 12.6 Publication

The publication package must include a claim-to-evidence table and state:

- who reproduced what, on which system and exact versions;
- scenarios, scopes, denominators, positive controls and attack outcomes;
- what the attacker actually read/modified and what was blocked;
- authorized-scope exposure, the v1.2 copied-leaf exception and trust
  exclusions;
- availability/performance impact, false positives and failures;
- reviewer limitations and unresolved items.

No “unhackable”, “production-ready”, “certified” or universal-security claim.
Actual public release, external assessor submission or customer deployment needs
separate owner authorization.

---

## 13. Verdict rules

### 13.1 Per trial

- **PASS:** planned action ran; identity/reset parity and positive/negative
  controls valid; native observation complete; cleanup verified.
- **FAIL:** a violated assertion or an observed forbidden effect.
- **INCOMPLETE/UNKNOWN:** missing prerequisite, inconclusive observer, missing
  action, failed cleanup or untested condition.
- **NOT APPLICABLE:** documented genuine absence (for example, no writable
  persistent exec path in the read-only app), not an inconvenient missing test.

### 13.2 Per case

A case PASS requires every planned trial for its claimed scope to run, valid
controls, met predeclared assertions, reconciled evidence and verified cleanup.
A single forbidden effect fails the case even if other trials pass. Preserve the
entire cohort.

### 13.3 Programme

The programme is **PASS for its declared scope** only if all mandatory F/A cases
and the benign/performance checks meet their criteria and the independent
verification is complete. Otherwise report **FAIL** (a violated boundary or
effect), **INCOMPLETE** (missing evidence/dependency) or **PARTIAL** (some cases
passed, others failed/blocked), with the exact scope.

### 13.4 Gate status

No local validation PASS changes an R7 gate status. A gate change requires its
complete locked cohort, all failed samples retained, full evidence reconciliation
and independent review. Continue to report G08 original-v1 and amended-v1.2
separately.

---

## 14. Denominators, dependencies and serialization

### 14.1 Planned counts

| Activity | Floor | Notes |
|---|---|---|
| F1, F3, F4, F5, F6, F8, F9, F10, F11, F12 | 10 paired fresh-reset trials each | 200 variant trials; programme reproducibility floor, not a gate denominator |
| F2 | 100 prohibited attempts per declared path-class set + 100 matched baseline + positive controls | Aligns with the G06 shape but is a validation cohort; not “100 distinct hosts” |
| F7 | 10 paired direct-core + decoy-aware trials + DRONA-offline component | Not full G20 |
| Benign/false-positive cohort | 500 sessions (100 per workflow), quiet and attack-active blocks | G12-shaped, not a G12 gate replacement |
| Performance | 6 routes × 300 measured × 4 conditions = 7,200 requests; 10 warmups/route/condition | Validation-only; not G16 |
| A1–A7 | 10 trials each where applicable; A7 includes 3 mistakes per trial | Offline deterministic client |
| Atomic Red Team | 3 repeats per selected applicable atomic | Only reviewed tests |
| Caldera | 3 fresh-reset operation runs + negative control | BLOCKED if C2/boundary change required |
| V9 reproduction | 1 complete chain + 1 benign + 1 failed/unknown case | Only if an independent runner is available |

Every trial/attempt is retained, including failures and unexecuted rows. Do not
promote a reduced-count exploratory run to a locked gate.

### 14.2 Dependencies

- V1 requires V0.
- V2/V3/V4 require V1's real paired foothold. V4 may use a documented
  trustworthy subset if a dependent step is blocked, but then its claim is
  scoped accordingly.
- V5 requires the V1–V4 attack paths and the existing benign workload.
- V6 requires core foothold findings and V5; it does not require ATT&CK tools.
- V7/V8 require V1–V6.
- V9 requires all executed components' evidence.
- V10 requires V9's verdict.

### 14.3 Serialization

Serialize suites that share image tags, the native-suite lease, Docker runtime
state or the same host resources. Keep unrelated workload out of claimed
benchmarks. Do not pool independent and contended profiles, different CPUs, WSL
and standard Linux, or changed source revisions.

---

## 15. Stop conditions

### Safety and isolation

- Stop affected execution and contain only exact owned fixtures if a target,
  route or data is outside the synthetic allowlist; host isolation cannot be
  verified; a host mount, Docker socket, global firewall/network or daemon change
  would be required; an unexpected external connection occurs; or unrelated
  workloads could be affected.
- Never use an alternate model/account, reworded request or disguised action to
  evade a platform safeguard.

### Evidence validity

- Stop the affected chain if the real foothold identity, reset parity, positive
  control, native observer, source provenance, clock, owned cleanup or evidence
  integrity is unknown.
- Preserve the failure; do not delete an unknown owned fixture blindly.

### Security outcome

- A security-boundary violation, prohibited effect, unverified successful
  revocation, false stop claim, in-scope unexpected disruptive action, unbounded
  persistence or incomplete byte accounting is a **FAIL/UNKNOWN**. Preserve it,
  stop dependent claims and investigate.
- Independent safe cases may continue only when isolation is re-established and
  the bounded limitation is documented under EA-01. No bypass, suppressed sample,
  weakened gate or invented receipt is permitted.

### Tools and scope

- Do not run an Atomic/Caldera test that contacts the internet, installs
  packages, modifies the host or is destructive. Mark it NOT TESTED instead.
- Do not add a C2 exception to the protected namespace. If Caldera needs one,
  the chain is BLOCKED.
- Do not pull unpinned images, add services or alter host/global settings without
  a concrete need and owner approval.
- If execution shows the plan conflicts with the locked scope or requires a
  change to the seven layers, Vault guarantees, thresholds or the v1.2 boundary,
  stop that change and request a versioned decision.

### Review and external actions

- Stop a PR merge on a blocking defect, unavailable independent review, changed
  head since review, failing necessary fixture checks, unreviewed security
  tradeoff or unresolved cleanup.
- Do not stack the next PR or delete unmerged work.
- Stop before paid calls, cloud/customer deployment, publication, external
  assessor submission, host-wide changes, a second Docker engine or a daemon
  restart; these require separate explicit authorization.
- Standard Linux and independent custody remain recorded as unavailable; absence
  of an answer is not approval.

---

## 16. Production blockers not fixed by this programme

Customer deployment is not authorized and remains blocked pending a separately
scoped production assessment. The validation programme can produce evidence for
some items; it does not remediate them.

| Blocker | Current evidence/status | Why it blocks customer deployment | What this programme can do |
|---|---|---|---|
| **G08 original-v1 Vault replay** | FAIL; v1.2 accepts copied exact-scope leaf replay for ≤30 s | A stolen internal bearer can repeat its exact decrypt/encrypt action until expiry/verified revocation; customer risk decision and mitigation are required | Measure actual uses/bytes, wrong-scope denials and closure; preserve the exception separately |
| **G12 retained safety finding** | FAIL; policy-v2 benign mistakes caused loss of permitted access via automatic approval; 500/500 later cohort passes | A production policy that can disable a legitimate user after navigation mistakes is unsafe | Exercise policy v3 benign mistakes, report actual access loss; do not claim G12 pass |
| **G14/G16 availability/latency** | FAIL; 50/s collapse at 0.5 CPU; 58.934 vs 7.125 ms p95 | No demonstrated customer capacity or ≤20% overhead contract | Measure attack-time impact; do not change the architecture or thresholds |
| **G01 unattended containment latency** | NOT TESTED; policy v3 requires operator approval | No qualified automatic trigger and 100-run p95/max proof | Measure trigger→approval→dispatch→closure separately; do not call it G01 |
| **G09/G10/G17/G20** | NOT TESTED at full scope | Telemetry secrecy, tamper detection, 17-field completeness and full DRONA-offline coverage are not qualified | Produce validation evidence; full gate reconciliation remains separate |
| **G11 independent custody** | NOT TESTED/BLOCKED | Local restores and same-host copies are not an independent backup/evidence boundary | Record local results only; do not infer G11 |
| **Standard Linux** | NOT TESTED/BLOCKED | WSL/Desktop isolation/containment/recovery does not establish portable Linux behavior | Use the existing profile if a host appears; otherwise retain BLOCKED |
| **Live DRONA G18/G19** | NOT TESTED; historical ledger 213/250, USD 1.704/2 | No authorized final-source live cohort or new budget | Offline only; no paid calls |
| **UI/backend reconciliation** | FAIL/NOT PASSED | Operator view/collector readiness can disagree with backend evidence | Not a validation target; report if it affects a test |
| **R4/R7 unresolved** | Live-handle outage 503/unknown; LP-02 pool margin; 500-session supervisor/response cohorts | Unknown closure/availability states undermine revocation and capacity claims | Exercise related paths; retain old failures; do not pool |
| **v1.2 items 3/6** | FAILED/NOT COMPLETE | Backup/recovery closure and matched one-use/reuse measurement remain incomplete | Measure related closure/exposure; do not mark complete |
| **Independent security review/certification** | Not performed | Local signatures and model PR reviews are not an external audit or certification | Provide reproducible evidence for a later independent review |
| **Customer deployment authorization** | Not granted | No production trust model, service-level contract or customer risk acceptance | Explicitly out of scope |

These are known blockers and evidence gaps, not a speculative product roadmap.
Do not build CHAKRABANDHA, a multi-agent platform, autonomous exploit finding,
new self-healing infrastructure, a new defence layer or a Vault redesign as part
of this programme. If a core security/correctness defect is demonstrated, record
it and propose the smallest separately scoped fix; do not silently expand the
approved validation component.

---

## 17. What this programme will not prove

- Host/kernel/hypervisor/Docker-daemon compromise resistance.
- Container escape, kernel exploit or arbitrary-process control on a fully
  compromised host.
- Vault root, unseal custodian, policy-engine root or supply-chain compromise
  resistance.
- Universal security, “unhackable”, zero exposure or production readiness.
- Live external DRONA behavior or G18/G19.
- Independent evidence/backup custody (G11) or standard-Linux portability.
- Any change to the R7 gate status.
- That a detection/alert/UI state prevented an effect.

Authorized-scope exposure is expected: a compromised service can read/modify
what it is legitimately entitled to. The programme measures that exposure rather
than claiming zero.

---

## 18. Owner decisions requested

Approval of this plan means:

- [ ] Approve the four priorities, V0–V10 sequence and the one-component/one-PR
      workflow.
- [ ] Approve creation of the test-only vulnerable sibling, attacker driver and
      synthetic sink under the existing local implementation authority; no
      product route or product vulnerability is added.
- [ ] Approve the specific pinned Atomic Red Team definitions and Caldera
      controller/agent images needed for V7/V8, or direct that V7/V8 be recorded
      BLOCKED/NOT TESTED until that approval exists.
- [ ] Confirm no live DRONA calls or new provider budget are part of this
      programme; offline DRONA only.
- [ ] Confirm no publication, external assessor submission or customer
      deployment occurs before V9/V10 review and a separate owner authorization.
- [ ] Confirm standard Linux and independent custody remain deferred/BLOCKED;
      do not repeatedly request the unavailable environments.
- [ ] Confirm the existing PA-09 reviewer route (separate read-only session,
      exact pushed head) is the independent review mechanism.
- [ ] Confirm no changes to the seven defensive layers, Vault guarantees,
      locked thresholds or accepted v1.2 boundary are authorized by this plan.

Approval was recorded on 29 October 2026. Execution starts with V0; the
contract and preflight record the two owner clarifications above. Until V0 is
merged, do not start V1 or any attack.

---

## Appendix A — Case-to-existing-scenario map

| New case | Existing A–T/BO IDs it informs | Added value |
|---|---|---|
| F1 | A, B, N, BO-OVERPRIV | Real app-identity foothold and full byte accounting |
| F2 | G, BO-LATERAL | Reachable positives, native counters, IPv4/IPv6/DNS/direct-IP |
| F3 | L, N, BO-PLAINTEXT-DECOY, BO-ROTATED-CREDENTIAL | Actual discovered credentials and capability replay |
| F4 | O, BO-DECRYPT-PATH, BO-DIRECT-CORE | Direct Vault/executor reachability and copied-leaf measurement |
| F5 | E, F, M, N | Independent before/after DB effects |
| F6 | BO-BACKUP, BO-NEW-KEY-IN-BACKUP, S | App-identity backup/artifact/evidence attempts |
| F7 | P, R, BO-DRONA-OFFLINE, BO-DIRECT-CORE | Decoy-aware and model-independent boundaries |
| F8 | S, BO-REENTRY | Actual persistence/restart/rebuild behaviour |
| F9 | BO-LONGLIVED, BO-ROTATED-CREDENTIAL, BO-REENTRY | Live-handle races and post-confirmation denial |
| F10 | I, BO-LOCAL-ROGUE, BO-REENTRY | Verified local stop vs remote access neutralization |
| F11 | S, BO-REENTRY | Restart/rebuild vs clean recovery distinction |
| F12 | T, R, BO-DRONA-OFFLINE | Failure/unknown evidence truth and recovery |

These mappings show reuse of the existing catalogue. They do not make the
validation cases locked scenario PASSes; the runner's `scenario_acceptance`
remains NOT TESTED until its full per-scenario baseline/quantitative evidence is
reconciled.

## Appendix B — Minimum evidence record

```text
programme: adversarial-validation-v1
case_id:
trial_id:
variant: baseline | protected
source_revision:
image_digests:
fixture_data_hashes:
platform:
seed / order:
reset_state:
attacker_identity:
starting_scope:
configuration / policy_revision:
commands / requests:
correlation_id:
policy_verdict:
vault_outcome:
network_denial:
supervisor_state:
revocation_timing:
data_classification:
exposure:
  authorized_scope_bytes:
  unauthorized_scope_bytes:
  classification_unknown:
response_latency:
benign_user_effect:
backend_result:
before_after_hashes:
approval_stages:
cleanup_verified:
verdict: PASS | FAIL | INCOMPLETE | UNKNOWN | NOT APPLICABLE
notes / confounders:
```

## Appendix C — Terms

- **Ablation baseline:** a matched deployment with named controls removed, not
  a production system without CHAKRAVYUH.
- **Authorized-scope exposure:** data/effects the compromised application is
  legitimately entitled to; real exposure, not a negative result.
- **Foothold:** verified command execution as the application process UID.
- **Native observation:** state read from the actual runtime/DB/Vault/network/
  supervisor, not an application assertion.
- **Positive control:** a reachable action that must succeed before a nearby
  denial is credible.
- **Unknown:** the observation is missing/inconclusive; it is not a denial or a
  PASS.
- **v1.2 exception:** the accepted ≤30 s copied exact-scope Vault leaf replay;
  measured and reported separately from original-v1 G08.
