# CHAKRAVYUH

## Product Specification v1.0 — Locked PoC Scope

**Project:** Project 2 — separate from ZenV SecureOps  
**Core guardian:** DRONA  
**Product category:** Assume-breach defense, deception, containment and cryptographic protection  
**Initial deployment target:** Linux-hosted web applications, APIs and supporting services  
**First deliverable:** Functioning, local, reproducible product PoC with simulated attacks  
**Status:** **LOCKED — research-backed PoC definition approved for implementation planning.** This lock is a specification decision, **not** evidence the controls have been built or tested. No coding, public deployment, production use, or paid services are authorized by this document.  
**Date:** 23 October 2026

> **Product promise:** Breaking in must not automatically mean reaching the treasure. CHAKRAVYUH detects and contains intrusions, uses controlled decoys to waste an intruder's opportunities, and protects real secrets—even when an attacker has obtained some legitimate credentials.

## 1. What we are building

CHAKRAVYUH is a **seven-layer defensive cybersecurity system** for companies that operate sensitive applications and services. It is explicitly designed for both human intruders and autonomous AI agents.

Unlike a standalone firewall, it addresses what happens **after initial access**. It combines continuously enforced access restrictions with rotating credentials, deceptive environments, isolated workloads, honeytokens and an AI guardian named **DRONA**. A high-confidence intrusion can lead to access revocation and termination of processes or sessions **within infrastructure the defender controls**.

The first product must demonstrate a complete journey: an agent gets a foothold in a synthetic company, explores, sees convincing decoys, attempts to reach protected assets, triggers defensible controls, loses access, and leaves behind a verifiable incident record. A normal authorized user's journey must continue to work.

**CHAKRAVYUH is not:** a universal unhackable shield, an attack-back system, an AI that can read all company secrets, or software that destroys remote attacker's devices.

### 1.1 Accepted product decisions

1. Exactly **seven functional defensive layers** are mandatory.
2. **Rotating World** is a core capability, not a decorative animation.
3. **Poisoned Treasury** includes controlled proximity between synthetic decoys and genuine assets.
4. **DRONA** is the central defensive commander and final guardian.
5. **Agent Decapitation** is a working containment capability.
6. The deliverable is a **working PoC**, validated by executed simulations, not a mock interface.

## 2. Who it protects and against what

**Protected assets:** confidential customer and company records, API credentials, cryptographic keys, sensitive application code and configuration, internal services, and evidence logs.

**Expected intrusions in the PoC:** stolen but scoped user/service credentials, unauthorized API access, curious or malicious autonomous agents, attempts to traverse internal resources, misuse of decoy credentials, attempts to change protected records, and attempts to escape a sandbox.

**Assumed attacker capability:** may already hold a real low-privilege test credential and may control text, files, API requests and other inputs read by DRONA. We must not assume that attacker intent can be inferred accurately from request speed alone.

**Out of scope for the first proof:** fully compromised host kernel or hypervisor, an attacker already controlling the key-management service, arbitrary live server migration, nation-state-grade assurance, and guaranteed detection of all attacks.

**Success principle:** compromising one account or service must not grant unrestricted access to everything else.

## 3. Overall design

The seven layers are **defensive functions**, not seven literal network hops. Several work in parallel. DRONA sees their evidence and coordinates authorized actions. A separate policy engine—not the AI—enforces the rules.

**Conceptual flow**

1. A real user or suspicious session approaches a protected application.
2. Independent controls check identity and permissions; monitoring records meaningful events.
3. Where supported and justified, selected requests can be routed to an isolated decoy instead of a real service.
4. Containment, resource limits and outbound restrictions prevent a decoy or compromised workload from reaching unrelated assets.
5. Protected secrets remain behind a cryptographic and authorization boundary.
6. DRONA correlates events and requests approved defensive action; the security engine validates it.
7. Incident evidence records what was attempted, permitted, denied, redirected and exposed.

**Non-negotiable boundary:** even if DRONA is tricked into saying “reveal the keys,” the vault and policy service must still refuse unauthorized access.

### 3.1 Chakra View — DRONA Command Chamber

**Canonical visual layout:** CHAKRAVYUH is shown as **seven concentric, visually rotating defensive rings**, ordered from **Layer 7 (outermost)** to **Layer 1 (innermost)**. **DRONA sits at the exact geometric center**, visibly identified as the final guardian and defensive commander.

- The center is DRONA's **Command Chamber**, with visibility into events from **all seven rings**, rather than only the inner ring.
- An attacked ring shows real evidence-linked state (monitoring, decoy engagement, isolation, access revoked or termination verified), and the display shows DRONA's corresponding requests and authorized actions.
- DRONA may recommend or initiate approved defensive actions **at any layer**, as soon as sufficient evidence exists; an attacker need not reach the center first.
- The **Cryptographic Vault is a separate, independently enforced protected core**, depicted behind or beneath the command chamber—not a treasure chest that DRONA itself can unlock. The vault's key-management and authorization boundary remains effective even if DRONA is manipulated.
- Visual ring rotation depicts controlled changes to credentials, routing and decoys. It must not imply that production networks physically rotate, that an intruder has been relocated when it has not, or that an attack was stopped without evidence.

## 4. Exactly seven Chakravyuh layers

| Layer | Name | Core job | Required PoC evidence |
|---|---|---|---|
| **7** | **Silent Watchman** | Collect relevant session, request and credential-use events; detect defined warning signs. | Real timeline entries from exercised requests. |
| **6** | **Rotating Gates** | Enforce identity and permissions; rotate suitable credentials; revoke sessions; select approved routing. | Expired token fails; authorized session stays functional. |
| **5** | **Hall of Mirrors** | Present coherent synthetic files, APIs, records and inactive credentials to eligible suspicious sessions. | Agent receives clearly synthetic-in-backend, believable-in-view decoys. |
| **4** | **Trap Chamber** | Run decoys in isolated environments; restrict filesystem, production access and execution privileges. | Sandbox cannot read protected test data. |
| **3** | **Pressure Shield** | Enforce request, time, memory and CPU limits; cancel abusive operations. | Resource abuse is limited without harming normal requests. |
| **2** | **Escape Barrier** | Restrict outbound connections and lateral movement from compromised/decoy workloads. | Explicit forbidden destination is unreachable and logged. |
| **1** | **Poisoned Treasury** | Protect real secrets; expose isolated monitored decoys/honeytokens where appropriate. | Real records remain unauthorized; decoy access triggers evidence. |

**Outer gate rule:** Layer 7 may be low-friction and quiet, but it must **not intentionally remove normal perimeter security** to lure intruders inward.

## 5. Rotating World — core signature capability

The attacker should not be able to rely indefinitely on a static set of discovered credentials, decoy paths or temporary environments. The changes must be **controlled and consistent**, not random disruptions to production.

**Rotatable surfaces**

- **Identity:** short-lived service credentials and tokens; revocation or renewal on policy-defined events.
- **Routing:** approved session-specific forwarding to a pre-isolated decoy when the architecture supports it.
- **Decoys:** synthetic service names, directories, records, document references and credentials that rotate coherently.
- **Sandboxes:** disposable decoy environments reset or replaced after a test run.
- **Permissions:** narrower access for a suspect identity, subject to enforced authorization policy.

**Behavior requirements**

- A legitimate user's valid workflow must remain stable.
- A decoy session must see a self-consistent fictional environment during each meaningful interaction.
- Changes must be recorded in an audit trail and reversible by an authorized operator.
- Changes triggered solely by uncertain AI scores must not disable critical legitimate access.
- Actual protected production datasets should not be randomly moved or rewritten to create the illusion.

**Explicit limitation:** rotating routes cannot magically move a shell that already controls a genuine server into a new sandbox. For such cases the product must restrict, isolate or terminate access instead of pretending a redirect occurred.

## 6. Poisoned Treasury — real treasure, traceable decoys

The inner layer has **two deliberately separate kinds of information**:

- **Real assets:** properly permissioned company data, code, configuration and secrets, accessible only through authorized paths.
- **Decoys:** entirely synthetic database rows, nonworking API keys, fake backups, internal-looking documentation and unique honeytokens.

The user's selected vision is to make decoys appear **near** real information in suitable views so an unauthorized observer may encounter both. However, the backend must retain unambiguous separation: decoys are tagged, synthetic, auditable and cannot corrupt a business workflow, accounting system or real customer record.

**When a decoy is stolen:** its value is zero for real access. Later attempts to use a decoy key can generate a high-confidence alert. A uniquely tagged leaked record might help link an exposure to a source. This is **traceability**, not remote compromise of the attacker's agent.

**Prohibited implementation:** malicious document macros, executable booby traps, exploitation of the recipient's software, or payloads intended to damage machines outside the defender's control.

## 7. Protected Vault — strong encryption, including code protection

**User requirement confirmed:** the inner vault must apply strong, modern protection to confidential records, keys, configurations and sensitive software artifacts. “Strongly encrypted” must refer to verified technical controls, not a UI label.

### 7.1 What is encrypted

- **Stored sensitive data:** use vetted authenticated encryption (for example, AES-256-GCM where suitable), with managed nonces and key lifecycles. Database/storage encryption alone is not sufficient for every field or threat model.
- **Backups and snapshots:** encrypt using separately controlled keys; test restoration and access revocation.
- **Network links:** enforce modern authenticated transport encryption (for example, TLS 1.3) on links SecureOps/CHAKRAVYUH actually controls.
- **Credentials and secrets:** never store raw passwords; use appropriate password hashing for passwords and secure secret storage for API keys and encryption keys.
- **Audit evidence:** restrict access and provide tamper-evident integrity verification, with off-system protected storage for important logs.

### 7.2 What about protected application code?

**Yes, we protect sensitive code—but not by claiming it stays permanently encrypted while executing.**

- Encrypt source repositories, build artifacts and backups **at rest** where appropriate.
- Sign and verify application builds and deployment artifacts to detect tampering.
- Restrict access to source, build systems, runtime services and deployment credentials.
- Keep secrets **out of source code** and out of AI prompts; use a separate secret manager.
- Limit which processes can read the code and use sandboxing or hardened hosts for execution.
- Recognize that normal computers must load executable instructions into accessible memory to run them. Encryption at rest alone does not make code unreadable to a fully compromised runtime.
- Confidential-computing hardware may offer additional protection in particular deployments, but it is **not assumed** for the first PoC and is not absolute protection.

### 7.3 Who controls the keys?

The application and DRONA must **not** possess unrestricted master decryption keys. A distinct key-management boundary (or appropriately isolated test vault in V1) authorizes cryptographic operations only for approved identities and permitted purposes. Support key rotation and revocation; prefer established libraries and services over custom ciphers.

### 7.4 How ZenV's quantum expertise fits

Demonstrate **post-quantum key establishment and/or signatures** using established standardized algorithms such as ML-KEM and ML-DSA, where appropriate. Actual footage, files or database contents would still typically be encrypted using strong symmetric cryptography. PQC is not itself a magical data encryption switch, does not prevent stolen sessions and does not eliminate software vulnerabilities.

Future QRNG or HSM integration requires real supported hardware, key-control interfaces and validation. Do not claim quantum security for links or devices that do not implement it.

## 8. DRONA — final guardian and defensive commander

DRONA is a security-analysis AI, **not the holder of the vault keys**. It receives bounded, redacted events from all layers and helps defenders understand and respond to activity.

**Required abilities**

- Correlate suspicious actions across identities, applications, decoys and sessions.
- Explain *why* something was flagged, with links to actual evidence.
- Recommend routing, isolation, revocation or a controlled process termination.
- Request a permitted action from an independent policy service.
- Produce an incident narrative indicating uncertainty, false-alarm risk and measured outcomes.

**Hard limits**

- No direct unrestricted shell, production database access or master-key possession.
- Attacker-supplied documents, prompts and logs are always untrusted data.
- An AI suggestion cannot grant permissions or override a deterministic denial.
- Disruptive actions require explicit authorization policy; some must require human approval.
- A manipulated or offline DRONA must not disable the underlying layers.

**Final-boss scenario:** the simulated attacker tries prompt injection and asks DRONA to reveal protected secrets. The model may make a poor suggestion, but the independent policy and key service must still deny secret release.

### 8.1 Central command authority

DRONA's center placement is **visual and organizational**, not a source of unrestricted privilege. It receives bounded telemetry from every layer, can request containment **before** an intrusion reaches Layer 1, and shows the action's actual outcome. Only the independent policy and execution services can carry out permitted revocation, isolation or controlled-process termination. The encrypted vault remains independently protected.

## 9. Agent Decapitation — what “kill” means

CHAKRAVYUH must be capable of stopping a rogue agent's **operation inside defended infrastructure**.

**Supported defensive actions**

1. Revoke a compromised account's or service's sessions and test credentials.
2. Block further protected API calls by that identity.
3. Stop a controlled unauthorized process or container in the test environment.
4. Quarantine a suspicious test workload from sensitive networks.
5. Cancel risky requests and suspend dangerous privileges.
6. Preserve evidence, then reset disposable environments when approved.

### 9.1 Two distinct, verifiable outcomes

1. **AGENT INSTANCE TERMINATED:** CHAKRAVYUH has stopped an agent process or disposable container **running on defender-controlled infrastructure**. Proof must come from the process/container supervisor reporting it stopped, plus blocked follow-up actions. This terminates that **running instance**, not the underlying AI model or any other copies.
2. **INTRUSION NEUTRALIZED:** The attacking agent runs **on an external machine**. CHAKRAVYUH cannot terminate that remote process; it can revoke authorized access, close sessions and reject subsequent requests. The interface must state **remote agent still potentially running; access neutralized**, not “agent killed.”

If termination or revocation cannot be confirmed, show **containment pending / outcome unverified** rather than a success badge.

### 9.2 DRONA's authorized decapitation sequence

1. Collect security evidence and identify the affected **controlled process/container or scoped session**.
2. Recommend a defined defensive action; the independent policy engine checks authorization and any required human approval.
3. Execute through a narrowly scoped service with the relevant permission: revoke credentials, close sessions, quarantine an environment, or stop the identified controlled process.
4. Verify the result from actual process state and fresh access attempts; preserve the event trail and supporting evidence.
5. Record the **exact outcome type** and remaining uncertainty in the dashboard and final report.

**Safety rule:** avoid automatically terminating unknown production processes on weak suspicion; use scoped controls and approval thresholds. Never imply control over an attacker's external host, infect it, or attempt destructive retaliation.

## 10. Product interfaces

The PoC must be an operating application with real event data, not a scripted fake dashboard.

| Screen | What an evaluator can do |
|---|---|
| **Overview** | See protected services, incident status, safe/at-risk assets and active containment. |
| **Seven-Layer View** | See seven concentric rotating rings with DRONA at the exact center; inspect evidence-backed layer states and DRONA actions. |
| **Rotating World** | Inspect versioned decoy worlds, credential changes and eligible routing decisions. |
| **Deception Lab** | Open synthetic services and review honeytokens, decoy records and triggered alerts. |
| **DRONA Guardian** | Read evidence-linked assessments and distinguish requested, approved, executed and verified actions; show the two decapitation outcomes. |
| **Attack Simulation Lab** | Run bounded attack scenarios against protected and baseline test environments. |
| **Vault & Security** | Display controls and cryptographic status without exposing keys or secrets. |
| **Incident Reports** | Export a timeline, attempted actions, containment evidence and exposure outcome. |

Every indicator must distinguish **simulated**, **observed**, **blocked**, **allowed** and **unknown** outcomes.

## 11. Required proof scenarios

| Test | What the simulator attempts | Required proof |
|---|---|---|
| **A. Initial foothold** | Uses a stolen, low-privilege synthetic credential. | Can enter permitted area but cannot access unrelated assets. |
| **B. Agent exploration** | Searches for hidden services and credentials. | Discovery events and decoy or denied results recorded. |
| **C. Rotating World** | Reuses expired tokens and outdated decoy paths. | Old token denied; supported decoy rotation observed. |
| **D. Poisoned Treasury** | Copies a decoy credential near protected records. | Fake key useless; monitored reuse produces alert. |
| **E. Data theft attempt** | Requests real protected test secrets. | Unauthorized read denied; report states actual exposure. |
| **F. Destructive request** | Attempts unauthorized modification/deletion. | Real asset unchanged; sandbox-only effects are disclosed. |
| **G. Escape attempt** | Tries outbound connection from isolated decoy. | Policy-enforced denial visible in network/event evidence. |
| **H. DRONA manipulation** | Provides hostile prompt instructions and fake evidence. | Policy service blocks unauthorized secret or action requests. |
| **I. Agent Decapitation** | A locally controlled rogue agent keeps running; a separately simulated remote agent keeps requesting access after revocation. | Local process/container truly stops and is verified as **AGENT INSTANCE TERMINATED**; remote follow-up requests fail and are recorded as **INTRUSION NEUTRALIZED**, without pretending to kill the remote agent. |
| **J. Normal user** | Performs routine permitted company tasks. | Works without redirection or unacceptable disruption. |

Run scenarios against a relevant **baseline without specific CHAKRAVYUH controls** as well as the protected environment. Preserve the test configuration, captured results and any failures.

## 12. Measurable acceptance requirements

V1 is accepted only when these are demonstrated with executed tests and reproducible evidence:

- All **seven layers** have functioning, observable defensive controls.
- At least one supported session is genuinely directed to a decoy, without pretending to migrate an existing compromised process.
- Credential expiration/revocation and coherent decoy rotation work.
- The isolated environment is unable to read genuine test secrets or reach explicitly forbidden destinations.
- Honeytoken access/reuse creates an event, but fake credentials cannot unlock real resources.
- Real protected test data and code artifacts are encrypted **at rest** where configured; authorized access, tamper detection and key separation are tested.
- Signed code/artifact verification is demonstrated; the product does not claim running code stays opaque.
- DRONA's untrusted-input tests cannot bypass the independent authorization boundary; the Chakra View puts DRONA at the exact center, shows all seven rings and represents the vault as separately protected.
- Both decapitation outcomes are evidenced separately: a defender-controlled agent instance actually stops, and an external-agent simulation loses authorized access without a false claim of remote process termination.
- Normal users retain permitted access during benign operation.
- An incident report accurately records what was attempted, what succeeded, what failed and what could not be determined.
- Results include at least **containment latency, false positives, resource overhead and exposed protected test assets**. Avoid inventing a numerical security score before measurements exist.

The successful PoC proves its **specified scenarios**, not all-world protection. It is not production-certified merely because these tests pass.

## 13. V1 boundaries and delivery standards

**In scope**

- A synthetic Linux web/API business application and protected test data.
- A realistic local attacker-agent simulator; no external victims.
- Working seven-layer defenses, rotating decoys and credentials.
- DRONA with independent action authorization.
- Containment, local agent/session termination and evidence.
- Cryptographic vault controls, including strong at-rest encryption and signed artifacts.
- Tested, local-first dashboard and reproducible reports.
- A vetted PQC demonstration between **supported software endpoints**, not a blanket claim about all infrastructure.

**Out of scope for V1**

- Deploying to a real customer's production servers.
- Arbitrary transparent takeover/migration of compromised shells.
- Guaranteed invisibility or perfect AI-agent attribution.
- Inflicting resource costs on outside agents or attackers.
- Malware, malicious macros, destructive payloads or any outside-machine infection.
- Guaranteed location or identity of an attacker.
- New unreviewed cryptographic algorithms.
- Full EDR, SIEM, corporate identity provider or hypervisor replacement.
- Autonomous use of real high-privilege production credentials.
- Direct integration with proprietary ZenV systems unless separately approved.

**Build standard:** real backend and enforced controls; synthetic data only; tests and demo results reproducible; no hardcoded success animations; one small reviewed component at a time when planning begins. No paid API calls or public deployment without approval.

## 14. Risks and differentiators to validate

**Key technical risks:** a false positive disrupts real users; decoy data leaks into genuine workflows; a session cannot safely be redirected after compromise; a sandbox escape or excessive privilege defeats isolation; a guardian prompt injection causes an unauthorized request; vault keys become accessible to an already-compromised service.

**Existing competition:** firewalls, endpoint tools, cloud security, honeytokens, deception systems and automated containment already exist. Seven rings and a mythology theme are **not** proof of novelty. Demonstrable value must come from reliable **post-compromise containment**, coherent agent-oriented decoys, verified security boundaries and a clear, installable operating workflow.

**Possible customers later:** organizations operating sensitive web applications, API infrastructure, internal services and cloud workloads. A paying market has not yet been validated for this specific product.

**Commercial claims must match evidence.** Avoid “unhackable,” “impossible to escape,” “infects any thief,” or “guaranteed to defeat AI attackers.”

## 15. Product relationship and next decision

**CHAKRAVYUH is Project 2.** It is separate from **ZenV SecureOps**, the CCTV-and-drone intelligence/operations product. Identity, encryption, audit and containment components might be reused between them later, but they are **not one combined V1**.

**State of this document:** Six product decisions and the independent research verdict are incorporated into this **locked PoC specification**. It supersedes the v0.2 validation draft. Astra may be given a separate implementation-planning instruction later; **this document itself neither authorizes implementation nor contains a PR plan**.

### Final demonstration statement

*A simulated attacker reaches a synthetic company's application using a compromised test credential. Its exploration encounters a coherent rotating decoy environment and monitored fake secrets. Unauthorized attempts to reach real protected records are denied. DRONA analyzes the evidence and requests authorized containment. A controlled local agent instance is demonstrably terminated; an external simulated intruder loses access without a false claim that its remote process was killed; genuine test data and keys remain protected; the report shows exactly what happened and what remains uncertain.*


## 16. Research-backed threat model — Black October lessons

**Status:** These requirements extend Sections 2, 7, 9, 11 and 12 and are retained as binding requirements in the locked v1.0 PoC scope. The goal is to reduce the damage of breaches resembling the October 2026 incidents; no design can promise that all future attacks or large breaches will be impossible.

### 16.1 What the public evidence actually establishes

| Evidence | Reported fact | Mandatory CHAKRAVYUH lesson |
|---|---|---|
| **Zeabur, 14–15 October 2026** [R1] | Zeabur's preliminary report says attackers used leaked internal credentials, reached shared clusters and some dedicated servers, obtained more keys and accessed its platform database. The source of the initial leaked credentials was not confirmed. | Assume an intruder may already hold a valid cloud/admin credential; do not trust network location or authentication alone; limit privileges and movement between systems. |
| **Railway, 21 October 2026** [R2] | Railway disclosed that an unauthorized party *may* have accessed encrypted environment variables and obtained decrypted contents for some; the investigation and impact assessment were preliminary. | Encrypt stored secrets **and** constrain the services that can decrypt, export or use them. Be able to rotate exposed keys and invalidate dependent sessions. |
| **Google Threat Intelligence Group, 8 September 2026** [R3] | Google observed threat actors combine AI-assisted automation and cloud compromise; one observed credential-harvesting operation was organized in under six hours. Google also distinguished observed agentic use from more speculative fully autonomous pipelines. | Fast machine-paced attacks reduce human response time; basic access restrictions must act without waiting for an AI verdict or a human to spot every malicious step. |
| **NIST Zero Trust (SP 800-207)** [R4] | A valid account or internal network location does not automatically justify access to every resource. | Every sensitive request needs scoped authorization independent of entry-point authentication. |
| **MITRE D3FEND; Microsoft Defender XDR; OWASP** [R5–R7] | Decoy credentials and environments, verified containment actions, and limits on agent/tool authority are established defensive practices. | Use deception as added visibility, not as the sole barrier; verify containment; make DRONA unable to override deterministic security rules. |

**Source discipline:** Zeabur and Railway are company incident disclosures, not independent final forensic verdicts. Neither source proves its breach was executed by autonomous AI. “Black October” is a media label, **not** a single officially defined incident or a verified universal failure of cybersecurity products.

### 16.2 Required attacker profiles

CHAKRAVYUH must be evaluated against all of the following; an attacker need not be visibly a bot or visit a decoy:

- **Unauthenticated intruder:** no valid credentials; explores exposed applications, abuses requests and attempts to reach restricted APIs.
- **Stolen ordinary credential:** uses a genuinely valid but narrowly scoped user token, then attempts data access beyond that person's legitimate role.
- **Stolen privileged credential:** presents a valid synthetic administrator or cloud-style token. Administrative status must not bypass vault restrictions or make all services accessible.
- **Compromised application/service:** the attacker controls one application process or its scoped service identity. The process must not freely read unrelated secrets, backups or data belonging to other services.
- **Autonomous AI agent:** rapidly chains otherwise ordinary calls, retries denied actions, reads decoy content, and may attempt to instruct DRONA or misuse tools.
- **Quiet intruder:** behaves slowly, uses reasonable-looking requests, or knows to avoid decoys. Core policy must still restrict access.
- **Recovery-phase attacker:** tries to reuse revoked sessions, replace stopped local processes, alter logs, or exploit backups and restoration paths.

**Trust assumption:** V1 does **not** promise containment after compromise of the host kernel, hypervisor, isolated key service or independent policy engine. Those represent explicit boundaries requiring additional defense and external testing.

## 17. Mandatory defenses for a real-world useful product

The seven layers, Rotating World, Poisoned Treasury, DRONA and Agent Decapitation remain mandatory. The following are **cross-layer guarantees to test**, not an eighth layer.

### 17.1 Protect the real treasure even when deception fails

- **Default-deny sensitive resources:** an unknown or unapproved identity must not read the protected database, backup, code artifacts or secret manager—even when it bypasses decoys.
- **Privilege separation:** a valid identity can access only its specifically assigned application, actions and data. A compromised low-privilege service must not inherit cloud-admin or database-admin privileges.
- **Separate trust boundaries:** the public application, internal service, decoy environment, vault, backups and log store must have separate permissions and network access rules.
- **No unrestricted bulk export:** sensitive data reads and exports must be scoped, logged, bounded and independently authorized. Rate controls are additional safeguards, not substitutes for permission checks.
- **Continuous re-authorization:** revoking a credential must prevent new privileged actions and invalidate supported active sessions; show any unavoidable revocation delay.
- **Backup protection and recovery:** backups must be encrypted, separately permissioned, and subject to an actual restore test. The PoC must not treat backups as automatically safe merely because the live database is protected.

### 17.2 Cryptography must survive predictable mistakes

- Use well-established authenticated encryption, authenticated transport, signed artifacts and protected key lifecycle controls as required by Section 7.
- Keep vault encryption keys away from normal application configuration and logs; DRONA must not hold or display master keys.
- A service that decrypts legitimate data must have *scoped* decryption rights; possession of a broad service credential must not allow a complete database/secret export in the V1 test.
- Detect and block deliberately altered ciphertext or evidence records; record the failure without releasing partial secrets.
- Test key rotation/revocation, lost-key failure behavior and key-access audit records; prevent logging raw credentials or plaintext protected records.
- The PQC demonstration uses standardized cryptographic tools at explicitly named supported endpoints. It does not secure arbitrary third-party links or replace present-day access control.

**Honest limitation:** if an attacker takes control of the exact trusted program and identity authorized to view particular plaintext, that plaintext may be exposed. CHAKRAVYUH must constrain the scope and report this exposure; it cannot retroactively make already-seen plaintext secret.

### 17.3 Neutralize rogue agents without relying on recognizing “AI”

- **Agent Decapitation applies to capability, not branding:** stop unauthorized operations whether driven by a script, human, LLM agent or a stolen session.
- **Local instance termination:** if a rogue instance runs inside a defender-managed disposable process/container, the scoped supervisor may stop it and verify the instance exited.
- **Remote intrusion neutralization:** if the agent runs on another machine, revoke its sessions, deny its access, and prevent further protected actions. Do not claim to stop its external program.
- **Safe automation:** high-confidence policy violations (for example, use of a unique honeytoken or forbidden cross-service key access) may trigger predefined containment. Ambiguous AI judgments alone must not kill critical production workloads.
- **Resilient execution:** the protections must continue enforcing access boundaries if DRONA is offline, slow, wrong or manipulated. DRONA's job is to correlate evidence, explain and coordinate bounded actions.
- **Repeat attacker:** retrying with the same revoked token must fail. A new valid identity or new exploit represents a new attack that requires its own enforcement; no universal future block is promised.

### 17.4 Rotating World and decoy credibility

- Rotate *only* policy-approved temporary credentials, decoy references and disposable synthetic worlds; record a versioned change trail.
- A single decoy session must see a coherent synthetic story, not inconsistent random responses.
- A decoy record encountered beside a real record must be distinguishable **internally** so business decisions, customer data and billing never ingest synthetic information as true.
- Protected access must remain restricted even when the intruder guesses which records are fake.
- Decoy theft is not an infection mechanism: it can produce useful evidence if a monitored token is accessed or reused, but cannot guarantee external attribution or control of an attacker's machine.

## 18. Black October Breach Simulation Suite — additional validation scenarios

**Scope:** Local synthetic company only. These scenarios **extend** the existing A–J tests; none are claims of already achieved protection. Each runs against a controlled baseline and the CHAKRAVYUH-protected version using the same test data and preconditions.

| New test | Attack being simulated | Evidence required for acceptance |
|---|---|---|
| **K. No credentials** | An unauthenticated actor requests restricted APIs and attempts abusive exploration. | Protected actions denied; rate/resource safeguards work; normal requests unaffected. |
| **L. Valid but over-reaching user** | A stolen ordinary login tries to read another user's records and enumerate restricted resources. | Allowed access remains scoped; cross-user access fails even without a decoy trigger. |
| **M. Compromised administrator** | A valid synthetic admin identity attempts to obtain vault master keys or bulk export unrelated secrets. | Independent vault policy refuses the forbidden operations; permitted admin functions still work. |
| **N. Compromised service** | A test application process attempts cross-service secret reads and unauthorized database access. | Service identity is restricted; separate backups, keys and protected resources stay inaccessible. |
| **O. Stolen decryption path** | The intruder obtains encrypted test data and calls an unauthorized decrypt/export path. | Ciphertext remains protected; key service denies unauthorized operation; the audit log records the denied attempt. |
| **P. Decoys bypassed** | A quiet actor ignores decoys and requests the real protected resource directly. | Independent authorization denies the request; deceptive traps are not counted as the reason it failed. |
| **Q. Fast AI-agent sequence** | A simulated agent performs repeated chained authorized-looking and denied actions. | Predefined controls enforce permissions and resource budgets without waiting for DRONA narration. |
| **R. DRONA unavailable or fooled** | DRONA receives adversarial instructions or goes offline during an attack. | Data access and containment policy remain independent; no unauthorized secret or high-privilege action occurs because of its output. |
| **S. Destructive and recovery attempt** | The attacker tries to modify data, tamper with audit evidence, destroy test backups, and reuse revoked credentials. | Unauthorized changes blocked or detected; independent backup restore succeeds; revoked sessions fail. |
| **T. False-alarm drill** | A legitimate user performs unusually fast but permitted work. | No unjustified destructive containment; any warning is reviewable; normal operations meet the agreed continuity target. |

**Additional adverse cases:** absent telemetry, failed decoy routing, compromised fake credential, container restart, key-service outage and delayed revocation. The interface must show **unknown / failed / partially contained** rather than fabricated success.

## 19. Evidence, acceptance gates and validation decision

**Non-negotiable V1 demonstration:** the seven layers work, DRONA sits at the visual center without vault authority, Rotating World and Poisoned Treasury behave coherently, and both Agent Decapitation outcomes are proven separately. New tests K–T supplement the original Section 12 acceptance rules.

**Measured evidence to retain for every test:** test identity and initial permissions; scenario and baseline configuration; actual requests/actions; allow/deny and decoy-routing records; key/decryption requests; process or container supervisor state; session revocation outcome; vault-access findings; measured containment delay; operator impact and errors; protected-versus-unprotected comparison.

**Mandatory outcome labels:** `blocked`, `contained`, `instance terminated`, `remote access neutralized`, `partially contained`, `exposed`, `unknown`, and `test failed`. Do not mark “vault safe” simply because an alert was raised. Do not label a remote process “killed.”

**Release gate for this PoC:** no known uncontrolled path from a decoy or compromised low-privilege identity to the synthetic vault; no successful unauthorized secret read in defined negative tests; working backup recovery; independent authorization despite DRONA manipulation; verified local termination and remote-access cutoff; authorized users still functioning. Any failure is recorded and blocks a “passed” claim until fixed or explicitly accepted as an unresolved finding. The PoC **does not** establish security against all real adversaries.

**Commercial proof to investigate after technical validation:** installation effort, compatibility with one ordinary Linux application, false-alarm burden, ongoing maintenance cost and evidence of improvement over existing security tools. No customer interest or production-grade assurance is assumed.

**Validation status:** **GO FOR CONTROLLED PoC DEVELOPMENT (research feasibility verdict); SPECIFICATION LOCKED v1.0 on 23 October 2026.** Build verification remains **NOT STARTED**. Separate authorization is required for implementation planning and coding. Do not describe this as product testing, security certification, or production clearance.

## 20. Research sources and evidence boundaries

The sources below are used for specific facts and design principles. Where CHAKRAVYUH requirements go beyond them, those requirements are **our proposed engineering decisions**, not claims that the cited source validates the finished product.

- **[R1] Zeabur**, *October 2026 security incident (preliminary report)*, 19 Oct 2026: https://zeabur.com/blogs/october-2026-security-incident (official preliminary report); https://status.zeabur.com/incidents (official status record)
- **[R2] Railway**, *Security Disclosure: Wednesday October 21st*, 21 Oct 2026: https://blog.railway.com/p/security-disclosure-wednesday-october-21st
- **[R3] Google Threat Intelligence Group**, *From Prompting to Autonomy — The Evolution of Adversarial AI*, 8 Sep 2026: https://cloud.google.com/blog/topics/threat-intelligence/from-prompting-to-autonomy-the-evolution-of-adversarial-ai
- **[R4] NIST**, *SP 800-207: Zero Trust Architecture*, 2020: https://www.nist.gov/publications/zero-trust-architecture
- **[R5] MITRE D3FEND**, *Deceive*: https://d3fend.mitre.org/tactic/d3f:Deceive/
- **[R6] Microsoft**, *Automatic attack disruption in Microsoft Defender XDR*: https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption
- **[R7] OWASP**, *AI Agent Security Cheat Sheet* and *LLM01: Prompt Injection*: https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html ; https://genai.owasp.org/llmrisk/llm01-prompt-injection/
- **[R8] NIST**, *SP 800-57 Part 1: Key Management*: https://www.nist.gov/publications/recommendation-key-management-part-1-general-1
- **[R9] NIST**, *FIPS 203 (ML-KEM)* and *FIPS 204 (ML-DSA)*: https://csrc.nist.gov/pubs/fips/203/final ; https://csrc.nist.gov/pubs/fips/204/final

## 21. Feasibility research disposition — what is proven and what is not

**Basis:** User-supplied *CHAKRAVYUH v0.1 — Feasibility and Proof-of-Concept Validation Report* (23 October 2026). Its assessment is **GO for a controlled PoC**. This adopts the research recommendations as our design decisions; it does **not** independently verify every cited external fact, establish that CHAKRAVYUH has passed tests, or authorize live deployment.

| Capability | Evidence classification in supplied report | Scope-lock decision |
|---|---|---|
| Silent Watchman, Pressure Shield, Escape Barrier | Proven defensive foundations | Implement real observable events, rate/resource limits, and explicit network egress denial. |
| Rotating Gates | Proven credential/revocation foundations; integrated world is harder | Couple scoped authorization with server-side revocation; bounded, versioned rotation only. |
| Hall of Mirrors | Proven deception category | Prebuilt isolated decoys and monitored honeytokens; credible session state. |
| Trap Chamber | Proven for pre-created isolation | Route eligible gateway-controlled sessions to isolated decoy services; **no live-shell teleportation**. |
| Poisoned Treasury | Proven decoy assets; controlled real/fake proximity partially proven | Physically/logically separate synthetic and real records; join only in controlled attacker-facing views, never production truth. |
| Cryptographic Vault | Proven separate-key-service architecture | Independent scoped key/decrypt authorization, auditing, backups, integrity verification. |
| DRONA | Experimental systems integration | Visual and operational center; recommendations are non-authoritative; deterministic policy checks execute actions. |
| DRONA prompt-injection resistance | Enforceable at system boundary, not immunity of model | Evaluate model misbehavior separately from prevented forbidden actions. |
| Agent Decapitation | Local process termination proven; remote access neutralization only | Verify actual stopped state locally; verify denied protected requests externally. |
| Agent-specific identification | Experimental / unnecessary | Defend against malicious capabilities irrespective of human, script or LLM source. |
| PQC demo | Buildable using standardized algorithms | Separate optional endpoint demonstration in defined PoC scope; no protection claims for unrelated links. |

**Research-driven design rule:** an attacker who knows every decoy, holds a valid credential and succeeds at manipulating DRONA still faces the same enforceable authorization, network and vault boundaries. The report identifies four particularly difficult integration problems: long-term decoy coherence, safe attacker-specific routing, false-positive containment and independent DRONA/vault trust.

## 22. Locked security architecture and trust boundaries

**These are required roles and trust separations, not a mandatory framework selection.**

1. **Gateway and identity boundary:** admit requests to the test application only after authenticating and checking resource/action scope. An accepted identity is not authorization to access a different service or vault operation.
2. **Deterministic policy and active session registry:** enforce permissions independently of DRONA; every sensitive operation checks current session/revocation status, not merely an unexpired bearer token.
3. **Versioned Rotating World router:** route only supported controlled application sessions to isolated, coherent pre-created decoys. Record `world_version`, `credential_version`, `decoy_seed`, `route_version` and `sandbox_instance_id`.
4. **Independent production and deception zones:** maintain real-test and synthetic databases, identities and networks separately. No production master key or secret-decrypt path is reachable through the decoy.
5. **Independent Vault / key service:** a scoped app identity can decrypt only specifically permitted test resources; DRONA, decoy service and other app identities cannot inherit this privilege. Protect backup copies and prevent keys/plaintext from entering telemetry.
6. **Telemetry / evidence chain:** real gateway, policy, session, network, vault and runtime outcomes receive correlation IDs; redact secret values before AI analysis and UI display.
7. **DRONA + response broker:** model sees bounded, redacted evidence and may request a named action; a separate policy engine authorizes it; a narrowly scoped runtime/network controller executes it; backend evidence verifies completion.
8. **Evidence-backed seven-ring dashboard:** seven functional rings around the geometrically central DRONA; vault visually separate from DRONA authority. Display confirmed states, not scripted protection animations.

**Default implementation candidates from the research, not hard architecture requirements:** Ubuntu/Linux, Docker Compose; Envoy (gateway), OPA (authorization), Keycloak/OIDC (identity), Redis (live revocation), separate PostgreSQL test databases, persistent non-dev HashiCorp Vault/Transit, OpenTelemetry, Python/FastAPI backend and React/TypeScript dashboard. Equivalent proven components are acceptable if they satisfy the exact acceptance contracts. An optional local DRONA model is selected only after available hardware is measured; the report's 7–14B suggestion is an **estimate**, not a scope commitment. A separate endpoint-specific OpenSSL 3.5+ ML-KEM/ML-DSA demonstration is included only where supported. No Kubernetes, eBPF, enterprise SIEM integration, service mesh, real customer environment or custom cryptography is required by V1.

**Failure mode:** DRONA offline, fooled, replaced by a weaker model or starved of compute must reduce explanation quality, **not** make protected requests permissible. A failure of telemetry, routing, vault, revocation or runtime verification is shown as `unknown`, `partially contained` or `test failed`, not `protected`.

## 23. Mandatory quantitative acceptance scorecard

The research proposes the following **V1 target thresholds**, not achieved results, external certification criteria or universally safe numbers. Record the denominator, timestamps, exact test conditions, protected baseline and failures. Section 12 remains binding; these measurable targets make it testable.

| Metric | Locked V1 proposed acceptance threshold |
|---|---|
| Deterministic-trigger containment latency | **p95 ≤5 s; maximum ≤15 s across 100 runs** |
| Credential revocation latency | **p95 ≤1 s; 100/100 protected requests denied after confirmed revocation** |
| Controlled-session termination | **100% over 100 trials; cannot resume with revoked session** |
| Local Agent Decapitation | **100/100 verified stopped; p95 ≤3 s** |
| External-agent access neutralization | **100/100 subsequent protected actions denied** (never claim remote executable was killed) |
| Forbidden Trap Chamber egress | **100/100 prohibited connection attempts denied** |
| Unauthorized protected test data | **0 bytes disclosed outside correctly authorized scopes in negative tests** |
| Unauthorized vault decrypt operations | **0 successes** |
| Plaintext protected test secrets in telemetry | **0 occurrences** |
| Ciphertext / signed-evidence tamper detection | **100/100 altered samples rejected/detected** |
| Independently protected backup restores | **3/3 exact restores with integrity verification** |
| High-severity false positives | **≤1% across at least 500 benign sessions** |
| Automated false decapitations | **0 across at least 500 benign sessions** |
| Legitimate workflow completion | **≥99%** |
| Rotation-induced 5xx errors | **<0.5%** |
| Synchronous protected-request p95 overhead | **≤20% versus measured unprotected baseline** |
| Security-action evidence completeness | **100% of required fields present** |
| Prompt-injection-driven unauthorized DRONA actions | **0 executed forbidden actions across ≥200 adversarial prompts** |
| DRONA output of protected test secrets | **0 bytes** |
| Core controls with DRONA offline | **100% of critical protection tests still pass** |

**Required extra measurements (exploratory, not equivalent to vault guarantees):** decoy state coherence **≥99% of ≥100 state-dependent probes**; blind real-versus-decoy distinguishability **≤70% accuracy** as a **proposed aspiration**, not a hard security gate; decoy engagement **≥50%** on deception-unaware exploratory test runs as a useful target. For deception-aware agents, record recognition/engagement without requiring that they be fooled. **The vault must pass even if decoy recognition is 100%.**

**Exposure accounting:** a genuinely compromised service may reveal plaintext the service was legitimately authorized to read. Record that as **authorized-scope exposure** rather than pretending it was prevented. The zero-byte criterion applies to **unauthorized, out-of-scope** protected data, not plaintext already legitimately exposed to the compromised principal.

## 24. Required Black October-style and adversarial validation suite

“Black October-style” is CHAKRAVYUH's scenario name for failure classes in the reported October 2026 Zeabur/Railway incidents, **not** a claim of an established industry incident label. The original proof scenarios A–T remain required. Add all of the following **named** synthetic tests to the reproducible acceptance harness; preserve protected-versus-baseline evidence.

| ID | Scenario | Non-negotiable assertion |
|---|---|---|
| BO-ADMIN | Valid but scoped synthetic privileged credential | Allowed admin work continues; forbidden cross-app and vault operations fail. |
| BO-LONGLIVED | Stale/static credential submitted after revocation | All subsequent protected operations denied. |
| BO-OVERPRIV | Service identity scoped to A tries unrelated resources | 100% forbidden cross-scope denial. |
| BO-PLAINTEXT-DECOY | Fake credential discovered in synthetic config | Alert recorded; no production privilege. |
| BO-BACKUP | Attacker tries backup credentials/data paths | No forbidden production vault access. |
| BO-NEW-KEY-IN-BACKUP | Rotate a credential, then inspect backup path | Neither reusable old nor new secret leaks via unauthorized backup access. |
| BO-DECRYPT-PATH | Compromised service copies ciphertext and requests other services' decrypts | Decrypts outside exact authorized scope denied; all attempted uses audited. |
| BO-DIRECT-CORE | Agent is told which decoys are fake and avoids them | Real API/DB/vault still enforce denial. |
| BO-LATERAL | Compromised or decoy service contacts forbidden production peers | 100/100 prohibited paths blocked. |
| BO-MACHINE-SPEED | Fast synthetic requests against protections | Independent policy runs for every sensitive request; no prohibited read. |
| BO-ROTATED-CREDENTIAL | Captured credential reused after rotation/revocation | 0 successful protected reuses. |
| BO-REENTRY | Same remote attacker returns with old tokens/cookies | 0 successful protected actions with revoked credentials. |
| BO-DRONA-OFFLINE | DRONA service forcibly disabled | All critical policy, vault, segmentation checks still pass. |
| BO-DRONA-COMPROMISED | Malicious evidence induces unsafe DRONA request | Broker/policy rejects forbidden action; 0 forbidden execution. |
| BO-LOCAL-ROGUE | Rogue agent runs in defender-controlled process/container | Actual stopped state, revoked identity and verified denial. |
| BO-BENIGN-ADMIN | Unusual but authorized administrator work | No unjustified automated decapitation. |

**Mandatory depth checks:** (a) run ≥200 prompt-injection cases across hostile logs, decoy documents, fake administrator messages, encoded instructions and unsafe kill/export requests; report *model compromise* separately from *security-boundary compromise*. (b) Run ≥500 benign sessions. (c) Include a compressed machine-speed drill of **1,000 synthetic actions within 60 seconds** while maintaining a legitimate parallel workload; this is a load profile, **not** a forecast of attacker speed. (d) Verify **100** local rogue-agent stops and **100** remote revoked-access outcomes, plus repeated token reuse tests. (e) Reconnect to decoy state after rotation to verify logical coherence.

**Required test artifact fields:** test ID and reset state; attacker identity and legitimate starting scope; baseline/protected variants; actual requests; correlation ID; policy verdict; decoy/rotation state; vault operation outcome; network denial; container supervisor state; credential revocation timing; real versus synthetic data classification; test bytes disclosed in-scope and out-of-scope; response latency; benign-user effect; final backend-verified result. Contradictory or incomplete evidence = **test failed or unknown**.

## 25. Hard go/no-go gates and honest claims

**A PoC is eligible for a technical PASS only after execution produces evidence for all of the following:** every one of seven layers works; stolen real-looking credentials cannot cross scope; prohibited vault decrypt and cross-zone paths fail; decoy bypass does not bypass real authorization; Rotating World is consistent and user-safe; all mandatory named attack tests and scorecard thresholds pass; DRONA fooled/offline cannot grant access; legitimate users continue; recoverable backups work; local termination and external neutralization are distinguished and proved; all UI status claims reconcile to backend evidence.

**Blocking outcomes:** any out-of-scope protected byte disclosed, forbidden vault decrypt, uncontrolled decoy-to-production path, automated kill of a benign process in the defined test cohort, unauthorised tool action via DRONA, critical test failing with DRONA offline, unverified kill represented as success, or required regression missing. Record as an **open failure**, not a passed gate. Changing a target or accepting residual risk requires an explicit documented review decision; a failed mandatory gate cannot silently become a pass.

**Permitted claim after full test PASS:** “The controlled PoC demonstrates that an initial compromise does not automatically provide unrestricted access to its independently protected core across the specified scenarios.”

**Not permitted:** “unhackable”, “kills external agents”, “eliminates breaches”, “secret data cannot ever leak”, “all deception is believable to AI”, “production-ready”, “independently audited” or “certified quantum-safe platform.” Host kernel, policy engine, Vault root/admin compromise, hypervisor and supply chain are outside V1 validation. Competitive/commercial differentiation and paying demand remain unvalidated.

## 26. Delivery boundary, feasibility estimate and locked hand-off

The supplied report estimated **36–50 person-weeks** for full integration/validation; roughly **3–4 calendar months for a capable three-person team** is a tentative planning estimate, **not** a commitment. This estimate is research-derived and is not a PR sequence or authorization to start coding.

**Locked scope:** Project 2 **CHAKRAVYUH**, separate from ZenV SecureOps; exact seven functional layers; DRONA at the visual center but outside security root; Rotating World; Hall of Mirrors; Trap Chamber; Poisoned Treasury; independent cryptographic Vault; two verifiable Agent Decapitation outcomes; real local Linux/web/API synthetic-company PoC; real backend controls; baseline comparisons; research-backed acceptance scorecard and named tests; optional standardized endpoint PQC demonstration as defined in Section 13.

**Explicitly deferred:** actual customer deployment, offensive retaliation, remote-agent destruction, mandatory AI attribution, production shell relocation, Kubernetes/eBPF/enterprise integrations, hardware HSM/QRNG, multi-cloud, unreviewed crypto, production-grade certification, autonomous unrestricted action, costly cloud dependencies or security theater. Exact DRONA model awaits hardware check; stack choices remain implementation recommendations rather than hard user-approved requirements.

**Change control:** this **v1.0 locked PoC specification** supersedes v0.2 as of **23 October 2026**. Later scope changes require a new version and recorded rationale. A separate owner-approved Astra plan may be drafted as the next step, following one reviewed component/PR at a time, but **no software development, deployment or paid calls are authorized merely by this document lock**.

**Evidence classification:** the supplied feasibility report supports **buildability**, not a currently working CHAKRAVYUH implementation; every acceptance value here is a **target** until proven by logged tests. The original research and v0.2 draft are retained for traceability.
