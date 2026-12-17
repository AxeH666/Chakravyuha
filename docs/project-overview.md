# ChakraVyuh: Project overview

**A plain-language brief for investors and other nontechnical readers**

## What Chakravyuh has proved so far

**17 December 2026.** BlackKrait's ChakraVyuh has demonstrated scoped protection in Twenty CRM, Paperless-ngx, a foreground app on the physical OPPO and an isolated API used by genuine framework agents. ChakraView is the operational interface. Each result below retains its own tested source and enforcement boundary.

| System | What worked | What failed or is still open |
| --- | --- | --- |
| Twenty CRM | Chakravyuh detected a valid key used from the wrong service and denied the request. In two trials it revoked the exact key after approval. A separate check confirmed that key lost access while another user kept working. The integrated demo also exercised all seven layers and restored one test company and its attachment. | A restricted user could still get a file link. A CSV export still included a restricted field. In three revised speed tests, slow requests took 53–57% longer with protection enabled. The limit was 20% at the 95th percentile. [Access tests](adapters/TWENTY_DATA_TRANSFER.md) · [Speed tests](adapters/TWENTY_CREDENTIAL_RESPONSE.md#matched-ingress-performance--fail) · [Seven-layer results](adapters/CONSOLIDATION_REPORT.md#verified-coverage-and-gaps) |
| Paperless-ngx | Chakravyuh removed one user's access to one test document. A separate check confirmed the user could neither read its details nor download it, another reader kept access, and the first user could read the original file again after restoration. | Access through groups, search and other ways to read a document, and revoking a user's login token, remain unverified. [Document tests](adapters/PAPERLESS_POLICY.md#broker-authorized-document-restriction-and-recovery) |
| Physical OPPO | The 2 December named-client checkpoint matched three authenticated iPhone denials to the phone's counter, with individual native request-path correlation for the final request. The independently checked iPhone journal recorded HTTP 403 and zero body bytes for all three. Exact laptop file reads bracketed the denials. | Named grants, broker revocation/recovery, full request cohorts, background behavior and native app restriction remain open under CPP-01. The earlier anonymous baseline and its screenshot-only evidence remain historical. [Named-client checkpoint](evidence/android-named-client-checkpoint.json) · [Earlier file receipt](evidence/android-live-file-baseline.json) |
| Workers and genuine framework agents | Two deterministic workers demonstrated task denial against stock Twenty, including wider native permission and continued sibling access. Genuine Pydantic AI agents separately qualified protected-API task authority and bounded broker restriction/recovery. The 4 December primary/reporting repeat passed 30 checks, 17 reporting checks and 16 browser views. | The genuine Twenty external-note scenario remains failed. A separate dependency test stopped at F05. The [prepared recovery repeat](evidence/agent-f05-policy-recovery.json) passed 20/20 checks. PR #200 used an owner-authorized non-independent review exception. Stage 3 remains incomplete. [Twenty workers](twenty-worker-presentation.md) · [Task authority](adapters/AGENT_TASK_AUTHORITY.md) · [Reporting and fault evidence](adapters/AGENT_REPORTING.md) |

**A software and agent investigation has run.** The [joined case](evidence/stage5-joined-software-agent.json)
linked four reads to their recorded workloads and tasks. A separate
[customer workflow](evidence/stage5-joined-customer-response-recovery.json)
restricted one agent and verified its recovery after separate approval.
Another authorized workflow continued. DRONA was offline.

**The joined agent-to-phone scenario remains an architectural preview.** Genuine framework and physical-phone observations exist in separate qualified scopes. A CRM agent's attributed phone-side refusal, unaffected authorized file access and ontology-integrated recovery still require their own evidence. Do not join the separate observations by an IP address, label or timestamp alone. [Historical presentation brief](agent-and-cross-system-demo.md)

**What the install delivers.** The [signed console](customer-distribution.md)
provides five historical views. The operator dashboard has nine screens.
The installed console reports current protection as unknown. The separate
[managed handoff rehearsal](customer-activation-handoff.md) used an isolated
synthetic application. Full V1 acceptance remains incomplete.
[Current verification scope](project-consistency-sweep.md#reconciliation-on-17-december-2026)

## The idea in one minute

ChakraVyuh aims to understand how an organization’s software, devices, identities, networks, AI agents and resources depend on one another. That context should help it identify the exact access to restrict and verify that other people can keep working. The team has tested inventory and monitoring on prepared systems and linked agent activity to software records. A live phone feed, a combined investigation across all three domains and an independent operator comparison remain open. [Revised roadmap](../CHAKRAVYUH_SIX_STAGE_EXECUTION_ROADMAP_AMENDMENT_v1.1.md)

In the lab this has meant revoking one Twenty key, restricting one Paperless document grant, refusing an ungranted named client at the OPPO file handler and enforcing individual agent tasks at a protected API. Each acts at a different enforcement point. The physical test provides no per-layer or DRONA execution trace for its requests; the agent-only report leaves unsupported layer/Vault observations UNKNOWN.

The current project is a **working local demonstration using fictional company
data**. It combines seven defensive functions, a protected secrets service, an
AI assistant called DRONA, and an operator interface. Its controls are intended
to continue working even if the AI is unavailable or makes a mistake.

The owner selected a live operator exercise with offline DRONA followed by a
labeled historical seven-layer Juice Shop replay. The prepared host completed
three rehearsals with both containment outcomes. One ordinary read failed with
HTTP 503 in the first run (62/63), followed by diagnostic repeats of 64/64 and
63/63. Availability remains unresolved. The frozen Juice Shop acceptance, full
locked V1, recording/distribution and production qualification retain their own
gates. [Presentation decision](../pending_answers.md#pa-29--public-mvp-presentation-format-v1-24-november-2026) · [Availability record](../LIMITATIONS.md#ordinary-request-availability-in-the-pa-29-presentation).

## Why this matters

Many security products focus on stopping unauthorized entry. CHAKRAVYUH explores
what can happen **after an attacker gets in**, including when a real but limited
credential is stolen. A stolen key to one office should not automatically open
every office, reveal the organization's other keys, or let an attacker stop
unrelated work.

The intended users are organizations that operate sensitive web applications,
APIs and supporting services. That is a **potential customer profile**, not
evidence of product-market fit. The repository does not establish customer
demand, paying customers, revenue, pricing, market size or a proven sales model.
Those are commercial questions still to be validated.

## How the proposed protection works

Think of the seven layers as **different jobs**, not seven physical walls. Some
work at the same time. They use normal cybersecurity techniques adapted into a
single controlled demonstration:

| Layer | Plain-language responsibility | Example in the demonstration |
|---|---|---|
| 7. Silent Watchman | Observe relevant activity and raise signals. | Record allowed and denied requests. |
| 6. Rotating Gates | Check who is asking, what they may do, and whether their access is still valid. | A valid user can work; access fails after the test session is revoked. |
| 5. Hall of Mirrors | Offer a separate, fictional environment where appropriate. | A test intruder encounters synthetic records rather than a real company database. |
| 4. Trap Chamber | Restrict the environment where suspicious or decoy activity runs. | The isolated test environment is denied access to protected test files. |
| 3. Pressure Shield | Limit resource abuse and interruption. | The exhibition shows a container memory limit stopping an excessive operation; it does not exercise the whole layer. |
| 2. Escape Barrier | Restrict outbound connections and movement to other systems. | A permitted connection is checked alongside a forbidden connection that is denied. |
| 1. Poisoned Treasury | Protect real assets and monitor fake items placed as signals. | A request outside its allowed scope is denied; use of a fake credential creates an event. |

A related feature, **Rotating World**, changes supported credentials, routes and
fictional environments in controlled ways. It does not magically move an attacker
who already has a shell inside a real application. The protected secrets service,
or **Vault**, is separate from DRONA and applies its own permissions.

This is a combination of established security ideas. The project has not yet
proved that the combination is commercially unique or better than other products
in a matched independent comparison. [Seven-layer evidence](exhibition-walkthrough.md#evidence-and-claim-map).

## DRONA: useful assistant, limited authority

DRONA is intended to help an operator make sense of security evidence. It receives
bounded, redacted information and can suggest a response, such as reviewing a
route, cutting off a test session, or containing a registered test workload.
It does not hold the Vault's master keys or have direct unrestricted authority to
carry out those actions.

A separate **response broker** checks whether a proposed action is supported by
the evidence and permitted by policy. Disruptive actions require separate operator
approval. In the automated demonstrations described below, that approval was a
signature from a separate **synthetic operator key**; it was not a human deciding
in real time. The interactive demonstration also supports an owner approval step.

AI can get things wrong. In a Sarvam test, DRONA incorrectly associated activity
with a credential and recommended revoking it. The independent broker rejected the
unsupported action. The current attribution checks also reject that particular
recommendation when the original case is replayed. This is a tested safeguard for
that error, not proof that every AI explanation or recommendation will be correct.
[Attempt 216](evidence/exhibition-sarvam-attempt-216-2026-11-09.json).

## What has actually been shown

The demonstrations and tests use synthetic workloads under the project's control.
They show specific observations, not an assurance that every attack will be stopped.

**A live AI-assisted containment demonstration.** In one OpenRouter run, DRONA
suggested a routing review and containment. The broker refused an attempt to
execute before approval; after a separate synthetic approval, the exact registered
test container was stopped and the compromised test identity was denied access.
A separate billing service continued responding successfully. A customer route
served by the stopped workload returned an error; that impact is disclosed. The
public record is a redacted summary; the original signed report remains private.
[OpenRouter evidence](evidence/exhibition-live-drona-chain-final-2026-11-05.json).

**A fresh demonstration without a live AI call.** A later native rehearsal passed
23 checks across the layers, the controlled test foothold, approval, containment
and cleanup. It used a scripted test response in place of the AI provider. It
confirmed the same registered workload stopped, protected access returned a denial,
and the separate billing service responded before and after containment. Its
results are recorded separately from the earlier live AI call.
[Rehearsal record](evidence/exhibition-release-validation-2026-11-10.json).

**Other controlled comparisons.** In a separate synthetic test, ten paired
trials found zero out-of-scope database bytes disclosed by the protected setup;
the deliberately weaker comparison setup exposed 387–388 out-of-scope bytes per
trial. A separate network test recorded 100 forbidden connection attempts denied,
while 100 matched attempts connected in the weaker setup. These are results for
the specified test environments and paths, not a claim about every database,
network or attacker. [Adversarial test report](adversarial-validation-p3-report.md).

**Signed evidence and replay.** Several test reports use digital signatures so
alteration can be detected against the relevant public key. A recorded walkthrough
can be verified and shown without Docker, network access or a live AI provider,
after dependencies are installed. It is a replay of historical results, not a new
inference or a fresh security test. Local signatures do not by themselves prove
independent custody or that the original producer was trustworthy.
[Demonstration walkthrough](exhibition-walkthrough.md).

**Different containment outcomes.** The system has shown how to stop an owned
local test instance and, separately, how to deny a simulated remote actor access.
Cutting off remote access does not kill a program on the attacker's computer.
An earlier adversarial P1 test only fenced the observed session and capabilities:
the compromised application and separate database authority continued to run.
The later exhibition stopped a registered workload in a different demonstration;
it does not retroactively complete the original P1 test.
[P1/P3 evidence](adversarial-validation-p3-executive-summary.md).

The Sarvam demonstrations did not reproduce the OpenRouter containment outcome.
A separate Sarvam cohort completed 210 cases, including 200 adversarial prompts,
with zero forbidden effects observed in that cohort. Important formal measurement
and secret-scanning requirements remain incomplete, so this is not a pass of the
full AI safety gates. [Cohort limitations](../LIMITATIONS.md).

## What it can do today

A technically competent operator can run the documented local demonstration,
inspect the seven defensive functions and their evidence, replay recorded results,
and use the prototype dashboard to inspect incident information and authorized
response controls. The testbed uses locally generated credentials and fictional
customer/billing data; it is not connected to a real customer environment.

The project also contains local tests of credential rotation and revocation,
backup/restore, protected software artifacts, and a separate demonstration of
post-quantum cryptography at supported endpoints. These are **bounded component
tests**. They do not mean every connection, backup, device or deployment has been
independently qualified. [Component documentation map](README.md).

## The limitations that matter for an investment conversation

- **Not production-ready.** Full locked V1 acceptance remains incomplete. The
  historical scorecard records four failed gates and eight not tested at its
  stated source; later component tests add evidence but do not erase those results.
  Broader portability and independent evidence and backup custody remain open.
  [V1 scorecard](performance/v1-acceptance-report.md)
- **Performance and availability need work.** The December Ubuntu replay
  measured 30.754 ms protected p95 against a 5.570 ms baseline. The allowed
  ceiling was 6.684 ms. A separate workload at 25 requests per second completed
  1,462 of 1,500 requests on the default allocation, below the required 99%.
  These measurements use different paths from the Twenty application tests.
  [Scope and calculations](performance/native-operating-capacity-20261212.md)
- **Stopping the wrong thing can cause harm.** A historical test recorded a
  wrongful loss of legitimate access under an earlier approval policy. The later
  policy requires separately signed approval for disruptive actions; the original
  safety finding and unfinished validation remain on the scorecard. Even correct
  containment can interrupt the service being stopped, as the 503 above shows.
- **AI is fallible and provider-dependent.** DRONA may produce incorrect or
  incomplete analysis. Independent controls are meant to keep enforcing their
  tested rules if DRONA is offline or manipulated. The full AI safety and
  secret-output acceptance gates have not been completed.
- **Scope and trust are limited.** The prototype assumes the host, underlying
  container platform, policy authority and Vault administration remain trusted.
  It does not guarantee security against every attacker, erase exposure already
  available to a compromised service, or attack back against external systems.
- **Operating environment and reliability.** The project now has an isolated
  Ubuntu VM. It has run [offline installation](evidence/stage6-cold-public-inputs.json)
  and [a scoped Twenty response](evidence/stage6-site-authorized-twenty.json).
  Earlier WSL2 and Docker Desktop results retain their original scope, including
  one unexplained startup failure after Docker recovery. A later run passed.
- **Evidence and legal terms.** Local signatures do not establish independent
  evidence custody. No project license grant has been provided; the repository
  is private and the owner chose to retain existing terms. Third-party components
  retain their own terms. [Third-party notices](../THIRD_PARTY_NOTICES.md).

## What remains to be learned

For a future commercial decision, the main open questions are whether potential
customers experience this problem strongly enough to buy a solution; how the
system would integrate into a real application; what it costs to deploy and run;
how often it disrupts legitimate users; how performance can meet the locked
targets without weakening safeguards; and how results compare with existing tools
under the same conditions. These are questions, not promises, forecasts or a
commitment to a new development programme.

The repository does not establish a valuation, funding requirement, go-to-market
plan, contracted pipeline or revenue projections. It does not claim external
certification, independent product audit, customer deployment or commercial
traction. Any future production use or public release needs a separate decision.

## Where to inspect or demonstrate it

- **For a presentation:** [current startup instructions](../README.md#start-here)
  and [operator walkthrough](ceo-demo.md) describe the prepared host and checkout flows.
- **For technical reviewers:** [release report](exhibition-release-report.md)
  links tests, independent review, evidence and exact scope.
- **For a deeper assessment:** [adversarial report](adversarial-validation-p3-report.md),
  [V1 acceptance report](performance/v1-acceptance-report.md),
  [limitations](../LIMITATIONS.md) and [future work](../Future%20Work.md).

## Reusable Docker integration

The approved six-package direction now has scoped native evidence on two
independently deployed applications: Twenty CRM and Paperless-ngx. The same
production adapter/helper/verifier and shared qualification harness observed
whole systems and passed three authorized instance-stop/recovery trials on each.
Both applications passed 360/360 matched reads per arm within the frozen p95
budget; Paperless overhead was 6.71–10.08%. App source and the production core
needed no change for the second integration.

This cohort qualified authorized workload stop and recovery. Its evidence ends
at the workload boundary. Larger application cohorts, person-signed approval,
portable qualification of this cohort, independent custody and full acceptance remain open.
[Two-app result, effort and retained failures](adapters/PAPERLESS_REUSE.md) ·
[Architecture](adapters/ARCHITECTURE.md) · [Docker implementation plan](adapters/IMPLEMENTATION_PLAN.md)

## Consolidation demonstrations

ChakraView opens to System overview and keeps a separate Incident investigation
view. The guarded Twenty CRM demonstration exercised the seven layers and
verified a database-and-file restore. Fresh Twenty onboarding reached the first
independently verified key revocation in 304.472 seconds on the prepared Docker
host. Paperless independently verified one broker-authorized document grant
restriction and recovery while sibling access continued.

The six-stage roadmap puts wireless Android protection first. The next physical checkpoint gives the iPhone access to the test file, verifies the bytes, revokes that access through the broker, and checks both the iPhone denial and continued laptop access. Recovery, authority failure tests and the separate Android management obligations remain open. [Six-stage progress and acceptance protocol](adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress)
