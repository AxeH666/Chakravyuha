# CHAKRAVYUH

CHAKRAVYUH aims to protect an organization’s software and physical devices by understanding how its identities, applications, networks, AI agents and resources connect. The owner sets the access rules. ChakraView shows the evidence, DRONA helps interpret it, and the broker and native controls authorize and enforce scoped responses. An independent check establishes what happened and whether other authorized users kept access.

- **Software tested in the lab.** Chakravyuh revoked specific keys in Twenty CRM and restricted and restored access to a document in Paperless while other approved access continued.
- **Physical OPPO tested over Wi-Fi.** With the app open, the main laptop read a 4,096-byte private test file twice and verified its contents. Between those reads, the iPhone reached the app three times without a grant and received HTTP 403 with zero file bytes each time. The next test grants the iPhone access and then revokes it through the broker. [Physical receipt](docs/evidence/android-live-file-baseline.json)

The original local Linux/web/API proof of concept uses seven defensive layers,
isolated deception and an independent Vault. DRONA analyzes evidence. A separate
broker checks approval before disruptive actions. Full locked V1 acceptance
remains **INCOMPLETE**.

For a plain-language account of what the lab has proved, see the [project overview](docs/project-overview.md). The [six-stage progress table](docs/adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) governs current work. Stage 1 is active. The [revised roadmap](CHAKRAVYUH_SIX_STAGE_EXECUTION_ROADMAP_AMENDMENT_v1.1.md) puts native agent qualification before ontology research. The [consolidation report](docs/adapters/CONSOLIDATION_REPORT.md) records the earlier software demonstrations. [Presenter walkthrough and architectural preview](docs/agent-and-cross-system-demo.md)

## Present Twenty CRM alongside ChakraView

From the prepared checkout, run `.venv/bin/python -m chakravyuh.twenty_show`. After both workers read their assigned Company, press Enter in the terminal to deliver the scripted out-of-task request. The live CRM record and ChakraView decision are visible in separate browser contexts. [Presenter guide and fallback](docs/twenty-worker-presentation.md)

## Present the task-scoped worker demonstration

From this prepared checkout run `.venv/bin/python -m chakravyuh.worker_show --live` in an interactive terminal. When both permitted reads appear, press Enter in that terminal to deliver the fixed external billing note. Open **Incident investigation** to see the real API denial and the unaffected billing worker's next read. In **System overview**, inspect a task's permissions or a resource's relationships. The selector also contains the signed Twenty and Paperless captures and the separately labelled historical OPPO receipt.

For the stable fallback run `.venv/bin/python -m chakravyuh.worker_show`. It opens the signed historical worker rehearsal with no Docker fixture or model call. Add `--check` to either command for a headless presentation rehearsal. [Evidence, modes and limits](docs/worker-checkpoint.md)

## ChakraView system walkthrough

From the prepared repository, open the registered Twenty CRM and Paperless-ngx captures in one local viewer.

```sh
.venv/bin/python -m chakravyuh.system_replay
```

The viewer opens full screen on the current display. Press **F11** to switch between full screen and a resizable window. Choose a system, expand a component, then open **Investigate incident** for the signed history. The viewer checks the owner trust pins and native proof chains before opening Chromium. Each capture includes three distinct authorized workload stops. Current application and network protection remain unknown. Close the window to finish. Use `--check` for headless verification. This walkthrough requires the locked Python environment, OpenSSL and the matching Playwright Chromium installation. [Viewer setup and evidence scope](docs/adapters/EVIDENCE_VIEWER.md)

## Start here

For a walkthrough from the current checkout, use the signed [ChakraView system replay](#chakraview-system-walkthrough) above. For the Stage 1 OPPO result, use the [physical file receipt](docs/evidence/android-live-file-baseline.json).

The owner-selected PA-29 public presentation has its own frozen source tree and prepared WSL2 host. From that qualified checkout, its local command is

```sh
./.local/public-demo/present
```

Project the Chromium viewer. The first segment shows two live operator-approved
actions on disposable workloads. The broker stops one registered container and
revokes a separate client's protected access while that client stays alive.
DRONA is offline and the operator signs with a fixture key. The second segment
opens a labeled **verified historical replay** of the Juice Shop incident with
seven layer cards sourced from recorded runs. Close the replay window to finish.

The local launcher uses the host's pinned images, browser and private evidence. It checks the Git tree before starting the live exercise. The recorded host binding is commit `f2e0376`. The PR #177 tree differs. On a mismatch the launcher records the refusal and attempts the labeled historical fallback. In the qualified environment, `./.local/public-demo/present --check` rehearses both segments. [Operator walkthrough](docs/ceo-demo.md)

### Fresh guarded Twenty setup

From a checkout on an attached Linux Docker environment with Python 3.12 and `uv`, run:

```sh
python3 tools/onboard_twenty.py --fresh-dependencies
```

This installs the locked Python dependencies, verifies the pinned upstream Compose recipe, checks the qualified runtime images, and verifies a native credential response after the owned fixture retires. It prints the local measurement path. Add `--full-demo` for the additional Treasury, decoy, worker and recovery checks. Provision the exact local guard and evidence images using the [onboarding instructions](docs/adapters/CONSOLIDATION_REPORT.md#fresh-guarded-twenty-onboarding). The wrapper checks their IDs and pulls other missing images by pinned release digest.

### Paperless and the first physical test

The [Paperless demonstration](docs/adapters/PAPERLESS_POLICY.md#broker-authorized-document-restriction-and-recovery) runs on an owned D6 fixture and verifies broker-authorized document restriction, sibling access and restoration.

The OPPO app enforces the read decision on the phone. Its foreground file test used the ordinary personal profile and the existing Wi-Fi. Named-client revocation, recovery, background behavior and native Android management still need qualification. [Stage 1 protocol](docs/adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) · [Earlier gateway attempts](docs/adapters/ANDROID_INBOUND_PROTECTION.md#what-happened-on-29-november)

### Exhibition from a checkout

Python 3.12+ and [uv](https://docs.astral.sh/uv/) are required. From a checkout:

```sh
uv sync --frozen
.venv/bin/python -m chakravyuh.exhibition_replay
```

This verifies committed signed native evidence and narrates the historical
OpenRouter containment summary. **RECORDED_EVIDENCE_REPLAY** makes no AI calls,
starts no containers and executes no containment. Once dependencies are installed,
it works without Docker or network access. It prints each layer's recorded effect
and denial, signature verification, actual historical model recommendations,
broker/approval boundary, stopped-workload result and unaffected sibling checks.
The live-provider summary is explicitly unsigned/redacted; it is not represented
as a publicly verifiable signed live transcript.

For a fresh native demonstration with a **synthetic offline model response**:

```sh
umask 077
mkdir -p .local/exhibition-release
.venv/bin/python -m chakravyuh.exhibition_live --offline \
  --public-key .local/exhibition-release/native.pub \
  > .local/exhibition-release/native.json
```

This requires the existing Docker Desktop Linux engine, pinned image access/cache
and a clean committed checkout. It starts isolated owned fixtures, exercises all
seven layers, sends bounded signed evidence to the offline fixture, runs broker
validation and a separate synthetic operator signature, verifies native containment,
and cleans its owned resources. It does **not** reproduce a live AI inference.
See [the exhibition walkthrough](docs/exhibition-walkthrough.md) for verification,
expected results, cleanup, presentation and optional interactive dashboard commands.
No provider credentials or `.env` are needed for either supported flow.

To contain a **real third-party application** with the existing controls:

```sh
umask 077
.venv/bin/python -m chakravyuh.exhibition_thirdparty --trials 1 \
  > .local/thirdparty-containment.json
```

This hosts the pinned, unmodified OWASP Juice Shop image in the guarded
`business-b` slot, runs a declared controlled foothold inside that exact
container, and then uses the existing Escape Barrier, signed registry,
guarded-target adapter, broker and separate operator approval to stop and
natively verify that container. The sibling synthetic workload and an unrelated
legitimate workflow keep working. It makes no live provider call and does not
claim to prevent Juice Shop's own vulnerabilities. See
[third-party containment](docs/thirdparty-containment.md) for the topology,
claims and limits.

## Juice Shop in ChakraView

```sh
.venv/bin/python -m chakravyuh.radar_demo \
  --proof-record docs/evidence/seven-layer-proof-tour.json \
  --proof-record-sha256 43374ba92ae06a9e06fd4b37e521b279ea3714494e35538d22abe3161cfcebad
```

Open the printed endpoint, connect with the token in the printed credentials
file, then press Enter in the terminal. The Seven-Layer View follows fresh
recorded native events and switches to verified historical evidence after cleanup.
DRONA is offline and approval is synthetic. See [launch and replay instructions](docs/chakraview-threat-radar.md).

The dashboard defaults to the model fixture. To demonstrate the deterministic
policy trigger and offline review-only analysis, run the existing dashboard
with these options:

```sh
.venv/bin/python -m chakravyuh.radar_demo --trigger policy --analysis-fixture review_only \
  --proof-record docs/evidence/seven-layer-proof-tour.json \
  --proof-record-sha256 43374ba92ae06a9e06fd4b37e521b279ea3714494e35538d22abe3161cfcebad
```

The broker still requires the separate simulated operator signature. In the
retained successful run, DRONA analyzed the evidence after the verified stop.
[Policy-mode evidence and scope](docs/chakraview-threat-radar.md#contain-first-policy-mode--18-november-2026).

## Architecture

The layers are functions working together, not seven literal network hops.

| Layer | Function | Exhibition observation |
|---|---|---|
| 7 — Silent Watchman | Record meaningful activity | Actual permitted/denied requests in the audit timeline |
| 6 — Rotating Gates | Identity, scope, rotation and revocation | Valid access works; revoked access fails |
| 5 — Hall of Mirrors | Coherent isolated synthetic world | Decoy interaction and forbidden real access |
| 4 — Trap Chamber | Constrain workload privileges/filesystem | Native confinement and protected-file denial |
| 3 — Pressure Shield | Bound resource consumption | Container memory cancellation slice; not full pressure qualification |
| 2 — Escape Barrier | Restrict egress/lateral movement | Reachable permitted control and forbidden connection denial |
| 1 — Poisoned Treasury | Protect assets, monitor synthetic honeytokens | Out-of-scope records denied; fake-key reuse recorded |

```mermaid
flowchart TD
    T[Controlled synthetic intrusion] --> L[Seven defensive functions]
    L --> E[Signed bounded evidence]
    E --> D[DRONA analysis and proposed action]
    D --> B[Independent broker policy]
    O[Separate operator approval] --> B
    B --> X[Scoped executor]
    X --> V[Native stop and access verification]
    L --> A[Independent authorization and Vault]
```

Chakra View places DRONA at the center of seven rings. That position grants no
Vault key or execution authority. Rotating World changes supported credentials,
routes and coherent synthetic worlds; it cannot relocate an existing shell.

## What has been demonstrated

- **Live OpenRouter:** attempt 225 recommended routing review and
  `quarantine_instance`; the broker denied execution before approval, then a
  separate **synthetic** operator key approved it. The exact registered guarded
  container stopped; `/billing/b` remained HTTP 200 before/after and with a fresh
  session. `/customers/b` shares the stopped service and returned 503, an expected
  collateral effect. [Redacted evidence](docs/evidence/exhibition-live-drona-chain-final-2026-11-05.json).
- **Native tests:** seven-layer signed report, five-run cohort/clean checkout,
  controlled local termination and remote access neutralization. The remote
  process is never claimed killed. [Evidence map](docs/exhibition-walkthrough.md#evidence-and-claim-map).
- **Offline regression:** original Sarvam attempt 216 attributed an unbound
  honeytoken reuse incorrectly and proposed unsupported revocation. The broker
  refused it. Merged deterministic attribution checks reject the recommendation;
  tests cover the original private replay and portable synthetic equivalents.
  DRONA can still make mistakes; its narrative is not generally verified.
- **Sarvam:** later attribution was improved, but its exhibitions have **not**
  reproduced OpenRouter containment. No provider calls are needed for this release.
- **Contain-first ChakraView:** the deterministic PR #98 trigger proposed
  quarantine of the exact registered Juice Shop workload; the broker refused
  execution before approval, a **simulated** local operator key approved, the
  exact container stopped, and the unrelated sibling stayed HTTP 200 with its
  container running. DRONA ran after containment as a labelled **offline**
  fixture and recommended review only. The dashboard shows the policy decision,
  broker refusal, approval, targeted stop, unrelated continuity and verified
  outcome separately. [Redacted evidence](docs/evidence/contain-first-radar-summary.json).

## Adapter integrations

The owner-approved [architecture](docs/adapters/ARCHITECTURE.md) and
[six-package plan](docs/adapters/IMPLEMENTATION_PLAN.md) now have scoped native
qualification on independently deployed Twenty CRM and Paperless-ngx. The same
Docker adapter/helper/verifier and shared harness passed three actual authorized
stop/recovery trials per app and 360/360 matched reads per arm. All pairwise
p95 results met the frozen 20% budget; Paperless overhead was 6.71–10.08%.

[Twenty results](docs/adapters/TWENTY_QUALIFICATION.md) and
[Paperless results and two-app effort report](docs/adapters/PAPERLESS_REUSE.md)
retain failed attempts, native signatures, baseline/performance measurements and
limits. [Registration/observation](docs/adapters/DOCKER.md),
[opt-in workload stop](docs/adapters/WORKLOAD_STOP.md) and
[historical export/viewer](docs/adapters/EVIDENCE_VIEWER.md) describe the runtime.
Both apps remain owner-managed local lab deployments; qualification fixtures and
action grants are retired. This proves reusable authorized workload containment. The separately qualified
application security path below covers a scoped Twenty credential event and
native response. Larger
qualification cohorts and full product acceptance remain open. Kubernetes,
multi-agent AI, network and CCTV retain their interface/roadmap scope.
Final D6 review/merge is recorded on [PR #132](https://github.com/AxeH666/Chakravyuha/pull/132).

The subsequent Twenty program qualified scoped protection at application,
identity, data, network and control-plane boundaries. Its reference
fixture has two scoped native machine credentials and a non-admin business
principal. [Protection assessment and sequential plan](docs/adapters/TWENTY_SYSTEM_PROTECTION_ASSESSMENT.md)
· [Native principal results](docs/adapters/TWENTY_PRINCIPAL_CONTROLS.md)
· [Workload-bound ingress and signed denial](docs/adapters/TWENTY_INGRESS.md)
· [Twenty exact-key response and measured limits](docs/adapters/TWENTY_CREDENTIAL_RESPONSE.md)
· [Twenty browser and native data permissions](docs/adapters/TWENTY_BUSINESS_PERMISSIONS.md)

An earlier native Twenty qualification verified two key revocations with continued
business work. The three matched ingress pairs exceeded the 20% p95 budget
on the qualified host. The evidence retains both outcomes and the open
coverage. The later [guarded seven-layer demonstration](docs/adapters/CONSOLIDATION_REPORT.md#verified-coverage-and-gaps)
qualified additional effects and a native database-and-file restore. Scoped native application checks cover an
owner browser write and Member permissions across the browser, REST and
GraphQL. Record-level policy requires the supported Twenty entitlement.
The owner selected the system-first ChakraView layout, with a dedicated
incident view. [Original UI/UX brief](CHAKRAVYUH_UI_UX_REQUIREMENTS.md)

## Limits reviewers should know

The PA-29 rehearsal retained one ordinary HTTP 503 (62/63 correct responses),
followed by diagnostic repeats of 64/64 and 63/63. Its issuer remains unknown.
[Availability evidence](LIMITATIONS.md#ordinary-request-availability-in-the-pa-29-presentation).

The measured post-Docker-recovery business probe reported **435.729% p95 overhead**
(35.779 ms protected, 6.679 ms baseline; 1,000 samples per variant/workload across
six workloads, WSL2/Docker Desktop). This component measurement fails the performance
target; optimization is unfinished. The same run passed 44/44 business checks.
An earlier post-restart startup failed before observations; its cause remains
unknown. [Recovery and measurement context](docs/g17-evidence-completeness.md).

Standard Linux portability, independent evidence custody, full quantitative gates
and full dashboard telemetry remain incomplete. Signed evidence establishes
integrity relative to pinned keys, not independent custody or universal protection.
The automated approval is synthetic; the interactive dashboard supports a separate
owner approval step. See [limitations](LIMITATIONS.md), [deferred requirements](Future%20Work.md)
and the unchanged [V1 scorecard](docs/performance/v1-acceptance-report.md).

## Review and project records

- [Exhibition release report](docs/exhibition-release-report.md): validation, hygiene, candidate and release disposition.
- [Reviewed system audit](docs/audits/CHAKRAVYUH_SYSTEM_AUDIT.md) and [release readiness assessment](docs/audits/RELEASE_READINESS.md) record the November 18 findings and open risks.
- [Walkthrough](docs/exhibition-walkthrough.md): commands, presentation, fallback and evidence.
- [Offline release manifest](docs/release-manifest.md): source-bound verification recipe, trust pins, negative checks and explicit custody limits.
- [Recorded dashboard walkthrough](docs/evidence/pr26-demo-pack/index.html): historical screenshots and reports.
- [Documentation map](docs/README.md), [implementation ledger](IMPLEMENTATION_PLAN.md), [locked scope](CHAKRAVYUH_Final_Product_Spec_v1.0.md).
- [Third-party attribution and licensing](THIRD_PARTY_NOTICES.md).

**Licensing:** no project license grant is provided. The owner chose to retain
existing terms. Public visibility does not grant permission to reuse, modify or
redistribute this project's code. Third-party components retain their own terms.
No public publication or deployment is authorized by preparing this candidate.
