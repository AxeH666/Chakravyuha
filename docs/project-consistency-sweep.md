# Repository consistency sweep

The [30 November roadmap amendment](../CHAKRAVYUH_SIX_STAGE_EXECUTION_ROADMAP_AMENDMENT_v1.1.md) supersedes the sequence recorded in the earlier sweep below. Implementation evidence remains dated to its tested revision.

## Reconciliation on 17 December 2026

The merged Linux proof of concept supports controlled demonstrations. All
[six stages](adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress)
have implementation or evidence. Each still has unmet exit criteria.
Use this entry for current scope. The entries below describe earlier decisions.

### What the code and receipts support

| Area | Implementation and observed limits |
|---|---|
| Protection | The seven layers use [evidence](../chakravyuh/evidence.py), [sessions](../chakravyuh/sessions.py), [routing](../chakravyuh/router.py), [traps](../chakravyuh/trap_registry.py), [pressure](../chakravyuh/pressure.py), [escape policy](../chakravyuh/escape_policy.py) and [treasury](../chakravyuh/treasury.py). The [Vault](../chakravyuh/vault.py), [supervisor](../chakravyuh/supervisor.py) and [broker](../chakravyuh/response_broker.py) have separate responsibilities. Loss of remote access establishes neutralization only. Termination requires a verified stop of a controlled process or container. |
| Devices and applications | The [OPPO checkpoint](evidence/android-named-client-checkpoint.json) covers one foreground file. Named grants, recovery and lifecycle qualification remain open. [Twenty and Paperless](adapters/CONSOLIDATION_REPORT.md) support scoped effects. [Twenty attachment and CSV](adapters/TWENTY_DATA_TRANSFER.md) confidentiality failed on tested paths. |
| Agents | [Task authorization](../chakravyuh/agent_authority.py) and [recovery](../chakravyuh/agent_recovery.py) have protected-API evidence. The original Twenty external-note cases and the [F05 failure](adapters/AGENT_REPORTING.md) remain recorded. The [20/20 successor](evidence/agent-f05-policy-recovery.json) tested a prepared recovery fixture. |
| Monitoring and investigation | [Relationships](../chakravyuh/ontology.py) and [feed health](../chakravyuh/feed_health.py) cover prepared systems. The [joined case](evidence/stage5-joined-customer-response-recovery.json) exercised approved restriction and recovery with [DRONA](../chakravyuh/drona.py) offline. The live three-domain case remains open. |
| Operator views | The full [dashboard](../web/app.js) has nine screens. The [installed console](../chakravyuh/customer_console.py) offers five historical views with viewer access. Its installation receipt withholds activation. Current protection remains unknown. |
| Distribution | [Selection and observation](../tools/customer_distribution.py) require an independently supplied site digest. The [broker](../tools/customer_twenty_broker.py) and [managed activation](../chakravyuh/adapters/site_activation.py) require separate authority and continuity of the original journal. See the [handoff guide](customer-activation-handoff.md). |

Two trials answer different questions. At `5cf6844`, the [installed Twenty
trial](evidence/stage6-site-authorized-twenty.json) verified one native
revocation on a synthetic site. Three target reads returned 403 and zero
protected bytes. Three sibling reads and two business workflows succeeded.
At `286e3cc`, the [Ubuntu handoff](evidence/blackkrait-site-handoff-qualification-20261213.json)
used a synthetic application and real broker and writer journals over loopback
mTLS. Offline verification reproduced four signed lifecycle records, two
response receipts and one independent readback proof. BlackKrait Qualification
Site 01 remains under isolated test custody. Live Twenty transfer is untested.
Formal independent custody remains blocked.

### Checks and unresolved results

The [sweep record](evidence/consistency-sweep-2026-12-17.json) identifies
the inputs, selection and exclusions. The signed December 13 console still
verifies against `55af12c`. Both signed captures replayed across all nine
screens at four viewport sizes. PR #248 corrected a machine-specific
temporary directory in two test suites. No product code or acceptance
threshold changed. Across the selected run on `8a5ef3e` and the separate
17 off-device Java checks, 1,347 of 1,352 passed. Five checks still require
private historical inputs. This selection covers only part of the test suite.

The retained development checkout at `741512b` also has two failing
source checks for `runtime/transport.py`. Main contains the reviewed
transport and fixture change from PR #243. Keep each history's results
with its tested source.

The historical [V1 scorecard](performance/v1-acceptance-report.md#gate-scorecard)
has eight scoped passes, four failures and eight untested gates. G08 retains
its original verdict and v1.2 exception. G12 retains the earlier safety
finding. Recalculating the [Ubuntu results](performance/native-operating-capacity-20261212.md)
confirmed G14 and G16 misses. Three of 12 workload pairs missed 99% completion.
Protected p95 was 30.754 ms against a 6.684 ms ceiling. The supplemental
20 requests per second runs leave the original targets unchanged.

## Reconciliation on 4 December 2026

The 4 December sweep was PR #201, based on merged PR #200 at `1f089c03c90a40c92bc42b7528e2821807634f64`. This section supersedes the current-status wording of the dated sweeps below. The [six-stage register](adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) remains authoritative; the [1 December component reconciliation](product-consolidation-execution-plan-2026-12-01.md) remains the approved planning snapshot.

| Area | Current verified scope and remaining work |
|---|---|
| Android | Named iPhone denial checkpoint passed with independently checked client evidence; grants, broker revocation/recovery, physical cohorts/lifecycle and native management remain open under CPP-01. Earlier clock failures remain retained. Subsequent finite host/container continuity passes do not qualify new phone behavior. |
| Software | PR #194 reverified scoped Twenty/Paperless effects on equivalent historical inputs. Fresh-host onboarding, wider read-path coverage, confidentiality failures, performance thresholds and custody remain open. |
| Genuine agents | PR #198 qualified bounded protected-API task authority. PR #199 independently verified bounded restriction/recovery and partial-publication UNKNOWN. The original genuine Twenty external-note scenario remains failed; deterministic Twenty worker results are a separate scope. |
| Reporting and fault qualification | PR #200 merged under the owner's bounded non-independent review exception. The primary repeat passed 30 checks/25 business responses, seven framework runs/14 local-model calls, 17 reporting checks and 16 browser views. The separate fault fixture failed at F05: six attempted, five verified, one failed and fourteen unexecuted. The combined required 50-check/45-response cohort is incomplete. |
| Full suite | OpenCode ran 1,448 tests: six failures and seventeen skips. The same six failed on pre-PR #200 main `e3ac387`. Historical source-pin/source-root failures remain open; no fixture was silently re-pinned and no assertion was weakened. Candidate/release historical-root diagnostics do not turn the current full suite green. |
| Reviewer attribution | Read-only OpenCode message records identify DeepSeek/OpenRouter when the PR #200 source and final-head notes were written, and Ergo/OpenRouter when the later consistency sweep ran. The sweep's correction projecting Ergo backward onto those reviews was incorrect. A new addendum preserves the old correction and original notes; both PR #200 reviews remain non-independent. These are recorded routing identities, not independent provider attestations. |
| Checkpoint and owner inputs | Stage 3 remains incomplete and Stage 4 implementation has not begun. Finish or explicitly disposition the remaining Stage 3 gates, then perform the owner's operating-model checkpoint. The received `BlackKrait_ChakraVyuh_Product_Decision_Record_v0.2.md` calls itself a proposed baseline, not an approved implementation specification. It and the owner's roadmap draft remain unchanged and untracked; receipt does not authorize adoption or Stage 4 implementation. |

The [machine-readable sweep](evidence/consistency-sweep-2026-12-04.json) retains original measurements and the follow-up's verification scope. The [native index](evidence/agent-reporting-native.json) distinguishes protocol targets from actual attempts and retains F05. Current navigation, the public overview and status banners now reflect these results. Historical verdicts, signed evidence, original protocols and locked requirements remain unchanged. No native fixture, model/provider call, phone action, installation or Stage 4 work ran during this follow-up.

## Reconciliation on 30 November 2026

The implementation baseline is merged PR #177, `be8b68f4fb7e53d993a5dcfa252415e973283acc`. This sweep updates current guidance and distinguishes the revision that produced each observation. The [six-stage progress table](adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) owns stage status, evidence, remaining requirements and next actions.

| Area | Evidence and disposition |
|---|---|
| Product direction | Protect software and physical resources using organizational context, bounded DRONA analysis, independent authorization and verification. The approved sequence puts Android first. The earlier local roadmap proposal paused Android and brought agent work forward. The previous consolidation “Stage 5” was a gateway experiment. In the v1.0 schedule assessed here Stage 5 was multi-agent qualification, Stage 3 held architecture research and Stage 4 held the linked investigation. [Roadmap and conflicts](adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#which-directions-govern) |
| Physical OPPO | At tested source `62f3372`, APK 1.4 (5) registered the phone and served its 4,096-byte private synthetic file to the main laptop twice. Both digests match the owner-witnessed file. Between reads, the OPPO counted three anonymous denials. The iPhone screen showed three HTTP 403 responses with zero bytes and three reachable public controls. The raw iPhone journal was never exported. The record includes 19 pre-activation timeouts. The earlier iPhone preflight retains its six OS errors. [File preparation](evidence/android-private-file-preparation.json) · [File run](evidence/android-live-file-baseline.json) · [Earlier iPhone run](evidence/android-iphone-preflight.json) |
| Outstanding Android evidence | The next test must establish that a named iPhone grant works before broker revocation, then check denial, continued main laptop access and authorized recovery. Two full cycles, lifecycle and authority failure cases, unenrollment and end-to-end ChakraView reporting remain open. Native management still requires a supported installation, separate authority, independent OS readback, sibling continuity and rollback for PHY-03/04, Q-06 and D-OI-06. The phone result establishes foreground app-level enforcement. Seven-layer attribution on the handset and whole-device protection have no qualifying trace. [Acceptance protocol](adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#proposed-frozen-acceptance-protocol) · [Native gate](adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md#separate-native-android-gate-and-owner-decisions) |
| Software | The earlier Twenty exact-key revocation, seven-layer demonstration and Paperless direct-grant restriction/recovery are available as scoped evidence. The Twenty attachment/CSV findings and failed p95 overhead cohorts remain open. The successful two-app Docker workload-stop cohorts measured a different operation. Fresh-host onboarding and independent custody remain open. [Consolidation results](adapters/CONSOLIDATION_REPORT.md) · [Workload measurements](adapters/PAPERLESS_REUSE.md) |
| ChakraView and the operator backend | PRs #174–176 refreshed nine screens, corrected native fullscreen and fixed stale or cross-incident operator state. PR #177 rechecks expiry before native dispatch and validates single-pass account configuration. Its reviewed head `dd6b141` passed 92 focused backend tests and 34/34 native checks, including 22/22 nested operator/viewer checks. That run verified the target exit, continued sibling access, lost-reply handling and fixture cleanup. The native results apply to the Docker operator path. [Viewer checks](dashboard.md) · [Backend review and native results](https://github.com/AxeH666/Chakravyuha/pull/177#issuecomment-7271726834) |
| Presentations and release | From this checkout the signed viewer opens the two historical software captures. The host-local PA-29 live launcher checks a different pinned Git tree and falls back to historical replay on refusal. Its earlier rehearsals remain historical. Locked V1 acceptance, standard Linux validation, independent evidence custody and six-stage MVP release/pilot qualification remain open. [Startup instructions](../README.md#start-here) · [Limitations](../LIMITATIONS.md) |

**Verification scope.** The tracked-file inventory covered 1,705 files, including 325 Markdown documents and 593 JSON files. All 593 JSON files parsed. Of 1,281 inline local links, 16 point to private host evidence and every shared target resolved. A separate check resolved 145 local Markdown heading references. The November 22 readiness assessment now pins 24 source-line references to the tree it audited. The checks did not visit external URLs. All 485 Python files compiled, 19 JSONL and 78 compressed JSON/JSONL artifacts parsed, and the shell, JavaScript, TOML, YAML and XML syntax checks passed. YAML used the existing host parser. The 19 focused operator and Android registration tests passed in the repository environment. The semantic review covered the governing documents, current entry points, operations guidance, ledgers and physical and software evidence referenced above. The signed system replay was checked on this checkout. No fresh phone, container-containment, provider or deployment run was used for this reconciliation. [Inventory checker](../tools/project_consistency_sweep.py)

## Sweep on 10 November 2026

Scope: tracked repository at `51c7f88b4491b783c9830290f3d94a2ac7c4d816` (merged
PR #93), plus this documentation change. Purpose: give readers a reliable
plain-language project overview and make historically superseded status claims
recognizable without rewriting source evidence, locked specifications, gate
thresholds or old review verdicts. This is a documentation and evidence audit,
not a rerun of the full acceptance programme or an independent security audit.

## What was checked

- Inventory of **1,372 tracked files**, including **233 Markdown** and **537 JSON**
  documents and **334 Python files**, at the base commit.
- Parsed all 537 tracked JSON files successfully. Compiled the Python trees in
  `chakravyuh`, `runtime`, `tests` and `tools` with the pinned environment.
- Checked **395 local inline Markdown link targets** outside fenced code blocks.
  The script checks target existence, not anchors, external URLs, or claims made
  by those targets. It found 29 unresolved links, all in two preserved historical
  reviewer transcripts, detailed below.
- Searched tracked documentation for status, readiness, acceptance, live-provider
  and security claims. Manually reconciled the current README, exhibition release
  and walkthrough, original locked specification, decision log, amendments,
  implementation ledger, limitations, future-work records, V1 scorecard, P3
  adversarial report, provider records, G17 follow-up and the referenced live
  and native exhibition evidence. This is not a line-by-line re-verification of
  every historical experiment or a validation of every source-code path.
- Checked commercial statements against the repository: intended customer types
  are hypotheses; paying demand, market size, revenue, pricing, valuation and
  product differentiation have not been established by the cited project records.
  No external market research or customer claim is implied.

The initial machine inventory and link findings are retained in ignored local
storage as `.local/project-consistency/inventory.json`. Reproduce the tracked-file
check from the repository root with `python3 tools/project_consistency_sweep.py`.
The current checkout includes these added documents, so its counts will differ
from the base snapshot above. Its output is a bounded author check; the independent PR review assesses the changed documents
and the exact final source separately. No provider call, native infrastructure
change or paid usage was needed.

## Material consistency findings and disposition

| Topic | Reconciled status | Action |
|---|---|---|
| Project maturity | Exhibition MVP **READY WITH DISCLOSED LIMITATIONS**; full locked V1 **INCOMPLETE**. | Added [a plain-language project overview](project-overview.md) linking to the release report and evidence. |
| Live AI | OpenRouter attempt 225 demonstrated the scoped chain; Sarvam did not reproduce its containment outcome. A Sarvam cohort passed its own 210-case criteria while full G18/G19/G20 remain incomplete. | Added dated-context notices to historical plans and provider records that could otherwise imply no live AI work occurred. Retained their original results and provider-specific limitations. |
| P1 versus later containment | P1's compromised application continued running after scoped revocation; its original identity-to-stopped-target criterion remains untested. A later exhibition stopped its exact registered workload in a different demonstration. | Added a scope notice to the historical P3 report and executive summary; neither result is promoted into the other. |
| V1 scorecard | The R7 snapshot records 8 local PASS, 4 FAIL and 8 NOT TESTED; later component evidence does not silently update or pass its gates. | Labeled the scorecard and chronological ledger as historical where their opening language could be read as current. Preserved all thresholds and failures. |
| Operator approval | The automated live and offline exhibition demonstrations used a separate synthetic operator key, not a human decision. Current policy requires separate signed approval for disruptive requests. | The overview and release report state the distinction; historical screenshots and their earlier policy labels remain retained. |
| Performance and startup | A fresh business component test measured 435.729% p95 overhead in its specific WSL2/Docker Desktop context; performance remains unfinished. The earlier post-recovery startup failure has no known cause. | The overview retains the result and distinguishes it from older V1 measurements. |
| Commercial and legal | No paying demand, market size, pricing, revenue or independent superiority is established. Owner chose existing terms with no project license grant; the repository remains private. | The overview presents these as unknowns and cites existing terms and source records. |

## Historical review links

The November 10 sweep found the 29 links described below. A subsequent
documentation repair updated all 29 destinations to the source at the exact
commit each reviewer assessed. The reviews link to their original Markdown in
Git and retain the reviewer wording and verdicts.

All 29 unresolved links found by the original bounded inline-link check were in
[the first PR37 independent review](reviews/pr37-first-independent-review.md)
(18) and [the final PR37 independent review](reviews/pr37-final-independent-review.md)
(11). The original destinations used repository-root paths and `:line` notation,
which GitHub did not resolve relative to the review document. One path also had
a typo. The sweep preserved both transcripts as written and supplied the index
below. The repaired review links now provide direct access to the reviewed source.

### Source-link index for the retained reviews

This index links to current files for convenience. Use the repaired links in
the transcripts for the exact historical commits and line numbers.

| Referenced file | Current source |
|---|---|
| `chakravyuh/resource_validation.py:357` | [Open file](../chakravyuh/resource_validation.py#L357) |
| `chakravyuh/resource_validation.py:390` | [Open file](../chakravyuh/resource_validation.py#L390) |
| `tests/test_resource_observation.py:230` | [Open file](../tests/test_resource_observation.py#L230) |
| `docs/resource-observation-retention.md:70` | [Open file](../docs/resource-observation-retention.md) |
| `docs/resource-observation-retention.md:63` | [Open file](../docs/resource-observation-retention.md) |
| `docs/resource-observation-retention.md:100` | [Open file](../docs/resource-observation-retention.md) |
| `docs/resource-observation-retention.md:103` | [Open file](../docs/resource-observation-retention.md) |
| `chakravyuh/resource_probe.py:191` | [Open file](../chakravyuh/resource_probe.py#L191) |
| `chakravyuh/resource_validation.py:366` | [Open file](../chakravyuh/resource_validation.py#L366) |
| `chakravyuh/resource_probe.py:137` | [Open file](../chakravyuh/resource_probe.py#L137) |
| `tests/test_resource_observation.py:218` | [Open file](../tests/test_resource_observation.py#L218) |
| `chakravyuh/resource_probe.py:102` | [Open file](../chakravyuh/resource_probe.py#L102) |
| `chakravyuh/resource_validation.py:374` | [Open file](../chakravyuh/resource_validation.py#L374) |
| `chakravyuh/resource_validation.py:375` | [Open file](../chakravyuh/resource_validation.py#L375) |
| `chakravyuh/resource_validation.py:376` | [Open file](../chakravyuh/resource_validation.py#L376) |
| `chakravyuh/resource_validation.py:293` | [Open file](../chakravyuh/resource_validation.py#L293) |
| `chakravyuh/resource_validation.py:347` | [Open file](../chakravyuh/resource_validation.py#L347) |
| `chakravyuh/resource_validation.py:21` | [Open file](../chakravyuh/resource_validation.py#L21) |
| `chakravyuh/resource_probe.py:438` | [Open file](../chakravyuh/resource_probe.py#L438) |
| `chakravyuh/resource_probe.py:445` | [Open file](../chakravyuh/resource_probe.py#L445) |
| `tests/test_resource_observation.py` | [Open file](../tests/test_resource_observation.py) |
| `chakravyuh/resource_probe.py:186` | [Open file](../chakravyuh/resource_probe.py#L186) |
| `chakravyuh/resource_probe.py:145` | [Open file](../chakravyuh/resource_probe.py#L145) |
| `chakravyuh/resource_probe.py:59` | [Open file](../chakravyuh/resource_probe.py#L59) |
| `chakravyuh/resource_benchmark.py:75` | [Open file](../chakravyuh/resource_benchmark.py#L75) |

## Boundaries

The sweep preserves failed attempts and does not manufacture a new acceptance
result. It does not claim an exhaustive semantic proof of all 1,372 files,
verify historical private evidence independently of the existing review, audit
external dependencies, check external links or establish absence of unknown
secrets. The record should be revisited after substantive changes rather than
being treated as a permanent current-state guarantee.


## Reconciliation on 25 November 2026

Baseline main `f2e03769bcc890628aaff5d8297b9b15aa662ce4` contains PRs #123–125.
This sweep incorporates the seven supplied root briefs/registers and two adapter
design documents into version control, preserving their owner wording and
adding provenance notices where later decisions govern. Adapter architecture
and implementation remain proposed. The UI brief records approved reference
direction and requires concept selection.

| Finding | Correction or current disposition |
|---|---|
| Overview dated 10 November | Updated its status navigation and presentation evidence to PA-29 and PRs #123–125. Historical live-provider and component results retain their original scope. |
| Demo v1.1 drafts say approval pending | Added the recorded 20 November approval and links to the decision ledger. Kept original proposal wording and startup prompts as history. v1.0 stays historical. |
| Issue register opens at 21 November | Added chronological reconciliation O with later presentation, reliability, adapter and UI dispositions. Frozen Juice Shop acceptance remains blocked. |
| README and historical release/readiness reports | Linked current startup, the bounded PA-29 presentation and retained 503. Added dated notices to the older assessments. Full locked V1 remains incomplete. |
| Adapter proposals missing from navigation | Added requirements, architecture, plan, applicability, review prerequisites and deferred work to README, documentation map, overview, Future Work and owner ledger. |
| Planning source references | Normalized the space-containing Future Work link for the static checker in the imported implementation plan. The adapter brief references a v0.1 predecessor that is absent from this checkout and reachable history. Its absence is disclosed in the documentation map. |
| Historical/current status coexistence | Chronological ledger, limitations and deferred-work records now start with current navigation. Locked specifications, signed artifacts, test denominators and historical verdicts retain their bytes and meaning. |

The whole tracked tree was inventoried, including every tracked Markdown file,
ordinary JSON file, compressed JSON artifact and Python source. Local inline
Markdown destinations were checked using the existing sweep tool. Current
status-bearing entry points, owner decisions, issue records, audit/readiness
documents and new proposals were reconciled against source and retained
evidence. Historical component documents retain dates and exact revisions.
This scope supplies a current navigation and consistency pass; private source
facts and every historical semantic claim have no fresh independent validation.

The ignored `priorities.md` is a historical owner-local file excluded by
`.git/info/exclude`. Its contents are outside the PR. Private evidence links
point to host-local records and remain unavailable in a fresh checkout.
Generated records and secrets under ignored directories are outside publication.

Validation results for the final candidate are recorded in the implementation
ledger and the PR. Machine scan logs are retained in
`.local/project-consistency-2026-11-25/`. The checker verifies file targets,
excluding private paths. It does not check external URLs, Markdown anchors,
reference-style links or semantic claims. Python compile/parse, compressed
JSON parse, historical replay and the complete unittest suite supplement it.
Native containers and provider calls were unnecessary for these documentation
changes. Existing 503, performance, standard-Linux and independent-custody
limitations remain open.


The staged inventory contains **1,495 files**, including **295 Markdown**,
**560 JSON**, **74 compressed JSON artifacts** and **368 Python sources**.
The static checker resolved **894 local inline destinations** with zero missing
targets and zero invalid JSON files. Sixteen links refer to ignored local
evidence and are reported separately. A supplementary heading check found zero
unresolved local Markdown heading references outside fenced examples, excluding
source line fragments and private paths. Python AST parsing and compilation,
compressed JSON parsing and the committed exhibition replay passed.

Self-review checked the staged documentation against the recorded owner
approvals, merged-source history, existing uncertainty labels and the deferred
requirements. Credential-pattern scanning found no private-key blocks or
recognized provider token formats in the staged patch. No known-value
credential files were available in the selected local DRONA directory, so that
scan supplies no comprehensive secret-detection guarantee. Intentional Markdown
hard breaks in supplied briefs are retained. Whitespace checking used
`git -c core.whitespace=-blank-at-eol diff --cached --check`.


## Adapter reconciliation after D6 — 25 November 2026

The preceding sweep inventory is the retained PR126 checkpoint. D1–D6 subsequently
added scoped native Docker integration on independent Twenty and Paperless
deployments. Current README, overview, architecture, plan, docs map, component
records and limitation/future-work ledgers now link the actual results. The
public artifacts retain original failed attempts and measured samples; exact
code hashes distinguish corrected test fixtures from production changes.

Both apps passed their declared native stop/recovery and read-performance
cohorts on the same production/shared build. This does not upgrade historical
503/performance failures, full locked acceptance, independent custody or
standard-Linux status, and does not establish genuine intrusion detection.
Larger proposed A–F app cohorts and additional metric thresholds remain open.
Final scan totals, known-secret scan and exact-head independent review are
recorded on [PR #132](https://github.com/AxeH666/Chakravyuha/pull/132) and in the implementation ledger.

[Two-app scope/evidence](adapters/PAPERLESS_REUSE.md) · [Current architecture](adapters/ARCHITECTURE.md)

## Reconciliation on 28 November 2026

This documentation sweep starts from `3966178`, the merged Android platform
qualification record. It reconciles the primary README and documentation map,
plain-language overview, consolidation report, implementation ledgers,
performance navigation, limitations, deferred work and owner decisions against
the tracked tree, merge history and retained evidence.

| Finding | Disposition |
|---|---|
| Android instructions required a USB data cable | Added supported Wi-Fi pairing as an option for diagnostic access and retained USB as a fallback. Preserved the historical USB discovery and local ADB preparation. Wireless access, device compatibility and exact-app enforcement remain untested. The handset and management permissions still gate the demonstration. |
| Current navigation stopped at the earlier Docker reuse checkpoint | Linked the four merged consolidation stages and the open Android gate. Retained the boundary of the 304.472-second prepared-host measurement. |
| Failed Twenty clock checkpoints used present-tense blockers | Recorded PR152 as merged after the repaired-clock qualification and linked the verified backup, loaded checks and scoped native response. Earlier failures and their measurements remain in their original sequence. |
| PR38 and LP-07 navigation said review or qualification was pending | Linked PR38 final review and closure and LP-07's measured result. G16 remains **FAIL**. |
| Follow-on scope was implicit | At this checkpoint the owner requested documentation first, followed by a plan that mentioned wireless Android and a possible WhatsApp adapter. The later [one-phone scope decision](../pending_answers.md#28-november-2026--one-phone-final-stage-scope) supersedes that proposal. |

The checks inventoried all 1,636 tracked files, including 314 Markdown files.
All 588 JSON, 19 JSONL, 74 compressed JSON and four compressed JSONL files
parsed. All 459 Python sources compiled. Syntax checks passed for 14 YAML, two
TOML, five shell and one JavaScript file. The YAML check recognized Compose's
`!reset` and `!override` tags.

The standard checker found zero missing targets among 1,156 local inline
Markdown links. A supplementary pass found zero unresolved references across
98 Markdown headings and 40 source-line anchors. The 16 historical references
to owner-local evidence are separately accounted for. Both signed ChakraView
captures and both layouts verified in headless Chromium. The retained Paperless
broker archive verified offline after cleanup. Forty-five focused tests for
the viewer, Twenty, Paperless and clock guards passed.

This sweep covers tracked-file structure and reconciles the active status
documents. Claims in historical experiments retain their dated evidence. The
static checks cover local links and known Compose tags. External URLs were
spot-checked for the new Android reference. Native fixtures, external services
and physical handset tests were outside this validation. Full locked acceptance
remains incomplete and performance optimization remains deferred.

## Earlier work-profile scope reconciliation on 28 November 2026

This follow-up starts from `76576d9`. It checks tracked documentation for
references to Android enrollment, wireless access, device-management authority,
malware posture, WhatsApp and fleet integrations. The active README,
documentation index, plain-language overview, consolidation and qualification
records, implementation ledger, deferrals and owner decisions then pointed to the
same [archived work-profile plan](adapters/archive/android-work-profile/ANDROID_IMPLEMENTATION_PLAN.md).

| Finding | Disposition recorded at that checkpoint |
| --- | --- |
| The previous next-step record still mentioned WhatsApp and assumed a spare device. | Stage 5 uses the owner's one Android handset as a camera stand-in. The prior WhatsApp proposal remains in the decision history with its superseding decision. |
| Wireless access, enrollment and control could be read as one capability. | Wi-Fi or USB is a candidate setup path. App admission, scoped service access and work-profile app management each have separate checks and evidence. |
| An admission decision could be mistaken for a phone-wide security scan. | Verify one app and its attested device properties before granting narrow access. Whole-phone malware status remains unassessed. The test uses a synthetic photo, and personal content stays outside the collection scope. |
| The final-stage outcome lacked one shared acceptance record. | Require independently verified admission refusal, an allowed and a denied upload, exact-app suspension, sibling continuity, recovery and cleanup. Preserve the blocked physical status until the prerequisites pass. |

The sweep inventoried 1,637 tracked files and checked all 315 Markdown files.
All tracked JSON parsed. There were zero missing targets among 1,172 checked
local inline Markdown links and zero unresolved references across 101 heading
anchors and 40 source-line anchors. The 16 historical owner-local evidence
targets are unchanged. Forty-five focused tests passed. Both signed ChakraView
captures and both layouts verified in Chromium. The retained Paperless broker
archive verified offline after cleanup.

This is a documentation sweep and a plan for owner approval. The earlier
native evidence and failed attempts are retained. No handset or deployment
checks ran. The locked specification and performance deferral are unchanged.

## Software and physical system protection

This historical reconciliation predates the foreground OPPO file qualification.

28 November 2026, starting from merged commit `168fab0`. The owner confirmed
that Chakravyuh should protect both software and connected physical systems.
The first physical test uses an OPPO. The owner has two laptops, an iPhone and
another Android available. A second laptop acting as a private gateway is a
proposal. The actual route and permission for a live test are still open.

| Where readers look | What the sweep reconciled |
| --- | --- |
| README, project overview and documentation index | Both kinds of system are product goals. Twenty and Paperless have scoped software results. A block on the OPPO has yet to be demonstrated. |
| Adapter architecture, plans and consolidation report | The same core authorizes a scoped action, checks its effect and records the outcome. The physical pilot needs an actual incoming request, a verified block, continued approved access to the same service and separate recovery. |
| Decision log, deferred work and limitations | Available hardware, proposed roles, physical setup failures and the open test are recorded separately. Six former work-profile guides are archived together. Their camera, remote-photo and package-management procedures are retired from the active pilot. |
| Locked specification and original adapter brief | The original Linux/web/API acceptance gates still apply. The brief’s proposed CCTV pilot is a later device example. Stage 5 uses the OPPO first. |

[Current physical test](adapters/ANDROID_INBOUND_PROTECTION.md) ·
[Software results](adapters/CONSOLIDATION_REPORT.md) ·
[Owner decision](../pending_answers.md#28-november-2026--software-and-physical-system-protection)

The sweep inventoried 1,671 tracked files. It checked 320 Markdown files,
1,211 local links and 588 JSON files. The link check found zero missing
shared targets. Sixteen references point to private evidence on the owner’s
machine. A separate check resolved 109 heading links and 40 source-line links.
Structured-data parsing and source syntax checks passed. The project Python
environment lacked the YAML parser, so the YAML check used the host’s existing
parser with the two Compose tags. Thirteen focused tests passed and Chromium
verified both signed captures and both ChakraView layouts. These checks
exercised the documentation and existing software. The physical test remains open.
