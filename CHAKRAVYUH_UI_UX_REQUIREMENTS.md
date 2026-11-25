# CHAKRAVYUH — ChakraView & DRONA UI/UX Requirements

**Version:** 1.0  
**Date:** 24 November 2026  
**Target implementation:** GPT-6.2 Astra in Codex/OpenCode  
**Status:** Reference direction approved by owner; visual concepts to be reviewed before implementation.

## 1. Objective

Redesign the existing ChakraView interface into a premium, intuitive security product. It should communicate the state of a protected system in seconds, make DRONA's investigations understandable in plain language, and let technical users inspect the evidence behind every security claim.

The approved direction is **Linear and Vercel's visual restraint + Google's interaction quality + Google SecOps and Microsoft Defender's investigation structure + Wiz and Palantir's relationship visualization + Claroty's asset-oriented perspective**. CHAKRAVYUH must retain its own identity, especially its seven defensive rings, DRONA at the center, and the independent Vault.

**Design thesis:** A calm, precise, evidence-led security workspace. Premium through composition, typography, clarity and motion—not decoration.

This is a focused UI/UX improvement after the bounded public MVP. It is not an enterprise-readiness claim, a security architecture redesign, an adapter project, or an ontology implementation. Preserve the existing MVP baseline and original recorded evidence. Live DRONA qualification is a prerequisite to showing it as a functioning live AI capability.

## 2. Approved design references

Use the actual product interfaces and official documentation below. Study the referenced pages, screenshots and interactions before creating concepts. Borrow design principles, not branding, proprietary artwork or exact layouts. These references do not imply CHAKRAVYUH already has equivalent capabilities.

| Reference | What to study and adopt | Official links |
|---|---|---|
| **Linear — primary visual reference** | Calm hierarchy, understated navigation, compact controls, consistent spacing and typography. | [Design refresh](https://linear.app/now/behind-the-latest-design-refresh), [UI redesign](https://linear.app/now/how-we-redesigned-the-linear-ui) |
| **Vercel** | Clear overview, focused metrics and progressive drill-down into technical information. | [Observability](https://vercel.com/docs/observability), [Dashboard walkthrough](https://vercel.com/academy/vercel-foundations/platform-observability) |
| **Google Material 3** | Purposeful transitions, predictable interaction feedback, accessible controls and coherent motion. | [Design system](https://m3.material.io/), [Motion](https://m3.material.io/styles/motion/overview/how-it-works) |
| **Google Security Operations** | Plain-language investigation summaries, contextual evidence and suggested next steps. | [Investigation experience](https://cloud.google.com/security/products/security-operations/investigate), [Product overview](https://cloud.google.com/security/products/security-operations) |
| **Microsoft Defender XDR** | Incident timeline, related alerts, affected entities and response evidence in one investigation workspace. | [Incident investigation](https://learn.microsoft.com/en-us/defender-xdr/investigate-incident-cases), [Incident experience](https://learn.microsoft.com/en-us/defender-xdr/respond-first-incident-remediate) |
| **Wiz** | Understandable security graphs; show relationships in context instead of a large unexplained network diagram. | [Security Graph and platform](https://www.wiz.io/platform) |
| **Palantir Foundry** | Focused object exploration, selection details and relevant relationships. | [Vertex relationship exploration](https://www.palantir.com/docs/foundry/vertex/explore-object-relationships), [Object Explorer](https://www.palantir.com/docs/foundry/object-explorer/getting-started) |
| **Claroty xDome** | Asset-centric monitoring, separating device information, security findings and operational context. | [Platform and interactive tour](https://claroty.com/platform), [Industrial xDome](https://claroty.com/industrial-cybersecurity/xdome) |

**Priority:** Linear and Google establish the main experience. Vercel, Google SecOps and Defender inform information structure. Wiz, Palantir and Claroty inform future-ready navigation and contextual detail only. Do not build a topology graph or physical-device dashboard until real supporting adapter data exists.

## 3. User experience

### UX-01 — Understand the incident at a glance

A nontechnical viewer should be able to identify the following without opening a technical panel:

- Which system or workload is being viewed.
- What was observed and whether a compromise is established.
- What action was taken, if any.
- Whether that action has been independently verified.
- Whether DRONA is live, offline, unavailable or displaying a historical analysis.
- Whether the view is live, historical, stale or disconnected.

Do not display a global "System secure" verdict merely because an individual case is verified. Unknown coverage must remain unknown. The first screen should prioritize the current situation rather than a wall of metrics.

### UX-02 — Progressive disclosure

Use a two-depth experience: a readable summary for general users, with expandable technical evidence for analysts. Preserve source identity, timestamps, case scope, event IDs, checks, authority and provenance in details. Avoid exposing secret values, raw credentials or private evidence in the interface or exported screenshots.

Use familiar, direct navigation. Proposed working areas are **Overview**, **DRONA investigation**, **Incidents**, and **Evidence**. These may be sections or tabs of the existing view rather than new routes. Do not build placeholder pages for unimplemented features. Keep navigation consistent and preserve the selected incident when switching views where safe.

### UX-03 — Plain-language copy

Use short headlines and direct verbs. Example labels, conditional on genuine evidence:

| Technical state | User-facing wording |
|---|---|
| `AGENT_INSTANCE_TERMINATED` with verified evidence | Affected workload stopped |
| `INTRUSION_NEUTRALIZED` with verified remote evidence | Protected access blocked; remote client still running |
| Approval not yet accepted | Awaiting authorization |
| Verification missing or incomplete | Outcome not yet verified |
| Partial proof | Some checks confirmed; others remain incomplete |
| Unknown coverage | Coverage unknown |
| No trusted fresh observation | Last observation is stale |

Retain exact technical identifiers in details. Do not equate an access attempt with a proven intrusion, a stopped local workload with remote access revocation, or a successful response with complete system protection. A failed attempt must remain visibly failed.

## 4. Screen requirements

### UI-01 — Security overview

Desktop composition: a restrained navigation rail, a concise contextual header, a central seven-ring visualization, and an investigation/evidence area alongside or beneath it. Keep one main visual focal point. Avoid nested card grids, oversized decoration and excessive badges.

The header must show the selected incident/system, applicable live or replay mode, current data freshness and the relevant source status. Important mode and limitation labels must be visible during screen recording, not buried in a tooltip.

### UI-02 — Seven defensive rings and Vault

Keep the seven layer identities from the repository: Poisoned Treasury, Escape Barrier, Pressure Shield, Trap Chamber, Hall of Mirrors (use the actual current product naming), Rotating Gates and Silent Watchman. Do not rename security contracts or change their meaning for aesthetics.

Keep DRONA central and the independent Vault distinct. Each ring should provide an accessible label and an inspectable evidence summary. Its status must come from the current verified case data, not a decorative animation or a client-side assumed success. A verified observation does not automatically establish all associated requirement clauses. Show partial, untested, failed or unknown states accurately, including any explicitly unclaimed requirement.

The rings should remain intelligible at desktop and mobile sizes. Provide a text/list alternative to interacting with the diagram. If a layer has no relevant data for the selected incident, say so.

### UI-03 — DRONA investigation

Make DRONA feel like a clear investigator, not a JSON viewer. The main investigation should answer:

1. **What happened?** Observed facts and affected entities.
2. **What does it mean?** DRONA's assessment, uncertainty and alternative explanations where provided.
3. **What did CHAKRAVYUH do?** Actual authorization, action and independently verified result.
4. **How do we know?** Links or expandable references to the evidence that supports the statement.

Visually separate observed facts, AI interpretation, recommendations, and verified execution. DRONA must remain non-authoritative: it cannot approve, sign, change policy or execute actions. Never show an AI recommendation as if it had already been carried out.

Show the model/provider and mode only when actually known. Distinguish analysis pending, running (only when the producer reports it), completed, failed, unavailable, offline review-only and historical. Render partial facts even if analysis fails. No invented streaming text, fake thinking progress, fabricated confidence scores or generated evidence. If the current backend cannot support free-form chat, do not create a chat input that implies it can.

Before live DRONA footage is used, qualify the current provider integration separately on controlled, redacted evidence under an explicitly approved spend cap. Record the actual model, mode, response, latency, cost when available and evidence binding. Keep the demo's offline fallback available. UI tests must not make paid model calls.

### UI-04 — Incident timeline and evidence

Provide a readable event sequence with clear authority and outcome distinctions: observation, policy decision or DRONA assessment as applicable, synthetic approval, broker dispatch, native verification, and later signed evidence availability. Render chronology from actual timestamps and event ordering; policy-trigger and model-trigger flows need not have the same order.

Display local workload termination and remote-access neutralization separately. Remote process liveness and local stop identity are separate facts. Do not imply the remote process was killed when protected access was denied.

Evidence details must distinguish source-signed observations, verified aggregates and unsigned presentation metadata. Preserve links to the exact selected incident and report where available. Missing or contradictory evidence must not promote a result to verified. Untrusted content must render safely as text.

### UI-05 — Incident switching, failure and recovery

Immediately clear the previous incident's action and evidence state on selection. Ignore late responses for a different incident. Clearly distinguish loading, no data, stale, disconnected, partial, failed, unknown, verified and replay. A repeated old snapshot cannot extend freshness. Reconnection only restores current accepted state when matching trusted data arrives.

Retain the viewer's existing read-only boundary. Do not add approve, execute, kill, policy-edit or general scenario-launch controls as part of this redesign. Existing operator-side workflows remain separate. Preserve original history and evidence exports.

## 5. Visual system

The following are proposed starting tokens for the concept phase, not mandatory brand assets. Adjust them only to improve contrast, clarity and consistency. Document final tokens after owner approval.

| Element | Direction |
|---|---|
| Background | Deep graphite, e.g. `#10171F` |
| Surface | Slightly lighter neutral, e.g. `#18212A` |
| Primary text | Soft white, e.g. `#F1F5F9` |
| Secondary text | Muted but readable, e.g. `#A8B4C1` |
| Brand accent | Restrained teal, e.g. `#73D9CD` |
| Verified / warning / failure | Distinct semantic colors with explicit text and icons; verify contrast |
| Typography | One clean sans-serif, such as Inter or the existing licensed font; monospace only for technical identifiers |
| Spacing | Consistent 4/8 px scale with generous breathing room |
| Borders | Thin, subdued separators; use surfaces rather than heavy outlines |
| Icons | One consistent icon family; use meaningful icons sparingly |

Use restrained elevation, clear alignment and deliberate density. The seven-ring graphic should carry the brand identity. Avoid generic hacker imagery, matrix rain, fake radar sweeps, unnecessary glow, loud gradients, meaningless animated numbers and stock cyber illustrations. The product must feel like a serious operational tool, not a movie prop.

## 6. Motion and responsiveness

- Use short, purposeful feedback and transitions: approximately 120–200 ms for control feedback and 180–300 ms for panel transitions as proposed starting values. Tune against the running interface, not solely mockups.
- Focus on three signature interactions: incident selection, layer-to-evidence expansion, and genuine verification-state change. Ring motion must be driven by real state, never a timer that invents progress.
- Keep polling and updates stable: avoid layout shifts, resetting focus, jumping scroll positions or flashing large regions when new events arrive. Animations must not delay status truthfulness or cause stale data to look current.
- Respect `prefers-reduced-motion`. Provide keyboard operation, visible focus, clear labels, semantic controls, sufficient contrast and non-color status cues. Target WCAG 2.2 AA for applicable interactions; test before claiming conformance. [WCAG 2.2](https://www.w3.org/TR/WCAG22/)
- Verify 1920×1080 (recording), 1440×900, 1280×720, and 393×851 (mobile). No clipped proof labels, accidental horizontal overflow or obscured incident identity. Reflow content rather than shrink everything into tiny text.
- Preserve the existing demonstration timing obligations: verified live result visible within 5 seconds of verified event availability and stale at 6 seconds without a trusted new observation. Measure separately from native action time. These are existing requirements, not new production performance promises.

## 7. Recommended implementation tools

Use GPT-6.2 Astra as the primary design and coding agent. Inspect the repository and current frontend before choosing implementation details. Prefer the current stack, existing CSS/SVG, semantic HTML, reusable components and the existing test runner. Do not migrate frameworks just for appearance.

| Tool / reference | Use |
|---|---|
| [OpenAI frontend design skill](https://developers.openai.com/blog/designing-delightful-frontends-with-gpt-5-4) | Apply the published composition, hierarchy and motion guidance. Official example installs via `$skill-installer frontend-skill` in Codex; check availability in the current client first. The guide was written for GPT-5.4; it is useful design guidance, not a GPT-6.2-specific benchmark. |
| [Figma MCP workflow](https://developers.openai.com/blog/building-frontend-uis-with-codex-and-figma) | Optional, if connected and authorized: capture the existing interface, compare concepts and implement an approved frame. Not a mandatory dependency. |
| [Playwright screenshots](https://playwright.dev/docs/screenshots) / [visual comparisons](https://playwright.dev/docs/test-snapshots) | Inspect the actual served interface, verify interactions and compare reviewed screenshots using a pinned browser/environment. |

Use trusted, necessary dependencies only. Verify licenses and provenance; no arbitrary UI plugin installation, externally hosted scripts, secret-bearing screenshots sent to external services, or security-sensitive code changes. Higgsfield and ElevenLabs are for the separate product film, not replacements for functioning UI or live DRONA evidence.

## 8. Execution sequence and approval gates

1. **Preserve baseline.** Read `AGENTS.md`, current frontend, presenter, contracts, evidence and relevant tests. Identify exact current commit and verified MVP recording. Retain a reproducible baseline without changing signed history or owner drafts.
2. **Qualify live DRONA separately.** Confirm its current mode and provider wiring; use an approved cost cap, safe inputs and real evidence. Report actual results and limitations before relying on live AI in the film. Do not change authority boundaries.
3. **Concepts, then owner review.** Create two or three visual alternatives using the same genuine redacted incident: a restrained overview, investigation detail and relevant failure/replay states. Deliver desktop and mobile screenshots or optional Figma frames, with a brief design rationale. Label all mock content. Stop for selection of the visual concept before implementing production UI.
4. **Implement the selected concept.** Use a focused, reviewable branch. Preserve contracts, evidence semantics, read-only behavior, freshness and current presentation compatibility. If a genuine backend issue blocks the UI, report it separately rather than silently changing the architecture.
5. **Validate and review.** Run existing regression and served-browser tests, focused accessibility/visual checks, and independent review of the exact implementation. Preserve failures. Capture before/after images using equivalent data and the same browser environment. Request approval before merging the redesign.
6. **Record and close.** After UI and live DRONA are qualified, record fresh footage for the premium product film. Clearly label any historical replay, offline analysis and synthetic approval. Preserve existing limitations; publication is a separate owner decision. Move to the reusable Docker adapter after closing this milestone; do not add ontology, CCTV or UAV features in this UI task.

## 9. Definition of done

The design is not accepted just because it looks better. Verify these conditions on the actual served product:

| Check | Required result |
|---|---|
| Visual clarity | Owner-approved visual concept; selected system, current outcome and evidence status understandable at a glance. |
| Real data | All seven layers, DRONA and Vault represented accurately; no fabricated success, metrics, topology or live inference. |
| Evidence integrity | Correctly handles verified, partial, failed, unknown, tampered, historical and missing evidence; provenance is inspectable. |
| Authority | Read-only viewer; no new route from AI or browser to security enforcement. |
| Incident isolation | Switching incidents clears old results; delayed responses cannot overwrite the current selection. |
| Freshness and recovery | Existing live timing/freshness limits preserved; disconnection, stale view and trusted recovery tested. |
| Outcome accuracy | Local stop and remote access loss remain separate; process liveness and actual verification clearly stated. |
| DRONA | Live/offline/replay distinctions correct; failed analysis cannot fabricate or conceal verified native facts. |
| Responsive and accessible | Required viewport checks, keyboard interaction, contrast and reduced-motion checks pass; no overflow or inaccessible controls. |
| Regression | Relevant tests and independent review pass on the exact revised source. Existing unresolved 503 and full-V1 limitations are not silently marked fixed. |

**Deliverables:** concept comparison, approved design tokens and screen structure, focused implementation PR, real before/after screenshots, actual test and review results, and updated recording instructions. Provide exact source identity and identify any remaining issue rather than promising full acceptance.

---

## Astra — initial task

Read this document and the repository instructions. Inspect the existing ChakraView and DRONA flows using the actual served application. Study the official references above. Preserve the existing MVP and security architecture. Establish the live DRONA qualification status and any required owner authorization. Then produce two or three concrete visual concepts with genuine redacted data, desktop/mobile views and a short rationale. Do not implement the redesign until the owner chooses the concept. Keep the work scoped, evidence-driven and practical.
