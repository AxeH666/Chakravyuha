# CHAKRAVYUH performance research

Research date: **26 October 2026**. Measured product source: **`5e1822e36a76afd64a23b5e3c56ebfafec1796ae`**.

This directory records the investigation requested by the owner. It does not authorize implementation, revise the locked specification, or turn diagnostic results into acceptance passes. This is a research-era snapshot; later sections record the approved latency
program and merged components.

| Record | Purpose |
|---|---|
| [Latency investigation](latency-investigation-2026-10-26.md) | Findings, measurements, uncertainty, failure accounting and benchmark implications |
| [CEO explanation](ceo-explanation-2026-10-26.md) | Plain-English explanation and decisions that remain |
| [Request timelines](request-timelines.md) | Actual correlated read/update examples and component dependencies |
| [Research and options](research-and-options.md) | Primary sources, candidate approaches, security risks and proposed experiments |
| [Decision record](decisions.md) | Owner direction and future approved decisions; no redesign approval recorded |
| [Evidence guide](evidence/README.md) | Public research extracts, private raw references, provenance and limits |
| [Diagnostic sources](diagnostics/README.md) | Frozen observation harnesses and reproduction commands |
| [LP-06 capacity](lp06.md) | Finite trusted CPU comparison, nine fixtures and the bounded 1-CPU recommendation |

Use **CONFIRMED** for an observation supported by the identified source/evidence, **HYPOTHESIS** for a proposed explanation or untested improvement, and **UNKNOWN** for an unresolved measurement or missing counterfactual. A confirmed observation in this fixture is not a universal product guarantee.

Preserve historical records and failed samples. Add dated follow-ups rather than rewriting a failed result as success. Put any future architecture approval in the decision record before implementation; continue to use the repository's independent review and acceptance workflow for engineering changes.

## Approved latency program

The owner authorized implementation on 26 October 2026 after the investigation.
See the [approved plan](latency_reduction_plan.md), [execution record](execution.md)
and [comparison contract](comparison/README.md). Investigation-era approval
statements above are historical. LP-04 component is merged; full adoption/acceptance gates remain open.

The [LP-04 dossier](lp04/decision.md), [experiment/crash table](lp04/README.md)
and [verified component results](lp04/results.json) record the isolated
credential-reuse experiment. They do not authorize product adoption or claim
end-to-end qualification.

The [LP-05 transport report](lp05.md) records bounded internal HTTP reuse,
native regressions, three matched latency pairs, concurrency diagnostics and
retained failures. It distinguishes component gains from full qualification.

[LP-05 review record](lp05-review.md) owns independent findings/provenance.
[Credential reuse amendment v1.2](../../CHAKRAVYUH_Credential_Reuse_Amendment_v1.2.md)
records the owner's revised LP-04 direction and narrow risk exception. The
integration merged as PR52 (`dd5062d`). LP-07 ran and G16 remains **FAIL**.
[LP-07 measurement and limits](../../LIMITATIONS.md#lp-07-final-qualification--retained-limits-28-october-2026)
