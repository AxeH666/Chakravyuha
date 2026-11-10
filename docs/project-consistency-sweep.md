# Repository consistency sweep — 10 November 2026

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

All 29 unresolved links found by the bounded inline-link check are in
[the first PR37 independent review](reviews/pr37-first-independent-review.md)
(18) and [the final PR37 independent review](reviews/pr37-final-independent-review.md)
(11). Their narrative uses repository-root paths and `:line` notation as Markdown
link targets, which do not resolve relative to the review document on GitHub;
one of the original references also contains a path typo. These documents retain
reviewer verdicts and an explicit verbatim-history claim. Their text and targets
were not rewritten. Readers can locate the cited file and line from the visible
link text in the repository; the affected reviews remain available and the
findings/verdicts are preserved. This finding does not affect the new overview's
links or the committed signed evidence.

### Source-link index for the retained reviews

The links below provide a working route to the same current files. Line numbers
are historical references and may move as source changes. The original review
text remains unchanged.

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
