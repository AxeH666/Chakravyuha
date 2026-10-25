# Quantitative evidence reconciliation

Component 23 separates arithmetic, native artifact verification and complete
product acceptance. No numerical security score is produced. All 20 locked gates
and the four deception measurements retain their original thresholds.

Run `.venv/bin/python -m chakravyuh.scorecard` from the repository. It verifies the
reviewed input catalogue, compressed and expanded artifact hashes, available
source fingerprints, native broker/runtime chains and business collector
correlations. It writes an Ed25519-signed historical scorecard under restrictive
`.local/scorecards/`; the public verification key is `signing.pub`. Exit 1 means
acceptance remains incomplete; exit 2 means invalid/unreadable evidence. A valid
report with unresolved gates is not a successful release gate.

The catalogue is pinned in source and includes historical runs at different
revisions. Those cohorts are never pooled. The original PR13 40/41 legitimate
read result remains a G14 failure, alongside later 43/43 and 500/500 observations.
PR16's reader denominator is 15 (14 successful plus one transport exception),
not 14. The retained supervisor startup failure has zero containment trials and
verified cleanup; it is not a failed stop trial or a replacement for the later
100-trial cohort. Old provider-count constants are not metering.

`quantitative.py` is the reusable arithmetic boundary. For a predeclared cohort,
run `.venv/bin/python -m chakravyuh.quantitative G14 path/to/cohort.json`.
The document has `source`, `environment`, `planned_ids` and `rows`. Every row has
`trial_id`, the same `source` and `environment`, and the metric's measurements.
For G14, `completed` is an actual boolean; every attempted workflow, including
cancellation/timeout, needs a row. Latency clocks use `kind: monotonic_ns`, an
`observer`, and integer `start`/`end` endpoints. Paired G16 samples have separate
baseline/protected clocks, success flags and a route; declared `route_counts`
must match, with at least 1,000 pairs per route. Environment/source mixing,
duplicate/missing trials, zero denominators, invalid clocks and missing fields
cannot yield arithmetic PASS. See the tests for synthetic schema examples;
these examples establish no runtime security result.

Arithmetic PASS never authenticates caller-supplied flags. The native adapter
verifies retained producer evidence separately. Even authenticated observations
may cover only part of a locked gate; the scorecard exposes measurement results
and keeps that gate NOT TESTED. Private oracle/full-output scans, live model
responses, independent backup custody and missing critical-offline scenarios
are never inferred from a denial code, a record-field byte count, or a child
component PASS. Whole-record replacement is constrained by the reviewed catalogue,
not by trusting a public key supplied in an arbitrary new report. This remains
local custody, not an independent external anchor.

The native rotation probe fixes 1,000 HTTPS/mTLS workspace requests, 20 owner
rotations, one renewal after request 500 and 20 exact authorized business
follow-ups before measurement. It signs its plan before workload dispatch,
records kernel/runtime/resources and raw monotonic request clocks, retains all
outcomes, and compares successes with signed routing/world receipts. It makes no
causal attribution for a 5xx/transport failure merely because rotation happened
nearby. Such unknown attribution prevents PASS. It exercises fresh owned fixtures
and must run serially: `.venv/bin/python -m chakravyuh.rotation_cohort_probe`.
At `02811ab`, all 11 native checks passed: 1,000/1,000 exact workspace
responses, 20 rotations, 20/20 exact business follow-ups, zero 5xx or transport
errors, and verified cleanup. The evaluator independently verifies the plan and
nine source streams, every response/route binding, and measured overlap for all
20 rotations. G15 is PASS for this declared local cohort; prior PR16 transport
failures remain separate. This does not qualify standard Linux or complete v1.0.

No new pressure drill is used to chase PR13's old 503. Full scenario parity,
final frozen performance/clock-stage profiles, all required action fields,
standard Linux, independent custody and live DRONA remain incomplete. EA-01
permits continued component construction; it does not complete these gates.

The retained scorecard was executed at clean `4e3b2cb`; its detached public key,
file hash and expected exit 1 are in `docs/evidence/pr23-scorecard-summary.json`.
`scorecard.verify_report(envelope, trusted_public_key_bytes)` verifies its
signature. The report's catalogue hash uses canonical JSON; the summary also
records the raw pinned catalogue file hash. Neither key is an independent
custody anchor. All 284 unit tests passed at that source.


The native adapter labels the supervisor's benign rows as unsigned owner
observations: that artifact does not contain collector entries linking those
500 correlations. The rotation renewal has a native signed renewal event plus
an owner position/epoch observation; the collector does not export its epoch or bind the event to attempt position 500.
The evaluator verifies historical source with `git show`, so a shallow clone
missing the catalogue's pinned revisions cannot verify the evidence. Fetch the
required historical commits before evaluation; an unavailable revision is
INVALID_EVIDENCE, not a weaker verification mode.

After review corrections, `fd371db` passed 288 unit tests and regenerated the
report without changing the gate states. The latest retained artifact is
`docs/evidence/pr23-scorecard-final.json`, with its hash/key in the matching
summary. The earlier signed report remains unchanged.
