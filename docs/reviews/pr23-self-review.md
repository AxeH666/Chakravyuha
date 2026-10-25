# Component 23 self-review

The locked arithmetic engine handles all 20 gates and four deception measures.
It rejects missing/duplicate trials, zero denominators, mixed source/environment,
nonmonotonic clocks, missing action fields, partial byte scans and offline replies
used as live-provider evidence. The native adapter separately pins reviewed
artifact hashes and source fingerprints and verifies producer signatures/chains.
An arithmetic PASS cannot authenticate caller-supplied flags or confer acceptance.

A full new native rotation cohort at `02811ab` passed 11 checks: 1,000 exact
HTTPS/mTLS responses, 20 rotations and exact business follow-ups, zero 5xx or
transport errors, and exact fixture cleanup. The native plan was signed before
workload dispatch. Source remained unchanged throughout. The evaluator rechecks
all nine signed streams, raw clocks/environment, response bindings and overlap
for every rotation. G15 is PASS for this declared local cohort only.

Retained PR13/16 failures remain separate, including the 40/41 legitimate-read
cohort and 15 total router attempts (14 successes plus one transport error).
The historical 60/60 baseline/protected diagnostic samples are all recomputed;
1487.758% p95 overhead is still FAIL, not a new/full benchmark. The supervisor's
failed startup stays a zero-containment-trial observation; its later 100-trial
cohort is not attributed to that failure. No old provider count becomes metering.

Focused tests cover every metric's arithmetic, false-success/tampered native
receipts, missing raw samples, nonmonotonic clocks, signed plan changes, report
signature changes and initial/repeated private scorecard publication. At committed `4e3b2cb`, all 284 unit tests passed; all 147 recorded source/test
fingerprints match that commit. The full transcript retains three temporary-
directory cleanup warnings. The actual CLI created a signature-verified report
at that clean source and exited 1 as designed: G14/G16 FAIL, G15 PASS for the
new local cohort, other gates NOT TESTED; full acceptance INCOMPLETE. Public
artifacts are `pr23-unit-verification.json` and `pr23-scorecard-summary.json`.

EA-01: missing historical stage clocks, full scenario/environment profiles,
whole-output scans, complete action fields, live-provider responses, independent
custody and standard Linux remain explicit gaps (FW-20 and existing entries).
No locked document, threshold, enforcement boundary or failed sample changed.
The CLI returns 1 for incomplete acceptance and 2 for invalid evidence; signed
report creation is not a successful product gate. Independent review is pending.


DeepSeek approved `1361904` with no blockers and four non-blocking follow-ups.
They are corrected before final merge: G18 reads the locked prompt families;
unimplemented future metrics explicitly fail closed; supervisor benign rows
carry their unsigned-owner-observation scope; the rotation adapter checks the
single renewal's planned position/epoch and matching signed user-b renewal event.
Other literal thresholds now read the locked criteria, evaluator dirtiness covers
runtime/policy/tooling, and new publication tests create their private inventory
parent. Fifty focused tests pass. Native rotation execution source is unchanged;
G15 arithmetic is unchanged. Full final verification/review will follow.

Final correction source `fd371db` passed all 288 unit tests and produced a fresh
signature-verified scorecard with expected incomplete-acceptance exit 1. The
initial 284-test report and earlier signed scorecard are retained unchanged.
Current proof: `pr23-unit-final-verification.json` and
`pr23-scorecard-final-summary.json`; every source/test fingerprint matches the
committed source. Final pushed-head DeepSeek re-review remains required.
