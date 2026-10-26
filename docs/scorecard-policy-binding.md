# Policy-bound supervisor scorecard reconciliation

The historical scorecard evaluator checked remote fencing and signed outcomes but
did not match a result's reported approval authority to its producer policy and
signed approval/dispatch records. Replaying the retained policy-v3 supervisor report
with one remote result changed to `approval_authority: none` still counted 100/100.
This is a confirmed reconciliation defect, not evidence that the native broker
executed without approval. PR36's native policy-v3 broker requires operator approval.

The correction requires an explicit expected producer policy for current cohorts.
The pinned historical catalogue remains policy v2; it is not silently upgraded.
Every signed journal entry must match that expected policy. Each counted local or
remote result must match its policy and reported authority to the same request's
signed approval, dispatch action and matching verified outcome, in that order.
Local outcomes require operator approval in both versions. Policy-v2 remote results
may use the historically authorized deterministic rule; policy-v3 remote results
require operator approval. Missing/wrong authority keeps the row in the denominator
and counts a failure. Unknown policy and mixed/downgraded journals are rejected.
Later reconciliation may repeat a verified outcome without a new dispatch.

The retained approval envelopes are not exported. This verifies the broker's signed
approval assertion and ordering, **not an independent re-verification of the
operator's signature**. Artifact hashes/source pins must be verified before using
the low-level evaluator. A signed stream alone does not authenticate a caller's
choice of producer key or policy. New output metadata states that scope.

## Reproducible evidence

Run from the repository root with the existing pinned environment:

```sh
PYTHONPATH=. .venv/bin/python docs/evidence/scorecard-policy-binding/reconcile.py
.venv/bin/python -m unittest discover -s tests -p 'test_scorecard*.py' -v
```

[Program and retained result](evidence/scorecard-policy-binding/index.json) bind
the old evaluator to merged `b61d9188859869ea8bf0cf72d56ea4cddc0cebc6` and the
corrected evaluator to its exact file hash. The replay verifies both artifacts
against their immutable Git bytes and all producer source hashes. Its synthetic
mutations are fault isolation, not new native runs or attacks against the broker.

| Retained producer | Native source | Local / remote / benign, before and after |
|---|---|---|
| Policy v2 | `aafd7a11a5a0919d1690f031954d3fe299763a1f` | 100 / 100 / 500 |
| Policy v3 | `be7f2de1f14fc23535bb66e491710e46e003451e` | 100 / 100 / 500 |

For policy v3, changing the first remote reported authority to `none`,
`deterministic_policy` or null changes the count from the old incorrect 100/100 to
99/100, with one retained failure. Valid v2 deterministic authority remains valid.
The unit regressions additionally cover missing approval, wrong signed authority,
approval after dispatch, wrong action, another request's approval, wrong result
policy, re-signed mixed/downgraded policy, local approval and unknown policy.
Re-signing synthetic streams exercises semantics beyond signature validity; it does
not claim a native forgery or independent security acceptance.

The historical build is reverified before/after: all 20 gate records are unchanged,
including G14/G16 FAIL, the scoped historical G15 PASS and 17 NOT TESTED gates.
No current policy-v3 result is pooled into that historical scorecard. The broader
updated stabilization scorecard and A–T/BO reconciliation remain outstanding.
G01 needs qualifying trigger/approval-context evidence; local operator-fixture
latency cannot establish unattended containment. No thresholds, failed samples,
locked documents or native enforcement controls change in this component.

At the first reviewed head, the author ran 31 focused and 411 full unit tests successfully; exact commands,
raw outputs and source hashes are indexed with the differential. These are not
native acceptance checks. Final pushed-head independent review is required before merge. Full acceptance
remains INCOMPLETE. The live-model credential replacement, standard Linux and
independent custody prerequisites remain unresolved.

## Initial review and corrections

The [first independent review](reviews/pr39-first-independent-review.md) BLOCKED
head `923418d` on a missed caller: the preserved PR36 policy-v3 verifier still used
the historical-default API. It now fails closed under the new evaluator. The old
verifier and its pinned index/results remain unchanged historical artifacts.
Use the [versioned verifier](evidence/scorecard-policy-binding/remediation/verify-policy-v3-native-v2.py)
for the retained policy-v3 private fixture. It explicitly selects policy v3 and
writes a new exclusive output name, preserving every original result. Its only
changes from the archived program are the explicit policy import/call and output
filename. The [remediation index](evidence/scorecard-policy-binding/remediation/index.json)
binds both program hashes and the actual author-run `supervisor_probe` regression:
173 producer inputs, signed plan/artifact/journal checks, 100 local and 100 remote
outcomes, and 500 benign rows reverified. This requires the original restrictive
private layout; the public differential above remains the portable replay.
The `remote_operator_signatures` field inherited from the old verifier counts
reported broker approval authorities, not independent operator-signature checks.

The reviewer also demonstrated that a late dispatch followed by repeat verification
could pass the first implementation's use of the last verification. Dispatch must
now precede the **first matching verification**; legitimate later reconciliation
remains valid. A re-signed regression retains one failure for the late-dispatch
case. Another regression refuses a historical v2 cohort under an expected v3 policy.
The initial evidence/results remain at their original paths; corrected source
hashes, differential and test outputs are versioned in the remediation directory.
Fresh final-head review remains required; the initial BLOCKED verdict is retained.

Corrected source passes all413 unit tests (including33 scorecard tests). The
unchanged reviewer ordering probe now reports99/100 with one failure. Exact source
hashes, raw outputs and the versioned-verifier regression are retained in the
remediation index. The read-only differential still preserves all20 historical gates.
