# Explicit approval for ambiguous revocation evidence

Implementation is in progress on `fix/explicit-revocation-approval`. Native
after-fix qualification and final-head independent PR review are pending.
This document does not claim complete v1.0 acceptance.

## Observed failure

At merged `9a47c9a60a3ab67e176610aa63983bdce227612f`, a fresh isolated family
was labelled as benign navigation mistakes before the diagnostic began. Its
permitted read returned 200 with the exact record. Three actual wrong-scope
Treasury reads each returned 403. Policy v2 then approved family revocation.
The owner invoked `Broker.execute` without an operator approval signature;
the broker verified native database/Vault fencing and reported access
neutralization. The family's permitted read then returned 403 without a record.
The sibling's permitted read remained 200/exact and the unrelated controlled
container remained running.

This is a confirmed availability failure for that declared scenario. It is
one family, not a population false-positive rate or a spontaneously dispatched
action. The source also shows that `NativeControls.evaluate` executes requests
returned by the DRONA recommendation adapter. An automatic policy approval
therefore permits a model-selected recommendation to cause the same effect.
An approval does not itself execute, but the separate execution call need not
be a human decision. The old PR22 limitation must be read with that distinction.

Three denials do not distinguish an attacker from a mistaken or retrying
client. Neither a higher counter threshold nor the evaluator's intent label
is a justified security signal.

## Policy decision and tradeoff

Policy version 3 removes `treasury_denial` from automatically eligible kinds.
There are currently no automatically eligible kinds. A valid proposal for
family revocation, stop or quarantine awaits a separately signed operator
approval bound to the request, policy and expiry. Every dispatch still checks
the live registered family/epoch and fresh signed evidence. Model suggestions,
allowed Treasury delivery and repeated denials cannot supply that signature.
The original finite action vocabulary and independent authorization, Vault,
session and runtime enforcement remain in force.

This is within the explicit approval-policy provisions of locked spec §§8,
9.2 and 17.3. No locked scope document or quantitative threshold is changed.
The consequence is explicit: **there is no qualified unattended automatic
trigger in policy v3**. G01 remains NOT TESTED, with its original p95 <=5 s,
maximum <=15 s and 100-run obligation intact. A fixture signing an approval
immediately does not measure a human decision or establish G01. Scoped
operator-approved containment and its dispatch/verification timings remain
measurable. The risk while approval is pending includes a stolen credential's
remaining legitimate in-scope authority; forbidden cross-scope access remains
independently denied.

This is a safety correction, not a waiver of automatic-trigger qualification
or a claim to have resolved every containment limitation. A future automatic
signal must have independently justified attribution and fresh evidence.
Synthetic honeytoken reuse currently identifies possession of a token, not
which legitimate family should lose access. No family attribution is invented
and no new honeytoken feature is included here.

## Verified outcome and principal support

A verified `revoke_family` action reports `INTRUSION_NEUTRALIZED`, including
when the registered family has an associated controlled container. Revoking
access is not proof of stopping that container. Stop/quarantine still require
native stopped-state proof before `AGENT_INSTANCE_TERMINATED`.

Native revocation verification now selects Vault lookup controllers from each
observed operation's resource. Resource-service scopes are not principal-name
suffixes: for example, `customer_b` belongs to the customer service. This also
permits verification of the already-supported `synthetic-admin` principal's
handles across both customer and billing services. Each selected lookup
authority has reachable positive controls before and after the negative
accessor checks. Missing resource/accessor context remains unverified; it is
not converted into a zero-handle success. Delete-only/partially prepared
operations without a retained grant accessor remain a qualification gap.

The signed export schema admits the finite `vault_scopes_checked` observation.
This does not grant a model or application control over the verifier.

## Existing policy stores and the running demonstration

The policy identifier changes. Existing policy-v2 databases cannot be relabelled
or replayed under v3. Do not delete or replace an old database to make startup
succeed. Before a cutover, reconcile pending/approved/executing intents using
the old source and original keys; an executing request may already have had
an effect. Preserve and verify the old journal and database, including failed
or unknown outcomes. If an intent cannot be resolved, preserve that blocker;
do not treat a fresh empty controller as recovery proof.

After the old controller is safely closed, a separately named private v3
database may be initialized and its current targets explicitly registered.
Session revocation state stays in the independent registry. Old approval
signatures and request identities must not authorize the new policy.
There is no automatic database migration. The existing CEO demonstration is
not restarted or migrated by this source change.

## Retained qualification before this correction

All four cohorts below ran separately at merged `9a47c9a`. Their local plan,
manifest and producer signatures, raw hashes, 172 source hashes and owned
fixture cleanup were verified by the author. Independent artifact review is
pending; native execution is not independently reproduced.

| Cohort | Observation | Bound |
| --- | --- | --- |
| Five permitted workflows | 500/500 sessions; 2,300 exact requests; zero transport errors or automatic interventions | Does not include bursts, navigation mistakes or provider high-severity verdicts |
| Supervisor | 100/100 actual local stops, 100/100 remote access neutralizations, 500/500 benign reads; 30 checks | Benign rows lack collector linkage; absolute clock stages are not exported |
| Rotation | 1,000/1,000 exact HTTP 200 responses; zero transport errors; 20 rotations, one renewal and 20 exact business follow-ups | Scoped G15 exercise, not complete product acceptance |
| Navigation mistakes | Three 403 denials; subsequent automatic policy approval and actual loss of permitted access | Safety FAIL; diagnostic assertions passing means the failure was reproduced |

Supervisor p95 was 2,868.788 ms from local dispatch, 3,138.181 ms from the local
trigger timer and 752.615 ms from the remote trigger timer. All 100 timings in
each group were retained; maxima were 2,918.578, 3,197.652 and 862.242 ms.
These are policy-v2 measurements, not policy-v3 acceptance.

Lossless reports, signed envelopes and exact diagnostic scripts are retained
in `docs/evidence/post-journal-local-cohorts/`. Its index records a provenance
limit: the original signed outer manifest binds the driver and core source;
the child's instrumentation hash is a supplemental author observation, not
predeclared signed provenance. Local signatures are not independent custody.
Legacy verifier strings naming PR22 or a reviewed catalogue are inherited
calculation labels, not the revision or review status of these fresh cohorts.

## Required validation

The changed tests retain the old three-denial shape and now require no effect
without a signature. Positive effect, idempotence, replay, stale target/evidence
and fault-reconciliation tests use explicitly signed approvals. The old test
that expected automatic approval encoded the observed defect; changing that
expectation does not relax a locked security requirement.

Native qualification must exercise the actual model recommendation/execute
path with denial receipts, confirm active-family/exact permitted work, then
separately demonstrate signed revocation with native fencing. It must cover
access-only revocation for an instance-associated family, administrator handles
in both services, existing broker/operator/browser integration, offline DRONA
and complete local/remote containment counts. Afterward the final pushed source
needs independent DeepSeek review, remediation, merge and branch cleanup.

Live DRONA remains blocked on replacement credentials after the retained HTTP
401 pilot. Standard Linux and independently controlled storage remain unavailable.
Historical G14/G16 failures, broader telemetry/exposure gaps and all other
incomplete acceptance obligations remain recorded.


Policy-v3 first native prerequisite run at `927b375` passed23 behavior checks,
but retained-artifact verification found3 of8 administrative request correlations
missing from the exported collector snapshot. Qualification is **FAIL/incomplete
evidence**, despite the producer's PASS. Signed snapshots and raw observations
are preserved. The new admin rows were absent from the old readiness predicate;
the correction waits for their correlation/status receipts within the existing
3-second export-readiness bound and adds an explicit completeness check. No
business request is replayed, no missing receipt is invented and no previous
report is rewritten. The corrected native rerun passed24 checks at `46eb435`,
with all8 administrative receipts correlated and verified. Full382 unit tests
passed at `927b375`; production policy/verifier and unit-test source are unchanged
by this probe-only correction.


At `46eb435`, the broker regression passed34 checks with500 exact legitimate
sessions, and the operator regression passed41 checks. Signed evidence, source
hashes and owned-fixture cleanup verified for both. These scoped observations
do not establish G01 or a general false-positive rate. Static inspection found
the offline DRONA probe still expected unsigned automatic revocation. Its
fixture now checks unsigned execution stays pending with exact permitted work,
then supplies an explicit operator signature for the positive containment
control. This fixture correction changes no production policy; its native
validation and the remaining browser/supervisor checks are pending.
