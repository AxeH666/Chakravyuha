# Deterministic response broker (component 17)

The broker accepts a closed proposal containing an evidence ID, action, family
and registered instance. It has no shell, export-key or caller-selected backend
operation. Model text cannot register a target, replace a verification key,
authorize an action or supply a verifier. This component is a trusted local
controller API with an incident-scoped authenticated operator facade.

Owner configuration pins the Treasury observation key, independent operator
approval key and target principal/family/epoch/instance. Evidence signatures,
digests, age (120 seconds maximum), target bindings and live native family
state are checked. Stored evidence is reverified at use. Unattributed token
reuse cannot be turned into a named victim. Policy v3 requires a separately
signed, request/policy-bound operator approval for every disruptive action,
including family revocation, with at most 60 seconds remaining. Three denials
cannot distinguish an attacker from a mistaken legitimate client. There are
currently no automatically eligible evidence kinds. See
[the correction, evidence and G01 qualification gap](response-approval-policy-v3.md).
Historical v2 behavior is documented below; it is not the current policy.

SQLite transactions and signed journal entries distinguish requested, denied,
awaiting approval, approved, stale, executing, executed and verified. Proposal IDs
derive from the complete closed request and policy version; duplicate proposals
and executions do not create a second effect. A crash after claiming execution
or a failed dependency leaves an unresolved action. Reconciliation observes the
real state without replaying an arbitrary effect. The registry checks the
expected epoch under its native family lock, so a changed epoch cannot be
revoked by a stale broker dispatch.

The `executing` and `verified` journal details record the bound `family`,
`instance` and target `epoch` so a reader can compare the dispatched generation
with the verified one instead of trusting the caller's row. The verified detail
uses the epoch recorded at dispatch — the same generation passed to
`registry.revoke(expected_epoch=...)` — so a later owner `advance_target` cannot
relabel an already-dispatched action as having run under the new generation. The
radar's executing/verified equality therefore describes one dispatch rather than
two different generations. These fields carry no authority: they are written
inside the same transaction as the state change and do not change the policy ID,
approval requirement or execution path.

`RevocationVerifier` independently queries session rows, open database
capabilities and Vault accessors, with reachable positive lookup controls, then
makes a fresh protected request. Missing/contradictory handles cannot produce
verified status. The scope is registered-family access only. Without an attached runtime adapter, approved stop/quarantine requests remain
`pending_adapter`. The PR18 supervisor supplies independently verified runtime
outcomes when explicitly registered.

PR16 follow-ups included here: HTTP framing faults return unknown/503 rather
than escaping the handler, Treasury bearer whitespace is normalized, and signed
events carry timestamps, principal and epoch where actually attributable.
Hermetic fault tests cover framing ambiguity, provenance, transport failure,
audit failure, eligibility, approval forgery/expiry, evidence tampering and
concurrent duplicate proposals. Doubles test state handling, not acceptance.

Run with the existing Docker Desktop engine and pinned environment:

```sh
umask 077
mkdir -p .local/broker-proof
.venv/bin/python -m unittest tests.test_response_broker tests.test_treasury -v
.venv/bin/python -m chakravyuh.response_probe > .local/broker-proof/report.json 2> .local/broker-proof/run.log
```

The native probe exercises 500 registered benign sessions with actual encrypted
reads and forged action proposals. It then uses a genuine Treasury observation,
checks target/approval substitution, executes real family revocation, stops the
exact owned Vault container to make verification unavailable, recovers/unseals
that same instance, reopens the durable broker, and verifies actual handles and
fresh denial. It retains every cohort result and verifies owned fixture cleanup.
The single diagnostic trigger-to-verification interval includes negative cases
and the deliberate outage; it is not the locked 100-trial latency cohort.

This 500-session component cohort does not close the full benign/false-positive
or false-decapitation gates. The complete mixed scenario/quantitative gates remain PR22/23 work. Independent off-system evidence custody,
live DRONA, native Linux and the complete scorecard remain incomplete. The local
signed journal has a 16384-entry capacity; exhaustion fails closed, and reset/
retention under sustained untrusted traffic belongs to the operator integration.
FW-18 audit-capacity/revoke-latency work and FW-19 rollback remain open; this
broker does not call rollback.

The initial PR17 verifier covered user-a/customer_a; PR18 added registered
user/service-a/b scopes. The policy-v3 correction also verifies the existing
synthetic-admin principal across both resource-service scopes; missing handle
context still remains unverified. Policy v1 treated decoy delivery as an automatic trigger.
That behavior failed the PR22 legitimate-reader control and is replaced by v2
below; historical reports retain the policy they actually exercised.
Known local capacity/locking and state-reconciliation limits are recorded in
`LIMITATIONS.md`; the independent review is `docs/reviews/pr17-independent-review.md`.

## Historical policy v2 (component 22)

A native authorized-Treasury-reader control at `972ca40` failed under policy v1:
view delivery plus a proposal automatically revoked the legitimate family. That
FAIL is retained. Policy v2 requires three distinct fresh signed cross-scope
`treasury_denial` receipts (403, zero out-of-scope bytes, user-a/customer_b or
user-b/customer_a), all in the same registered live family/epoch. Distinct
independent authorization correlation IDs prevent duplicate event padding.
Every receipt is verified again at execution; an expired supporting cohort
cannot preserve an automatic approval. Model text, delivery, owner health reads
and unattributed synthetic-token reuse cannot satisfy the trigger. Runtime stop
and quarantine still require the bound operator signature. This version does
not silently promote pending requests when more evidence arrives; a new evidence
reference produces a new request identity. All historical v1 results stay v1.

Trusted owner code can advance a registered family's epoch using
`advance_target(family, expected_epoch=..., evidence_id=...)`. It requires fresh
signed evidence and matching live registry identity/state, preserves principal
and instance, and atomically audits the durable CAS before updating memory.
This is not an HTTP/model action. Old evidence/approvals remain stale after
renewal, and reopening uses the persisted advanced registration.

Native correction evidence: `docs/evidence/pr22-prerequisite-policy-v2-summary.json`
records 15 passing prerequisite checks at `e6a7055`, including an exact legitimate
Treasury-reader follow-up, actual renewed-family stop, stale approval refusal,
signature verification and cleanup. The prior false-positive run at `972ca40`
is retained. The earlier collector mismatch did not recur; no causal explanation
or general repair of that mismatch is claimed.

Policy upgrades refuse a persisted controller whose journal/database policy
binding differs. For v2-to-v3 cutover, reconcile old intents with the old source
and original keys, archive the original database and journal, and initialize a
separately named v3 controller only after the old controller is safely closed.
Unresolved executing intents remain blockers; a fresh database is not recovery
proof. The existing demonstration is not migrated by this source change. Historical v1 evidence must be archived and targets explicitly
registered in a fresh controller; history is not relabelled as v2. Approved
payloads are rebound to their request digest before approval, execution and
reconciliation. Two hermetic pre-fix regressions at `53aa3d7` showed old-policy
history accepted and a deliberately substituted private database payload acted
upon by a registry double. Those are retained unit fault observations, not an
observed external authorization bypass or actual native stop.
