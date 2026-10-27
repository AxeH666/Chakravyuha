# LP-04 credential decision dossier — 27 October 2026

> **Historical narrative notice, 27 October 2026.** Later sections that
> describe PA-07 as open or pending, the product as one-use, or LP-04
> integration as unmerged are historical stages. The owner reversed PA-07;
> amendment v1.2 merged (PR51) and LP-04 integration merged (PR52,
> `dd5062d`) under the owner's PA-10(a) decision. Execution amendment v1.1
> (EA-01) remains the general progress rule, not authority for the LP-04 default. Current
> status and evidence: `docs/performance/lp04/integration.md`. Full v1.0
> acceptance remains INCOMPLETE.

**Current status, 27 October 2026: research merged (PR49); the owner reversed
the initial rejection and amendment v1.2 merged (PR51); the integrated reusable
path merged as PR52 (`dd5062d`). The product uses the bounded 30-second reusable
path; full v1.0 acceptance remains INCOMPLETE (G16 FAIL, LP-02 pool-margin
FAILED, LP-07 NOT TESTED).**

The [v1.2 amendment](../../../CHAKRAVYUH_Credential_Reuse_Amendment_v1.2.md)
records the narrow stolen-bearer exception. Keys remain in Vault. Original
research, review recommendations under v1.0, rejection text and pending-stage
descriptions below are historical evidence; they are not the current status.

## What the experiment establishes

CONFIRMED at executable revision `bc96b685af3cd229407f6c2e8903bac71537cf40`:
37 native component checks and **382/382 scheduled measurements succeeded**,
with zero failures or unexecuted attempts. Six time points spaced 31 seconds
apart, each with encrypt/decrypt measurements (12 total), spanned **155.314
seconds**, crossing five complete credential lifetimes.
All inventoried candidate handles were natively closed; the three exact owned
containers and their networks were removed. Source remained frozen.
The [machine-readable result](results.json) includes per-block/action p50/p95/
p99/max, denominators, lifecycle costs and verification provenance.

The owner-controlled process used the existing registry, fresh native OPA and
the existing Vault TLS pool. Container budgets were Vault 1 CPU/512 MiB,
PostgreSQL 0.5 CPU/256 MiB and OPA 0.5 CPU/128 MiB; the host experiment process
had no additional CPU quota. This is the WSL2/Docker Desktop environment,
not a standard-Linux counterfactual or equal-resource full-product comparison.
PostgreSQL reported `fsync`, `synchronous_commit` and `full_page_writes` on.
Vault used the pinned non-dev Raft fixture with audit logging. A separately
labelled post-run extraction retained **6,374 audit entries** and its SHA-256;
the audit file was not part of the original signed capture.

## Measured benefit and cold costs

Three alternating blocks each contained 30 encryption and 30 decryption calls
per variant. The one-use reference measures issuance, Transit and verified
closure plus common live guard/OPA/audits. It does **not** reproduce the entire
old ResourceAccess journal, native business effect or HTTP request path.
Neither variant measures all three product policy boundaries. These are
component timings, not the original six-route benchmark or G16.

| Component operation | Block | One-use total p95, ms | Reuse total p95, ms |
|---|---:|---:|---:|
| Encrypt | 1 | 152.26 | 88.55 |
| Decrypt | 1 | 167.26 | 115.76 |
| Encrypt | 2 | 113.62 | 83.62 |
| Decrypt | 2 | 350.29 | 297.24 |
| Encrypt | 3 | 207.15 | 52.53 |
| Decrypt | 3 | 106.84 | 112.78 |

Total timings varied substantially across blocks; in block 3 the reusable
decrypt p95 was higher than the reference. The block-1 reusable encryption
maximum was 352.00 ms. No sample was discarded and no general tail-latency
improvement is inferred from the lifecycle-category reduction.

Mean one-use Vault lifecycle cost was **47.721 ms**. Reuse credential work plus
Transit averaged **3.056 ms**, including the two initial issuances encountered
in the paired cohort (178 warm requests, two first uses). That reuse category
also includes inventory SQL, so it is not labelled exclusive Vault time.
The paired cohort's terminal retirement cost was **90.296 ms**; allocating it
across its 180 candidate requests raises the lifecycle mean to **3.558 ms**,
about **92.5% below this component's one-use reference**. This supports the
proposed halving experiment criterion for repeated use. It is not a subtraction
from historical p95 or a forecast of application latency.

The lifecycle cost is substantial when reuse is scarce:

| Candidate cohort | Count | Total mean, ms | Total p95/max, ms |
|---|---:|---:|---:|
| Low-rate encrypt, each after expiry | 6 | 160.39 | 204.18 |
| Low-rate decrypt, each after expiry | 6 | 92.49 | 112.05 |
| First encrypt of a new family | 10 | 102.72 | 115.51 |

The first operation of each low-rate cycle retires both expired action slots,
so encryption pays that shared retirement in this fixed order. New-family
login averaged **11.624 ms** separately; verified family revocation/retirement
averaged another **87.320 ms** after the first protected call. Final low-rate
inventory retirement took **109.007 ms**. None of these costs disappeared into
warmup. Exact ciphertext verification runs after each timed encryption in both
variants, with its observer cost recorded separately. These closed-loop timings
do not establish throughput. A 20% new-family product workload is NOT TESTED.

**No 10–20 ms or 30 ms product claim is supported.** Even the warm component
results above are not within those p95 targets. End-to-end effects, scheduler
contention and the other product categories require the actual integrated run.

## Concrete threat delta

CONFIRMED: copied one-use encryption and decryption tokens each performed one
operation and then received 403 on replay. A copied reusable token performed repeated operations.
Using the copied decrypt token with either an application or decoy TLS
certificate on the reachable owner test endpoint returned the exact synthetic
plaintext on **three consecutive calls per certificate**. The corresponding
encrypt calls also succeeded. After family revocation completed native handle
closure, all tested copied tokens returned 403.

This is an explicit threat simulation with an already-copied internal bearer
and a reachable Vault endpoint. It does not show that an app can obtain the
token normally, or that a deployed decoy network can reach Vault. Conversely,
mTLS by itself does not bind this bearer to its original executor certificate.
Family/epoch metadata is correlation, not a Vault-native session check.
Until verified revocation or expiry, selective token theft permits repeated
operations on that exact resource/action, including later ciphertext versions
under the same key. No decrypt key, export, administration or child-minting
privilege was granted. Cross-resource/action and cross-issuer tests were denied
against reachable positive controls.

The candidate lifetime is at most 30 seconds with no renewal. TTL limits the
exposure window but is **not** the containment mechanism. A Vault outage during
closure leaves the inventory unresolved and admission unavailable. A lost
issuance response requires revoking the recorded parent and its descendants,
which can disrupt unrelated families using that issuer. Successful inventory
closure requires native absence checks with live lookup positive controls.

The reviewer must explicitly assess the relationship to locked §22.2 (current
authorization for sensitive operations), §22.4–5 (decoy separation and scoped
decrypt authority), D06/D07 and the zero-forbidden-decrypt requirements. This
experiment does **not** adjudicate a scope exception. If the delta conflicts
with a locked outcome, ordinary PA-07 approval alone cannot rewrite that
outcome: require an explicit versioned scope decision or reject the protocol.

## Recovery proof and its limits

Native checks cover durable issuance intent, unknown child recovery through its
parent, committed accessor recovery, repeated terminal closure, registry fence
ordering, renewal, controller replacement/loss, expiry, Vault outage, tampered
ciphertext, bounded inventory and service for two submitted legitimate families.
Their execution is serialized; overlapping execution is NOT TESTED. Actual
`pg_blocking_pids` observations establish that family revocation waits while
the issuance, pre-Transit and caller output scopes hold the guard. Credential
expiry is denied after an observed family-lock wait. The final capture records
query start `1793100718.675039`, future expiry `1793100718.864521`, and a
post-expiry observation `1793100718.864919` before the holder commits, in
PostgreSQL epoch seconds. The historical JSON field `release_epoch_s` names
that observation, not the actual lock-release instant. Expiry crossed the wait
before the holder committed and the waiting call was denied. Earlier captures changed expiry to the past and did not prove that
statement-start time would be insufficient.

Fault hooks interrupt actual native operations at documented boundaries; they
do not claim real OS process kills or packet-loss injection. The restart check
discards process-local token memory and reconstructs the manager against the
persisted journal. The prototype has one host, a shared OS lease path, one
active lifecycle operation, eight admitted callers, eight families and 32 live
slots. It is not a multi-host failover or product capacity design. Operators must
use the same fixture lease path; no distributed lease claim is made.

Self-review found that the original capacity rejection incorrectly latched
global unavailability. This was fixed before the final cohort: a ninth family
is refused while all eight existing families remain usable with their warm
credentials. Earlier successful captures did not assert that continuity and
are not cited as proof of the corrected capacity behavior. The corrected review
cohort observed exact `CapacityExceeded`, 23 total retained rows before/after (eight live), 35
native Vault mint requests before/after, a durable `capacity-denied`/503 audit
outcome and all eight existing families still warm. Decrypt scope negatives
used valid same-issuer and other-issuer ciphertext with exact-scope positive
controls. A registered open operation separately prevented containment from
being reported until its marker closed; that is not a business-effect proof.

## Adoption conditions under the merged v1.2 amendment

The owner reversed the earlier rejection and merged amendment v1.2 (PR51); the
LP-04 integration merged as PR52 (`dd5062d`). These conditions are mandatory for full adoption/acceptance; the component is
merged and is the product default, with conditions 2/5 still open. The earlier rejection is historical and
does not relax any gate:

1. Owner decision on the specific replay exposure, designated reviewer
   assessment, and a versioned scope decision if required by the locked scope.
2. Integrate the bounded inventory with ResourceAccess, session renewal,
   principal/family revocation, resource reconciliation, response verification,
   broker consumers and backup/recovery. Keep native one-use DB capabilities,
   effect/receipt binding and all three fresh policy boundaries.
3. Version evidence to distinguish operation completion from credential
   closure. Do not redefine historical `vault_closed=true`. Prove the actual
   output fence through the last byte and validate ciphertext against receipts.
4. Run actual executor crash/restart, ambiguous network reply, in-flight
   issuance/Transit revocation, application/decoy network isolation and the
   original required containment trial counts. Retain every unknown/failure.
5. Measure the integrated six routes, first/refresh and declared mixed-family
   loads; size finite inventory/queues without compromising legitimate work.

Experimental rollback was exercised by closing inventoried handles with live
positive controls before exact fixture teardown. For eventual product rollback,
stop new candidate admission, drain/fence registered operations, revoke and
independently verify all inventory, then switch source/configuration. Preserve
the additive schema and historical evidence. Any unknown closure keeps the
fixture unavailable; Git revert alone is not credential revocation.

**Engineering recommendation (historical):** the one-use default was retained
until the owner reversed the decision; the integrated reusable path later merged
as PR52. Conditions 2 (backup/restore inventory closure) and 5 (matched
full-request first/refresh/churn measurement at the original counts) remain
**NOT COMPLETE**, as does LP-07. G16 remains FAIL; full PoC acceptance
INCOMPLETE.

## Provenance and retained attempts

Raw captures are under the private `latency-program-20261026` evidence directory;
fixture archives retain the original state-path mapping before worktree removal.
The verifier checks signatures, artifact hashes, planned rows and denominators.
Signatures establish same-custody integrity, not independent custody.

| Capture suffix | Executable revision | Observed result / limitation |
|---|---|---|
| `121c2c79cdb54fdd8abdb3c28aff777a` | `46dec6b` | Readiness erroneously expected an absent session HTTP server; 50 not started, zero measured, exact cleanup verified |
| `ecfbf12623dd4004bef6360f32cabf8e` | `063baa4` | Smoke: 30 checks, 50/50 measured, zero failures; predates additional oracles/renewal tests |
| `ef8c98cb349d459e993be2968448399c` | `7e277ad` | Exploratory component schedule: 33 checks, 382/382, zero failures; capacity continuity not asserted |
| `55af530a1cb44f0080013bcaf16b2624` | `7268763` | Repeated component schedule: 33 checks, 382/382, zero failures; decrypt theft and retirement accounting added; capacity continuity not asserted |
| `5537ae6e5d954f0eabfdb1e7f3164221` | `af2b255` | Component schedule after capacity fix: 33 checks, 382/382, zero failures, complete cleanup; expiry clock proof subsequently strengthened |
| `4134e046e43246e6b74b5f60f3e914ec` | `7101c86` | Pre-review component schedule: 33 checks, 382/382, zero failures, complete cleanup; missing decrypt negatives and exact capacity refusal proof |
| `52508458514442bf8e313ed0f9d2b64c` | `bc96b68` | Review-fix smoke: 37 checks, 50/50, zero failures, complete cleanup |
| `a59e8504fea64982abac11e7d51c3005` | `bc96b68` | Corrected full component schedule: 37 checks, 382/382, zero failures, complete cleanup; figures above use this capture |

All prior captures remain private and verifiable. The last two prior cohorts
support repeatability of the mechanism, not qualification of final product
behavior. Existing repository suite: **470 PASS in 103.446 s**, with unchanged
product/test sources. Focused experiment/verifier suite: **15 PASS** after review
corrections. Public
summary generation and this dossier followed the frozen native run; no product
runtime source, tests, configuration or locked requirements were changed.

## First designated review — blocked; corrections measured, final review pending

At pushed head `c66b2e3`, the designated OpenRouter DeepSeek reviewer blocked
research merge because decrypt-token cross-resource/action denial and a one-use
decrypt replay reference were missing, and the capacity test caught a broader
error than the intended refusal. The corrections add those native controls,
exact `CapacityExceeded` handling with no new journal row or native Vault mint,
and an explicit durable capacity-denial outcome. The review also prompted a
registered-operation marker drain test, specific revocation-UPDATE/guard wait
matching, narrower two-family wording, stricter capture validation and the
12-measurement low-rate clarification. The corrected frozen cohort at `bc96b68` passed all 37 checks and 382 scheduled
measurements; its signed capture supplies the figures above. A new exact-head
review is required; the earlier blocked head is not merge approval.

The reviewer assessed the stolen-bearer delta as **high residual risk conflicting
with locked §17.1, §22.2/4–5, §23's zero-forbidden-decrypt criterion, §24
BO-DECRYPT-PATH/BO-ROTATED-CREDENTIAL, §25 and D06/D07**. Therefore ordinary PA-07
approval is insufficient: reject the protocol under the present scope, or obtain
an explicit versioned scope decision naming those outcomes and the exact
accepted residual risk. The recommendation is to retain the one-use product
default and continue safe improvements; no scope amendment is inferred here.

The review export confirms the designated model and read/grep/glob only, with
no delegation. It also records one broader home-directory Git-metadata glob
that returned no files; that scope deviation is retained, not described as a
fully path-constrained review. No merge approval resulted. The new final-head
review must use only the explicitly supplied worktree and Git metadata paths.

## Corrected-head review and retained research limitations

The designated review of `37fdd567a44f036bcc4e97f102ab784fda179bcb` returned
PASS-with-non-blocking-findings for research merge and DO NOT ADOPT under the
current scope. This follow-up changes documentation only; executable code and
the measured cohort remain unchanged. Final-head provenance is recorded on PR49.

The prototype deliberately latches global unavailability on non-capacity
operation/result-consumption exceptions; even a definitive malformed-ciphertext
error can require recovery. Closed inventory history grows without an index or
archival policy. These are adoption availability/scalability hazards, deferred
with integration; neither is a product-runtime behavior change. Native scope
tests are representative, not the complete resource/action cross-product, and
do not prove issuer-certificate binding. Guard-wait matching uses SQL prefixes
in a single-revoker cohort rather than recorded transaction IDs. Reduced-count
runs can report COMPONENT_PASS for their own schedule; only this declared
30-sample, 382-measurement cohort supports the figures here. No reduced smoke
result establishes the measurement contract or product acceptance.

Final provenance update, 27 October 2026: designated review of `102d1a7`
approved research merge with nonblocking findings and retained DO NOT ADOPT
under current locked scope. PR49 merged as `07b1637`; the
[final review/audit record](https://github.com/AxeH666/Chakravyuha/pull/49#issuecomment-6441088794)
is public. The owner decision has been presented and remains unanswered.
No prototype or product behavior changed in this provenance update.


Owner reversal after the initial rejection, 27 October 2026: prioritize speed
and pursue the discussed 30-second scoped service-token reuse. PA-07 and the
v1.2 amendment now own that decision. The original DO NOT ADOPT recommendation
under unamended v1.0 remains valid history; it is not approval of the new scope
or code. No integrated request latency is established by this experiment.
