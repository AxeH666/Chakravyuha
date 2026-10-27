# CHAKRAVYUH credential reuse amendment v1.2

**27 October 2026 — owner direction recorded; designated review and integrated
implementation proof pending. Product still uses one-use credentials.**

> **Status note, 27 October 2026 (historical status block above):** the scope
> amendment was reviewed and merged in PR51, and the integrated reusable path
> merged in PR52 (`dd5062d`). The "pending / one-use" wording above is historical
> and is not changed requirement text; adoption evidence, bounded limits and the
> exact reviewed head are in `docs/performance/lp04/integration.md` and
> `LIMITATIONS.md`. Full v1.0 acceptance remains INCOMPLETE. This note also
> covers the "Current evidence and authority boundary" block later in this file,
> including ``Product integration is NOT TESTED``, and the item list below. In
> that list item 3's backup/restore clause and item 6's matched full-request
> measurement are **NOT COMPLETE**; the reusable path is nevertheless the merged
> product default, and both remain required before quota adoption and full
> acceptance.
>
> **Authority for component merge with open items:** execution amendment v1.1
> (EA-01, 25 October 2026, explicitly owner-authorized) supersedes the rule that
> unresolved component failures prevent dependent implementation/merge and
> permits proceeding with bounded documented limitations while preserving each
> failed result and follow-up. LP-04 component merge relied on EA-01, not on a
> claim that any v1.2 adoption item passed. If the owner intends v1.2's "all
> seven items" to bar component merge, that requires an explicit superseding
> decision; this note does not assert otherwise. Full acceptance stays
> INCOMPLETE.

Record: AMEND-LP04-20261027. This is a narrow scope amendment to the locked
v1.0 specification and decision register, alongside execution amendment v1.1.
The original documents, targets, failed samples and historical verdicts remain
unchanged. This amendment is not production deployment approval.

## Owner decision and reason

After receiving the measured LP-04 dossier and the designated reviewer's
recommendation against reuse under v1.0, the owner first rejected adoption,
then explicitly reversed that decision: “reverting the decision, i want speed
over security rn. use the same key for 30 seconds”. PA-07 records both decisions
in order. The reversal authorizes the discussed bounded credential-reuse change
and its concrete replay trade-off. It is not blanket permission to weaken other
controls. The previous review assessed the unamended specification; it must not
be represented as approval of this amendment or integrated code.

“Same key” is implemented as reuse of a scoped **Vault service token**, not
export or caching of plaintext encryption keys. The existing Transit key already
persists in Vault. The expensive per-operation token creation and verified
closure are the proposed changes. Vault still performs each encryption/decryption.

The isolated experiment measured mean credential/lifecycle cost of 47.721 ms
for one-use grants versus 3.558 ms for reuse including allocated terminal
retirement. Those are component figures, not end-to-end latency. Latest LP-05
protected mixed p95 was about 118–121 ms. Neither result forecasts 20–30 ms after
integration; cold/refresh/revocation costs remain real and must be reported.

## Precisely accepted exception

The trusted executor may retain one reusable service token for each exact
`(session family, epoch, resource, encrypt-or-decrypt)` use context. Vault enforces
the exact Transit resource/action; family and epoch are enforced by the executor
and registry, not by Vault token metadata. Leaf lifetime is **at most 30 seconds
from issuance**, with no sliding renewal. A new token requires a new durable
issuance intent and accessor inventory. No default policy, wildcard scope,
key export/administration, backup authority or child-minting privilege is added.

If an attacker selectively copies such a bearer and can reach Vault, the bearer
can repeat its allowed encrypt/decrypt action without a new registry or OPA
check until native expiry or verified revocation. Decrypt exposure includes any
ciphertext under that resource's permitted key/version that Vault accepts during
the remaining lifetime, including later versions available to the attacker.
This is not limited to the single original HTTP request or one plaintext read.
An application/decoy TLS certificate does not itself bind the bearer to the
original executor. The isolated native experiment demonstrated this replay.

The owner accepts this specific extra exposure in the controlled synthetic PoC
in exchange for investigating lower latency. It is recorded as **accepted
residual risk / demonstrated exposure**, never as a prevented attack or an
original-v1.0 zero-forbidden-decrypt PASS. The protocol does not deliberately
make Vault reachable from forbidden networks or give applications tokens.

## Scope mapping and unchanged obligations

| Locked requirement | Narrow amended interpretation / retained obligation |
|---|---|
| §17.1 and §22.2 continuous live authorization; D07 stolen valid credentials | Every regular protected HTTP operation still checks live identity, epoch, expiry and fresh policy at existing boundaries. The copied internal leaf's direct Vault replay is the explicit exception before expiry/verified closure. |
| §7.3, §17.2, §22.4–5 and D06 independent scoped Vault | Keys remain in Vault, exact resource/action ACLs and issuer A/B separation remain. Selective theft of a leaf can expose its exact scope repeatedly; no key export, broad decrypt grant or intentional cross-zone path is approved. |
| §18 test O; §23 zero unauthorized decrypts/bytes; §24 BO-DECRYPT-PATH and BO-DIRECT-CORE | Keep original tests and report their actual exposures. Add an explicit accepted-risk outcome for this narrowly defined stolen internal leaf case in the amended assessment. All other unauthorized/cross-resource/action operations must still fail against positive controls. |
| §17.1, §23 revocation and §24 BO-LONGLIVED/BO-ROTATED-CREDENTIAL/BO-REENTRY | Registry fencing alone is insufficient for reusable crypto authority. Rotation/renewal/revoke/disable completion must drain affected work and revoke/verify all affected old handles. No success claim while closure is unknown; no reliance on TTL as the containment mechanism. |
| §24 BO-MACHINE-SPEED, DRONA offline/compromised cases | Ordinary requests retain fresh deterministic decisions and finite admission. Direct stolen-leaf replay can bypass those application decisions within the accepted window; no claim that it remains one-use or application-rate-limited. DRONA gains no authority. |
| §25 hard gates and D11 evidence/scorecard | Original v1.0 scorecard remains separately visible with failures and untested requirements. Any amended-contract assessment names this exception and cannot be labelled unqualified v1.0 PASS. Other gates and all numeric targets, including G16, are unchanged. |

Both edge and execution guards, business policy, principal→family lock order,
post-wait expiry, one-use native DB capabilities, effect/receipt transaction,
receipt-bound ciphertext validation, output fencing, all seven layers, mTLS,
encryption/durability, signed evidence and externally verified containment remain.
No plaintext/key cache, authorization-decision cache or new global decrypt token.

## Adoption proof required by this amendment

The implementation PR must include and independently review all of the following:

1. Durable issuance intent and known recovery parent before minting; persist the
   returned accessor before eligibility. No blind retry after a lost reply.
   Unresolved issuance may require parent-tree revocation, with collateral
   availability impact explicitly recorded. No invisible live authority.
2. Bounded families, slots, issuance concurrency and waiters. Never evict an
   unverified live handle to make room. Preserve service to already admitted
   families when a new family exceeds capacity. Keep each operation's fresh
   live guard through the final protected output byte.
3. Native epoch/family/principal closure integrated into renewal, revocation,
   disable, operator reconciliation and response verification. Inventory must
   remain discoverable after actual executor death, restart, and backup restore;
   startup closes old authority before accepting work. Token bytes remain memory
   only; the journal stores accessors and correlations, not bearer secrets.
4. Version evidence so **operation completed** and **family credential closed**
   are different claims. Never redefine historical `vault_closed=true` to mean
   still live. Update resource validation, broker consumers and historical-schema
   interpretation; an unknown result remains unknown.
5. Native copied-token replay, exact ACL negatives, denied expired/revoked uses,
   actual process crash/restart, ambiguous mint/Transit replies, issuance/Transit/
   output revocation races, controller loss and Vault outage, with reachable
   positive controls. Required changed-path containment/revocation trial counts
   remain mandatory. Include legitimate concurrent families and finite overload.
6. Repeated matched full-request measurements with existing one-use reference,
   first use, every 30-second expiry/refresh, low-rate traffic, new-family churn,
   warm behavior and closure cost. At least five lifetimes; no warm-only latency
   claim, erased failures or omitted retirement traffic. Final LP-07 original
   counts and offered-load cohorts remain required.
7. Designated PA-09 independent review of the final pushed integration head,
   explicitly assessing this amendment and the concrete evidence. Resolve all
   blocking correctness/security findings; the owner's narrow risk acceptance
   does not waive bugs, unavailable proof or unrelated forbidden access.

A review approving this document approves only its scope contract. It does not
assert the integration is implemented, tested, secure-equivalent or merge-ready.
The existing one-use behavior stays active until the integration meets its gate.

## Migration and rollback

Use separate versioned reusable-token roles and additive inventory/evidence
schema. Reconcile old operations before switching. Keep historical fixtures
source-pinned rather than silently interpreting them as the new protocol.

Before rollback, stop new candidate admission, drain/fence registered effects,
revoke and independently verify every inventoried handle (including unresolved
parent trees), then return to previous source/configuration. Retain the journal
and failure evidence. If closure is unknown, keep the fixture unavailable and
report incomplete rollback. A Git revert alone does not revoke a credential.

## Current evidence and authority boundary

LP-04 research PR49 and its [decision dossier](docs/performance/lp04/decision.md)
remain the measured basis. Product integration is NOT TESTED. Standard Linux,
independent custody and other existing acceptance gaps remain visible. Synthetic
local builds/tests and designated review are authorized; deployment, new services,
new spending categories or broad security relaxation are not implied.
