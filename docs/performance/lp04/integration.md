# LP-04 integration — contract, evidence and merged review

27 October 2026. Implementation from `9e7a6a6` (PR51 scope amendment) merged as
PR52 (`dd5062d`); final reviewed head `1aa6192`, verdict
PASS-with-non-blocking-findings. Full v1.0 acceptance remains INCOMPLETE.

[Scope approval](https://github.com/AxeH666/Chakravyuha/pull/51#issuecomment-6443606964)
applies to the exact token-reuse exception in amendment v1.2. Designated reviewer
approved documentation head `5c9af96`, with 19 assistant messages, 24 read/10
grep calls and no scope deviations/delegation in the primary export audit.
Export SHA-256: `e31c092634a23fdb07fd17d46e02049ef970badcaaa17c50de43277d4a032f4a`.
The reviewer confirmed that the owner's reversal is sufficient; no second
owner decision is needed for the same narrow interpretation. The final
integrated code was reviewed at `1aa6192` (PASS-with-non-blocking-findings) and
merged as PR52. LP-06 was refreshed onto the merged base and is tracked
separately.

## Additional scope-review conditions carried into adoption

M1: prove deployed application/decoy network isolation from Vault. A copied
bearer on an intentionally reachable test endpoint is a distinct threat test.
M2: copied encrypt tokens can generate attacker-selected ciphertext under the
permitted key. Native effect/receipt binding must reject forged ciphertext
injection; direct encryption ability must not authorize a protected DB update.
Replay rate/volume is limited by reachable network/Vault capacity, not by the
application's request counter. Record potential Vault availability impact.
M3: natively prove explicit max TTL ≤30 seconds, non-renewal/denied renew-self,
no default policy, no child minting/export/admin and exact ACL scope.

L1/L2: a “leaf token” means the reusable Vault service token, not a TLS
certificate or encryption key. Multiple bounded slots can coexist; theft of
multiple tokens exposes the union of their resource/action scopes for their
remaining lifetimes. Report actual live-token counts and limits.
L3: measure revocation request to independently verified native closure,
including guard/effect drain and inventory revocation. The locked p95 ≤1s and
100/100 denied post-confirmation requests remain. Successful copied-token uses
before closure are exposure observations; after confirmed closure they are
failures, never accepted as the 30-second exception. Renewal reports completion
only after old-epoch authority is closed.
L4/L6: historical pending-decision/review entries remain history; current owner
choice is reuse under v1.2; integration merged as PR52 after designated review
of `1aa6192`.
L5: prior LP-05 final export hash is
`43def37279e5321d2d0c81e0538d962fab0b14d7c9b4796af375fc1ef0556689`;
primary audited 42 assistant messages, 37 read/25 grep and no scope deviations.

## Design constraints before code edits

Retain the existing executor, Vault, registry and native DB effect boundary.
Introduce versioned reusable-token roles and a durable handle inventory, with
bearers only in executor memory. Keep existing one-use bootstrap/test grants
for native reference proofs; normal candidate HTTP behavior uses the new
protocol only when its complete configuration and schema are bound.

Warm reuse must remain inside a currently held live guard. An arbitrary Python
identity dictionary, operation ID or caller boolean is not sufficient authority.
Initial intent and accessor transitions remain committed before eligibility.
Bound families, slots, concurrent issuance and waiters; do not hold a global
operation lock through independent warm Transit calls or output. Capacity
refusal must preserve service to already admitted families.

Session renewal/revocation/disable need an explicit native closure adapter;
registry state alone cannot represent complete containment. Any added trusted
revocation identity must have only lookup/revoke authority, no mint/Transit/key
administration, and its mounts/network access must be tested. Keep principal→
family ordering. A process losing its registry connection must not leave a
second executor eligible to use the same inventory concurrently.

Version operation evidence separately from family credential closure. Keep old
schema interpretation. Reconciliation fences operations independently; it must
also discover all family handles, including handles no longer attached to a
currently open operation. Ambiguous creation requires parent-tree recovery.

Backup capture currently stops exact owned application containers and checks
no open operation; extend this to native reusable-handle closure. Existing
Vault restore disables old certificate auth, enumerates and revokes restored
tokens, verifies only the temporary recovery root remains, then reprovisions
and revokes that root before apps start. Preserve and test that mechanism.

## Before/after crash table (before product edits)

| Boundary | Current one-use durable/native state | Candidate state and required recovery | Permitted external outcome |
|---|---|---|---|
| Before operation registration | No operation or new capability | Same; no new inventory intent | No protected result |
| After registration, before DB capability | Preparing operation, no cap | Same; no token minted yet | Reconcile absent cap without inventing effect |
| After capability insert / while preparation lock held | Native cap exists; lock fences cancellation | Same; family guard plus cap lock retained | Revocation waits or remains pending |
| After issuance intent, before mint | Parent journal on operation | Separate inventory intent binds family/epoch/resource/action/known parent | Recover parent tree if child state unknown; no output |
| Mint reply lost | Parent known, possible child | Same ambiguity; no automatic retry or cache eligibility | Unresolved until verified parent/descendant closure |
| Reply received, before accessor commit | Child only in executor memory | Same; intent durable but cache ineligible | Restart revokes known parent; retain collateral availability effects |
| Accessor committed, before use | Operation contains accessor | Inventory active plus operation-to-handle reference; no secret persisted | Startup closes old inventory before admission |
| Warm reuse / simultaneous refresh | No reusable leaf in old path | Live guard and exact epoch/scope; bounded local eligibility; retiring handles discoverable | No stale-epoch use or eviction of unknown live authority |
| Business commit, response lost | Effect/receipt committed; cap still fenceable | Same; credential may remain valid independently | Fence/verify effect; no automatic update replay |
| After DB fence commit | Immutable operation-bound receipt | Same | Only receipt-bound ciphertext can reach decrypt |
| Transit reply lost or malformed | Grant close attempted; result unknown | Inventory remains discoverable; no blind Transit replay | No successful output; record exact uncertainty |
| After operation terminal update, before output | DB fenced and per-operation grant closed | DB fenced; operation complete, credential may remain active | Held live guard through last output byte; never claim vault_closed |
| Family/epoch fence before handle revocation | No new guarded work; operations drain | Same plus all affected inventory must close | Registry-only/pending status, not complete containment |
| Native revoke before inventory terminal commit | Native closure can be reverified | Retiring row survives; repeat positive-controlled lookup then terminal update | No unverified closure claim |
| Renewal/disable during issuance or output | Principal/family locks order work | Same locks plus old epoch/all affected handle closure | No replacement/containment success before required old closure |
| Actual executor SIGKILL/restart | Operation journal drives reconciliation | No memory bearers; durable inventory plus exclusive executor ownership | Close old authority and fence operations before readiness |
| Controller refresh/loss or ambiguous parent closure | Parent journal discoverable | All affected handles retained; parent revocation can disrupt siblings | Report collateral failures, never silently retry unknown mint |
| Vault/registry unavailable | Fail closed, journal remains | Inventory remains pending, bounded unavailable state | No output or containment success based on TTL alone |
| Backup snapshot/restore | Quiesced ops; restore native token reset | Inventory reconciled before capture; restored native store independently reset | No resurrection of prior reusable handles |
| Rollback | Previous one-use revision available | Stop candidate admission, drain/fence, revoke/verify all inventory then switch | Unknown closure means incomplete rollback, fixture unavailable |

## Required validation and measurement

Unit tests supplement native authority proofs. Native tests must cover all
conditions above plus forged handle/guard inputs, full resource/action scope
matrix, app/decoy credential theft/reachability, current versus revoked sessions
on reused HTTP, actual SIGKILL, lost replies, post-wait expiry, simultaneous
families, failed capacity admission, repeated reconciliation, native effect and
receipt consistency, signed evidence schema/consumers, rollback and restores.

Keep the original quantitative containment/revocation/tamper trial counts and
all failed samples. Test at least five token lifetimes with low-rate, first-use,
refresh, churn and concurrent legitimate work. Compare matched one-use/reuse
full HTTP requests, not just component Transit cost. Report warm and inclusive
session-weighted costs separately; final full qualification remains LP-07.
The previous LP-02 pool-margin failure requires actual pool identity/wait
instrumentation before that full cohort. DRONA remains offline; no paid model
performance cohort or unrelated workload changes.

## First integrated draft (not qualified)

The draft adds an indexed durable handle table, exact-object/thread/registry
held-guard validation, a single-executor OS lease, per-context token memory,
absolute native 30-second roles, and versioned operation completion evidence.
Warm Transit RPCs run outside the issuance mutex. A refresh waiter rechecks
whether another waiter already minted its replacement; no overlapping token
for the same context is intentionally created. Retirement is bounded to four
idle handles per new acquisition; request costs remain measured.

Initial draft finite limits: eight live families, 32 live handles/cache entries,
eight operation leases/waiters, 0.5-second manager/refresh waits, 4,096 retained
inventory rows before new issuance refuses. Closed history is retained, not
silently deleted; sustained operation beyond that research bound needs explicit
archival/reconciliation work. Readiness is latched unavailable on uncertain
mint/retirement or failed lease release, not on ordinary malformed ciphertext.
Actual contention and failure recovery remain to be tested natively.

The existing trusted session service receives a new crypto-revoker certificate
with native lookup/revoke-accessor only, no mint/Transit/key administration.
Vault's accessor APIs are not family-scoped: compromise of this identity could
revoke other handles and disrupt availability. It does not grant decrypt
permission. This additional trusted availability authority and the service's
Vault network/mount access require explicit native negative tests and final
review; no application or decoy receives this certificate.

Renewal closes the prior epoch under its exclusive family fence. Revocation
commits the family/principal fence, drains operations, closes native inventory,
then reports the revoked registry state. Independent response verification
checks inventory handles as well as legacy per-operation handles. Startup
closes old inventory and fences old resource operations before serving work;
backup capture closes inventory after exact executor shutdown, retaining the
existing native restored-token reset. The old one-use primitive remains for
bootstrap/native reference tests; normal candidate fixtures bind the new
protocol version explicitly and reject an unsupported migration state.

Initial full unit run: 491 PASS in 110.759 seconds. Subsequent manager refresh
race correction and returned-proof isolation checks: three focused tests PASS.
These checks do not establish native enforcement or final merge readiness.
The first reduced native resource smoke is next; full original counts and
all new adoption proofs remain unexecuted.


First native attempt at `e93a3e3` is retained as startup FAIL, zero request
observations: new eager credential recovery reached the control pool before
PostgreSQL was ready and raised its unchanged 0.5-second PoolTimeout. Capture
`lp04-integration-resource-900d75be4cdf4d6388542aeaedba4b51`; source remained
frozen and exact owned cleanup passed. The correction adds bounded 30-second
pool initialization waits before startup recovery, not longer per-request
limits or prewarming of authenticated work. Readiness now requires database
pools plus native credential/operation recovery before serving HTTP. Cold
readiness time and failures remain separate measured availability outcomes.

The second (`e99d7e8`) and diagnostic third (`7bcee40`) startup attempts also
failed before workload requests. The third records protected PostgreSQL as
running, followed by OperationalError. Focused diagnosis confirmed that the
long integration worktree produced a 109-byte Unix socket path; libpq permits
at most 107 bytes. This is a host-side fixture path failure, not a measured
credential-reuse failure. The worktree was moved to `chakravyuha-lp04i`; the
three original fixture manifests remain byte-for-byte intact with a private
old/new path mapping. Both signed captures, artifact hashes, frozen source
and exact owned container/network cleanup were verified. The next fresh run
uses the shorter path. No failed startup is removed from the evidence.

The first run with a valid socket path (`ebef4fa`) executed 120 observations
and reached the benchmark phase. Fifty-seven of 58 checks passed, including
two native in-flight revocations (independently verified closure in 246.2 and
248.5 ms). One concurrent legitimate request returned 503 and a benchmark
warmup returned 503; these are retained failures, not latency wins. The
eight-family prototype inventory bound was reached by the integrated suite's
multiple live sessions across five principals. The integration draft now uses
32 live families / 128 live handles, while retaining eight operation leases,
bounded issuance/retirement and 4,096 total rows. This changes the disclosed
aggregate token exposure bound; it does not broaden any token's ACL or TTL.
No new capacity claim is made until native testing. No failed request is retried
or omitted from the original capture `12f0c441501047848a07f455bd4dec3e`.
The subsequent fresh cohort tests this revised finite inventory.

At `3881314`, the next reduced run reached complete deployment restart with
64 checks passed, 195 observations and only the two deliberately induced
Vault-outage 503s. The 24 measured requests (12 protected, 12 baseline) had
mixed p95 70.331/6.427 ms: exploratory only, G16 FAIL, no matched before/after
or final latency claim. The suite then failed readiness on a sealed-Vault
restart: new startup inventory closure cannot run until explicit unseal. The
regression now retains that cold readiness failure, verifies sealed state,
explicitly unseals and restarts the exact owned executor before checking data
and revoked-family outcomes. It does not serve protected output before native
recovery. Signed capture `4ca5b5acfd0746b298ae1fc6fcd0422a`, artifacts, source
freeze and exact cleanup were verified. A native controller connection-limit
warning from the host reference probe is retained; no role limit was widened.

The repeated-revocation cohort now keeps one concurrent legitimate family
across all trials instead of accumulating a new unretired benign family per
trial. It still creates/revokes a distinct target family each trial and retains
every legitimate response and all original trial counts. New-family churn is
a separate required cohort; this change is not a cold-latency claim.

## Native regression at the corrected lifecycle head — 27 October 2026

The full unit suite at `1491b81` is 492 PASS in 112.602 s. That head is the
first to exercise explicit sealed-Vault recovery instead of expecting the full
deployment to become ready while Vault is sealed.

A reduced native smoke at `009f765` (`--samples 2 --trials 2`, capture
`lp04-integration-resource-25c828e4ccee409cbcb508f403a00de2`) passed all 83
checks with exact owned cleanup and an unchanged source freeze. It retained the
expected cold readiness failure with Vault observed sealed, then explicitly
unsealed and restarted the same owned executor before verifying data and
revoked-family results. Two in-flight revocations were independently verified
closed in 271.66 ms.

An explicitly reduced-benchmark, 100-trial cohort at the same commit
(`--samples 2 --trials 100`, capture
`lp04-integration-resource-e0d2d46a2d2d4e89872f0ac3cb4eef88`) passed all 83
checks. All 100/100 in-flight revocation trials reached native closure plus
independent handle verification: p95 227.69 ms, maximum 260.87 ms, inside the
locked 1-second bound. All 100/100 post-confirmation protected requests were
denied, and all 100 authenticated-ciphertext tamper trials were rejected. The
run holds 493 observations (420 protected). `suite_status` is
`exploratory_reduced_counts`: only two benchmark samples ran, so this is a
containment/tamper cohort, not the LP-07 latency qualification. Cleanup and
source freeze verify.

The private v2 smoke wrapper records its exact forwarded command and hash; the
v1 wrapper is retained unchanged so earlier captures remain reproducible.

## Admission-proof harness (new conditions M1–M3, L1–L3)

`integration_probe.py` with `runtime_observer.py` is committed at `009f765`.
It is a fault cohort, never a latency cohort, and it was first executed only
after this point. Its observer is an explicit isolated overlay with a private
0700 witness directory; it captures synthetic bearers and can pause or drop at
an actual native mint/accessor/Transit reply. The harness covers: two accepted
executor families spanning all six resources; 12 real executor tokens' native
metadata (policy list, `num_uses=0`, non-renewable, `explicit_max_ttl=30`);
the full resource/action matrix plus renewal, child-mint, orphan-mint, key
export and key-rotation denials; a `crypto-revoker` lookup/revoke-only negative
matrix; accepted copied-token replay before closure and 100 post-closure
denials; real `SIGKILL` exit 137 at the mint-reply and accessor-commit
boundaries; a genuinely lost mint reply with one durable intent; a held Transit
reply that blocks native revocation; 32-family overflow with existing families
preserved; and six 31-second timepoints across five absolute token lifetimes.
Results from its native runs are recorded only after they execute.

## Native adoption results — 27 October 2026

All six fault-only phases passed at `94296ee` in separate diagnostic runs
(each with exact owned cleanup and an unchanged source freeze): scope/admission
(`lp04-native-dfdcfec51300475592bce7cdc524b782`), crash/reply-loss/Transit race
(`lp04-native-05607c246e85438eb2118969b4e5e38b`), capacity
(`lp04-native-d2b5aae18fa24405ba17edb5b144771d`), and expiry
(`lp04-native-6d7b89de1fdc4a90a8db3946bc388884`).

The scope phase observed twelve real executor tokens through
`lookup-accessor`: each carried exactly its one `family-v1-*` policy,
`num_uses=0`, `renewable=false`, `explicit_max_ttl=30` and a live TTL of 27–28 s.
The full 12-resource/action matrix and all renewal, child-mint, orphan-mint, key
export and key-rotation attempts were denied except the exact in-scope
encrypt/decrypt action. Copied decrypt replay before closure returned exact
plaintext three times; after five independently verified family closures the
copied bearer was denied 3/3. The `crypto-revoker` positive lookup succeeded and
all six mint/decrypt/admin attempts returned 403. Family closure wall times
were 233–336 ms including independent native verification.

The crash phase produced real `SIGKILL` exit 137 at the mint-reply and
accessor-commit boundaries; the native token was live before and denied after
restart, inventory rows closed, and no operation remained pending. A dropped
mint reply left one durable `intent` row with no accessor, the token decoded
data before restart, and was denied after recovery with no automatic replay. A
held Transit reply kept the shared family guard, visibly blocked the native
revocation `UPDATE` (`pg_blocking_pids`), and produced no late copied access
after verified closure.

Capacity held 32 live families / 32 handles; the 33rd family's first use was
refused (503) without changing the inventory row count, and all 32 existing
families still returned exact data. Expiry ran six timepoints 31 s apart across
five lifetimes: every previous copied token was denied, every refresh changed
the handle, and every warm call reused the current handle.

Instrumented observer timings (for example 99–128 ms first/refresh) are fault-
cohort observations and are not headline latency.

## Product corrections required by the native proofs

Vault's create reply omitted `explicit_max_ttl` and the role alone did not
materialise it (lookup showed 0). The reusable mint now requests
`explicit_max_ttl=30s` and verifies the minted accessor through native
`lookup-accessor` before the token can become eligible; a token without the
exact 30-second maximum and policy is never used. This adds one cold-path
lookup per lifetime/refresh, not per request.

Two startup runs failed with PostgreSQL `AdminShutdown` while the first-init
temporary server shut down under the executor. Both signed failures are
retained. Startup recovery now retries transient operational/pool-timeout errors
for at most 30 seconds, closing any partial local pools between attempts; it
never serves before recovery completes and still fails closed after the bound.
The expected sealed-Vault cold readiness failure is unchanged because that path
raises a non-transient `RuntimeFailure`.

## Single full native fault cohort — `f3e05eb`

One run executed every phase together: `--lifetimes 6 --trials 100`, capture
`lp04-native-04e3cf42d1da43ecb5f701281ff06ad3`. Result PASS with all 16 checks
true, exact owned cleanup verified and the source freeze unchanged. It observed
903 protected fault-cohort attempts, 12/12 bounded token metadata rows, 100/100
post-closure copied-token denials, five independently verified family closures
(264–401 ms), both real `SIGKILL` cases recovered, the 32-family overflow refused
without inventory growth, and six timepoints across five lifetimes to 155.18 s.
This remains a fault cohort: its observer timings are not headline latency and
it does not clear G16, LP-02's pool margin, LP-07 or full acceptance.

## First independent review and corrections — 27 October 2026

The designated review of `1050bf2` returned **BLOCKED** on two findings, both
accepted and corrected:

1. A definitive 403 from the mint latched the executor unavailable permanently,
   and controller loss on the reusable path had no native proof. The mint now
   refreshes the controller exactly once on a definitive 403 and retries exactly
   once; ambiguous/lost replies still latch. Native proof at `11ce263`
   (`lp04-native-701a89cf4091440fb6c801be22ea94d3`) closes the executor's
   captured controller accessor through the independent revoker: old controller
   lookup 400, positive control 200, next two family reads 200. The collaterally
   affected leaf returned 403, recording the scope-wide parent-tree blast radius.
2. Renewal and principal disable implemented native closure but had no executed
   coverage. Native proof now shows `/renew` closing the old epoch's handle
   (row closed, copied bearer 403) before the new epoch read 200, and `/disable`
   returning revoked with both live handles closed and the old bearer denied; no
   lock-timeout 503 occurred.

The review's medium/high findings are recorded in `LIMITATIONS.md` and
`Future Work.md`: rejected-admission operations can stay open until an executor
restart, the 4,096-row bound is a permanent global issuance dead-end, and the
verifier's accessor-lookup requirement was narrowed for delete-only families.
All eight native phases and the full unit suite are rerun at the final head
before a second designated review.

## Final full cohort after review corrections — `48ad9f3`

All eight phases in one run (`--lifetimes 6 --trials 100`), capture
`lp04-native-fd1b4f7a069f4b17a02e10dc896e325c`: 20/20 checks true, 978 protected
fault-cohort attempts, cleanup verified and source freeze unchanged. It includes
the corrected controller-loss refresh (old controller 400, positive control 200,
two later families 200, collaterally affected leaf 403), renewal (epoch 2, old
handle closed, copied bearer 403, new read 200) and principal disable (revoked,
both handles closed, old bearer 403). All twelve copied leaves were denied after
verified closure, capacity still held 32 families with the 33rd refused without
inventory growth, both SIGKILL recoveries succeeded, and six timepoints spanned
five lifetimes to 155.18 s. Fault-cohort timings remain non-headline.

## Second review corrections — final evidence set

The designated review of `15e7b2a` accepted the B1/B2 code corrections but was
BLOCKED on evidence completeness. The harness now additionally proves, in the
same run: an ambiguous lost mint reply actually latches readiness (a second
family is refused with no new durable handle before restart), a genuinely lost
Transit reply produces no output while the live handle remains discoverable and
is then closed with the copied bearer denied, renewal and principal disable both
wait for a held output and only then close native handles, and the 128-handle
bound refuses a 129th handle without evicting the 16 live families. The locked
100-trial revocation/tamper cohort is rerun at the final product head. Native
backup/restore inventory closure remains explicitly NOT TESTED with its
prerequisites in `Future Work.md`; the fault cohorts are not a complete
adoption proof and do not clear LP-07 or G16.

## Final product head evidence after the second review — `42cc6a8`

Two cohorts were rerun at the final product head (later commits are
documentation only):

- Fault cohort, all eleven phases, six lifetimes, 100 trials, capture
  `lp04-native-5bd025b0cf8d4bdc999a4b02c38843fc`: **26/26 checks true**, 1,326
  protected fault-cohort attempts, cleanup and source freeze verified. It now
  includes the ambiguous-lost-reply readiness latch, lost and malformed Transit
  replies, renewal and principal-disable races against a held output, and the
  128-handle bound (16 families × 8 contexts; the 129th refused with live counts
  unchanged).
- Locked containment/tamper cohort, `--samples 2 --trials 100`, capture
  `lp04-integration-resource-9e698d94a10549a7a1c65e6ae55fd96e`: **83/83 checks
  true**. 100/100 in-flight revocations with independent native closure (p95
  **258.30 ms**, maximum **588.73 ms**, both inside 1 s), 100/100
  post-confirmation denials, 100/100 authenticated-ciphertext tamper denials,
  493 observations. `exploratory_reduced_counts` because only two benchmark
  samples ran; this is containment evidence, not LP-07 latency.

Native backup/restore reusable-inventory closure remains explicitly NOT TESTED
under the owner-approved progress rule, with prerequisites in `Future Work.md`.

## Third review corrections and final-head evidence — `2cf0a98`

The review of `641aef3` blocked on operator reconciliation and an
outage-phase sampling race. Operator reconciliation now closes the journaled
handle, or the whole operation family/epoch when a crash left the handle
unjournaled, and verifies native closure before `inventory_managed`; the offline
pool deadline is 2 s while request-path deadlines stay 0.5 s. The outage phase
records the immediate pre-fencing journal sample, then requires either
Vault-free fencing or a fail-closed executor exit, then explicitly recovers and
requires zero open operations before service.

Final evidence at this product head:
- fault cohort, all twelve phases, capture
  `lp04-native-7215841dedc8418e8816dca8eeb81abb`: **27/27 checks**, 1,406
  protected fault-cohort attempts, reconciliation active→closed with the copied
  bearer 200→403 and service recovery.
- 100-trial containment cohort, capture
  `lp04-integration-resource-aa3c7f03e9d94883b84c830860e515f2`: **84/84 checks**;
  100/100 in-flight revocations with independent closure (p95 **266.79 ms**,
  maximum **382.30 ms**), 100/100 post-confirmation denials, 100 tamper denials;
  sealed-Vault restart observed `executor_running=false` with two open
  operations, then explicit unseal/restart fenced them before service.

An earlier 100-trial attempt failed in the unrelated one-use `lost_grant_reply`
path with a protected-DB `PoolTimeout`; that signed failure is retained, not
filtered. Native backup/restore inventory closure remains NOT TESTED under the
owner-approved rule. Full acceptance, G16, LP-02 and LP-07 remain unchanged.

## Final review and merge — PR52

- Reviewed head `1aa6192` (base `9e7a6a6`), merge commit `dd5062d`.
- Designated PA-09 reviewer `openrouter/deepseek/deepseek-v4.1-flash-1017`,
  read-only; session `ses_e816cc439ffezuxc3DzdshZoUd`; 39 assistant messages,
  read 42 / grep 14, no child sessions, no content-scope violations (four benign
  Git-metadata probes recorded). Export SHA-256
  `0110e9e010422a66b7743ffa90350ac2d45e62ba531b18e5c213db28cb48e82d`.
- Verdict: PASS-with-non-blocking-findings; no blocking correctness/security
  finding. Assessment published at
  https://github.com/AxeH666/Chakravyuha/pull/52#issuecomment-6450307221
- Retained non-blocking items: 4,096-row issuance dead-end, backup/restore
  inventory closure NOT TESTED, startup-retry path NOT TESTED, rejected-admission
  operation coupling, availability-only accessor-revocation scope, local-only
  lease, accepted 30-second replay exposure.
- Owner decision PA-10 (27 October 2026, option a) authorized the merged reusable
  default with items 3/6 open; they remain failed for full acceptance.
- Amendment v1.2 item 7 is met by this review. Item 6 (matched full-request
  one-use vs reuse measurements across first/refresh/churn, five lifetimes and
  LP-07 counts) is **NOT COMPLETE**: the integration smoke was an exploratory
  12+12-request cohort, and LP-07 remains NOT STARTED. This is recorded as a
  bounded open acceptance item, not a passed gate.
- Cleanup: remote/local branch deleted, worktree removed, private fixtures and
  observer witnesses archived; G16 FAIL, LP-02 FAILED, LP-07 NOT TESTED.
