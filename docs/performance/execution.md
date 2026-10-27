# Latency program execution record

> **Historical narrative notice, 27 October 2026.** Later sections that
> describe PA-07 as open or pending, the product as one-use, or LP-04
> integration as unmerged are historical stages. The owner reversed PA-07;
> amendment v1.2 merged (PR51) and LP-04 integration merged (PR52,
> `dd5062d`) under the owner's PA-10(a) decision. Execution amendment v1.1
> (EA-01) remains the general progress rule, not authority for the LP-04 default. Current
> status and evidence: `docs/performance/lp04/integration.md`. Full v1.0
> acceptance remains INCOMPLETE.

26 October 2026 (Asia/Kolkata). **LP-00 harness validated; no optimization measured.**

Owner approved the program in PA-06. LP-04 prototype is authorized, adoption is
not (PA-07). Designated reviewer: Fireworks DeepSeek through OpenCode, model
`fireworks-ai/accounts/fireworks/routers/deepseek-v4p1-flash-1017-spot`.

## Preservation and provenance

Initial main: `5e1822e36a76afd64a23b5e3c56ebfafec1796ae`, one worktree and no
feature branch. Thirty-eight research/document-map files were copied to ignored
restrictive `.local/latency-program-20261026/pre-lp00-archive/` with a SHA-256
inventory, then verified again in the LP-00 worktree before restoring main.
Original diagnostic sources, extracts, ZIP and raw capture directories remain
unchanged. The approved plan receives a dated authorization banner; historical
investigation conclusions are retained.

Public research consistency verification: PASS, 8,260 observations, 126 retained
failures, 3,600 partitions and 395 native wait links. This is consistency evidence,
not native security acceptance or independent custody. Private verification also passed for all nine historical signed runs.
Final-head independent review is pending.

## Outcome boundaries

Historical full qualification remains 12,000 requests, protected/baseline p95
152.273248/8.784702 ms, G16 FAIL. No new latency result exists yet. Standard Linux
and independent storage remain unavailable as already recorded in Future Work.
No production source, locked requirements or thresholds change in LP-00.

## Rollback

LP-00 changes only documentation and measurement tooling. Stop any owned running
measurement, preserve its private failure evidence and verify exact fixture
cleanup before reverting. Previous deployable product source is the revision
above. No credential/schema migration is involved.

## LP-00 validation

[Redacted validation record](comparison/lp00-validation.json): native harness
smoke at `a57046c84399075480e6551e0a2c53971cdb29ec`, 24/24 measured requests and
96/96 total observations exact and complete; signed capture verified, source
unchanged, owned containers/networks removed and absence independently rechecked.
That earlier smoke preceded the build-tag cleanup correction and left its unique
tag behind; the tag was verified as an owned synthetic fixture and removed during
reconciliation (`chakravyuh-evidence:lp-a57046c843990754`, exact image ID
recorded privately).

[Earlier paired smoke](comparison/lp00-paired-smoke.json) and the
[final-head paired smoke](comparison/lp00-paired-smoke-final.json): two
reduced-count coordinator exercises measured `main`
`5e1822e36a76afd64a23b5e3c56ebfafec1796ae` against the tooling head in six
alternating steps. The earlier exercise ran at
`731e27a48d7ff2c43071d4e8089c6a67bdfab793`; after the review corrections the
final exercise ran at the exact executable revision
`4d954ad8aa8162e151ec06fce91682c4d102315c`. Both verified 6/6 steps, 144/144
planned measured requests with zero failures, unexecuted, unknown or not-started
attempts, and 576/576 total observations including first/warmups exact and
complete. Every signed capture matched its planned source, side, block, revision,
seed, topology, concurrency and workload contract; sources stayed frozen and all
run-unique build tags, containers and networks were removed. The final-update
record commit after the smoke changes documentation and the published summary
only; the worker and driver bytes remain the ones exercised.

Both revisions carry identical product source, so the observed step dispersion is
block variance at two requests per route/variant, not a speedup or regression.
This is harness validation: no latency, G16, security or acceptance verdict
exists. The full repository suite passed 436 tests; thirteen comparison tests
passed, including direct signed-step acceptance/rejection, timeout unknown-state
handling and signature/artifact tamper rejection.

Retained first unit attempt: 97 errors among 436 tests because the primary
engineer initially linked the worktree `.local` directory. Existing private-path
checks correctly refused that layout. Replaced it with a real private directory;
no product code/assertions changed. Corrected complete suite passed in 94.591 s.
Both outputs remain private. Known-secret scan covers staged text and decompressed
gzip against actual owned fixture credentials/private markers and DRONA key.
No known matches found; final scan repeats before push.

Self-review: no product source, policies, database schema or runtime budgets
changed. Historical measurement extracts and scripts remain intact; the evidence guide
now labels the earlier publication receipt explicitly and its guide hash is updated. New coordinator
and worker are versioned separately; no fast-denial improvement claim or
acceptance verdict is generated. LP-07 offered-load and full qualification
remain required. After the `a57046c` smoke, the worker, coordinator, tests and
records were corrected; the final paired exercise then ran at `4d954ad` with
those exact bytes (Git blob identity and SHA-256 recorded in its proof). Only
the seven documentation/record paths listed in the proof changed after that
run; no product input changed at any point.

## Independent review and corrections

PR45 review at `8ea0b70e2b5c7288467353b1819220571b0520ff`: designated Fireworks
DeepSeek through OpenCode, **PASS-with-non-blocking-findings**, 45 assistant
messages, 67 tools (read/grep/glob only). Export SHA-256:
`ea04ee8924473f2f7ace5d2e0bf090207be345d6531cf523f12ed696b59c8424`.
Exact final-head review remains required after these corrections.

M1/M2: label the immutable historical publication receipt and distinguish the
unsigned coordinator hash from signed worker provenance. M3/M4: require matching
workload contracts/distinct revisions, bind every signed capture to its planned
step and retain aggregate verified/unexecuted/not-started/unknown denominators.
M5/L1: directly test report generation and mark incomplete mixed summaries.
L2: strengthen public failure identity, cohort coverage and wait-link checks.
L3/L4/L8: remove unused observer privileges, use run-unique build tags with exact
ID-checked removal and require complete responses in block success counts.
L5/L6/L7: document absolute shared capture paths, reject self-comparisons, bound
coordinator step lifetime and preserve unknown state after a timeout.

Thirteen accounting/report/verification tests and the strengthened public/private
research verifier pass. The complete six-step coordinator exercise passed with
all six signed steps verified and exact cleanup, validating pairing and aggregate
reports only; it does not claim a speedup. Final-head independent review of the
corrected head is required before merge.

## Final-head review corrections (round two)

The first final-head review returned BLOCKED on three evidence-integrity findings;
no product-source or fixture-control defect was found. B1: the record claimed
signed-step-binding test coverage that did not exercise `verify_step`; direct
acceptance and rejection tests now cover side, block, revision, seed, count,
topology, concurrency, workload contract, planned/executed denominators, duplicate
and out-of-range schedules, and non-completed results, plus a real subprocess
timeout that preserves unknown state. B2: the proof relabeled native evidence to a
records-only head; the paired smoke is re-run at the final executable revision and
the proof states that revision exactly. B3: private research verification did not
link the signed plan to the manifest; it now checks the recorded plan hash, plan
revision/source inputs and manifest plan hash, and unsafe artifact/source path
names are rejected.

Non-blocking corrections: retained non-measured failures are reported separately
(`failed_non_measured`) instead of disappearing from aggregate failures; standalone
`report` rechecks measured identities against its signed schedule while remaining
distinct from coordinator step binding; the README states that worker signatures
are self-signed rather than independent custody; the historical smoke report links
its stale-tag reconciliation; the coordinator tolerates non-event stdout lines; a
zero-row worker result cannot be `COLLECTED`; images are removed by recorded ID and
rechecked absent; and `verify_research.py` accepts a frozen `--source-root` for
future historical checks. A `Future Work.md` entry records the frozen-checkout
prerequisite. Test count is now thirteen.

## Round-two review outcome

The second final-head review verified the B1 test coverage and the B3 private
plan-link checks, but returned BLOCKED because the supplied proof still carried
the earlier run's worker/driver hashes next to the final `4d954ad` revision. The
published final summary and the smoke's signed plan always recorded the correct
new hashes; only the private proof was stale. The proof is corrected to the
actual bytes (`worker 66ebe57d…`, `driver 0c781ddb…`), with Git blob identity
between the measured revision and the head for every executable file.

Remaining non-blocking follow-ups, recorded rather than silently dropped:
N-1 `verify_step` does not yet assert the expected retained first/warmup
observation count or per-cohort block count; N-3 no negative tests yet for the
private plan-link/name guards; N-4 `raw_directory` lacks the same path guard and
`safe()` uses `assert`; N-6 capture-level diagnostic errors are not surfaced in
step/aggregate summaries. N-2 per-step wording and N-5 provenance wording are
fixed in this commit. N-1/N-3/N-4/N-6 are comparison-tooling work that belongs
with LP-01, whose measurements depend on the stronger retained-observation and
capture-error accounting; they are tracked in `Future Work.md` and must be fixed
before any LP-01 cohort is accepted. They do not affect the LP-00 harness
validation result.

## LP-01 — OPA connection reuse

Owner PA-06 authorization; [paired measurement](comparison/lp01-comparison.json)
and [native connection diagnostic](comparison/lp01-connection-diagnostic.json).
LP-00 closed: PR45 merged at `d9ce8f2` after a three-round designated review
(final verdict PASS-with-non-blocking-findings at `ff3be9a`).

Implementation: `Policy` owns an endpoint/certificate-bound `HTTPSPool` (the
established Vault pool abstraction); every `decide` still sends the complete
input, requires a complete bounded response and revalidates the exact policy
revision inside the lease, so any failure closes the connection instead of
reusing it; pool waiting consumes the same absolute deadline as I/O; explicit
`close()` is registered in both servers and the fixture. No decision caching,
no metrics exception, no automatic replay. Eleven new transport unit tests
cover reuse with fresh inputs, revision/shape rejection without reuse,
connection-close handling, stale-socket discard, surplus/short/oversized
bodies and headers, deadline-bounded pool wait, concurrent independence and
closed-pool rejection. Full repository suite: 447 tests PASS.

Native evidence (real authorization fixture, both sides; this fixture builds
its product images from its own checkout, separately from the paired worker
builds; before measured at `d9ce8f2`, after measured at `c637b887` — the LP-01
head differed from the measured revision only in records/documents):
- 30 sequential authorized protected reads per side: all 200 with exact data.
- Authorizer→OPA accepted connections: 90 (3.0/request) before, 2 (0.067/request)
  after — transport reuse confirmed at kernel-counter level.
- Cross-scope reads denied 403×5 per side; OPA stopped mid-run: 503×3
  fail-closed per side; recovery to 200 on both sides.

Measurement (SUPERSEDED — see the correction below): this run was later found
INVALID as product-delta evidence because the comparison worker of that
revision rebuilt only services with compose `build` sections, so both sides ran
the shared pinned product image. The corrected re-run (frozen `5e1822e` vs
`5e68e03`, per-side builds) is the valid LP-01 record and shows protected p50
improving in all paired blocks; the original 7,200/7,200 execution, zero
failures and exact cleanup statements remain true of that run.

LP-00 review follow-ups N-1/N-3/N-4/N-6/M-1/L-1 were fixed in this component
before any cohort was accepted: retained first/warmup counts, block counts and
capture diagnostics are enforced by `verify_step`; the coordinator marks a step
verified only after all checks; `verify_research.py` raises explicitly, guards
`raw_directory` and carries a `--self-test` tamper-rejection mode.

Environment event PA-08: the shared Docker VM hit kernel mount-table exhaustion
(~99.9k leaked bind-mounts); two native attempts failed before the
owner-authorized cleanup (builder prune, stopped-container removal outside
Zavi/DRONA, and unmounting the orphaned VM mounts with owner approval). Both
failed runs are retained privately; owner decisions are recorded in
`pending_answers.md`. The leak accumulates ~100 mounts per fixture run and will
require periodic owner-run `wsl --terminate docker-desktop` (see
`Future Work.md`). One preservation miss is recorded: the private synthetic
fixture state of the removed LP-01 worktree (8 project directories) was not
archived before worktree removal; the signed captures, published evidence and
scanner coverage for all retained runs are unaffected (the scanner reports the
8 lost fixtures explicitly).

## LP-02 — operation lifecycle (atomic registration, fence-proof reuse, one terminal update)

Owner PA-06 authorization; crash table built before edits
([crash-table-lp02.md](crash-table-lp02.md)); [paired measurement](comparison/lp02-comparison.json).

Implementation (all three plan candidates): registration inserts the initial
operation context atomically before any downstream authority exists;
`fence()` returns an immutable operation-bound `FenceProof` that `close()`
reuses only on the same operation's successful path (errors, unknown or
foreign proofs force a fresh native fence); the terminal journal state and
`closed_at` are one checked atomic transition, idempotent under crash retry
and concurrent close. Vault one-use tokens, lock order, post-wait expiry,
evidence-before-output and the held execution guard are unchanged.

Native verification caught two real defects in the first implementation
(a `NameError`/`NotNullViolation` pair in `begin_operation` that silently
killed execution handlers, and a positional/string index error building the
proof) — both fixed and covered by focused lifecycle tests (thirteen
lifecycle tests total). Full repository suite: 460 tests PASS.

Native probes at this head: `resource_fault_probe` PASS (forged result, held
effect transaction, double reconciliation, concurrent revocation, capability
reuse denial, and the new row-1 crash recovery scenario:
`row1_crash_without_capability_completes_lifecycle`=TRUE,
`row1_recovery_emits_no_receipt`=TRUE), `session_probe` PASS,
`response_probe` PASS. The restart/recovery and lost-reply lineage checks
from the completed full-scale runs (executable state bound to `78e06a0` via
their recorded `source_inputs` hashes, phase complete) are all TRUE:
`trusted_executor_actually_restarted`,
`pending_handles_survive_executor_restart`,
`unresolved_dependency_operations_keep_revocation_pending`,
`dependency_recovery_confirms_only_actual_fenced_handles`,
`restart_never_revives_revoked_family`,
`restart_preserves_mutations_and_legitimate_decryption`, and all lost-reply
lineage checks. `resource_probe`
at full scale (1,000 samples × 100 trials) FAILED four of four runs on this
head; `main` passed twice earlier in the day and failed its latest run with
the identical all-or-nothing semantics (one run's result is unverifiable due
to log truncation): each failure is a single 503 (a 0.5-second pool-timeout
margin breach) inside ~12,477 observations, cascading to the probe's
all-or-nothing check semantics; all failed runs are retained privately with
their signed reports. The deterministic-on-this-head behavior
is recorded as a bounded limitation — it does not affect the paired
measurement's zero-failure result at concurrency one, and the pool sizes and
timeouts (locked runtime budgets) were not touched. Follow-up: root-cause the
pool-margin sensitivity before any LP-07 cohort (recorded in `Future Work.md`).

**Harness defect found and fixed (evidence integrity):** the comparison worker
only rebuilt services with compose `build` sections, so the authorizer and
business services ran the shared pinned `chakravyuh-evidence` image on BOTH
sides — the first LP-01 and LP-02 paired runs were invalid as product-delta
evidence (retained privately; the published LP-01 record is superseded by a
corrected re-run). The worker now builds every service pinned to the owned
product image per side, tagged `lp-<revision>-<run>`, removed by recorded ID.

Corrected measurements at exact executable revisions:
- LP-01 delta (frozen `5e1822e` no-pooling vs `5e68e03` pooling),
  [record](comparison/lp01-comparison.json): 7,200/7,200 verified, zero
  failures; protected p50 improved in all three paired blocks (−0.5 to
  −9.4 ms); p95 within block noise. Native connection diagnostic unchanged
  and valid: authorizer→OPA connections 3.0/request → 0.067/request with
  denials, OPA-outage fail-closed and recovery preserved.
- LP-02 delta (`5e68e03` vs `7831dafd12e4d432d2480eec07e87ca18bf864e4`,
  re-run after the review fixes so the measured bytes are the reviewed bytes;
  [record](comparison/lp02-comparison.json)): 7,200/7,200 verified, zero
  failures, sources frozen, exact owned cleanup; protected p50 improved in
  all three paired blocks (−4.0 to −7.0 ms) AND protected p95 improved in
  all three (−0.7 to −12.0 ms), with tight per-block variance; native
  `xact_commit` deltas fell by ~2,400 per step (≈3 fewer commits per
  protected request, matching the plan's "up to three fewer commit calls").

Still honest: these are small fixture deltas with real block dispersion, not
a qualified result; no G16, security or acceptance verdict exists. G16 remains
FAIL on the frozen original full benchmark. LP-07 offered-load qualification
and the concurrency-2/4 contention diagnostics remain required.

## LP-03 — SQL round trips in the guarded session path

Owner PA-06 authorization; crash table built before edits
([crash-table-lp03.md](crash-table-lp03.md));
[paired measurement](comparison/lp03-comparison.json).

Both plan steps were implemented because the first step's own measurement
justified the second (the plan's stated condition): after fusing the audit
context write and the expiry re-check, 12 of the remaining 27.5 `db.execute`
calls per protected request were still the four `_locked` reads (≈44% of the
remaining statements).

1. **Audit context fused into the decision INSERT.** `Registry.audit` writes
   the closed decision context with the same INSERT that creates the decision
   row, removing the trailing `UPDATE sessions.audit SET context=…`.
   Backward compatibility is preserved without a migration: callers with no
   context (session fixtures, `negative_probe`) keep the original five-column
   statement. `context jsonb NOT NULL DEFAULT '{}'` is declared in the
   bootstrap session schema so both fixtures share one audit shape, and the
   authorization fixture's `ALTER TABLE … ADD COLUMN IF NOT EXISTS` is now
   idempotent. Every supported fixture is freshly bootstrapped (bootstrap
   refuses existing state), so no existing database is migrated.
2. **One finite server-side live-lock read.** `sessions.lock_identity(p_digest
   text, p_exclusive boolean)` returns principal, role, session, family, epoch
   and the CSRF digest after doing the same live work in the caller's own
   transaction: credential→family identity lookup, principal `FOR SHARE`, then
   family `FOR SHARE`/`FOR UPDATE` in the unchanged principal→family order, and
   the enabled/epoch/state/expiry/revocation checks with `clock_timestamp()`
   after both lock waits. It raises SQLSTATE `28000` only for a deniable
   credential state; every other database error still propagates and fails
   closed. The CSRF digest comparison stays in Python
   (`hmac.compare_digest`). The function is `SECURITY INVOKER`, owned by
   `session_service`, pins `search_path = pg_catalog`, qualifies every object,
   uses no dynamic SQL, and is `REVOKE ALL … FROM PUBLIC` with `EXECUTE`
   granted only to `session_service`.

Not changed: the admission outbox and the long-lived output guard stay
separate, control and protected databases stay separate, no statement is
pipelined ahead of a permission result, and LP-03 adds no durable state.

**Local checks.** Full repository suite 470 tests PASS (ten focused
SQL-round-trip tests: single audit INSERT with/without context, one guarded
call, exclusive-vs-shared flag, missing row, `28000`→`Denied`, an accepted and
a rejected CSRF digest, and `OperationalError`/`LockNotAvailable`/
`QueryCanceled` *not* converted to denials). Native probes at the measured
head `f3f4e9d`: `session_lab core-verify` PASS (17 checks: credential expiry,
credential expiring **during a family lock wait** denied after the wait,
held-guard revocation, renew/revoke race, disable, restart, outage),
`authorization_probe` PASS (44 checks, including ten `lock_identity`
privilege-escape checks: `prosecdef=false`, owner `session_service`, pinned
search path, execute granted only to the service, an explicit non-null ACL
with no `PUBLIC` entry, a temporary schema-USAGE-only role denied at function
level with `42501`, a live positive control, and the `28000` denial), and
`evidence_writer` denied with `42501`), `resource_fault_probe` PASS,
`session_probe` PASS. The authorization fixture's own G16-style overhead
target still reports FAIL (fixture-only scope, unchanged from before this
component). The LP-02 full-scale `resource_probe` pool-margin gate remains
FAILED and was not re-adjudicated here.

**Measured (paired, `241ee9a` before vs `f3f4e9d` after).** Six serialized
steps, 7,200/7,200 requests verified, zero failures, zero unexecuted,
sources unchanged and exact owned cleanup verified. Protected p50 improved in
all three paired blocks (−11.5, −3.3, −2.7 ms) and protected p95 improved in
all three (−15.2, −13.0, −0.9 ms), while the matched baseline p50 moved by
−0.6, −0.1 and −0.2 ms. Aggregate `xact_commit` deltas fell by ~420–440 per
step in blocks 0–1 (protected and control alike) and by only ~60 in block 2;
LP-03 removes statements inside existing transactions, so that uneven
aggregate shift is reported, not interpreted as LP-03's own effect.

**Traced SQL cohort** (same revisions, 108-request traced captures,
diagnostic wrapper spans — not independent custody). Each measured protected
request aggregates its two handler spans (edge + execution), so the figures
below are per protected client request: `db.execute` 32.5 → 18.5 (−14.0,
−43.1%); median 32 → 18; p95 33 → 19. Client SQL time per request mean
14.69 → 10.43 ms (−4.26, −29.0%), p95 19.38 → 18.63 ms. `db.commit` per
request unchanged at 15.5. The counted change matches the edit: the four
`_locked` statements (54 identity-join, 54 principal `FOR SHARE`, 54 family
lock, 54 credential/expiry) become 54 function calls, the standalone expiry
query and the audit `UPDATE` disappear, and authorization audit rows move from
the five-column INSERT plus `UPDATE` to one six-column INSERT.

**Independent review (designated DeepSeek V4.1 Flash 1017, OpenRouter route
after PA-09; separate read-only session, shared GitHub account not treated as a
human reviewer). Round one at `899c56f`: PASS-with-non-blocking-findings, no
authority, caching, lock-order, post-wait-expiry, revocation-drain or
evidence-before-output weakness found. Round two at `2d8e287`:
PASS-with-non-blocking-findings, merge-ready as a component once its
documentation findings were corrected; no code change was required and no new
security finding was raised. Evidence beyond the reviewer-run checks:
primary-run suites and probes as recorded here and in the head proof;
independent-custody verification of the captures remains NOT TESTED. Its
round-one findings were addressed at `f3f4e9d` and in this record:
the per-request denominator above was corrected (the earlier "16.25 → 9.25
per protected request" divided by 36 handler traces instead of 18 requests;
ratios were unchanged, absolute figures were understated two-fold); the
plan's missing native "credential expiry while blocked" regression was added
to `session_lab core-verify`; the crash table's before-edit columns and the
principal-missing classification were corrected; the function-level denial
check and the non-vacuous PUBLIC-ACL assertion were added to
`authorization_probe`; the test pins `OperationalError`, `LockNotAvailable` and
`QueryCanceled` as non-denials; and the discarded runs are recorded below.

**Publication scan.** 15 files, 4,181 known owned values, 129 owned fixtures
(23 lost with removed worktrees, recorded), zero *new* matches. One literal
match is the public role label `business-admin`, already published on `main`;
the scan now separates "already on the base branch" from new material instead
of failing on a pre-existing label.

**Residual review findings accepted (non-blocking, recorded).** The
expiry-during-lock-wait check proves a real family lock and a post-commit
re-read but does not itself assert `pg_locks`/`pg_blocking_pids` evidence that
the guard was actually blocked for the whole hold; strengthening it is
deferred to the next probe change (it would alter the measured source hashes,
so it is not folded into this component). The crash table's
programmer/schema-error row is correct by construction (`ProgrammingError` is
not caught by the narrow `28000` handler) but is not unit-pinned. The
one-statement guarded read now spans both lock waits under a single
`statement_timeout`/`lock_timeout` budget instead of one budget per statement;
failure remains fail-closed and no availability regression was observed, but
the semantic difference is unmeasured. All three are low severity and do not
affect authority or the published claim.

**Discarded or superseded runs (retained privately, no result used).** (a) An
interrupted first LP-03 paired attempt stopped during fixture startup at
`6a96059` (setup-window failure, cleanup verified, zero owned
containers/networks). (b) A probe invocation was launched without its working
directory, so it executed `main`'s probe at `241ee9a` instead of the branch
head; its output is labelled WRONG-CWD and no check of it is cited. (c) A
code-revision step (`eef3c3f`) was measured first (7,200/7,200 verified), then
superseded and re-measured at the final code revision so that the published
numbers match the reviewed bytes. (d) One `authorization_probe` run at
`410d790` failed on a probe-side cleanup bug (`DROP ROLE` before revoking the
schema privilege); the probe was corrected and re-run, and the graded result
comes only from the corrected head.

Still honest: this is a fixture-only paired delta, not a qualified end-to-end
result, and no G16, security or acceptance verdict follows. G16 remains FAIL
on the frozen original full benchmark and full acceptance remains INCOMPLETE;
LP-07 offered-load qualification and the concurrency-2/4 contention
diagnostics are still required.

Provenance of the measured bytes: the probes and both measurement cohorts run
at `f3f4e9d`. Later commits in this component must touch only `docs/`,
`IMPLEMENTATION_PLAN.md`, `LIMITATIONS.md`, `pending_answers.md` and
`Future Work.md`; verify with `git diff f3f4e9d <head> -- chakravyuh runtime
policy tests .dockerignore uv.lock`, which must be empty.

## LP-04 — isolated Vault lifecycle experiment, 27 October 2026

LP-03 merged as PR48 at `8946d36`. The next component is isolated research,
not product protocol adoption. See [dossier](lp04/decision.md), [pre-edit crash
table and reproduction](lp04/README.md), and [verified results](lp04/results.json).
No product runtime imports the prototype; the normal Docker image excludes it.

Final executable/harness head `bc96b685af3cd229407f6c2e8903bac71537cf40`:
37 native checks PASS, 382/382 measurements successful, zero failed/unexecuted,
five 30-second lifetimes crossed over 155.314 seconds, source unchanged, zero
open inventory and verified exact fixture cleanup. Capture:
`lp04-a59e8504fea64982abac11e7d51c3005`. All earlier attempts, including the
readiness failure with 50 not-started attempts, remain retained and are listed
in the dossier. The corrected capacity check proves existing-family continuity;
the expiry check records actual native blocking and query-start/expiry/release
timestamps. Earlier assertions did not establish those two stronger properties.

Repeated-use component credential cost, including allocated terminal retirement,
was 3.558 ms mean versus 47.721 ms for the one-use reference. Low-rate encryption
p95 was 204.18 ms and first new-family encryption p95 115.51 ms. These are
component cohorts with 30 samples per block/action/variant, not the six-route
product comparison or a 10–30 ms qualification. The copied reusable decrypt
token worked with an app/decoy certificate on a reachable test endpoint and was
denied after native family closure. This is the explicit PA-07 security delta.

Validation: 470 existing repository unit tests PASS in 103.446 s with unchanged
product/test files; 15 focused prototype/verifier tests PASS; signed capture,
artifact and denominator verification PASS. Post-run audit extraction is labelled
separately from signed capture provenance. Publication requires known-secret
scan and designated `openrouter/deepseek/deepseek-v4.1-flash-1017` review of the
exact final pushed head. Record final review/audit/head in the PR conversation;
do not infer that the earlier LP-03 review covers this component.

PA-07 remains OPEN. Full HTTP/native-effect/output/response-broker/backup/network
integration and required containment trial counts are NOT TESTED. G16 remains
FAIL, LP-02 pool-margin gate FAILED, full product acceptance INCOMPLETE.
Protocol-preserving LP-05/06 and honest LP-07 qualification remain authorized.

LP-04 first designated review at `c66b2e3` was BLOCKED. Corrected native proof
at `bc96b68` adds stolen decrypt scope/replay controls, exact capacity refusal
with unchanged native mint/inventory counts, durable denial, registered-operation
drain and stricter capture checks. All 37 checks and 382 measurements passed;
a new final-pushed-head review is pending. The reviewer assesses high residual
risk conflicting with locked §17.1, §22.2/4–5, §23, §24
BO-DECRYPT-PATH/BO-ROTATED-CREDENTIAL, §25 and D06/D07. Ordinary PA-07 approval
is insufficient: reject reuse under the present scope or obtain an explicit
versioned scope decision naming the accepted exposure and affected outcomes.
The one-use default applied at that stage; LP-04 reuse later merged as PR52. See
the [dossier](lp04/decision.md).

## LP-04 closure and LP-05 measured result — 27 October 2026

PR49 research merged at `07b1637`; final designated head `102d1a7` was approved
for research only, DO NOT ADOPT under locked scope. Exact review/audit and
cleanup are recorded in IMPLEMENTATION_PLAN and the PR49 final review comment.
PA-07 was later reversed by the owner and LP-04 merged as PR52; this sentence is
historical.

LP-05 product `2c590a1`, measurement harness `00370e9`, from main `07b1637`:
489 unit tests, 14 comparison tests, native 132 Pressure/44 authorization/25
resource-fault/83 reduced-resource checks PASS. C1 paired comparison 7,200
measured successes, 432 first/warmups without failures; protected p95 reductions
11.588/8.118/13.827 ms, still 117.5–120.5 ms. C2/C4 diagnostic 3,600 attempts
retain 2,800 successes/800 HTTP 429s and 864 successful first/warmups. One C2
refusal occurred on old main; candidate C2 passes 450/450. Source/signature/
artifact/owned cleanup checks pass for all completed captures.

[LP-05 contract and detailed disposition](lp05.md) links per-route percentiles,
resource counters, failures and the incomplete first comparison. Five route/
block p95 increases remain visible. The original failed startup and earlier
Pressure failure are preserved. This component still requires designated
final pushed-head review; full qualification and all existing failed gates
remain unchanged. Review provenance belongs in the final PR conversation.


## 27 October 2026 — owner reverses LP-04 disposition

PA-07's initial rejection was explicitly reversed: prioritize speed and pursue
the discussed 30-second scoped Vault service-token reuse. Keys remain in Vault.
The [v1.2 scope amendment](../../CHAKRAVYUH_Credential_Reuse_Amendment_v1.2.md) records
the precise stolen-bearer replay exception, original-gate conflicts and required
integration proof. This paragraph is historical: scope review (PR51) and the
integrated implementation (PR52) are merged.

LP-05 PR50 merged as `6ed6d8e` after final-head approval of `5896121`.
[Final review/audit](https://github.com/AxeH666/Chakravyuha/pull/50#issuecomment-6443152888):
42 assistant messages, 37 read/25 grep, no glob, shell, edit, delegation or scope
violations. Primary executed checks; reviewer assessed supplied proof. Private
worktree archive verified 51,723 files / 2,447,549,941 bytes, one symlink and
metadata for 18 inert sockets. Merged branch/worktree removed, main verified.

LP-06 was later refreshed onto merged main and is PR53; the unmerged statement
is historical.
Its 19 focused harness tests passed. Reduced smoke at `9b72a59` failed before
any workload request because an Engine stats identity assertion rejected the
response: 0/40 planned, INCOMPLETE. Signed capture/source freeze and exact owned
container/network/build-tag cleanup passed; marker absent. Capture
`capacity-36637ef7ec444c649bc6c7f884fc6d92` and private fixture state are retained.
This is a harness failure, not a capacity measurement or product regression.
LP-06 was later refreshed and is PR53; LP-07 remains unexecuted.
G16 FAIL, LP-02 pool-margin FAILED and full v1.0 acceptance INCOMPLETE remain.


27 October2026: scope amendment PR51 merged as `9e7a6a6` after designated review
of `5c9af96`; three private proof files archived/hash-verified and merged branch/
worktree removed. The integrated reusable path then merged as PR52 (`dd5062d`);
the [integration record](lp04/integration.md) carries the scope conditions and
final evidence. Full v1.0 acceptance remains INCOMPLETE.
## 27 October 2026 — LP-04 decision closed; LP-05 merged; LP-06 active

Historical note: this pre-reversal PA-07 rejection is superseded by the owner's
explicit reversal and merged amendment v1.2 (PR51). LP-04 integration merged as
PR52. The former rejection text is retained only as history.

PR50 merged as `6ed6d8ee5a4f46af4b8f023425360634083d5eb7` after designated
final-head approval of `5896121aeb33f2003faa659b0c28b2c5734992b1`.
The [final review and audit](https://github.com/AxeH666/Chakravyuha/pull/50#issuecomment-6443152888)
record 42 assistant messages on the PA-09 model, 37 read/25 grep calls, no glob,
shell, edit, delegation or scope violations. The primary executed verification;
the reviewer assessed supplied evidence and accepted the bounded limitations.
The clarified V1–V4 conditions were satisfied with separate product `2c590a1`
and comparison-harness `00370e9` anchors. Earlier pending-review text is history.

Private worktree state was archived and SHA-256 verified: 51,723 regular files,
2,447,549,941 bytes, one preserved symlink and metadata for 18 inert Unix sockets.
Exact owned container/network absence was checked. Main is clean; the merged
remote/local feature branch and worktree were removed. LP-06 begins from that
merge to assess finite trusted CPU allocations against mixed-principal demand.
The finite quota comparison is now complete (PR53); no product quota change is
claimed. G16 remains FAIL, full
acceptance INCOMPLETE, and LP-02 pool-margin/LP-07 qualification remain open.
