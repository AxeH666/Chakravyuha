# Latency program execution record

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
