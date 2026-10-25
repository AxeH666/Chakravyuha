# PR14 independent review — exact pushed head `de0f8a5`

- **Reviewed commit:** `de0f8a5c9604489c6f68b5fbb389e183f98508e2`
  (base `0b8ac5409cd1655e686cce98a61ed60120dc6dd1`, branch `feat/14-hall-of-mirrors`)
- **Reviewer:** independent reviewer agent running DeepSeek V4.1 Flash 1017
  (`fireworks-ai/accounts/fireworks/routers/deepseek-v4p1-flash-1017-spot`,
  `chakravyuh-reviewer`), per owner direction of 25 October 2026
  (OpenRouter retired as the review path).
- **Review request retained:** `.local/review-requests/pr14-de0f8a5c9604-20261025-072315.md`
  (ignored restrictive storage).
- **Prior reviews:** initial review at `4f3d341` (REQUEST CHANGES: R14-01/02/03)
  and second review at `9266372` (`docs/reviews/pr14-independent-second-review.md`,
  R14-04/R14-05, allowed progress with attributed local deltas).

## Verdict: PASS-with-non-blocking-findings

No blocking security or correctness defect found in the reviewed delta. Prior
blocking findings R14-04 and R14-05 are genuinely fixed, and no check was
removed, renamed, padded or weakened. Findings R14-06/07/08 (all non-blocking)
were corrected after the review and re-verified; see the disposition section.

## Disposition of the platform finding (EA-01)

DOCUMENTED BOUNDED LIMITATION, not a defect — concur. In-container
`SIGSTOP`/`SIGKILL` to container PID 1 being silently ignored is documented in
`LIMITATIONS.md` (PR14 section) with a bare `python:3.12-slim` reproduction
that exonerates repository code, plus `SIGSTOP`-on-non-init and `ptrace`-EPERM
observations; standard-Linux re-validation is carried in `Future Work.md`
(FW-01, PR25). Fixture 1's replacement keeps the two check names and meanings,
and the tmpfs marker prevents claiming a worker-won attempt as a hostile drip.

## Prior blockers

- **R14-04 — closed, both directions.** Root cause removed: `/ingress` mounted
  read-only (`chakravyuh/trap_lab.py`, `writable=False`); decoy run records
  errno 30 for file/symlink/chmod with a tmpfs positive control. Defence in
  depth: the stop path no longer depends on mutable ingress readiness —
  `world_lab.require()` reads only the read-only `world.json`; `trap_lab`
  observe/profile no longer stat the ingress directory; ingress privacy is
  still enforced on the request path and at creation;
  `owner_directory_mode_fault_cannot_block_stop` (operator-side chmod 0777 →
  `RUNTIME_STOP_VERIFIED`) passes at head.
- **R14-05 — closed.** `os.umask(0o077)` spans `bind()` and is restored in
  `finally`, then `chmod 0600`; the owner-created endpoint is never
  group/other-reachable; the connection check was not weakened.
- R14-01/02/03 remain intact at head: absolute `Deadline` across
  connect/headers/body, inode-pinned/O_PATH no-follow connect plus owner-listens
  reverse transport, and decoy-slot restriction with exact creation-attempt
  label cleanup.

## Findings raised at `de0f8a5` and their corrections

- **R14-06 (NON-BLOCKING) — corrected.** `docs/hall-of-mirrors.md` described
  the decoy ingress mount as "a private writable directory", contradicting the
  read-only control that closes R14-04. The document now states the read-only
  ingress mount as a security claim.
- **R14-07 (NON-BLOCKING) — corrected.** Published evidence citations pointed
  at earlier-fingerprint runs (`pr14-world-self`, `pr14-world-corrected`,
  `pr14-world-faults-self`, `pr14-trap-corrected`, `pr14-trap-regression`).
  The exact-head reports are now published as `docs/evidence/pr14-final-world.json`,
  `pr14-final-world-faults.json`, `pr14-final-trap-faults.json` (source
  fingerprints match `de0f8a5`); citations, check counts (16 hostile-world
  checks, not 12) and status lines in `docs/hall-of-mirrors.md` and
  `IMPLEMENTATION_PLAN.md` were updated. Intermediate reports are retained as
  history, not head proof.
- **R14-08 (NON-BLOCKING) — corrected.** The fixture-1 marker
  `/work/hostile-accepted` was never cleared between attempts, so a stale
  delivery proof could in principle classify a later slow attempt as hostile.
  `chakravyuh/world_fault_probe.py` now removes the marker before each attempt,
  so hostile classification can only rest on that attempt's delivery evidence.
  Affected suite re-run after the change; see evidence below.

Observations recorded by the reviewer (no action required to merge):
O14-01 `trap_lab.reset` is destructive-then-failing for world manifests;
O14-02 `world_lab` cleanup `finally` can skip `os.close` and mask the cause;
O14-03 peer identity is uid/gid only — by design for this PoC (per-session
admission is PR15); O14-04 observer event log hard-capped at 4096 (fail
closed); O14-05 `world_lab.enable()` ordering can leave a half-initialised
project on mid-way failure.

## Positives confirmed

- No check removed, renamed or weakened; four checks added → 16 hostile-world
  checks; `world_probe.py` byte-identical to the pre-fix PR14 head (122 checks,
  unchanged thresholds).
- Locked specifications untouched; `contracts/acceptance-v1.json` pins match
  retained independent inventory evidence; locked-text/threshold unit guards
  pass (138 unit tests OK).
- No committed secrets; synthetic world `api_key`s are seed-derived and not
  linked to any real service.
- Synthetic/real separation matches spec §§5–6, 17.4 and D04/D05 for the PR14
  slice; routing/composition remain PR15/16.

## Post-review corrections and re-verification

After the review, corrections for R14-06/07/08 were committed on top of
`de0f8a5` as `ef0b40a59098537b4b7c3ec37f1d7c7ec3199d43`. `chakravyuh/world_fault_probe.py`
(R14-08) is the only executed source affected; its suite was re-run at the
corrected source (PASS 16/16 with fresh marker evidence). Documentation-only
changes (R14-06/07) need no re-execution. The reviewer's
PASS-with-non-blocking-findings verdict explicitly conditioned merge readiness
on exactly these corrections.

## Final-head delta re-review (`de0f8a5..fa93012`) — DeepSeek V4.1 Flash 1017 reviewer

A second independent review of the delta at pushed head
`fa930120de88e6a9b4b3671d2bd7fc88ee65725a` returned REQUEST-CHANGES with no
security or correctness defect: it confirmed R14-06 and R14-08 correctly fixed
and not weakened, the tooling secret-safe, and the AGENTS.md↔contract pin
consistent, but required completion of R14-07's evidence traceability (findings
F1 stale timing citations, F2 two reports still fingerprinting the
pre-correction `world_fault_probe.py`, F3 final head not recorded in the
ledger) plus observations O14-06/07/08/09/10.

Applied corrections:
- F2 fully closed by regeneration: `world_probe` (PASS 122/122) and
  `trap_fault_probe` (PASS 12/12) were executed while the working tree was at
  source head `fa93012` and committed in `fc14365` (execution precedes the
  record commit that publishes them — no post-run hand-editing). The published
  `pr14-final-world.json` and `pr14-final-trap-faults.json` fingerprint the
  corrected `world_fault_probe.py` (`3b296f3c…`), matching the head-run
  `pr14-final-world-faults.json`.
- F1/F3 closed: timing citations updated to the published report's values
  (3,027.96 ms / 5,006.26 ms) and the final head recorded in
  `docs/hall-of-mirrors.md` and the `IMPLEMENTATION_PLAN.md` ledger.
- O14-06: the overstated re-verification sentence above was corrected.
- O14-07: `IMPLEMENTATION_PLAN.md` now notes the current pinned AGENTS.md
  fingerprint (`479701d8…`) superseding the historical `d80e031a…` paragraph.
- O14-09: both `tools/` scripts gained a best-effort secret-pattern scan that
  aborts a `--direct` external send when the prompt contains suspected secret
  material. O14-08 and O14-10, recorded here as observations for PR15's
  session-admission work:
  - **O14-08** — the R14-08 marker-clearing behaviour has no deterministic
    demonstration: the recorded run won the accept slot on attempt 1, so no
    stale marker existed to clear, and no test pre-seeds
    `/work/hostile-accepted` to prove the clearing step decides a hostile
    classification. Code is correct; effect-level evidence is absent.
  - **O14-10** — `world_fault_probe.py` verifies marker existence via
    `test -f`, not its `delivered` content; low risk because the marker is
    cleared before each attempt and only the hostile peer writes it, but a
    content check would remove the ambiguity.

### Correction and record commits

- Corrections prescribed by the `fa93012` REQUEST-CHANGES round: `fc14365c27a9d87b315cc710a0af1c60b1c4f494`
  (`git diff --name-status fa93012..fc14365` touches exactly:
  IMPLEMENTATION_PLAN.md, docs/evidence/pr14-final-trap-faults.json,
  docs/evidence/pr14-final-world.json, docs/hall-of-mirrors.md,
  docs/reviews/pr14-independent-final-head-review.md,
  tools/edge_case_debug.py, tools/independent_review.py — no enforcement
  source, no tests, no locked specifications).
- Ledger verdict-accuracy fixes from the follow-up review round plus this
  verdict record: `1856cabe9448ab05c3ab518e71febf38f630d134` — the exact head
  the final APPROVE-MERGE reviewed; merged into `main` by fast-forward (remote
  `main` verified at the same hash before and after merge).

## Final verdict (DeepSeek V4.1 Flash 1017 reviewer, third round)

**APPROVE-MERGE at `1856cabe9448ab05c3ab518e71febf38f630d134`** (remote
`origin/feat/14-hall-of-mirrors` verified equal before merge; merged into `main`
by fast-forward, remote `main` verified at the same hash, feature branch deleted
remote+local, stale refs pruned). The reviewer confirmed: no blocking finding;
both prior record-accuracy defects fixed; no `APPROVE-MERGE` claim existed in
the tree before this verdict; check counts (16 hostile-world, 12 legacy-trap,
122 world) verified against the published reports; the corrected-probe
fingerprint `3b296f3c…` verified identical across all three final reports.
Merge-record conditions (N1 stale-head phrasings, N2 final-head hash, N3 F3
closure, N5 O14-08/10 content, N6 verdict scoping, N7 derivation precision, N8
report provenance) are applied in the post-merge documentation commit. The
reviewer's disclosed limits: no shell in the reviewer sandbox — the
`git diff --name-status fa93012..fc14365` and `fc14365..1856cab` path captures
were author-run and the remote equality was re-verified locally with
`git ls-remote` immediately before merge.

## Scope of this verdict

The `de0f8a5` round's PASS-with-non-blocking-findings approved the PR14
component subject to corrections; the final APPROVE-MERGE above approves the
component at the merged head. Neither is a product scorecard PASS: full product
acceptance, native-Linux validation, independent custody and the PR13
availability limitation remain incomplete per `LIMITATIONS.md`, `Future Work.md`
and the locked v1.0 gates.
