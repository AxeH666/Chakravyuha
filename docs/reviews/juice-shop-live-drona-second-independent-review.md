# Live DRONA review — PASS round, 17 November 2026

Independent reviewer: separate Codex reviewer agent (session
`ses_e174f5059ffe9QS2MPTKOQCE7z`), not the author.
Exact pushed head: `13115a36555f629743b4bb902c041f26f12543d3`.
Verdict: **PASS**, ready to merge at exactly this head.

## Review history (three rounds)

This is the second reviewer-authored record but the third review round. The
earlier rounds are retained:

1. `84be482b051cf9ba27f1fc0b791fe26cc32e236c` — **BLOCKED**. Unsafe provider
   text reached the signed observer/UI after a rejected scan. Record:
   [initial independent review](juice-shop-live-drona-initial-independent-review.md).
2. `37f9c7f` — **BLOCKED**. A zero-match scan with an unverified receipt still
   returned the provider narrative and recommendations, which were signed and
   displayed. No separate reviewer-authored record was retained for this round;
   its finding and correction are summarised in
   [the self-review](juice-shop-live-drona-self-review.md). This missing
   reviewer-authored record is a retained provenance gap, not a pass.
3. `13115a3` — **PASS** (this record).

## Blocking finding from round 2 — closed

The first review BLOCKED `37f9c7f` because a zero-match secret scan with an
unverified receipt still returned the provider narrative and recommendations,
which were signed into observer evidence and shown in the radar UI. The
correction at `13115a3` closes this at three gates:

1. `chakravyuh/thirdparty_analysis.py`: `assess` withholds text whenever the
   receipt is not verified, not only when the scan is nonzero/unknown.
2. `chakravyuh/threat_radar.py`: `projection` replaces unverified live analysis
   with fixed unavailable text and empty recommendations/evidence/requests
   before signing, so `events.json`, the export and the view cannot contain it.
3. `chakravyuh/threat_radar.py`: `view` sanitises again as defence in depth.

The reviewer traced the verified, nonzero-scan, unknown-scan, scan-raising,
unverified-receipt and missing-analysis cases. Verified live analysis still
publishes its narrative; offline fixture behaviour is unchanged; the foothold,
treasury, broker and verification stages are untouched; authorization,
accounting and enforcement boundaries remain intact.

## Nonblocking findings (not merge blockers)

- N-a: the withheld branch leaves `status`, `narrative_verified` and
  `recommendations_are_authority` as supplied. The real producer sets
  `analysis_unavailable`, so no current leak; normalise for defence in depth.
- N-b: the withhold decision keys on `analysis.mode == LIVE_PROVIDER`; a live
  analysis labelled otherwise would not be withheld. Not reachable in the
  current producer; harden in the next touch.
- N-c: `drona` becomes `LIVE_PROVIDER` whenever a receipt exists, even if
  unverified. The radar warning and analysis mode correctly say unverified.
- N-d: the export test asserts the unverified narrative is absent but not the
  recommendation action/evidence ID. The code is correct; strengthen the test.
- N-e: the scan-raise case is unit-tested at the adapter but not at the runner.
- N-f/N-g: malformed captures fail closed; a pre-fix signed capture would still
  return its unverified text through `/report` (no such real capture exists).
- N-h: `web/app.js:113` still labels a non-offline/non-live status
  `ANALYSIS ONLY`; the DRONA panel says unverified.
- N-i/N-j: self-review wording and the missing committed record of the
  `37f9c7f` BLOCKED round.

The reviewer recommended addressing N-a/N-b/N-d in the next touch of this
component rather than blocking the PR.

## Verification evidence

The reviewer's environment denied shell, so it verified the head from Git
metadata and reviewed the code and test assertions line by line. The primary
engineer executed at this exact head:

- `git rev-parse HEAD` = `git rev-parse origin/feature/juice-shop-live-drona`
  = `13115a36555f629743b4bb902c041f26f12543d3`; `git status --porcelain` empty.
- Focused suite: 83 tests OK.
- Exhibition regressions: 47 tests OK.
- `node --check web/app.js` OK; `git diff --check 3bc4351..13115a3` OK.
- The first reviewer's leak program now passes both parts: scan-raise withholds,
  and zero-match-scan-with-unverified-receipt withholds from the signed capture
  and view.

## What the reviewer did not verify

No test execution, Docker/native run, browser probe, standard Linux validation,
independent custody or live provider call. Live-model output quality and the
recorded video remained NOT TESTED at review time; the live-model limitation is
a documented bounded limitation under the owner-approved progress rule, not a
pass. Full v1.0 acceptance remains INCOMPLETE.
