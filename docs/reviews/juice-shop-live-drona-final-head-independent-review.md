# Live DRONA final-head independent review — 17 November 2026

Reviewer: separate reviewer agent (session `ses_e17289a40ffeby52rsQjSjACdu`),
not the author. Two rounds are recorded here: the first review of the final
pushed head `32cb427`, and the re-review of the corrected head `56cf5aa`.

Verdicts: **PASS at `32cb427579220b2ea6a0f7fb0bb0a07967a33d3d`** with no blocking
findings, and **PASS at `56cf5aab2d02a4dc24a70388efe1846110e09980`** after the
documentation-accuracy corrections.

## Why this round existed

The earlier [second independent review](juice-shop-live-drona-second-independent-review.md)
returned PASS at `13115a3`. The branch then advanced to `32cb427` with the
recording outcome and review-provenance commits. Repository rules require review
of the exact final pushed head, and approval of `13115a3` is not approval of
later commits, so the delta `13115a3..32cb427` was reviewed separately.

## Round 3 — `32cb427`

The reviewer's shell was denied, so it verified the head from Git metadata and by
reading every changed file. It confirmed the local and remote refs both read
`32cb427`, the branch reflog contained only the expected commits, the delta
touched only the eight documentation/evidence paths, and the round-3 withholding
gates were still present in `chakravyuh/thirdparty_analysis.py`,
`chakravyuh/threat_radar.py`, `chakravyuh/exhibition_thirdparty.py` and
`chakravyuh/exhibition_live.py`.

It reconciled every published number against the retained private evidence
(`.local/visual-demo-20261117-live/qa/verification.json`, the session
`ready`/`release`/`recording-launch-proof` records, the raw run report in
`prepare.log`, and three extracted video frames): attempt 218, HTTP 200, tokens
1,495/720/2,215, cost 756,985 nano-USD against an 8,000,000 nano-USD reservation,
ledger 218 attempts / 1,744,000,000 reserved / no halt, two of two native checks,
zero remaining owned containers/networks, and the video hash, dimensions,
frame rate and duration. It found no overstatement of containment, no claim of
verified billing, no relabelled review-only outcome, and no secret or private
path in the published evidence.

Nonblocking findings raised at `32cb427`:

- **N-1** the published video hash was recorded against the raw capture filename,
  not the published filename.
- **N-2** "narrative retained privately" was imprecise: the signed view serves the
  narrative to the authenticated local dashboard; it is not published in the
  repository.
- **N-3** "provider-reported cost" is rate-derived locally from provider-reported
  tokens.
- **N-4** the second reviewer-authored record was edited inside the recording
  delta; reviewer-authored files should stay byte-stable.
- **N-5** a commit message cited an unnamed "final-head review" with no record.
- **N-6** the summary published check counts without the check names, and the
  `source_dirty` provenance was unstated.
- **N-7** the recorded focused-suite command omitted `tests.test_exhibition_live`.
- **N-8** the video verification tooling is private and git-ignored, so video
  claims cannot be re-derived from the repository alone.

## Round 4 — `56cf5aa`

The author corrected N-1, N-2, N-3 and N-6 without changing any measured value,
and recorded the disposition of all eight findings in `Future Work.md`. The
reviewer re-read the six changed files and confirmed:

- the published hash is now bound to both the published filename and the raw
  capture file, with both digests equal;
- the narrative is described as served to the authenticated local dashboard and
  not published in the repository, with `narrative_verified` identified as a
  standing caveat rather than a per-run result;
- cost is described as rate-derived from provider-reported usage;
- the two native check names, the broker-decision basis and the `source_dirty`
  provenance are published;
- every measured value is unchanged from `32cb427`;
- N-1/N-2/N-3/N-6 are marked resolved, N-4/N-5/N-7/N-8 retained as nonblocking
  with status and prerequisites, and N-a/N-b/N-d still deferred rather than
  dropped;
- no containment claim, no verified-billing claim, no secret and no private path
  was introduced, and full V1 acceptance remains INCOMPLETE.

Remaining nonblocking findings at `56cf5aa`: NB-1 (the final-head review record
was forward-referenced before it existed — resolved by this document), NB-2
(`source_dirty` is runner-computed, not an independently signed fact — reworded),
NB-3 (the 118-test run now records its revision), NB-4 (status/prerequisite lines
added per finding), and NB-5 (unrelated pre-existing wording outside this PR).

## Primary-executed verification (not run by the reviewer)

The reviewer's environment denied shell in both rounds. The following were run by
the primary engineer at `32cb427` and are recorded here as primary-executed
evidence, not as reviewer-executed checks:

- `git rev-parse HEAD origin/feature/juice-shop-live-drona` — both
  `32cb427579220b2ea6a0f7fb0bb0a07967a33d3d`.
- `git status --porcelain` — empty.
- `git diff --name-status 13115a3..32cb427` — only `Future Work.md`,
  `IMPLEMENTATION_PLAN.md`, `LIMITATIONS.md`, `docs/README.md`,
  `docs/chakraview-threat-radar.md`, the recording summary, the second review
  record and `pending_answers.md`.
- `git diff --check 13115a3..32cb427` — exit 0.
- `node --check web/app.js` — exit 0.
- Focused suite including `tests.test_exhibition_live` — 118 tests OK.
- `sha256sum` of both video files — both
  `e669197477eedb431a5bf22cf87eea498a3a270733a496914e32c93731d323ce`.
- Read-only ledger query — 218 attempts, 1,744,000,000 nano-USD reserved, no halt;
  attempt 218 finished, HTTP 200, 2,215 tokens, 756,985 nano-USD.
- `ffprobe` on the published file — 1920×1080, 30/1, 80.866 s.

## What the reviewer did not verify

No shell, test execution, Docker/native run, browser probe, video hashing or
decoding, sqlite query, standard Linux validation, independent custody or live
provider call. The reviewer read files and three extracted video frames. The
video hash binding, the 118-test run and the `ffprobe` output rest on the
primary-executed evidence above. Live-model output quality beyond this single
call, standard Linux portability and independent custody remain **NOT TESTED**,
and full locked v1.0 acceptance remains **INCOMPLETE**.

The final documentation-only head confirmation after this record is recorded on
PR #97 before merge; this review is not approval of unreviewed later source
changes.
