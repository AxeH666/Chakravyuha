# PR #28 initial review and remediation

Designated DeepSeek V4.1 Flash 1017 initially returned
**PASS-with-non-blocking-findings** for
`69c341100741e9a582beb4d13c50b0de3b9a9c97`.
[Full review and author disposition](https://github.com/AxeH666/Chakravyuha/pull/28#issuecomment-6402301079).
This is not approval of later remediation. No merge occurred at that head.

The author independently reproduced retention of uppercase-hex and URL-safe
base64 echoes using only a synthetic key. That new-at-rest-sink defect is treated
as blocking for live use despite the initial verdict. Both failed cases remain
in `docs/evidence/drona-receipts-redaction-before.json`; no real key was exposed.
The correction covers mixed/upper hex, standard/URL-safe base64 and omitted
padding. It does not claim detection of arbitrary encodings or unknown secrets.

Additional review follow-ups implemented for revalidation:

- N1: actual localhost valid-response / failed-final-write fixture, preserving
  a spent/pending row after reopen and returning analysis unavailable.
- N2: native input fingerprints now include test Python sources. Earlier
  artifacts retain their historical narrower fingerprint scope.
- N3: reopen the original receipt DB and verify decoded redacted narrative text.
- N4: importable tests package and qualified sibling import.
- O4: every new reservation requires bounded JSON request bytes. No new
  receipt-less reservation path; older missing records stay unknown.

The review's bytes/4 token estimate is not a worst-case spend bound and is
rejected as a justification for omitting accounting. The paid runner still
requires approved rate/cap handling and complete signed corpus evidence. Owner
PA-01 approval exists in the session; a new approval from the reviewer is neither
needed nor sufficient to authorize spending. No paid DRONA call has occurred.

Exact final-head review and regression evidence remain required. Existing capture
bounds (oversize/partial-worker response loss, unknown billing, local custody)
remain disclosed in `docs/drona-receipts.md`; they are not security acceptance.
