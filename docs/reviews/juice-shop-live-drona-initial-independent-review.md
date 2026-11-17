# Initial live DRONA review — 17 November 2026

Independent reviewer: `/root/radar_review`, separate Codex reviewer agent.
Exact pushed head: `84be482b051cf9ba27f1fc0b791fe26cc32e236c`.
Verdict: **BLOCKED**, paid dispatch withheld.

Blocking privacy defect: a nonzero/unknown output secret scan prevented action,
but returned the original provider narrative to the runner, which signed/emitted
it to the radar. Hermetic reproduction: one known canary match, live verification
false, canary nevertheless present in the signed capture and dashboard narrative.
The rejected response must remain only in restrictive provider evidence; public
failure text and empty recommendations must replace unsafe/unverified text.

Nonblocking mode-reporting defect: live preflight failure retained the default
OFFLINE_FIXTURE label. Record requested mode before preflight and distinguish
requested, verified live, unverified and actual offline analysis.

Reviewer independently passed 87 hermetic tests, JS syntax and diff checks and
verified the remote head. No real keys/provider calls/Docker or tracked edits.
The original accounting/lease/redaction/broker boundaries were otherwise
preserved. All failures and earlier development test failures remain recorded.

Corrections are covered by tests of both nonzero and unknown scan results,
private response retention and absence of canaries from actual signed observer
captures and dashboard views. Final corrected exact-head re-review is required.
