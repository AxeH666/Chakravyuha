# ChakraView real state — self-review

**Author:** implementation agent (self-review; not independent review).
**Date:** 20 November 2026. **PR:** #105. **Branch:** `feature/chakraview-real-state`.
**Source head reviewed:** policy at `a9d4191`, model at `0f2ab8a` (key commits
`946e5fb`, `58f2e69`, `c6edf08`, `956d210`, `0f2ab8a`, `8885f10`, `d70a22d`
plus probe fixes).
**Base:** `main` at `af23547` (PR #104 merged).
This record and the documentation/evidence commit are packaging commits; the
independent review of the final pushed head is recorded separately.

## Scope

Demonstration Release v1.1 package 4: make ChakraView describe real state.
Coverage: AUD-06, AUD-16, UI-01–08, PUB-01/02/04, ACC-05.

## Change summary

- `threat_radar.py`: `observed_at_ns` is the latest signed event; `freshness`
  carries event time, the six-second threshold and a
  `fresh`/`stale`/`replay`/`failed`/`unknown` status; `mode` is top-level.
- `radar_demo.py`: optional `--proof-record`; the view merges the nine-case
  proof record and two separate outcomes (local termination, remote loss).
- `web/app.js` / `app.css`: freshness banner, proof cards, separate outcomes,
  cleared-state rendering after a failed refresh, continued polling and
  recovery; replay/live labels and neutral text.
- `radar_probe.py`: passes the proof record, checks the mid-run stale expiry,
  the replay label, nine verified cards, separate outcomes, read-only state,
  recovery, and a crafted proof payload that must not create an element; records
  the Chromium version.
- `runtime/authorization_server.py` and `runtime/business_server.py`: connection
  liveness only (5 s idle, 120 s age, 256 requests); the authorizer backend pool
  stays within its hard 2 s/30 s/64-use bounds.
- `tests/test_adversarial_v1.py`, `test_adversarial_v2.py`,
  `test_adversarial_v3.py`: declare `runtime/business_server.py` as a
  later-changed input; recorded blobs and signatures unchanged.

## Verification performed

- `tests/test_threat_radar`: 32 tests, including event-time freshness, stale
  expiry, replay and failed status.
- `tests/test_radar_demo`: 3 tests for the separate outcomes and missing proof.
- Full regression: 1000 tests, one failure, the known AUD-09 `plan_sha256`.
- Browser probe policy `review_only` at `a9d4191`: PASS, 32 browser checks, 40
  native checks, nine events, Chromium 156.0.8078.4.
- Browser probe model `containment` at `0f2ab8a`: PASS, 26 browser checks, 35
  native checks, eight events; browser version not recorded.
- Fifteen probe attempts retained and hashed: four native-checkpoint failures
  (source dirtiness or a transient 503), three freshness failures (two setup
  transients), two tamper failures, three cleared-ring tracebacks, one
  second-server navigation failure, one fresh-view scope failure and one
  crafted-payload placement failure. The final retry passed; the transient 503
  remains a bounded availability limitation. Screenshots, page output and raw
  reports are retained privately.
- Daemon inventory returned to baseline after every run.

## Risks and limitations accepted

- The proof record is an unsigned operator-selected index with no independent
  evidence ID or pin, and the L*-04 display facts are not in it.
- Partial verification now shows recorded stop/continuity facts and unverified
  reasons; unknown trigger provenance stays unknown.
- Recovery is verified in replay, not on fresh live evidence; live-fresh
  recovery is NOT TESTED.
- The model browser run was at `0f2ab8a`, before the final assertion and
  card changes; it was not rerun at the final source.
- One host and one fixture set; the envelope is not owner-frozen.
- The remote outcome is an owned simulation; neutralization means access lost,
  not process killed.
- Proof cards are scoped case claims and separate from the incident capture.
- The connection-liveness changes do not alter TLS, admission, budgets,
  deadlines or authorization, but they extend connection retention within
  bounded limits.
- G14 and G16 remain failed and separate; standard Linux and independent
  custody are NOT TESTED.

## Self-review checks

- No secret, token or private path added to source, tests, docs or evidence.
- The viewer is read-only and untrusted content is rendered as text.
- No enforcement, approval, evidence-domain or budget rule was weakened.
- Cleanup was verified against the daemon inventory before and after each run.
