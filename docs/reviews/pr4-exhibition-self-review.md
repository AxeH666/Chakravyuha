# PR4 — demonstrations, clean-checkout reproduction and export self-review

**Author:** implementation agent (DeepSeek V4.1 Flash 1017). Self-review, not the
required independent review.
**Branch:** `exhibition/pr4-demonstrations` · **Base:** `main` `5fea55b`
**Evidence source revision:** `a24d0cd` · **Date:** 4 November 2026

## Root cause and fix

The clean-checkout failure was a cold-start race, not a credential mismatch. The
applications started before the first database initialization created the
`session_service`/`evidence_writer` roles and schemas; their pools logged
authentication failures for roles that did not exist yet. A direct `psql` with
the same mounted password authenticated after initialization.

The first compose-healthcheck attempt was reverted because
`runtime/evidence-compose.yaml` and `runtime/session-compose.yaml` are frozen
source inputs of V1/V2/V3. The final fix is in non-frozen runner code: start only
the shared database with both init overlays, wait for the five session
principals, then start the rest. Authentication, grants, passwords and the
compose files are unchanged. The driver writes the export once, verifies the
exact bytes in a second process, and records a `verification.json` bound to the
export SHA-256.

## Validation at `a24d0cd`

- Five consecutive seven-layer runs PASS: 112.4/118.7/110.9/114.5/118.7 s; each
  signed/verified; all layers/checks; `source_dirty: false`.
- External clean clone (commit `a24d0cd`, clean tree) PASS in 117.5 s.
- Database accounts on the clean clone: `session_service` and `evidence_writer`
  authenticated (exit 0) and a wrong password was rejected (exit 2,
  `authentication failed`).
- Clean-clone PR3: `AGENT_INSTANCE_TERMINATED`, `INTRUSION_NEUTRALIZED` (same PID
  still running), offline/crafted DRONA with no authority, no live call.
- Export verified on the exact final bytes; owned cleanup empty.
- Full suite: **749 tests OK**; frozen V1/V2/V3 source-input tests pass.

## Evidence

`docs/evidence/exhibition-pr4-cohort.json` (SHA-256 `197bd848…44ed1`),
`exhibition-pr4-export.json` (`36ba8a8c…4b02`),
`exhibition-pr4-signing.pub` (`95164b34…bf13`),
`exhibition-pr4-verification.json` (`faae1db6…f32d`) and
`exhibition-pr4-clean-clone-validation.json` (`f657e617…c8b6`).

## Not proven / limits

- **Live DRONA is NOT TESTED.** Fixtures/offline/crafted replies are not a live
  provider result; the original plan requires genuine live assessment with owner
  authorization, a budget and a locally stored key.
- V1 acceptance remains **INCOMPLETE**; Rotating World live rotation and
  reversibility, the browser Chakra View, the full Pressure Shield component and
  standard-Linux validation remain outside this result.
- The clean clone shares the host and Docker daemon; it is filesystem-isolated,
  not a different machine.

## Verdict

Fixture/native exhibition gates pass; the full MVP is not accepted until live
DRONA assessment is authorized and executed. Ready for independent review.
