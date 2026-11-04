# PR4 — demonstrations, clean-checkout reproduction and export self-review

**Author:** implementation agent (DeepSeek V4.1 Flash 1017). Self-review, not the
required independent review.
**Branch:** `exhibition/pr4-demonstrations` · **Base:** `main` `5fea55b`
**Evidence source revision:** `ad8065e` · **Date:** 4 November 2026

## Root cause and fix

The clean-checkout failure was **not** a password mismatch. A cold first
database initialization created the `session_service`/`evidence_writer` roles
and schemas after the app containers had already started; their pools logged
authentication failures for roles that did not exist yet, and the fixed 30 s
readiness wait expired. A direct `psql` with the same mounted password file
authenticated after initialization.

The fix is a schema-aware `evidence-db` healthcheck (both `sessions.audit` and
`evidence.records` must exist) and `sessions`/`evidence` `depends_on:
service_healthy`. Authentication, grants, passwords and the security boundary
are unchanged. The cohort driver now clones to an external `/tmp/opencode`
directory rather than nesting the clone under `.local`.

## Validation at `ad8065e`

- Five consecutive seven-layer runs: PASS; 110.9/111.8/108.8/105.8/114.1 s; each
  signed envelope verified; all layers/checks true; `source_dirty: false`.
- External clean clone (commit `ad8065e`, clean tree): seven-layer PASS in
  111.8 s.
- Database accounts on the clean clone: `session_service` and `evidence_writer`
  authenticated with their mounted passwords (exit 0) and a wrong password was
  rejected (exit 2, `authentication failed`).
- Clean clone PR3 case: local `AGENT_INSTANCE_TERMINATED`, remote
  `INTRUSION_NEUTRALIZED` with the same PID still running, offline/crafted DRONA
  with no authority, no live call.
- Signed export verified by a second process with the separately published key.
- Owned cleanup empty; only fixture resources were touched.

## Evidence

`docs/evidence/exhibition-pr4-cohort.json` (SHA-256 `802f1007…92b5`),
`exhibition-pr4-export.json` (`3500a2d3…b717`),
`exhibition-pr4-signing.pub` (`1ed4de15…b939`) and
`exhibition-pr4-clean-clone-validation.json` (`2b7a2edb…0e1c`).

## Not proven / limits

- **Live DRONA is NOT TESTED.** Fixtures/offline/crafted replies are not a live
  provider result; the original plan requires genuine live assessment with owner
  authorization, a budget and a locally stored key.
- V1 acceptance remains **INCOMPLETE**; Rotating World live rotation and
  reversibility, the browser Chakra View, the full Pressure Shield component,
  and standard-Linux validation remain outside this result.
- The clean-checkout driver's external clone is a local reproduction, not a
  different host.

## Verdict

Fixture/native exhibition gates pass; the full MVP is not accepted until live
DRONA assessment is authorized and executed. Ready for independent review.
