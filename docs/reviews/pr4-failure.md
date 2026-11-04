# PR4 — five-run cohort passed; clean-checkout gate failed (4 November 2026)

**Status: FAIL / NOT COMPLETE.** The five consecutive demonstrations passed, but
the required clean-checkout reproduction did not, so the MVP completion gate is
not met.

## Five-run cohort (PASS)

At source `d3c938e` / driver `0c5dcc9`, five independent `chakravyuh.exhibition`
invocations each exited 0, their signed envelopes verified against their
separate keys, all seven layers and all checks were true, and `source_dirty` was
false. Durations: 113,630.7 / 102,137.6 / 101,562.0 / 107,382.0 / 108,197.6 ms.
The cohort export is signed and a second process verified it.

## Clean-checkout failure (BLOCK)

The committed revision was cloned to
`.local/exhibition-pr4/7889c9ff…/clean-checkout` (commit
`0c5dcc912fb9489b8eb252e23e0f2cdfc59907b3`, clean tree), and the same
`python -m chakravyuh.exhibition` command was run with the clone on
`PYTHONPATH`. It exited 1 before any layer: `escape_lab.start` failed three
times with `RuntimeFailure: session registry did not become ready`.

The retained container logs show the session database rejecting the app:
`password authentication failed for user "session_service"` and
`password authentication failed for user "evidence_writer"`. The clone's
`session.password` exists (64 bytes) and the session init script runs, so the
password used to create the role and the password the app reads disagree in the
cloned tree. The exact cause was not diagnosed within this attempt; the failure
is retained, not hidden.

An earlier clean-checkout attempt failed at the same point after a umask 077
clone made the init scripts mode 600; switching to a 022 clone fixed the modes
but not the password mismatch, so the two are independent.

## Consequence

- Five consecutive demonstrations: **PASS** (evidence retained).
- Clean-checkout reproduction: **FAIL**.
- MVP completion: **NOT CLAIMED**; the V1 scorecard and exhibition acceptance
  remain **INCOMPLETE**. Live DRONA remains **NOT TESTED**; no live call was
  made.

Retained evidence: `.local/exhibition-pr4/7889c9ff…/` (five run envelopes, the
cohort export and keys) and the clone's failed report.

## Resolution (4 November 2026)

**Root cause.** The password files were correct; the applications were started
before a **cold first database initialization** finished creating the
`session_service`/`evidence_writer` roles and the `sessions`/`evidence` schemas.
Their connection pools logged `password authentication failed` because the roles
did not exist yet, and the fixed 30 s readiness wait expired. A direct `psql`
with the same mounted password file authenticated successfully after the
database was initialized, which ruled out a credential mismatch. The working
tree's warm state had hidden the race; the clone's cold initialization exposed
it.

**Fix.** The first compose-healthcheck attempt was **reverted**: both compose
files are frozen source inputs of V1/V2/V3, and changing them fails the
historical source-binding tests. The final fix is in the non-frozen runner:
start only the shared database with both init overlays, wait for the five
session principals, then start the rest of the stack. Authentication, role
grants, passwords and the compose files are unchanged. The driver clones to an
external temporary directory (`/tmp/opencode`) and verifies the exact final
export bytes.

**Validation.** The full cohort at `ad8065e` passed all five runs plus an
external clean-clone run; the signed export verified in a second process. On the
same clean clone both database accounts authenticated with their mounted
passwords and a wrong password was rejected (`session_service` and
`evidence_writer`, exit 0 vs exit 2 with `authentication failed`). The clean
clone also passed the PR3 DRONA/decapitation safety case. Details and hashes are
in `IMPLEMENTATION_PLAN.md` and `docs/evidence/exhibition-pr4-*`.
