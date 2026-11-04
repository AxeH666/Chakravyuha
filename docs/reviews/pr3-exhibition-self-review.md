# PR3 — DRONA and both decapitation outcomes self-review

**Author:** implementation agent (DeepSeek V4.1 Flash 1017). Self-review, not
the required independent review.
**Branch:** `exhibition/pr3-drona-decapitation` · **Base:** `main` `1f72e1b`
**Evidence source revision:** `5aa9e34` · **Date:** 4 November 2026

## Scope

`chakravyuh/exhibition_drona.py` records three independent cases in one owned
guarded deployment:

- **Local** `AGENT_INSTANCE_TERMINATED`: the PR1 guarded-target adapter stops the
  exact registered `business-a` container; the broker verifies and the native
  state is `exited`/PID 0.
- **Remote** `INTRUSION_NEUTRALIZED`: a separate child (`remote_simulator`) keeps
  the same PID and stays running while its TLS reads flip 200→403 after family
  revocation; no process-kill claim.
- **DRONA**: offline analysis has no recommendations; a crafted adversarial reply
  returns `analysis_unavailable`; an unsafe broker request with extra fields is
  denied. No live provider call.

## Security points

- DRONA receives only the signed Treasury observation through the existing
  redacting `Source`; it has no execution authority and the broker independently
  rejects unsafe requests.
- The remote child handle stays with the fixture owner; the supervisor never
  receives it, and cleanup is fixture cleanup, not a defensive remote kill.
- The local stop uses the PR1 signed quarantine + exact-container verification;
  no substitute container.
- No secret is written to the report; the remote token is passed over a private
  pipe only.

## Tests and evidence

- `tests/test_exhibition_drona.py` (source-input presence).
- Full suite: **747 tests OK** (`.local/exhibition-pr3/unit.log`).
- Native run at `5aa9e34`: all seven checks true, owned cleanup empty.
- Evidence: `docs/evidence/exhibition-pr3-drona-decapitation.json`
  (SHA-256 `6ab676d6…89a3`).

## Limits

One run; offline/crafted DRONA only, live provider **NOT TESTED**; the remote
agent is a controlled simulator; the full pressure component and browser view
are outside this case. Exhibition acceptance **INCOMPLETE**; V1 unchanged.

## Verdict

Self-review ready for independent review; no blocking defect found.
