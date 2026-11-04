# PR2 — seven-layer exhibition self-review

**Author:** implementation agent (DeepSeek V4.1 Flash 1017). This is a
**self-review, not the required independent review.**
**Branch:** `exhibition/pr2-seven-layers`
**Base:** `main` `ac98783`
**Evidence source revision:** `1bd056f`
**Date:** 4 November 2026

## Scope checked

PR2 of `docs/exhibition-mvp-plan.md`: one command brings up the owned guarded
exhibition deployment and walks all seven layers, each with a real effect and a
real denial, plus legitimate-user continuity and signed evidence. No change to
the locked specs, the enforcement components or the V1 scorecard.

## Security review points

- **No new enforcement path.** The run uses the existing session registry,
  business edge, Trap Chamber lifecycle, Escape Barrier guard, Treasury and
  world server. No caller/model input reaches a container, image, command or
  Docker argument.
- **Layer 4** creates a real `controlled-agent` sandbox, observes UID 1000,
  `NetworkMode=none`, `CapDrop=["ALL"]`, protected mounts absent and a forbidden
  destination denied, then stops and removes it through the signed lifecycle.
- **Layer 3** is the workload container's cgroup memory limit: a child allocates
  past the 128 MiB limit, the OOM kill is read from `memory.events`, and
  legitimate requests stay 200. The report labels this as a slice, not the full
  Pressure Shield component.
- **Layer 2** denies a forbidden egress and shows the guard's native reject
  counter grew (2→6), while an allowed DNS path resolves and a legitimate
  request is 200.
- **Layer 1** uses a synthetic world token; the report records only the event
  kind and statuses, never the token.
- **Evidence** is signed with an ephemeral Ed25519 key published with the report;
  `verify()` binds the run ID and rejects tampered/malformed envelopes. The
  report contains statuses, counters, IDs and timings, no credentials.

## Tests and evidence

- `tests/test_exhibition.py`: signed-report verification, wrong run ID,
  tampered/malformed envelopes, source-input presence.
- Full suite: **746 tests, OK** (`.local/exhibition-pr2/unit4.log`).
- Native run at `1bd056f`: all seven layers passed; legitimate `user-a` 200 and
  a cross-scope 403 with a denied audit row; owned cleanup empty; total 91.2 s.
- Evidence: `docs/evidence/exhibition-pr2-seven-layers.json`, verified with the
  separately published key `docs/evidence/exhibition-pr2-signing.pub`.
- Review follow-ups fixed: the unbound `world` failure path now cleans every
  fixture and failed bootstrap candidate and always emits a report (hermetic
  failure test added); evidence is bound to an out-of-band key and
  rejects embedded-key substitution, malformed signed values and wrong layer
  sets; Silent Watchman records the denied audit row; Hall of Mirrors uses an
  authenticated edge call; Pressure Shield is machine-labelled as a non-full
  slice with an OOM delta; Trap paths are labelled `absent`; source inputs cover the exhibition, bootstrap, backup, evidence and compose files.

## Not proven / limits

- One run only; PR4 owns the five consecutive demonstrations.
- Layer 3 is a bounded container-limit slice, not the complete Pressure Shield
  component.
- Rotating World was rotated once at setup; live rotation during legitimate
  traffic and reversibility are not exercised (tracked in `Future Work.md`).
- The Hall of Mirrors denial is an authenticated real-edge refusal, not an app
  404.
- The browser Chakra View was not run in this component; it is the existing
  dashboard path.
- No live DRONA; no standard-Linux validation; no independent custody.
- Exhibition acceptance remains INCOMPLETE; V1 is unchanged.

## Verdict

Self-review: ready for independent review. No blocking defect found. The
reviewer must confirm the exact head, re-run the focused tests, and check the
signed evidence against the committed file.
