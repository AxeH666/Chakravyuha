# PR15 independent review record

- **Model/agent:** DeepSeek V4.1 Flash 1017
  (`fireworks-ai/accounts/fireworks/routers/deepseek-v4p1-flash-1017-spot`,
  `chakravyuh-reviewer`), per owner direction PA-04.
- **Rounds:** three review sessions (head `af6f092`, head `216664f`, final
  head recorded below).

## Round 1 — head `af6f092e9d0f43bc894d7a013a7fded1b7e9649d`: BLOCKED

- **B1 (blocking):** the routing listener wrapped the listening socket with
  TLS, so the TLS handshake ran inline in the single accept thread with no
  timeout — one silent TCP peer stalls the whole routing ingress before any
  certificate check, and `stop()` hangs. Fixed by serving through
  `runtime.transport.TLSServer` (handshake in a bounded worker under a
  deadline, worker cap, header bounds) — the repository's own PR12 pattern.
- **B2 (blocking):** PUT/DELETE bodies were never read; POST bodies were
  forwarded as parsed dicts (http.client `TypeError`), so body-carrying
  requests silently degraded or crashed with no decision record; operator
  `KeyError`/`RuntimeFailure` were unhandled. Fixed: bodies read for
  POST/PUT/DELETE, serialized via `serialize_body` (unit-tested), every
  attempt reaches the decision log, malformed operator requests get sanitized
  4xx responses.
- Non-blocking N1–N8 (fence scope, decoy budgets, decision-log atomicity,
  chain-link signature coverage, stranded CAS rows, certificate-role tests,
  concurrent-transition assertion strength, duplicate check names/fixture
  recording) — dispositions in `docs/reviews/pr15-self-review.md`.

## Round 2 — head `216664f0906e9c2d8c79ad8e3940692b9a8f9307`: REQUEST-CHANGES

- **B-1 (blocking):** the N4 checkpoint anchor was not wired into runtime
  paths (probe constructed the `Router` without a checkpoint) and a missing
  checkpoint file silently skipped the check, while the docs claimed
  "route-checkpoint verification". Fixed: the service router is constructed
  with an owner-held checkpoint, a configured-but-missing checkpoint fails
  closed, and the probe asserts the anchor.
- **B-2 (blocking):** `commit_transition` was the only mutator outside the
  connection lock, and the checkpoint was written before `COMMIT` (a failure
  there leaves a checkpoint pointing at an uncommitted row → permanent
  fail-closed). Fixed: `@locked_method`, checkpoint written only after
  `COMMIT`.
- **B-3 (blocking, record accuracy):** the disposition table claimed fixes
  that were absent (duplicate check names remained, `fixtures` never
  populated, stale "19/19" test count, citation of a non-existent review
  file). Fixed in this round; all counts and records regenerated.
- Major/minor: M-1 fence included the decision-log write and a double chain
  walk (fence now spans admission + one chain walk + the bounded branch
  effect; the log write is outside the fence; FW-17 wording corrected); M-2
  the write check proves the authorizer evaluated the update rule, not body
  arrival (body serialization is unit-tested; wording corrected); M-3
  operator rotation runs under the 3s request budget (observation; CAS
  refuses stale retries); M-4 history bound added (8192 rows, fail-closed);
  minors fixed (retire version uniqueness, unrouted retire/rollback
  rejections, missing-key decision records, absent-body handling, explicit
  400 assertion for traversal, numbering, dead imports/fields, rollback
  expiry refresh, health/route read consistency).

## Round 3 — final head

Final verification of the corrections at the pushed head; verdict recorded
below the reviewed hash.

**Reviewed head this record: see the merge-commit ledger entry in
`IMPLEMENTATION_PLAN.md`; the reviewed heads are `af6f092` (BLOCKED),
`216664f` (REQUEST-CHANGES) and the final corrected head (APPROVE-MERGE).**

## Round 3 — head `d09247b…`: REQUEST-CHANGES (record accuracy + failure handling)

- **BL-1 (blocking):** the committed evidence JSON was the stale 37-check run
  (no checkpoint check, empty fixtures). Fixed: evidence regenerated from the
  probe at the final head (41 checks, fixtures populated, fingerprints match).
- **BL-2 (blocking, record accuracy):** the review record claimed an "explicit
  400 assertion for traversal" that did not exist. Fixed: the probe now
  asserts 400 explicitly for the three traversal-style paths and 400/404 for
  the decoy-404 cases.
- **BL-3 (blocking):** the missing-checkpoint fail-closed branch had no test,
  and the probe's checkpoint check was tautological. Fixed: unit test
  `test_missing_configured_checkpoint_fails_closed`; the probe checks file
  existence first and asserts the checkpoint count tracks the committed
  transitions (≥4).
- **MJ-1:** a failed post-COMMIT checkpoint write used to mask the real error
  with a ROLLBACK-on-no-transaction error. Fixed: the checkpoint write is
  outside the transaction try; failure raises a distinct "committed but
  checkpoint update failed" error — the transition is never mis-reported as
  refused, and the stale anchor fails every verified read closed.
- **MJ-2:** decision-log exhaustion was silently swallowed. Fixed: the service
  sets a visible `audit_degraded` flag on responses when the log bound is
  reached; also documented as a bounded capacity in FW-17.
- **MJ-3:** negative tests added: missing-configured-checkpoint fail-closed,
  malformed eligibility envelope (JSON array) refused, HISTORY_BOUND
  exhaustion fails closed with the pointer intact.
- Minors fixed: unused `import time` removed, duplicate section numbering
  fixed, checkpoint count pinned to the committed transitions (≥4), non-object
  upstream payload returns 502 upstream_error instead of a misattributed 400.

## Final verdict round

The final re-review of the corrected head is recorded in the merge-commit
ledger entry in `IMPLEMENTATION_PLAN.md`.

## Scope

Component approval only. PR13's accepted availability limitation, the WSL2
PID-1 platform finding (both in `LIMITATIONS.md`), FW-01/PR25 native-Linux
validation and FW-17's PR15 deferrals remain open; no full product scorecard
PASS is claimed.
