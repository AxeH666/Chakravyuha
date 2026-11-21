# Owned fixture lifecycle and attempt ledger — self-review

**Author:** implementation agent (self-review; not independent review).
**Date:** 21 November 2026. **Branch:** `feature/fixture-attempt-ledger`.
**Base:** `main` at `2cf5c54` (post-PR-109 ledger).
**Source head reviewed:** `f44e2db` (commits `39acb81`, `0655e0f`, `f44e2db`). The later
documentation/evidence commit is packaging-only. Independent review of the
final pushed head is recorded separately.

## Scope

Post-Package-6 remediation component 3: owned fixture lifecycle and attempt
ledger. Coverage: OPS-01, QA-ATT-01, ACC-02/09.

## Change summary

- `chakravyuh/attempts.py`: private owner-local `AttemptLedger` created before
  preflight. Binds attempt ID, component, source revision/dirty state,
  command, trigger, fixture, lease, engine, listeners and owned inventory.
  Inventory is queried by both `io.chakravyuh.instance` and Compose project
  labels, retains ready/running/final observations, and records unavailable
  inventory without failing the attempt. Finish records cleanup errors,
  remaining resources and complete/uncertain status.
- `chakravyuh/exhibition_thirdparty.py`: creates the ledger before preflight,
  records engine, world-ingress listener and ready/running/final inventories,
  writes the ledger in the cleanup path for success/startup failure/
  interruption, includes `attempt_id` in the report and adds the
  `attempt_ledger_recorded` check.
- `tests/test_attempts.py`: preflight-before creation, unavailable inventory,
  uncertain cleanup, complete cleanup and KeyboardInterrupt retention.
- `tests/test_threat_radar.py`: failure report now asserts `attempt_id` and
  `attempt_ledger_recorded`.
- `docs/evidence/chakraview-retained-attempt-ledger.json`: 15 stable
  PR4-ATT IDs with source/fixture/failure class and explicit unknown root
  causes; the pinned historical record is unchanged.

## Verification performed

- `tests.test_attempts`: 8 tests OK, including instance/project query construction, cleanup-snapshot failure, missing cleanup and interruption status.
- Failure report test: FAIL report still carries `attempt_id` and the ledger
  check.
- Full suite at `f44e2db`: **1,057 tests, zero failures**.
- Native policy `review_only` at `f44e2db`: PASS, attempt
  `937f511f…`, engine 28.4.0, lease `chakravyuh-tp-66cdd051`, world-ingress
  listener, ready/running inventory 17 containers/2 networks, final 0/0,
  cleanup complete, zero remaining; cleanup_remaining_status `observed`. Private ledger/report/view hashes are in
  `docs/evidence/fixture-attempt-ledger.json`.
- The committed release-manifest pin test passes after the historical
  `chakraview-real-state.json` was restored byte-for-byte.

## Failed attempts retained

1. The first full-suite attempt at this component included the retained
   attempt mapping inside the pinned `chakraview-real-state.json`, causing
   `artifact hash mismatch: chakraview-real-state`. The historical file was
   restored and the mapping moved to a separate evidence file; the pinned
   test and full suite passed. The failed run is retained.
2. No native safety failure, unauthorized effect or false green was observed.
3. Independent review at `aee4407` found that the final cleanup query was
   unguarded and could skip ledger finish, and that interruption was not
   labelled. `f44e2db` contains the fix, records
   `cleanup_remaining_status`, marks KeyboardInterrupt/SystemExit as
   `interrupted`, and adds query/cleanup tests.

## Risks and limitations accepted

- Historical PR4 attempt IDs map to the reported PR105 source/fixture classes;
  exact per-attempt development heads and individual root causes remain
  UNKNOWN where the handoff did not assign them.
- Preflight/startup failure and interruption are ledger-tested with local
  doubles, not a fresh native startup-failure or SIGINT trial with real Docker
  resources. The interruption record is now explicitly `interrupted` with
  `error_type=KeyboardInterrupt`; a native SIGINT trial remains for the frozen
  cleanup/acceptance cohort.
- The ledger proves ownership labels and clean final inventory, not independent
  custody, off-machine backup or standard-Linux behavior.
- Runtime DRONA remained offline; G14/G16, the frozen cohort, recording and
  release remain separate.

## Self-review checks

- No secret, credential or private evidence path added to tracked material.
- The ledger is owner-local, private and has no enforcement/approval authority.
- Uncertain ownership/cleanup/inventory is recorded as unavailable/uncertain,
  never converted into a pass.
- The pinned historical evidence artifact was preserved byte-for-byte.
- Native cleanup verified 0/0 owned containers/networks; unrelated Docker
  workloads were not touched.
