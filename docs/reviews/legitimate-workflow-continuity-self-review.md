# Legitimate-workflow continuity — self-review

**Author:** implementation agent (self-review; not independent review).
**Date:** 21 November 2026. **Branch:** `feature/legitimate-workflow-continuity`.
**Base:** `main` at `aff4eb6` (post-PR-110 ledger).
**Source head reviewed:** `88c04dc`. The documentation/evidence commit is
packaging-only. Independent review is recorded separately.

## Scope

Post-Package-6 remediation component 4: legitimate-workflow continuity.
Coverage: AUD-05, REL-01/04, ACC-04/06.

## Change summary

- `tests/test_continuity.py`: real local TLS test using the production
  `PersistentHandler`/`TLSServer` idle loop. It shows the historical
  `idle_seconds=1` does not preserve the same connection across a 1.05 s
  cadence, while the current `idle_seconds=5`, `connection_seconds=120`,
  `max_requests=256` does. It also asserts the authorizer constants.
- No production enforcement, TLS, admission, budget, deadline or
  authorization rule changed.

## Verification performed

- `tests.test_continuity`: 2 tests OK.
- Full suite at `88c04dc`: **1,059 tests, zero failures**.
- Native candidate series at `88c04dc`, one host/fixture set:
  - policy-1: PASS, 81 attempted, 0 failed/missed, p95 92.67 ms, 17 overlaps,
    attempt `f196e0e8…`, zero owned resources.
  - policy-2: PASS, 80 attempted, 0 failed/missed, p95 88.08 ms, 15 overlaps,
    attempt `879c3f60…`, zero owned resources.
  - model-1: PASS, 81 attempted, 0 failed/missed, p95 83.14 ms, 16 overlaps,
    attempt `309aa9af…`, zero owned resources.
  - model-2: PASS, 82 attempted, 0 failed/missed, p95 88.65 ms, 17 overlaps,
    attempt `fe33e1b7…`, zero owned resources.
  All report `source_dirty: false` and every report retains the full scheduled
  denominator and actual execute/reconcile overlap.
- The evidence record carries each candidate's workflow, exact sibling
  container ID, before/after records, six sibling/rehearsal checks, expected
  and attempted slots, overlap, attempt ID, ledger SHA-256 and ready/running/
  final inventory phases. The four historical Package 2 503 cohorts remain
  retained with their hashes in
  `docs/evidence/bounded-rehearsal-characterization.json`; this series had no
  unexpected ordinary failure.

## Failed attempts retained

- Four historical 503 cohorts (4, 3, 2 and 7 failed requests) remain retained,
  together with the Package 4 transient. They are not erased or counted as
  clean. No new 503 occurred in this series; no failed run is relabeled.

## Risks and limitations accepted

- Four runs are exploratory/characterization, not the owner-frozen acceptance
  cohort. No 503 occurred here, but the historical failures remain and a
  longer required series must prove availability.
- The local TLS test models connection reuse; the old-idle case uses a 1.2 s
  gap above the one-second idle while the current case uses 1.05 s. It cannot
  reproduce every Envoy/proxy behavior. The five-second setting is connection liveness only.
- The envelope is not owner-frozen. G14/G16 remain failed and separate;
  standard-Linux, independent custody, the frozen cohort, recording and release
  remain NOT TESTED/separate.

## Self-review checks

- No secret, credential or private evidence path added to tracked material.
- No enforcement, authorization, TLS verification, admission, budget or
  deadline rule weakened by the test.
- Every scheduled slot and failed denominator is retained; no baseline padding
  or failure filtering.
- Native cleanup verified zero owned containers/networks; unrelated Docker
  workloads were not touched.
