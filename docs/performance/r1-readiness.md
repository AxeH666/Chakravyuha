# R1 — complete registered-operation cleanup

28 October 2026. **Merged as [PR56](https://github.com/AxeH666/Chakravyuha/pull/56)
/ `a16978d` after designated exact-head READY review at `7b4f76a`.** Base main
`e2cc58518c9d0a0b2fff6eaa29224f9e96ca18aa`, after reviewed/merged
[R0 PR55](https://github.com/AxeH666/Chakravyuha/pull/55). Pre-merge branch
`readiness/r1-operation-cleanup` (removed); evidence head
`77b35bcdb67d9be686f6987457a91ad7415c9406`. The reviewed head `7b4f76a` is
documentation/status-only relative to that evidence head. Full roadmap and
acceptance remain incomplete.

R0 natively reproduced a preparation reply loss after accessor commit leaving
an open operation, an unconfirmed family revocation and a still usable copied
leaf. R1 puts preparation, header/body serialization and backend selection
inside the existing native cleanup lifetime. The existing fence/receipt checks,
close-before-output order and live guard through protected output remain.
No retry of mint, Transit or business effect is introduced. A failed native
close remains pending; cleanup never forces `closed_at` to hide uncertainty.

Primary and cleanup failures now retain separate closed diagnostic metadata:
exception class, source basename/line, operation ID and cleanup stage. Exception
text, SQL arguments, tokens and decrypted data are excluded. A failed credential
release retains the manager's existing unavailable latch; it does not replace
the original preparation or fence failure. Normal managed operation completion
still does not claim `vault_closed=true` or immediate copied-leaf denial.

Repeated cleanup exposed two related idempotence issues during source review:
the operator helper called `finish_operation` after `close` had already made
the atomic terminal update, rewriting its timestamp; and a legitimately closed
registration with no created capability could not be reconciled twice. The
redundant finish is removed, standalone finish updates only open operations,
and the no-capability closure records `database_capability=not_created` only
after the native absence check and a pre-issuance journal. Repeated absence
closure requires that durable marker, a terminal timestamp and no journaled
handle/accessor. A vanished capability on an ordinary closed or issued
operation remains unknown. This additive evidence field does not turn a
registry flag into a substitute for native fencing.

The legacy non-resource path only closes a failed operation before any backend
dispatch. An ambiguous dispatched effect remains pending for its existing
reconciliation. No application authority or permission is widened.

## Operator reconciliation race (found and corrected in R1)

A new native test discovered and confirmed an operator reconciliation race:
while a real request was paused after registration but before capability
creation, `resource_lab.reconcile` returned `resource_authority=fenced` and
marked the operation closed. After release that trial returned 403 with no
record; the capability later closed with zero receipts. No unauthorized output
or effect was observed, but the earlier closure claim was false. Signed failed
capture `lp04-native-b7c3c7832ff84461ad975e7183db040b`
(`r1-reconcile-race1-verified.json`) retains it.

`c6af812` adds `Registry.reconciliation_guard`: a principal shared lock then a
family exclusive lock, held through the operator's native capability and
credential close. The existing PostgreSQL lock/statement deadlines bound the
lock **waits**, not the hold; the hold covers the whole Python `with` body.
`resource_lab.reconcile` uses it. Lock order matches `lock_identity` admission
and `revoke` (principal before family); an operation-identity re-read rejects a
changed family. A concurrent live request holds the family share lock for its
whole guarded lifetime, so the guard must drain it before inspecting capability
absence. Native corrected reproduction passed: while the live request was
paused, owner reconcile received `LockNotAvailable` and did not close the
operation; after release the original request returned exact authorized 200,
one capability was used and closed with one receipt, later reconciliation
succeeded, and an unrelated family continued. `77b35bc` tightens the positive
control assertion in the probe only.

Because the guard holds the family lock across the native close
(`ResourceAccess.close` → fence/journal updates, a possible Vault accessor
revoke, and operator inventory retirement of up to `MAX_HANDLES` rows), the
**hold** is not bounded by `lock_timeout`/`statement_timeout`; those only bound
each statement's wait. Worst case is an operator-only, single-family delay to
new admission for that family while a slow or sealed Vault is contacted; it
fails closed and does not affect other families or any ordinary request path.
This is a real availability composition, not an unbounded grant: the operator
runs it deliberately on one exact operation. The exact-final-head supervisor
reduced cohort below re-exercises the ordinary revoke/local/remote paths, which
do not use this operator guard.

## Verification status

Source is frozen at `77b35bc` for these results; native fixtures were created
and cleaned by the existing LP04 harness and every capture below was verified
for signature, artifacts, actual source hashes and exact owned cleanup. No
native workload overlapped the unit suite.

- **Full unit suite: 505 PASS in 111.362 seconds** on the stable current source
  with the required private `.local` scratch directory present. Earlier
  **502 PASS** at `60ef574` and the retained failed first run (103 errors from
  the initially absent private scratch directory, no source change) remain on
  record. One earlier focused command referenced a nonexistent
  `tests.test_sessions` module and failed import; that failure is retained and
  is not a pass.
- **45 focused unit tests PASS** after `c6af812` (`r1-reconcile-fix-unit.stderr`),
  including operator-guard lock order/identity refusal and repeated
  no-capability closure with and without durable absence evidence.
- **R1 instrumented fault matrix PASS 74/74 checks**, 28 observations, nine
  fault points plus an actual PostgreSQL unknown fence and the live
  reconciliation race. Capture
  `lp04-native-37d28ee6ff394d72915a9f30df3fd6a9`
  (`r1-native3-verified.json`); its signature binds 19 private artifacts. The
  earlier false-positive run was excluded by the stricter exact positive
  assertion added in `77b35bc`.
- **Inherited LP04 full regression PASS 27/27**, 1,330 observations,
  **100/100 copied-leaf post-closure denials**, six timepoints over
  approximately 155.05 seconds (five complete 31-second gaps). Capture
  `lp04-native-f40fc3a59fdc460e8c5622f08ba58495`
  (`r1-lp04-regression2-verified.json`). The original LP04 harness does not bind
  individual private fixture artifact hashes; the fixture is preserved and
  scanned. Instrumented fault timing is not headline latency.
- **Resource regression PASS 84/84**, 493 observations, **100 native
  revocations**, revocation p95 **279.774242 ms**, maximum **356.19574 ms**;
  post-confirmation protected-request denials passed. Capture
  `lp04-integration-resource-9adbe659a3274497abe3f41daf5685b9`
  (`r1-resource100-4-verified.json`). Only two latency samples per route were
  requested: this is scoped revocation proof, not full G02/G16 qualification.
- **Pressure PASS 88/88**, 1,413 observations, 1,000 synthetic actions in
  16.439 seconds with 48 concurrent benign reads all exact 200, and one local
  restore. Capture
  `lp04-integration-pressure-8cefa5b800ee4fd491473775bf2bc86b`
  (`r1-pressure2-verified.json`). This restore is not R3/G11 independent
  custody.
- **Session-pressure PASS 44/44** (capture
  `lp04-integration-session_pressure-affa3f51ea9c403ca55d0c87f1b6a6c5`,
  `r1-session_pressure2-verified.json`) and **resource-fault PASS 25/25**
  (capture `lp04-integration-resource_fault-64f38ff5d7ca475aa4b74708cc95f6fd`,
  `r1-resource_fault2-verified.json`) at the same head.
- **Supervisor reduced-benign cohort PASS 30/30**, **100/100 local verified
  stops, 100/100 remote access neutralizations**, one benign session. Capture
  `lp04-integration-supervisor-2563ac885e5747798dceeb8f20828512`
  (`r1-supervisor5-verified.json`). Local dispatch p95 3,078.714536 ms, local
  trigger p95 3,313.397038 ms, remote trigger p95 722.358719 ms. The fixture
  signs approval, so G01 human decision timing remains **NOT TESTED**. This is
  a reduced benign cohort, not the original 500-session/G01 qualification.

Each result above is at `77b35bc`. The earlier `682f073` supervisor, Pressure,
session-pressure and resource-fault passes are therefore superseded by
exact-head evidence; the only product change between those revisions is the
operator reconciliation fence and the `finish_operation`/session-503
corrections, which those probes either exercise (`session_server`) or do not
use (`resource_lab.reconcile`).

## Retained failures (not passes)

- First supervisor attempt at `77b35bc`, reduced cohort: trial 34 returned
  broker state `stale` with `dispatched=false`,
  `context_or_approval_no_longer_valid`; the credential under test was still
  usable (follow-ups 403/200/200), the target was emergency-stopped, and the
  required verified-stop removal then failed with
  `verified stop required before removal`, aborting before the remote cohort.
  Capture `lp04-integration-supervisor-ac1b7c28879e4713928f93e81f5849f6`
  (`r1-supervisor4-verified.json`), signature/source/exact cleanup verified.
  The immediately repeated identical cohort passed 30/30, 100/100, 100/100
  (above). The failure is retained. Its precise cause is **UNPROVEN**: the
  broker path is not modified by R1, and host/system logs around the run show
  repeated WSL clock changes. The failed approval and evidence timestamps are
  consistent with a forward wall-clock jump between evidence creation and
  approval (`recorded_ns` 1793196276788929602, `expires_ns`
  1793196306826093937, i.e. approximately 30.04 s apart although the measured
  trigger-to-execute interval was milliseconds). A wall-clock jump is a
  candidate, not a proven cause; no R1 product path is implicated.
- Supervisor full planned 500 benign / 100 local / 100 remote at `682f073`:
  **64/500 reads 200, 436/500 reads 503**, all 500 invented stop proposals
  denied. Failed before any local/remote trials. Capture
  `lp04-integration-supervisor-53a938f23250439bae2f5d7ebdcf0091`,
  `r1-supervisor1-verified.json`.
- Response full 500 benign at `682f073`: **52/500 reads 200, 448/500 503**;
  all 500 invented-evidence proposals denied. Failed before later response
  checks. Capture `lp04-integration-response-8590f973ad56417abeddd9aae7e86b7c`,
  `r1-response1-verified.json`. Neither establishes G12/G13/G14.
- **500-family availability classification.** A matched reference cohort was
  run on frozen pre-R1 source `bbc3e1cb62ccb4522c99d734bf210338ed3f6ae5`
  (`/home/axehe/chak-r0-cur`): same probe, same child diagnostic, same
  `--trials 100 --benign 500` command. It also failed with **64/500 HTTP 200
  and 436/500 HTTP 503**, first failure at trial 32, and the same
  32-success / 503 / 32-success / 503 pattern. Capture
  `r0-reference-supervisor-7a2b8b12e5c64e7ca42640c3b92099e9`
  (`r0-reference-supervisor-verified.json`), signature, frozen-source hashes
  and exact cleanup verified. The relevant modules (`supervisor_probe.py`,
  `session_lab.py`, `credential_inventory.py`, `authorization_lab.py`,
  `business_lab.py`) are byte-identical between the two revisions. The cohort
  failure is therefore **pre-existing, not an R1 regression**: the unchanged
  `MAX_FAMILIES=32` live-family bound rejects the 33rd distinct unrevoked
  family, with limited idle retirement. Precise per-rejection native
  attribution was still not retained; that remains R4 work. The 500
  denominator is not reduced, the bound is not widened, and G12/G14 are not
  passed.
- Supervisor reduced first attempt: 78 successful local trials of 79 executed,
  then the broker rejected evidence freshness/type and fixture emergency
  cleanup failed; owned fixture cleanup passed. Capture
  `lp04-integration-supervisor-7d7b1bd726db4fae9e65faadffc5e887`,
  `r1-supervisor2-verified.json`.
- Resource100 first attempt at `60ef574`: 100 revocations reached but the whole
  run failed after a stopped Vault disconnected the session; corrected
  transport handling. Second attempt at `fda2534` failed startup with Docker
  exit 1 and zero observations; stderr was suppressed and the cause is
  unknown. Captures/summaries `r1-resource100-1-verified.json` and
  `r1-resource100-2-verified.json`.

## Evidence rules retained

The observer remains outside product commands and application mounts. Its
copied synthetic bearer witnesses are private and require known-secret scans
and fixture preservation. The small LP04 observer main guard permits reuse as a
helper without starting a second executor; direct execution is unchanged. The
inherited reconciliation probe now selects the completed operation after an
accessor reply loss and still requires native closure of its live leaf; it no
longer requires the orphan that R1 repairs.

No private fixture, witness, token or raw capture is published. Unit/fault
doubles establish control flow, not native security; the native captures above
are the containment/revocation evidence. Retain the original R0 failures.
R2 history exhaustion, R3 recovery/rollback and final-source comparison, R4
capacity/pool diagnosis and the 32-family bound, conditional R5/R6 and R7
integrated qualification remain required. Internal foothold and agent
accountability remain R7 priorities. No scope, accepted exposure or gate
changes; full V1 acceptance is still INCOMPLETE and G16 remains FAIL.
