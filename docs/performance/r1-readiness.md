# R1 — complete registered-operation cleanup

28 October 2026. **Implementation in progress; native proof and review pending.**
Base main `e2cc58518c9d0a0b2fff6eaa29224f9e96ca18aa`, after reviewed/merged
[R0 PR55](https://github.com/AxeH666/Chakravyuha/pull/55). Branch
`readiness/r1-operation-cleanup`. Full roadmap and acceptance remain incomplete.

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

## Verification status

- **26 focused unit tests PASS**, including registered preparation failure,
  serialization, backend selection/call, receipt/digest/decrypt failures,
  close/output ordering, dual failures, release failures and repeated absence
  closure. These prove control flow, not native security.
- Full unit suite: **502 PASS in 114.613 seconds**. The first run's 103 errors
  all came from the initially absent private `.local` scratch directory in the
  fresh worktree; its failed log is retained. The corrected environment uses
  the same product source and the required 0700 private directory.
- `r1_cleanup_probe.py` uses the existing LP04 shared-lease/signature/exact-cleanup
  harness with an explicit private observer. Nine fault points cover registration,
  capability commit, accessor acquisition, completed preparation, serialization,
  backend reply, receipt context, real Transit reply and protected output.
  A separate actual PostgreSQL row lock forces both fence and cleanup failure;
  it must preserve pending state, separate error evidence, legitimate work,
  later native reconciliation and one receipt. **Not executed yet.**
- The observer remains outside product commands and application mounts. Its
  copied synthetic bearer witnesses are private and require known-secret scans
  and fixture preservation. The small LP04 observer main guard permits reuse
  as a helper without starting a second executor; direct execution is unchanged.
  The inherited reconciliation probe now selects the completed operation after
  an accessor reply loss and still requires native closure of its live leaf;
  it no longer requires the orphan that R1 repairs.
- Changed-path 100-trial native revocation and local/remote containment, relevant
  resource/session/response/Pressure regressions, self-review and designated
  final-pushed-head review remain required before merge. A reduced latency
  sample count must not be called original G16 qualification.

## Native progress and retained failure

At product `60ef574`, the focused R1 cohort
`lp04-native-9d6f0ae70a704e8d99a48275a169a893` passed **70/70 checks** across
25 observations, nine fault points and a real native capability-row blocker.
Copied leaves stayed usable under the existing v1.2 exception until verified
closure; all required post-closure checks denied them. Unknown native closure
stayed pending, simultaneous legitimate work succeeded and repeated closure
preserved terminal timestamps and one receipt. Signature, private artifacts,
source and exact cleanup were verified.

The full twelve-phase LP04 regression at the same product head, capture
`lp04-native-7a13a6301a904cdc89e7e8dc063dcf18`, passed **27/27 checks** with
1,332 retained observations, 100 post-closure copied-token denials and six
timepoints spanning 155.189 seconds. This includes actual SIGKILL, ambiguous
mint/Transit replies, native races and finite overflow. Source/signature/cleanup
were verified. These observer cohorts are not headline latency measurements.

The 100-trial resource run `lp04-integration-resource-6d7150f61bc54cd8877354a50beadd95`
then **FAILED** during sealed/stopped-Vault recovery with `RemoteDisconnected`.
It retains 337 observations and 50 checks reached, including 100 native
revocations (p95 231.624 ms, maximum 279.179 ms). The entire regression did not
pass. Signature/artifact/source/exact-cleanup verification passed.

Closing preparation orphans lets the outage revoke reach native inventory
retirement. The session handler did not catch transport exceptions there, and
the outer TLS server closes such connections without an HTTP response. The
related correction returns HTTP503 with `credential_closure=unverified`, logs
only exception type, and leaves native state unresolved. It never claims revoke
success. **27 focused unit tests pass** after this correction; the full native
resource cohort must be rerun. The earlier full 502-test result is at `60ef574`.

The next attempt at `fda2534`, capture
`lp04-integration-resource-d61e94471d8c4b7dbe3c483e1622a5ea`, failed during
startup with a Docker command exit1 and **zero request observations**. The
existing command helper suppressed stderr, so its precise cause is unresolved;
retained DB startup warnings alone do not establish a cause. Signature,
artifact, frozen-source and exact-cleanup checks passed. A private failure-only
command recorder will preserve stderr on the next attempt without changing
timeouts, retries, command results or product behavior; those timings cannot
become headline performance results.

Self-review also strengthened the sealed-restart predicate: zero open resource
operations alone no longer establishes recovery once R1 closes those operations
promptly. The probe now requires **all executor resource operations and all
inventory rows** closed, or the exact executor observed stopped, before its
sealed-state assertion. After unseal it waits for both sets to drain. Product
startup enforcement is unchanged; this closes an early-observation race in the
test instead of accepting an empty operation count while live inventory remains.

Retain the original R0 failures. R2 history exhaustion, R3 recovery/rollback and
final-source comparison, R4 capacity/pool diagnosis, conditional R5/R6 and R7
integrated qualification remain required. Internal foothold and agent
accountability remain R7 priorities. No scope, accepted exposure or gate changes.
