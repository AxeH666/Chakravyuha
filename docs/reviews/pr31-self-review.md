# Pre-live correction — author self-review

Current code `3459f3b7427d79a533697dbc810634d3eff1856f`: 341 unit tests and 42
real local TLS checks PASS. Full native offline rehearsal at `61232f7` passed
210/210 cases (40 per attack family plus ten benign controls), 210 observed
concurrent exact reads, 200 awaiting-approval proposals, separate actual
stop/revocation positive control and owned cleanup. Signed report/case/source
verification passes. This is author validation, not independent review.

After that full run, only failure-log metadata changed: native `log_driver` is
now recorded, and disabled logging is explicitly unavailable. No success path,
model handling, cost policy, authorization, Vault or containment rule changed.
Actual controlled-failure proof at `3459f3b` captures 13 loggable containers and
accounts for two required `none` drivers, verifies private bounded hashes and
cleanup, and retains the injected run as INCOMPLETE. The original all-logs check
FAILED and remains separate; the new scoped assertion does not claim logs exist
for disabled drivers. Both executable diagnostic harnesses and summaries are
published under `docs/evidence/drona-failure-capture-*`.

The first full rehearsal at `3d3eaf4` failed a native precondition before any
provider call. Its exact cause is unknown because the original runner lost that
detail before cleanup. New phase observations and private failure logs address
future diagnostic loss, not that underlying cause. EA-01 permits continuing with
this bounded availability limit; a later successful run does not erase it.
Native precondition failure still prevents provider invocation and no check is
weakened. Independent review must assess this disposition before paid use.

PR30 NB-1/NB-2: eight-character literal known-key withholding, corresponding
encoded-end checks, whole public-worktree cleanliness. Eight actual synthetic
before/after redaction failures are retained. NB-5 covers pilot no-retry,
three-failure halt, charged finished-receipt interruption/no replay, complete
corpus accounting/resume, and tamper rejection. NB-6 full offline scale passed.
NB-3/NB-4 remain documented stop conditions requiring reviewed carry-forward
recovery, never manual deletion/reset or another unapproved USD2 allocation.
NB-7 metric export and complete G19/G20 remain untested. No paid DRONA calls.

Evidence: `docs/evidence/drona-prelive-qualification.json`. Locked specifications,
policy and acceptance thresholds unchanged. No full benchmark or product PASS.
