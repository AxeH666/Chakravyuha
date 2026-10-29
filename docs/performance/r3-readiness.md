# R3 — recovery and reusable-credential qualification

28 October 2026. **Merged as [PR58](https://github.com/AxeH666/Chakravyuha/pull/58)
/ `fb3003f` after designated exact-head READY review at `456ea1a`.**
The three native restores pass, and the corrected-source matched 7,200-attempt
comparison completes. The live family-transit leaf/ambiguous-intent closure,
the safe rollback to the one-use implementation, independent custody and
standard Linux remain **NOT TESTED**, so full V1 acceptance is INCOMPLETE.

Base main `ac6380e` (R2 PR57 merged). Pre-merge branch
`readiness/r3-recovery-qualification` (removed). The reviewed head `456ea1a`
includes the bounded startup-retry change `9638b24` and documentation; native
restore evidence is at `ac6380e` and the retry branch remains NOT TESTED. The
restore cohort ran at exact source
`ac6380ef5b115a67c76f6f8960268b47b22e100b`; the startup retry `9638b24` was
added afterwards and changes only executor startup, not the restore path. The
first comparison run also ran at `ac6380e`; the completed rerun ran at
`9638b24`.

## Three native exact restores — PASS 69/69

The existing `chakravyuh.backup_probe` cohort at the corrected lifecycle source
passed **69/69 checks and three exact restores** (`r3-backup2-verified.json`):

- Restore 1: 6 exact records; old bearer token 403 and cookie 401; old Vault
  token 403 before its original expiry; old DB password and old client
  certificate denied; positive DB controls on both sides. **This arm's session
  token was revoked before the snapshot**, so its denial proves revocation
  persistence, not restore-driven closure of a live session. The retained
  capture records the denial status but not the elapsed/remaining session
  lifetime. The whole session arm (all three restores) lacks a pre-restore
  liveness/remaining-lifetime assertion; restore 1 is additionally pre-revoked.
  The 300-second session TTL makes a live arm plausible, but it is **not
  separately proven**.
- Restore 2 (after rotation and a write): 6 exact records; two old bearer/
  cookie credentials denied; same old Vault/DB/certificate denials.
- Restore 3 (destructive source, entire source directory/runtime unavailable):
  5 exact records (authorized deletion retained); old credentials denied.
- Integrity/tamper, wrong-unseal, authorization-resume and fault-lifecycle
  checks passed; every owned fixture was removed; the source hashes matched the
  evidence revision. This is local, application-level recovery, **not G11
  independent custody**.

## Corrected-source matched comparison — 7,200/7,200

`compare_v1.py` ran the six alternating blocks on the pinned one-use source
(`/home/axehe/chak-r0-old`, `9e7a6a6`) and the corrected reuse source at
`9638b24`: **7,200/7,200 measured successes, 0 failures, 0 unexecuted, 0
unknown**; every step's capture is complete, cleanup/source verified. The
aggregate (`comparison-r3-run2/comparison-aggregate.json`) retains per-block
latency and does not pool across revisions.

**Retained failure:** the first run at the pre-fix source completed 6,000/7,200
but the final step started with **0 requests** and `INCOMPLETE`:
`psycopg.errors.InsufficientPrivilege` on the new archive state query while the
session DB role existed before its schema grants. `9638b24` adds a bounded
startup retry for that exception. **The retry branch itself is NOT TESTED** by
a focused test; the completed rerun cannot distinguish "the race did not
recur" from "the retry absorbed it", so the record does not claim the branch
proven. The first run (at `ac6380e`) and its unknown 1,200 are retained; the
rerun is the completed cohort.

**Data-hash limitation:** the comparison's signed plan/source manifest does not
bind the fixture data hashes before the workload, and the step plans contain no
`data_sha256`. Retrospective file hashes can be computed from the retained
fixtures, but this is not the pre-run data binding R3/R7 require. It is retained
as a limitation, not a PASS.

## Not tested / deferred

- **Live family-transit leaf, ambiguous issuance intent, authority created
  after the snapshot and parent collateral** closure through the Vault recovery
  authority: the restore cohort covers old session/Vault/DB/certificate
  credentials, not a live family-transit accessor/ambiguous intent created
  around the snapshot. This is a required R3 gap.
- **Safe rollback to the pinned one-use implementation**: stop admission,
  drain/fence effects, revoke/verify all candidate authority including
  unresolved parent trees, then switch the exact source/config; unknown closure
  means unavailable. Not executed.
- **v1.2 item 6 final adoption**: the 7,200 is integration-level; the pre-run
  data binding and final-source item 6 review remain open.
- **G11**: three local restores do not satisfy independently protected custody.
  Standard Linux and independent evidence/backup storage remain unavailable
  external prerequisites.

## Conclusion

R3 provides strong local recovery and matched-comparison evidence, but its
locked exit is **not** fully satisfied: live/ambiguous credential closure,
rollback, pre-run data binding and independent custody are absent. The component
does not close G11 or full acceptance; R4 (capacity/pool and the 32-family
bound), conditional R5/R6 and R7 integrated qualification remain required.
