# DRONA pre-case transition: author self-review

The transition adds one new cohort only after the existing signed fresh cohort
failed before case preparation, with no case markers, no provider attempts,
matching unchanged ledger, and verified owned cleanup. It binds the original
signed plan, pilot, corpus, report, receipt prefix and private failure logs,
and the prior cohort's signed activation, plan, pilot and run report. It refuses
legacy execution once cohort transitions exist, modified prior evidence,
missing receipts, ledger rollback, extra cohort directories, incomplete
activation and concurrent leases. It does not reset or refund reservations.

Startup diagnostics retain only fixed command class, exit code or timeout,
elapsed time and bounded stderr hash in the report; the stderr itself remains
in the owned private fixture directory. Arguments are not recorded. If private
diagnostic storage fails, the original command failure remains primary. The
absence of a created fixture directory can limit early bootstrap diagnostics.
The actual cause of the previous startup failure and original Vault metadata
failure remains unknown. No failed run is reclassified.

Three unpaid fresh startup/native-control checks passed and each cleaned up;
private report `.local/drona/startup-qualification-1793860344561484470.json`.
A separate timed ten-case native workload passed with cleanup, private report
`.local/drona/native-timing-1793862803684401181.json`. These are fixture checks,
not model responses or live acceptance. The source was under development during
qualification; source hashes and changes must be reported rather than claiming
an exact committed-head security acceptance result. The final focused suite
passed 81 tests. Independent pre-live review and reviewed source hashes are in
`docs/reviews/drona-precase-transition-independent-review.md`.
