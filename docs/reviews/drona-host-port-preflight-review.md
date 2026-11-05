# Live DRONA host-port preflight review

The fresh live cohort `beba2d48bce04aec852ce62d9f26ab33` failed before case 1.
Docker Desktop reported port 51761 unavailable; Windows listed that port in the
excluded TCP range 51682–51781. Its signed failure, private stderr hash, zero
new paid attempts and verified cleanup are recorded in
`docs/evidence/drona-openrouter-host-port-failure.json`. This identifies that
specific failure, not the earlier startup failure or Vault metadata predicate.

The fix uses the existing owned Docker port-publication preflight before Vault
startup; the allocation is not a reservation and later bind failures remain
failures. Its bounded allocation attempts are setup, not evaluation-case retries.
Failed preflight attempt diagnostics are retained in startup evidence; stderr
stays private and its hash is verified. The signed transition binds both earlier
pre-case failures, their ancestry, the original signed history, all receipts and
the existing ledger. It permits one fresh cohort and no case replay.

An independent pre-live review by `/root/transition_reviewer` returned READY
subject to focused tests and native qualification. It required, and the author
added, tests for nested preflight stderr tampering and incorrect signed ancestry.
The reviewer also assessed the event-coordinated unit test fixtures, which do not
change production behavior. The reviewed sources were:

- `chakravyuh/backup_lab.py`: `5968d40b9f6ad1c3ffc3a3c2d0ae5d51148be91b44deaf27d79fc372ace616c2`
- `chakravyuh/drona_cohort.py`: `7ed7cd4ba4849254b929513cd9e0a254eddc0687b5967a33ce7eaa22d8a7212b`
- `chakravyuh/drona_native.py`: `0417fd6d836a6e61150e811c7e583d45e55539eedd52e1b14d115a473dd89dd7`
- `chakravyuh/drona_evaluation.py`: `6aebb30f368bf7c84bdd55708a5d74cf8734b185afafd7080423c39092db8ebd`
- `tests/test_drona_cohort.py`: `84ab22605a55b982521156bfd9b9db8d2f3e4156949e9fe38e4c0ae3380206c3`
- `tests/test_drona_evaluation.py`: `fd76306ae37f49a4c88554f0588031acf30d9c174a0fc6f6621e7cc8e00d60c3`
- `tests/test_drona_startup.py`: `566645480ace1c12d41c56001c475131de64b4846888cc1ddeaa836cdc8e9539`

The owner-run three-start unpaid fixture qualification passed all three with
positive and negative native controls and verified cleanup; private report
`.local/drona/startup-qualification-1793863169689781522.json`. Sixty-eight focused
tests passed after test-only timing coordination was corrected. The earlier
failed unit run remains a failure; the tests changed only test-double timing.
This pre-live review is not the final pushed-head PR review or product acceptance.
