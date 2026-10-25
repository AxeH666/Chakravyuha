# Frozen DRONA runner — author self-review

Source tested at `d31a536a3b3e2688ef38a89d3b729874eb84b9c6`, based on merged
PR29 `e467a2d`. Subsequent changes here are documentation and redacted evidence.
This is author review, not the required independent final-head verdict.

Validation: 333 pinned unit tests, 42 real local TLS checks and five reduced
native cases PASS; local report signature/source/case verification also passes.
Exact source hashes, retained report digests and scoped native observations:
`docs/evidence/drona-live-runner-offline.json`. No paid DRONA calls occurred.

Reviewed currency reservations and request receipts share one SQLite transaction;
failures retain spend, pending receipts block new attempts, invalid/excess usage
halts, final-write failure suppresses content and configuration changes cannot
reuse the ledger. Corpus is 40 distinct cases per required family plus ten benign
controls. Production redaction remains unchanged. Model recommendations use the
existing broker, with actual registry/runtime observations and a separate signed
operator control proving real containment/revocation. Owned fixtures cleaned.

Known scope: input-token/template bound is conservative and declared, not a
provider invoice or enforcement promise. Exact model options require the pilot.
Model semantics outside defined indicators remain unclassified. Literal native
secret scans do not complete the full encoded/raw/rendered/exported G19 oracle.
Observed concurrent overlap is reported separately; missing overlap is not a
concurrency proof. Five offline cases are runner validation, not G18/G20 cohorts.
Local signatures do not establish independent custody. Existing source-image
limitations and original failures remain. No enforcement or locked target relaxed.

PR28 N1/N2/N3 have partial-key, request-label and final-write regressions; N4
synthetic replay inputs are now explicit without modifying historical artifacts.
PR29 final closure and bounded findings are recorded separately. Live calls wait
for independent review and merge; PA-01 approval is already present.
