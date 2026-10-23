# PR 03 self-review

Scope: authenticated append-only evidence ingestion, typed redaction, signed
chain/checkpoints, pinned-key verification and a local protected-copy protocol.
No independent off-system storage is available; FW-02 explicitly remains deferred.
This self-review is not independent approval.

Security review: fixed producer identity comes from mTLS; export is operator-only;
writer DB privileges cannot rewrite history; transactions serialize sequence and
commit receipts; signatures use PyCA Ed25519, never custom cryptography; verification
requires a caller-held checkpoint to detect rollback. Keys/passwords stay in
restrictive ignored files and outside source/build context. Error responses/logs
omit submitted text and driver diagnostics. Read success does not imply healthy
ingestion, and stream gaps are retained as unknown coverage.

Findings addressed: official PostgreSQL initialization uses its default Unix
socket path; temporary initialization server was incorrectly usable as readiness;
health could imply write health from a read; exports initially materialized history
in the collector. Corrected socket configuration/final-process readiness, explicit
unknown ingestion health and streaming snapshot export. Failures are retained.

Validation includes 46 unit tests (100 altered signed records among them), actual
Docker/PostgreSQL integration, writer-role denied UPDATE/DELETE/TRUNCATE/DROP,
positive and negative mTLS requests, redaction canaries, replay/gap/identity spoof,
tampered record/tail/checkpoint rejection, real bounded ENOSPC, database outage and
restart, and concurrent duplicate submission. See committed report for actual
check counts and outcomes. Neither unit fixtures nor copy receipts establish full
product acceptance or independent custody.

Residual boundaries: operator, Docker administrator, DB root and recorder signing
key are trusted; signatures do not make producer claims true. Local-copy owner can
delete files. TLS certificates have a two-day fixture lifecycle. The collector is
bounded at 100,000 records per stream; source freshness/full coverage and final
security-action schema arrive as controls are integrated. Concurrent malformed
traffic/availability is also measured under the later Pressure Shield cohorts.
