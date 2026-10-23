# PR 04 self-review

Scope: finite identities, opaque credential digests, live epoch fences, renewal,
principal disable, bounded registered HTTP streams, cookie CSRF, and signed audit
delivery. The implementation has no business data, Vault token or runtime kill
authority. Those downstream revocation dependencies remain NOT TESTED (FW-08).

Reviewed principal/family lock ordering and freshness after lock acquisition;
renew/revoke races; disabled bootstrap reuse; distinction between committed fence
and verified operation drain; socket closure before its durable acknowledgement;
source-bound receipt recovery; certificate identity separation; restricted DB
roles; and secret-free telemetry. A cookie cannot bypass CSRF by supplying an
ambiguous bearer header. Caller role/user fields do not set identity or scope.

Findings corrected during development: an early core fencing assertion waited for
the worker before comparing outcomes, so it now compares actual effect-completion
and revoke-return timestamps; an HTTP restart probe rebuilt edited sources and
invalidated a retained container ID, so restarts now use readiness without builds;
source digests must remain unchanged during a measured HTTP run; lifecycle audit
records now identify the action and return correlation IDs that the verifier
matches to signed actual response status. Unmeasured audit latency is explicitly
labeled, not presented as a measured zero. The initial HTTP failure is retained.

Validation: 47 unit regressions, 16 DB-core checks, 36 TLS/HTTP checks and 28
evidence-recorder integration regressions passed;
100 active stream closures and fresh denials; independent legitimate work;
renew/disable/restart and storage-outage cases; signed outbox delivery with actual
remote commit/local acknowledgement loss; and the existing evidence-recorder
integration regression. Final counts/results are in the committed PR 04 reports.
Self-review is not independent approval; exact-head separate review remains required.

Independent review rejected `61c50cfc5ebf7a7ef340677bd9f2ae233d6f7810`:
`guard` yielded before its audit transaction committed, allowing a real HTTP 200
despite a deferred database commit failure and no durable admission row. The fix
holds the same fencing locks but commits admission evidence in a separate
transaction before yielding. An admission is explicitly not a completed effect.
The HTTP regression installs a real deferred constraint trigger in the owned
fixture database; both `/whoami` and `/stream` must withhold protected output,
and normal admission must recover after the trigger is removed. Revised validation passed: 47 unit regressions, 16 DB-core checks and 36 HTTP
checks, including the four new fault/recovery assertions. The 100-stream cohort
measured p95 282.080 ms and maximum 304.381 ms. The prior 28-check recorder
regression remains applicable: this correction changes only guard ordering and its
probe. Exact-head independent re-review is required before merge.

Limits: registered operations lacking a durable closure receipt stay pending after
a crash. A new process does not prove the old process exited. Later runtime-backed
reconciliation must resolve this; no status fabricates closure. The current HTTP
cohort does not establish Vault/DB-handle revocation, native Linux portability,
≥500 benign-session gates or the complete protected-request overhead target.
