# DRONA native credential metadata diagnostic — self-review

The retained OpenRouter cohort stopped on case 9. Its resource executor logged
the metadata validation failure followed by the recovery-required latch; user B
and Treasury received 503. The original log has no predicate-level metadata,
and no failure is reclassified by this diagnostic.

The diagnostic reports fixed names for lookup status, policy, use count,
renewability, explicit maximum TTL and remaining TTL. It emits no token,
accessor, returned policy, TTL value or other Vault response data. Invalid or
malformed responses continue to fail closed. Credential issuance, scope, TTL,
retirement, recovery, and approval are unchanged. The focused unit test checks
each diagnostic predicate and checks that a renewable credential latches the
manager and blocks a subsequent acquisition. This simulated metadata fault is
not native proof of a malformed Vault credential.

An unpaid owned-fixture reproduction used fresh native families, the eight
observed provider-call durations (rounded to hundredths of a second), delayed
concurrent legitimate reads, native before/after checks, and two additional
10-second cases. It completed 10/10 with verified cleanup; the private report is
`.local/drona/native-timing-1793857796611219892.json`. It used sleeps instead of
provider calls and did not replay model broker proposals. It therefore cannot
rule out timing interactions, Vault behavior, or broker interactions in the
original failure. Startup's invalid application-credential control returned 403
as required; that control does not prove the malformed Vault metadata case.

The root predicate remains unknown. The diagnostic makes a future recurrence
more informative, but a successful reproduction would not establish the cause
of the historical failure. Do not treat the diagnostic as a correction or as
evidence to restart a paid cohort. A new cohort needs a separately reviewed
recovery mechanism that binds the new signed plan and source to the existing
OpenRouter ledger, preserves every receipt and reservation, and does not adopt
or replay interrupted cases. The existing runner rejects changed frozen source
and has no general interrupted-cohort migration. Do not create a fresh ledger
or reset the budget to work around that restriction.

On 5 November an additional native fault test used a real owned Vault and
registry. A fixture wrapper altered the real lookup response's renewable flag;
the manager rejected the result, latched unavailable, refused a subsequent
acquisition, retained the unverified leaf as intent, and recovered only after
native closure. All seven checks passed, with no remaining owned containers or
networks. Private report: `.local/drona/native-metadata-fault-1793858153630870566.json`.
This is a fault-injected lookup response, not a claim that Vault emitted an
invalid credential or that the historical predicate is now known.

Self-review: inspected the diagnostic for disclosure and unchanged fail-closed
semantics, and checked the corpus request-size test against configurations with
and without optional request fields. The focused tests are recorded in the
turn report. No independent review, paid call, or live acceptance is claimed.
