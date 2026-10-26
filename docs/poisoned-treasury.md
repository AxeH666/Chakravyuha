# Poisoned Treasury (component 16)

The optional Treasury extension to `RoutingService` serves
`GET /treasury/customers/a` and `/treasury/customers/b` over the existing bounded
TLS 1.3/mTLS listener. The session-client certificate and a live bearer are both
required. Only owner-eligible families with an active registered world can use
this view; ordinary business workflows retain the existing authorizer path.

Each request reads the selected real-test record through the fixed protected
API, with the caller's existing scope. The composer gets no Vault key, issuer
credential or business database privilege. The response projects only customer
ID, name and contact. Its adjacent fake configuration comes from the isolated
world and must exactly match the owner's generated provenance, including the
world binding and correlation. A stopped or altered world cannot cause a
partial real-only response. Private notes are not part of this display.

The envelope signs the live family, route/world versions and both items. The
real-test item carries the independent authorization correlation and native
operation ID; the synthetic item carries its token ID and world version. `verify_view` checks a historical export's signature and family;
it never grants fresh access. There is no Treasury import, export-controller,
write or arbitrary-resource endpoint. The original business schema rejects the
mixed envelope and fake configuration. This does not claim to detect all manual
copying of a value into an otherwise authorized and valid business update.

Honeytoken access and exact known-token reuse create signed, hash-chained owner
observations. Only token fingerprints enter telemetry. Reuse is monitored at
the Treasury and enabled workspace ingress; it does not establish which person
leaked a token. Direct API/Vault/database fake-key attempts are independently
denied but are not falsely described as already connected to a central response
broker. That integration belongs to PR17/FW-10. Token IDs identify a world asset,
not a unique reader. The catalog is built from owner-registered worlds, and
Treasury must be recreated when the owner registers a new world set.

Audit commit must succeed before a mixed view is delivered. The transactional
8MiB logical-history bound fails closed for this view (also8KiB per entry and
32MiB of database pages; see [journal limits](decision-journal.md)). Evidence is held locally and lacks
independent custody (FW-02); a hash chain alone cannot prove that its entire
tail was retained. Router decisions outside Treasury still have the documented
`audit_degraded` behavior. Sessions are fenced during composition, so the
existing FW-18 revoke-latency and load-cohort limitations apply. Full acceptance,
500 benign sessions, blind distinguishability and standard Linux remain open.

The component uses fresh route creation and current bindings. It does not
invoke the deferred operator rollback path (FW-19). The existing PR13 legitimate
503 and G16 latency failure are not repaired or waived by this component.

Reproduce from the pinned environment using the existing Docker Desktop engine:

```sh
umask 077
mkdir -p .local/treasury-proof
.venv/bin/python -m unittest tests.test_treasury tests.test_router -v
.venv/bin/python -m chakravyuh.treasury_probe > .local/treasury-proof/report.json 2> .local/treasury-proof/run.log
```

The native probe provisions fresh encrypted company services and an isolated
world, exercises the actual HTTPS view, cross-scope/forged/import/fake-key cases,
compares PostgreSQL ciphertext before/after, checks independent authorization
and native effect receipts, tests concurrent legitimate work, real audit-path
failure/recovery, stopped-world denial and revocation, then verifies cleanup by
exact fixture ownership. It records source fingerprints, dirty-source status,
actual response hashes, raw observation/cohort arrays (22 HTTP observations
and six concurrent pairs in the final run) and all observed failures. A passing
component report is not the locked full-product scorecard.

Local validation at committed source `842e04e`: 46/46 native checks pass, including
six concurrently submitted pairs of mixed/legitimate reads. The matched ordinary
business baseline exposes the other customer to user-a; the protected request
is denied. This is not a blind deception benchmark. Full unit suite: 176 pass.
See `evidence/pr16-treasury.json`; DeepSeek approved source head `0f1abb5` with non-blocking findings. See
`reviews/pr16-independent-review.md`; documentation-only follow-up review is
recorded separately.

Treasury event `out_of_scope_bytes: 0` is a construction assertion, not an
independent measurement. Native marker scans, schema/denial checks, exact
projections and database receipts provide the separate probe evidence. The
current append rewrites a bounded file inside the session fence and rotation
lock; repeated known-token reuse can exhaust that shared event capacity. These
availability paths are retained under FW-18, not validated latency invariants.
