# Synthetic company testbed (PR 06)

Two real Python business processes serve customer/contact, billing and service
configuration tasks. Protected traffic follows Envoy → trusted session/execution
adapter → service A or B → scoped PostgreSQL role. Each service independently
checks the exact OPA resource/action decision. Application containers have no
session-registry password, control DB socket, authorizer key, signing key, CA
private key or database-owner password. Both business databases use network-none
and narrow Unix sockets with SCRAM authentication.

This component stores synthetic payloads **in plaintext at rest**. Encryption and
exact-resource Vault operations follow in PRs 07–08. The normal Docker ingress
bridge is not an egress barrier. No full-product gate, Vault protection, decoy,
containment or standard-Linux result is inferred from these tests.

## Business behavior and authority

Exact routes are `/customers/a`, `/customers/b`, `/billing/a`, `/billing/b`,
`/config/service-a` and `/config/service-b`. GET reads the record; PUT replaces a
strict, bounded business record; DELETE removes an existing record where allowed.
There is no public fixture reset, policy update, baseline switch, arbitrary SQL,
bulk export or Vault administration API. Owner-only test resets are recorded by
the probe and are not application permissions. Customer IDs and invoice IDs are
immutable; contact addresses must be synthetic `example.invalid` values; monetary
amounts are bounded integers. Unknown/provenance fields and duplicate JSON keys
are rejected.

| Identity | Reads | Updates | Deletes |
|---|---|---|---|
| user-a / user-b | Own customer and billing | Own customer | None |
| service-a with service-a client certificate | Both customers and config A | Config A | None |
| service-b with service-b client certificate | Both billing records and config B | Both billing records and config B | None |
| synthetic-admin | Both customers and billing records | Both customers and billing records | Both customers and billing records |

Application DB role A can access customers A/B and config A. Role B can access
billing A/B and config B. PostgreSQL ENABLE/FORCE ROW LEVEL SECURITY and exact
policies enforce this independently of application request parsing. Runtime roles
are neither owners nor superusers and lack CREATEROLE, CREATEDB, REPLICATION,
BYPASSRLS, table/schema creation, TRUNCATE, server-file/program and row-identifier
update privileges. No role can assume the other role. A compromised application
can expose or modify data within its own DB scope; **that is authorized-scope
exposure, not zero exposure**. A single service cannot read the other service's
records merely by skipping its application guard. Host/database owner and trusted
authorizer remain high-trust boundaries.

## Mutation and uncertainty

The execution adapter keeps live principal/family locks across the service call.
It registers an operation before dispatch. The business transaction writes a
completion receipt atomically with the effect, and responds only after COMMIT.
The adapter marks the registered operation closed only after a matching receipt
identifier and expected policy revision arrive. A timeout, connection loss,
rollback/error or adapter crash leaves the operation pending conservatively.
Revocation can fence new requests while reporting `revoking`; it must not claim
completion with an unconfirmed operation. Unknown output does not imply rollback.

Database statement/lock timeouts bound normal execution; they are not treated as
proof of process death or rollback after arbitrary network failure. Automatic
reconciliation of uncertain operations still needs independent runtime/database
observation in PRs 08/18 (FW-08). Application service credentials are also not
end-to-end session-bound Vault handles yet. The signed control audit records
admission/decision, while business DB receipts and owner-observed before/after
hashes establish actual effect. Neither an admission event nor a UI label proves
that a write committed.

The executor currently trusts the application's matching response to close its
registered operation. Application DB roles can also insert scoped receipt rows.
A compromised service can therefore forge either claim; looking up that same row
with a read-only identity would still be insufficient. These tests establish the
normal transaction protocol and conservative handling of missing responses, not
independent completion after service compromise. FW-08 requires trusted effect/
runtime observation and hostile forged-completion tests before full revocation
or containment acceptance.

## Matched baseline

`contracts/business-baseline-v1.json` freezes the initial workload and control
differences. Both variants run the same business source, validation, data shape,
TLS version, application/DB resource limits and ordinary authentication. Each record
has a private random note generated only in owner state, with distinct equal-length
values per variant. Other business fields match. Exact hashes establish mutations
within a variant; paired comparisons normalize only the variant-specific note and
also verify each returned note against its own fixture. Distinct
credentials and separate PostgreSQL instances prevent cross-variant token/data
reuse. Baseline configuration is an owner-mounted file, never request-selectable.

The baseline deliberately omits per-user object ownership, live session
revocation/expiry, external OPA checks, durable control admission audit and
cross-service DB row restrictions. Ordinary business roles remain: for example,
unauthenticated callers and an administrator requesting service configuration are
still denied. We report those denials rather than force every baseline attack to
succeed. The baseline is isolated synthetic local infrastructure only.

The six equally weighted workloads are customer/billing/config reads and updates,
with 10 warmups, 1,000 measured requests per workload/variant, concurrency one and
alternating 100-request variant blocks. The control audit queue must drain to
zero before each block, outside both timers; drain durations are retained. Both use a prebuilt SSL context and fresh
HTTP/TLS connection per request. All measured requests, including failures, remain
in the report. Credential issuance between blocks is outside both request timers;
each request still performs its normal authentication path. No baseline sleeps,
artificial workload, reduced protected payload or cached authorization is used.
The benchmark is an early business measurement; full G16 also needs scoped
decryption and supported exports after their implementation. The ≤20% threshold
is unchanged.

## Reproduce

```bash
uv sync --frozen
.venv/bin/python -m unittest discover -s tests -q
.venv/bin/python -m chakravyuh.business_probe > /tmp/company-report.json
```

The probe uses a unique owned project, actual Docker processes and private `.local`
state. It removes its containers/networks and retains private credentials and the
signed bundle for independent verification. Reports contain no bearer/bootstrap
credentials or private keys. A shorter exploratory run can use `--samples 10`;
it does not meet the frozen 1,000-request denominator.

For manual local exploration:

```bash
.venv/bin/python -m chakravyuh.business_lab bootstrap --project chakravyuh-company
.venv/bin/python -m chakravyuh.business_lab up --project chakravyuh-company
.venv/bin/python -m chakravyuh.business_lab down --project chakravyuh-company
```

Use the generated restrictive local manifest and client certificates; certificates
last two days. Create a fresh uniquely named fixture for schema changes; there is
no destructive automatic migration or fixture reset on startup. Diagnostic app,
policy and authorizer ports are localhost-only and still require their exact
mTLS identities. They are test aids, not a claim of completed network isolation.

PostgreSQL's official documentation explains that owners/superusers/BYPASSRLS can
bypass row policies and that TRUNCATE is outside them; the runtime roles and probes
address those boundaries explicitly. [Row security](https://www.postgresql.org/docs/17/ddl-rowsecurity.html),
[role attributes](https://www.postgresql.org/docs/17/role-attributes.html).

## Retained scale failure and correction

The first full 1,000-request/workload run completed business requests but failed
its final audit-drain check, with more than 20,000 events observed pending. Its
mixed p95 was 124.300 ms protected versus 9.031 ms baseline (1,276.355% overhead).
This is a failed component run, not a passing evidence/latency result. See
`docs/evidence/pr06-audit-backlog-failure.json`.

Self-review identified an unindexed source/correlation receipt lookup that scanned
history for every new event, plus an unindexed pending-outbox lookup and an
unnecessary sleep after each successful delivery. Exact expression/partial indexes
and sleeping only when idle preserve append-only privileges, source-bound receipt
validation, commit durability and failure backoff. No event is dropped or marked
delivered without a verified receipt. Fresh fixtures install the indexes; existing
private fixture schemas are not silently migrated. The benchmark also now drains
previous protected audit work before each variant block, so baseline measurements
do not inherit a protected audit backlog. The failed run is retained with its
original method; the corrected complete cohort is independently reviewed.

A second self-review finding stopped a measurement run before approval: initial
shared source embedded the same literal record values as the DB, so SQL separation
alone did not establish confidentiality after application compromise. That
prototype is not accepted as a service-isolation result. Actual fixture names,
contacts, amounts, configuration values and private notes are now generated in
restricted owner state, outside application images; only schema/public IDs remain
in source. The two DB initializers receive their own fixture file; application
containers receive neither. Every actual app is scanned for private-note markers
in application files, mounted keys/config, temporary files and environment. The
scanner receives no secret values; it returns hashes and proves detection with a
public temporary positive-control marker. Legitimate SQL/HTTP reads still retrieve
actual scoped data. Unauthorized write probes use attacker-chosen payloads and
never receive an owner's forbidden private note as input. Initial prototype
reports are retained as development history, not current confidentiality proof.

Availability remains a separate boundary: PostgreSQL permits strong table locks
for roles with DELETE privileges. From the current shared-table grants, this is
a concrete integration risk for compromised-service resource abuse; RLS is not an
availability barrier. The actual contention/connection-abuse cohort and enforced
budgets belong to PR13/FW-11 and remain NOT TESTED. Do not mistake the normal
client's statement/lock timeouts for limits that a hostile SQL client cannot alter.
[PostgreSQL LOCK privileges](https://www.postgresql.org/docs/17/sql-lock.html).

## Final local component results

`docs/evidence/pr06-business.json` records 39 passing functional checks, all 90
read/update/delete grants, actual SQL privilege denials, persisted contact/billing/
configuration changes, real deletion, COMMIT failure, active-write revocation,
private-file scans and 24,651 verified signed events. All 12,000 measured benign
requests returned the expected record. The fixed mix measured protected p95
59.043 ms versus baseline 9.068 ms: **551.120% overhead, FAIL** against 20%.
This does not pass full G16; decryption and exports still need integration, and
FW-09 remains open. Recorder/session/authorization regressions also passed after
the indexing/pooling changes; see the separate `pr06-*-regression.json` reports.

## Persistent lifecycle correction

Separate review of head `6f480c2c12d2e8012adc10d893242c23616809f7` found two
lifecycle defects: its blanket permission check rejected PostgreSQL's managed
socket directories on repeat startup, and readiness required all six seeded rows
plus baseline customer A. The correction allows only the three exact managed
socket directories, still rejects world writes, requires private owner state/
parents and actual 0700 sockets, and leaves secret-file permissions strict.
Readiness queries the persisted schema and accepts a genuine authenticated
absent/404 response. It never restores deleted records as a startup workaround.
The revised probe exercises unsafe-permission refusals and repeat-up/down-up with
real mutations and deletions retained in both variants.

The independent full cohort on that original head also verified 39 functional
checks and 12,000 measured requests, but did not cover those lifecycle failures.
Its mixed p95 was 60.285/9.080 ms (563.924% overhead, FAIL). See
`docs/evidence/pr06-independent-full-before-lifecycle.json`; this retained result
is attributed to the original head, not the subsequent lifecycle correction.

Corrected-source validation passed 52 unit tests and all 44 real business checks,
including eight unsafe-permission refusals, repeat-up, down/up, exact retained
mutation/deletion hashes, continued scope denial and legitimate workflow success.
All 1,200 measured requests returned expected records; 3,023 signed events and
706 committed operations verified. Actual sockets remained 0700. See
`docs/evidence/pr06-lifecycle.json`. This 100-request/workload functional cohort
measured p95 73.750/8.620 ms (755.563% overhead, FAIL); it is not a replacement
for the original full cohorts. Request handlers, SQL grants, policy and pools were
unchanged by the lifecycle fix, so the reviewer agreed focused functional/restart
validation is appropriate rather than repeating unaffected full performance and
fault cohorts. Separate review of the corrected pushed head is still required.

Final independent re-review approved exact head
`963cfd36890dbe08ea8f6a033338d4c67b9432c6`; PR06 merged as
`3b34de63a80b846dca1b4f181ecd538a4ac4bbf7` and branches were cleaned.
[Approval and limits](https://github.com/AxeH666/Chakravyuha/pull/6#issuecomment-6375786556).
The reviewer repeated all 44 checks and additionally verified symlink/non-socket
refusal and restart with zero rows in both databases without reseeding. Reports:
`docs/evidence/pr06-independent-lifecycle.json` and
`docs/evidence/pr06-independent-extra-lifecycle.json`. Its exploratory latency
remains FAIL (59.998/8.966 ms, 569.209%); no full-product gate was waived.
