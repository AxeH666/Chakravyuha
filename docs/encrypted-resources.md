# Encrypted resource integration (PR08)

PR08 is under implementation and self-review. It has not been independently
approved or merged. All full-product acceptance gates remain NOT TESTED.

## Actual boundaries

The encrypted deployment starts Vault first, provisions its native policies,
revokes bootstrap root and encrypts all six synthetic records before business
PostgreSQL initialization. PostgreSQL receives ciphertext-only seeds. Its role,
schema and encrypted enforcement changes commit together, preventing a temporary
app-writable schema. An unprepared deployment refuses startup. Owner-only oracle,
recovery shares and other private fixture material stay in ignored `.local/`.

The trusted executor checks the live session registry and OPA. It holds two
separate Vault issuer leaves, `crypto-issuer-a` and `crypto-issuer-b`; Vault itself
restricts each to grants for its service's three resources. A grant permits one
use of exactly one resource/purpose, has a maximum 30-second lifetime, cannot renew and
remains a child of its issuer. The encrypted fixture removes PR07's standalone
actor login roles/policies, which would otherwise bypass live session lineage.
The standalone PR07 component retains its separate tests and behavior.

Applications receive only a random database capability; its hash is persisted.
They have scoped ciphertext reads and a native security-definer effect function,
with fixed search path, explicit grants, actual session-user/resource checks,
expiry checked after locking, exact mutation-payload binding and one-use
consumption. Effect and protected receipt commit in one transaction. Apps cannot
write records or receipts directly. They have no issuer/root/unseal credentials
and do not join the Vault network. The full lateral-movement/Escape Barrier test
still belongs to later components.

The executor verifies the native receipt and ciphertext digest before decrypting
inside its live session fence. It reconstructs a closed response; arbitrary app
fields are not forwarded. A forged200 or matching operation identifier cannot
prove that work committed. Native DB row locks fence actual preparation/effects;
verified Vault invalidation and registry completion follow. Uncommitted or
unknown work keeps revocation pending.

The complete executor is a trusted security boundary and holds both issuer
leaves. Its total compromise is not represented as ordinary application-service
containment. DRONA receives none of this authority.

## Uncertainty and recovery

Issuer parent accessors are durable before grant creation. A lost reply remains
uncertain: recovery revokes the recorded parent rather than assuming no child
exists or replaying the request. Shared-parent recovery can invalidate other
outstanding legitimate children; the actual test records that impact and fresh
recovery. Only a definitive grant-creation403 permits one issuer reauthentication
attempt. Cached issuer credentials are not cached session/policy decisions.

A spent one-use token can return403 while an accessor index remains. The verifier
checks its own lookup authority with a live positive control before and after
checking the target; an arbitrary403 alone is never proof. Captured-token reuse
is also tested against real Vault.

A stopped Vault produced a gateway 504 at approximately 2s and an immediate
revocation503/unknown in exploration. No successful revocation was claimed.
Pending handles survive executor restart; explicit unseal and native
reconciliation precede confirmation. Socket timeouts alone do not bound all
resolution/transport work. Complete dependency cancellation, workload shutdown,
repeated-fault benign impact and the no-capability-row crash boundary remain
FW-08/FW-12 obligations for the supervisor and full acceptance suite.

Closed failure diagnostics contain only exception class, source filename/line
and operation identifier. They exclude exception text, SQL parameters, headers,
credentials and response bodies.

## Local commands

Use the existing frozen environment and Docker Desktop. These commands create
only an owned local fixture; `prepare` is fresh-state initialization, not recovery.
The first preparation explicitly initializes/unseals Vault. Later `up` never
unseals it or recreates deleted business rows.

```sh
.venv/bin/python -m chakravyuh.resource_lab bootstrap --project chakravyuh-resources
.venv/bin/python -m chakravyuh.resource_lab prepare --project chakravyuh-resources
.venv/bin/python -m chakravyuh.resource_lab up --project chakravyuh-resources
.venv/bin/python -m chakravyuh.resource_lab unseal --project chakravyuh-resources
.venv/bin/python -m chakravyuh.resource_lab reconcile --project chakravyuh-resources --operation EXACT_OPERATION_ID
.venv/bin/python -m chakravyuh.resource_lab down --project chakravyuh-resources
```

`reconcile` is an explicit owner action for one registered operation. It can
interrupt that work. It verifies native DB and Vault fences before closing the
registry entry; unknown/contradictory states remain pending. It is not an app,
DRONA or public recovery endpoint. `down` removes only owned containers/networks
and retains private data/evidence. Avoid running multiple test cohorts during a
performance acceptance measurement.

```sh
.venv/bin/python -m chakravyuh.resource_probe
.venv/bin/python -m chakravyuh.resource_fault_probe
```

The main runner defaults to 100 real read/write revocation races, 100 ciphertext
alterations and the frozen six workloads with 1,000 measured requests per variant
(12,000 total). Reduced `--samples`/`--trials` counts are labeled exploratory.
The fault runner uses actual replacement containers with the app's scoped DB
credentials. It adds no mock-security mode to the production API.

## Evidence and current results

The full run in `docs/evidence/pr08-encrypted-resources.json` passed all 76
functional checks. All 12,000 measured requests returned 200 and the exact expected
record. The 100 real in-flight read/write revocation races had p95 85.877 ms and
maximum 128.280 ms; all 100 post-confirmation requests were denied and all 100
parallel benign requests returned exact records. All 100 altered ciphertexts were
rejected. Native tests include 36 exact-resource grant cases, 12 cross-service
issuer-mint denials and 20 role-constraint override attempts that were rejected or
remained single-use, scoped, non-orphan, non-renewable and bounded to 30 seconds.

The unchanged 20% latency target **FAILED**: p95 147.914 ms protected versus 9.250 ms
baseline, 1498.990% overhead. Raw measurements and all six per-workload results are
retained. This is the frozen initial CRUD mix with actual encryption, not full
G16 acceptance: PR20 authenticated incident exports and final CPU/RSS/storage/network
profiling remain part of the later final workload. PR08 denies business bulk exports;
no separate future business bulk-export endpoint is assumed. No baseline padding, authorization cache
or removed control was used to improve the result.

Complete deployment restart remained sealed until explicit operator unseal,
retained exact data and revoked families, and did not resurrect a deleted record.
The run verified 25,797 signed control records, 6,288 native DB receipts and 38,929
native Vault audit pairs. It observed 42 tainted-token lookup responses during
actual asynchronous deletion; the bounded verifier waited for invalid/absent proof
and every measured request succeeded. Only the expected sealed-dependency failure
appeared in the sanitized diagnostic log. Private raw logs, audit pairs and the
signed bundle are retained with public hashes/checkpoints.

The first full attempt stopped after 6,000 measured reads: one protected read and
one update warmup returned503. Its 100 revocation trials passed at 90.602 ms p95,
but it was not a passing component run. The failed cohort and native pending-token
diagnostic remain `pr08-full-read-cohort-failure.json` and
`pr08-pending-token-diagnostic.json`. The verifier now waits at most 250 ms for real
invalid/absent lookup proof, then checks its lookup authority again; it never
accepts a tainted token record itself as closure.

Final-source regressions passed 55 unit, 23 hostile-container, 36 session,
28 recorder, 41 Vault, 44 company and 34 authorization checks. Their reports are
retained under `docs/evidence/pr08-*.json` with source attribution. The earlier
concurrent exploratory run's legitimate 503 is also retained. The submitted PR
records the final staged secret scan and independent-review provenance. PR08 was independently approved at `242113a` and merged as `8d1e8af`.
The reviewer reproduced 76 resource checks, 23 hostile checks, 55 unit tests and
10 additional native/concurrency checks. Reviewer revocation p95 was 87.479 ms
(maximum 98.573 ms); latency remained FAIL at 150.916/8.647 ms (1645.211%). Functional PASS is never full-product PASS.

The verifier distinguishes actual client HTTP observations, native DB receipts,
Vault request/response audit pairs and signed control events. Native Vault audit
does not provide HTTP status. Audit-device enablement's `sys/audit/test` request
and unmatched enablement response are retained separately; no status is invented.
Full raw audit/pair files remain private, with digests/counts in the report.
Continuous signed direct-source ingestion remains FW-10, and local copies are
not independently controlled evidence or backups.

Primary references: [Vault token roles/lifecycle](https://developer.hashicorp.com/vault/api-docs/auth/token),
[PostgreSQL function privilege/search-path rules](https://www.postgresql.org/docs/17/sql-createfunction.html),
[Vault audit test messages](https://developer.hashicorp.com/vault/docs/enterprise/audit/filtering#filtering-and-test-messages).
No Enterprise audit filtering is enabled.
