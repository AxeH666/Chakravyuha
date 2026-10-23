# PR 06 self-review

Scope: two actual synthetic business services, scoped PostgreSQL roles, matched
baseline, bounded reads/updates/deletes, durable operation tracking and meaningful
security probes. At-rest encryption and Vault integration remain PRs 07–08;
network egress isolation, process containment and full acceptance remain later
components. This review does not claim independent approval.

Reviewed trust boundaries: only the trusted executor holds session-registry
credentials. Business services hold their own DB password and leaf certificate;
they can query policy but cannot mutate it. PostgreSQL is network-none with SCRAM
on a narrowly mounted Unix socket. Runtime roles cannot assume each other, own
or alter tables, create roles/schemas, bypass row policy, truncate, change row
identifiers, or read server files/execute programs. Owner capabilities remain an
explicit trust assumption. Service A's customer/config scope and service B's
billing/config scope are separate. Own-service compromise exposure is reported,
not misrepresented as zero access.

Reviewed authentication and input handling: existing Envoy sanitized certificate
identity and live session checks remain. Mutation permission is an exact OPA
subject/workload/resource/action matrix enabled by owner-mounted deployment data.
Both execution and business service validate bounded PUT bodies; duplicate JSON
keys, unknown/provenance fields, identity rebinding, non-synthetic contacts and
invalid accounting values fail. SQL uses parameters. An API header cannot select
baseline mode. Baseline credentials/databases are distinct and ordinary auth and
business roles remain present. The baseline's deliberately omitted controls are
frozen in `contracts/business-baseline-v1.json`.

Reviewed transaction failure and revocation: the executor registers each operation
before dispatch while retaining the principal/family fence. A backend writes its
completion receipt and mutation in the same transaction and sends no successful
response before commit. A matching response closes registration; exceptions and
unknown outcomes leave it pending. Revocation may fence fresh access but cannot
claim a complete drain while such operations remain. The probe injects an actual
deferred COMMIT failure and deterministically overlaps a real UPDATE with revoke
using an owner-installed temporary PostgreSQL delay trigger. Owner-only fault
injection/reset is outside application permissions and restored after each case.
No timeout or restart is treated as proof of process exit or rollback. Crash and
uncertain-operation reconciliation remains FW-08, with full downstream revocation
NOT TESTED.

Reviewed evidence and measurements: signed control events establish decisions,
not effects; actual business receipts and independent DB before/after hashes prove
observed commits/denials. Protected and baseline raw requests, visible record byte
counts, SQL denials, source/image provenance and failed latency targets remain in
the report. The six-workload baseline uses the same business code, payloads, TLS,
limits, client setup and fixed workload. No baseline padding, positive policy
cache, discarded measured request or relaxed quota is introduced. Full G16 still
needs future scoped decrypt/export paths; the unchanged 20% target is measured
and reported separately from component functionality.

Initial exploratory validation: 52 unit tests, four OPA policy tests and all
business functional checks passed. The first 10-request-per-workload cohort
measured protected p95 66.015 ms versus baseline 10.304 ms (540.650% overhead):
FAIL against 20%. This small cohort is retained as exploratory evidence, not the
frozen 1,000-request denominator. Final measurements and regressions follow below.

Scale failure found before push: the first full cohort completed business traffic
but failed final audit draining (20,333 events observed pending). Its reported
p95 ratio also failed: 124.300 ms protected / 9.031 ms baseline. The report is
retained. Review found O(n) receipt recovery scans and an avoidable sleep per
delivered event. Added exact source/correlation and pending-outbox indexes; busy
delivery retains verification/transactions and error backoff but no idle sleep.
The benchmark now drains audit work before each variant block and records that
wait outside both timers. This addresses a real integration defect and baseline
fairness; it does not waive the failure or the unchanged latency threshold.

Additional review coverage: authorized DELETE must change the database hash and
subsequent lookup must return absent/404; billing and configuration workflows now
change actual values and verify persistent readback in both variants. An authorized
missing-record response is recorded as allowed/404, not an authorization violation
that could create a future false containment trigger. TLS 1.2 is rejected by all
four new business listeners. Indexed smoke run passed 34 checks and verified 801
signed records, while its latency target remained FAIL (76.488/10.983 ms).

Shared-path regressions after the indexing/delivery changes: 36 session HTTP checks
passed, including 100 actual stream revocations (p95 302.662 ms, max 351.180 ms),
and all 28 evidence-recorder checks passed. Append-only privileges, lost-ack
recovery, redaction, corruption detection, storage exhaustion and outage behavior
remain enforced. Final authorization/business validation uses frozen source.

Blocking self-review finding fixed before push: actual DB fixtures were literal
values in a shared module copied into every application image. SQL row denial
therefore did not prove private-data separation. Stopped the in-progress benchmark
and retained its partial report. The shared module now contains schema only;
actual records are generated privately at bootstrap. Private notes differ across
variants with equal length; comparisons normalize only that field and exact
readback still checks each variant's own payload. Real app file/environment scans
use hash matching and an actual temporary positive-control marker, without
supplying secret canaries to the scanned process. Attacker overreach PUT payloads
contain attacker-chosen values, not owner-known forbidden data. All historical
prototype PASS flags are limited to their checked paths and are not accepted as
current confidentiality evidence. Full frozen-source validation must pass anew.

Private-fixture smoke validation passed all 38 checks, including actual scans of
41 files per application plus environment, private-marker positive controls,
90 permissions, persistent workflows and signed evidence. Its exploratory
latency target remains FAIL (88.571 ms protected / 10.487 ms baseline). The final
business policy revision now includes both rule-source digest and the security-
relevant `business_enabled` value; signed events are checked against that revision.
This avoids using the same revision label for read-only and mutation-enabled
policy data. The full cohort and final authorization regression now rerun on
frozen source after these fixes.

The audit-drained full run then exposed remaining connection setup cost: each
outbox event opened three new PostgreSQL connections. Its first 1,000-read
workload completed, but draining made the cohort impractically slow. Retained the
interrupted report and added bounded transport pools: two dedicated connections
for the single delivery worker and at most three for the recorder. Session HTTP
guards keep their previous lifecycle; authorizer pooling is unchanged. Each lease
still uses a new transaction, fresh receipt/sequence reads, existing advisory
locks, signature checks and commit/rollback. No authorization/evidence result is
cached and no resource quota is increased. Repeat recorder/session/authorization
fault tests and the full business cohort after this shared-path change.

Pooling regression found and fixed: the session probe passed 33 checks, including
100 stream revocations and remote-commit/local-ack recovery, but final snapshot
verification failed after a database restart. A controlled reproduction confirmed
that a stale recorder connection produced HTTP503 on the first post-restart
export. The recorder pool now uses psycopg_pool's connection health-check callback
before handing out a lease; it sends an empty query and does not cache evidence or
authorization. The failed report is retained. The earlier brief console diagnosis
of a startup failure was incorrect; the private report established recovery/export
as the failing phase. Regression checks must pass again on the corrected code.

Corrected pooling validation: all 28 recorder, 36 session and 34 authorization
regression checks passed. The business smoke run passed all 39 checks, including
actual private-note scans, committed mutations, indexed audit recovery and DB log
redaction. Its maximum observed inter-block drain was 489.209 ms, versus
6,414.772 ms in the earlier indexed-only smoke run. This is an observed transport
improvement, not a latency-gate PASS: the small mixed request cohort still failed
at 60.212 ms protected / 13.021 ms baseline (362.432% overhead). Full 1,000-request
cohorts now run on unchanged source for final component review.

Final frozen-source validation: 52 unit tests, four OPA policy tests, 39 actual
business checks, 34 authorization checks, 36 session checks and 28 recorder checks
passed. All 12,000 measured requests returned the exact expected variant record;
24,651 signed events and committed business receipts were independently checked
by the probe. All failed/interrupted investigations remain documented and retained.
The final equal-weight mixed p95 is 59.043 ms protected / 9.068 ms baseline,
551.120% overhead: **FAIL against the unchanged 20% target**. No full G16 or product
acceptance is claimed. PR06's component exit establishes the real company/baseline
and early measurements; independent review must explicitly assess that scope and
the unresolved latency finding before merge. FW-08/09/10/11 and external validation
remain open. Separate review has not yet been claimed.

Separate review of pushed head `6f480c2c12d2e8012adc10d893242c23616809f7`
requested changes for two actual lifecycle blockers: managed PostgreSQL socket
directory permissions broke repeat startup, and seed-count/customer-A readiness
checks broke startup after valid deletion. The fix is confined to startup/readiness
and its real probe. Private owner state/parents and secret files stay strict; only
three named socket directories permit PostgreSQL's 03775 arrangement, with no
world writes and each existing socket required to be owner-held 0700. Schema health
and authenticated 200/404 replace immutable-seed assumptions. No data is reseeded
to manufacture readiness. Negative probes cover unsafe parent, password, all three
socket directories and all three actual sockets; positive probes preserve hashes,
mutations, deletions and authorization across repeat-up and actual down/up.

The reviewer independently repeated the complete pre-fix cohort: 39 checks,
12,000 measured requests, 24,651 signed events, 6,102 committed operations,
52 unit/four OPA tests, 36 session and 28 recorder checks. Mixed p95 was
60.285/9.080 ms (563.924% overhead, FAIL). Reports
`pr06-independent-full-before-lifecycle.json`, `pr06-independent-session.json`
and `pr06-independent-recorder.json` retain that commit's evidence; they do not
prove the later lifecycle fix. The response/receipt forgery limitation is now
explicit in FW-08 and the business documentation: application-written completion
is not independent hostile-service verification. Fresh lifecycle validation and
separate re-review are required before merge.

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
