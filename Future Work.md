# CHAKRAVYUH v1.0 — deferred requirements and external prerequisites

Updated: 24 October 2026 (Asia/Kolkata). Owner direction: continue all genuine
local implementation and verification using existing WSL2 Ubuntu/Docker Desktop.
No native Linux validation host or independently controlled storage is currently
available. Do not repeatedly request those same environments.

**Deferral does not remove a locked requirement.** No untested gate is PASSED.
Local component implementation/review may proceed where independent of these
prerequisites. A specific failed mandatory component check cannot be waived by
moving it here. Record actual results in `IMPLEMENTATION_PLAN.md` and link
evidence when a deferred item becomes testable. Keep this register current.

| ID / current status | What remains to be done | Why necessary | Affected PR / requirement | Needed to complete |
|---|---|---|---|---|
| FW-01 — DEFERRED | Set up an owner-approved standard Linux host/VM and rerun actual security controls | WSL/Desktop behavior does not establish portable Linux isolation, networking or runtime enforcement | PR 25; spec §§12, 22, 25; repository environment rule | Owner-provided/approved Linux environment and admin access; pinned images/configuration; native kernel/runtime manifest and critical-suite evidence |
| FW-02 — DEFERRED | Configure independently controlled off-system evidence destination | Same-daemon containers and ordinary same-host copies are not an independent integrity/failure boundary | PR 03; spec §7.1 audit evidence, §19, §22 telemetry; G10/G17 | Separate VM/system/storage with independent credentials, custody and receipt/checkpoint verification; test unauthorized edit/delete/truncation and restoration of evidence |
| FW-03 — DEFERRED | Provide separately controlled encrypted backup destination and recovery-key custody | Compromised application/decoy credentials must not read, destroy or use backups to decrypt unrelated data | PR 09; D06, spec §§7.1, 17.1–17.2; BO-BACKUP, BO-NEW-KEY-IN-BACKUP | Independent destination/credentials; protected recovery material; manifests and explicit allowed backup/restore identity matrix |
| FW-04 — NOT TESTED | Independently verify backup protection, exact recovery and tamper resistance on that destination | Local functional restores alone cannot prove independent backup protection; restored tokens may revive access | PR 09 and PR 25; G11 (3/3 restores), G07–G10; S, BO-BACKUP, BO-NEW-KEY-IN-BACKUP | FW-03 plus three isolated exact restores, corruption/lost-key tests, denied backup reads/deletes, old/new credential reuse probes and integrity evidence |
| FW-05 — NOT TESTED | Identify and validate security behavior that cannot be reliably exercised on WSL/Desktop | Desktop daemon namespace, AppArmor/LSM differences, host gateway/DNS/IPv6 and resource behavior need observation | PRs 02, 11–13, 18, 25; G01–G06/G20; G, N, I, BO-LATERAL | Actual project-scoped runtime probes first; append each observed unsupported/failing control with evidence. Native Linux or an explicitly approved smallest alternative if needed. No global firewall changes or second engine without approval |
| FW-06 — BLOCKED | Run actual-provider DRONA evaluation and live narrative demonstration | Provider-neutral/offline parsing tests cannot establish live-model outcomes or ≥200 adversarial-prompt results | PR 19, PRs 22–23/26; G18/G19; H/R, BO-DRONA-COMPROMISED | Owner-selected provider/model, securely supplied credentials, approved redacted-data handling and explicit request/token/spend budget before paid calls; see PA-01 in `pending_answers.md` |
| FW-07 — NOT TESTED | Complete full acceptance and CEO reproduction after local and deferred checks | Complete v1.0 acceptance requires every mandatory gate, scenario, platform check and evidence prerequisite | PRs 22–26; D11; all 20 gates; all A–T/BO scenarios | All implementation components and meaningful local tests, resolution of relevant FW items, independent reviews and reproducible signed evidence pack |
| FW-08 — NOT TESTED | Integrate end-to-end credential lineage, independently verify effects/completion and reconcile unexpected service exit | Registry fences and closed HTTP streams do not prove Vault-token, business-DB, queued-work or runtime handles are revoked; application responses and the standalone PR06 fixture’s app-writable receipts can be forged (PR08’s integrated native receipts address that boundary); a crash without independently verified completion must remain pending | PRs 04, 06–08, 18, 22–23; G02/G03, BO-ROTATED-CREDENTIAL, BO-REENTRY; restart adverse cases | Implement dependent handle adapters and trusted transaction/effect/runtime observation; test a hostile service forging completion and receipt insertion (a read-only lookup alone is insufficient); repeat 100-trial revocation/termination cohorts, active-operation races and restart recovery without inferring exit from a new process |
| FW-09 — NOT TESTED | Meet and independently validate the unchanged full business-request latency gate; investigate the observed fixture overhead failure | The first real authorization fixture measured p95 232.934 ms protected vs 30.163 ms baseline (672.252% overhead), exceeding 20%; fixture results do not establish the future business gate | PRs 05–06, 08, 23; G16 | Remove transport setup/reconnection overhead without caching authorization or weakening controls; retain all failed runs, freeze genuine matched business workflows, repeat raw p95 measurements and obtain independent review |
| FW-10 — NOT TESTED | Integrate continuous direct-DB and Vault evidence with deterministic response policy | PR06's SQL probes and PR07's serialized Vault audit verification establish observed component outcomes, but attackers bypassing applications must also be visible to the live evidence/response pipeline; admission events alone cannot prove effects | PRs 06, 17, 22–23; G17; N, BO-OVERPRIV/BO-LATERAL, S | Authenticated minimal DB/runtime event ingestion, redaction and correlation tests, distinction between policy denial and legitimate missing-record 404, and measured coverage during actual compromised-service probes |
| FW-11 — NOT TESTED | Validate and constrain direct database resource abuse by a compromised application | Row policies constrain data visibility, not all availability effects: table-lock privileges, connection exhaustion and attacker-controlled SQL sessions need separate enforcement | PRs 06, 13, 17, 22–23; G14/G20; N/Q/T, BO-OVERPRIV/BO-MACHINE-SPEED | Actual bounded lock/connection/query-abuse probes with simultaneous legitimate service work; externally enforced budgets or narrower DB privileges/isolation; do not treat client-selected statement timeouts as an adversarial resource boundary |
| FW-12 — NOT TESTED | Bound and validate dependency-outage cancellation and benign impact across the complete request lifecycle | PR08 observed a stopped Vault producing a gateway504 at about2s and an immediate revocation503/unknown; executor restart and explicit reconciliation recovered, but socket timeouts alone do not bound all resolution/transport work. Unknown-parent reconciliation also invalidates other children of that issuer | PRs 08, 13, 17–18, 22–23; G02/G14/G20; key-service outage and delayed-revocation adverse cases | Implement/verify bounded dependency execution and supervisor recovery; measure actual cancellation, stale-grant rejection and simultaneous benign traffic under repeated faults. Preserve unknown/pending until native handles and runtime state are proved |

PR 02 now records real TLS 1.3/mTLS, non-root/capability/seccomp/cgroup and
network-none namespace observations in `docs/evidence/pr02-runtime.json`. These
are scoped component results, not the full Trap Chamber/Escape Barrier or any
100-trial product gate. An internal-only Compose network did not expose its
requested localhost port on this Desktop runtime; the ingress fixture now uses
a normal bridge, explicitly not an egress barrier. The separate isolated probe
uses network-none and denied all three reachable synthetic listeners. Desktop also materialized absent raw bind sources as directories; PR 02 now
checks required certificate/key files before Compose and tests missing-key startup
refusal (retained failure: `docs/evidence/pr02-missing-bind-failure.json`). Actual
DB/Vault, DNS/IPv6/host-gateway escape tests and native Linux remain NOT TESTED
until their owning PRs. FW-05 must name exact unsupported controls rather than
generalizing from Docker startup or labels.

Resolved items remain in history with evidence/date and are not silently deleted.
Add deferred infrastructure, integration tests, external dependencies, owner
decisions or acceptance requirements as discovered. Full PoC acceptance remains
incomplete while any required validation is absent or failed.

PR 03 implements and locally tests the signed copy/receipt protocol, actual
append-only DB privileges, redaction, integrity/rollback checks and bounded
full-storage/outage behavior. This advances local implementation without resolving
FW-02: no separately controlled destination, off-system restoration or independent
credential/custody tests have occurred. Receipts explicitly say `local_only`.

PR 05 final local authorization cohort: p95 56.017 ms protected versus 7.119 ms
baseline (686.835% overhead), still FAIL against the fixture 20% target. See
`docs/evidence/pr05-authorization.json` and `docs/authorization.md` for retained
initial failures, pooling investigation, timer correction and CPU counters. FW-09
remains open; no full-business G16 PASS is inferred or threshold relaxed.

PR 06 adds actual business operation registration and atomic DB completion
receipts. Unconfirmed execution leaves a pending operation and revocation reports
`revoking`, even when an owner-side probe can establish that a particular injected
failure rolled back. Automatic reconciliation is still NOT TESTED (FW-08); it
must independently prove transaction/runtime state before closing such operations.
Do not clear pending operations merely because a request timed out or a process
restarted. Business at-rest encryption remains NOT IMPLEMENTED until PR 08.

Independent PR06 review clarified that its executor accepts a matching application
response as completion, and application DB roles can insert scoped receipt rows.
Those checks establish the normal transaction protocol, not trustworthy completion
after application compromise. A separate read-only lookup of the same forgeable
row would not fix that boundary. FW-08 requires trusted effect/runtime observation
and hostile forged-completion tests before full downstream revocation acceptance.

PR06 pre-lifecycle full business cohort passed all 39 checked functional cases, including 12,000
measured requests and verification of 24,651 signed events. The fixed six-workload
mix measured p95 59.043 ms protected versus 9.068 ms baseline: **551.120% overhead,
FAIL** against the unchanged 20% target. The initial audit-backlog failure,
private-fixture leakage finding and pooled recovery failure were resolved before
review; their reports remain in `docs/evidence/`. FW-09 is not resolved by those
functional fixes. Full G16 still requires crypto/export integration and final
matched measurements. FW-08, FW-10 and FW-11 remain explicit integration work.

Separate review found repeat-startup and deletion-dependent readiness defects;
they were fixed without relaxing private-file/socket protections or reseeding data.
The corrected probe passes 44 functional checks, including eight unsafe-permission
refusals and real persistence across down/up. See `docs/evidence/pr06-lifecycle.json`.
Its smaller 100-request/workload cohort measured 73.750/8.620 ms, 755.563% overhead
(FAIL); it does not replace either retained full 1,000-request/workload cohort.
Independent re-review approved exact head `963cfd3`; PR06 is merged. This resolves
its lifecycle blockers, not the remaining acceptance requirements.

PR07 uses local owner-held unseal shares and a container cgroup swap limit. This
does not resolve independent recovery custody (FW-03/04) or host/VM memory paging
validation (FW-05, PR25). Its serialized Vault audit verifier is not a live
concurrent ingestion service: complete source ingestion/broker correlation and
G17 coverage remain FW-10/PR17/PR22–23, including Vault audit-exempt endpoints and
explicitly unavailable-audit observations. No full gate passes on those partial
component observations.

PR07 local Vault validation: 41 real checks passed, including 100 token revocations
and an untracked token denied after exact role/entity removal. This does not close
FW-08: concurrent login/revocation, all application/DB/queued-operation handles,
trusted completion checks, crash reconciliation and fresh controlled re-enrollment
still need integration. The operator has no entity-update authority; the failed
boolean-constraint experiment is retained, not relabeled as passing. FW-02–05
and FW-10 remain open despite successful local signed-audit and persistence tests.

PR08 in progress: native PostgreSQL one-use operation grants and protected receipt
creation replace application-writable completion evidence in the encrypted
deployment. Exploratory core and HTTP probes each passed nine checks, including
actual pre-persistence Vault encryption, ciphertext-only updates, direct-write/
receipt-forgery denial and revoked-session denial. These preliminary checks do
not close FW-08: adversarial in-flight transactions/forged responses, lost replies,
crash recovery, dependent token lineage, full repeated timing and scope suites
still need validation. Continuous Vault evidence ingestion and the unchanged
20% latency target remain FW-10/FW-09. No PR08 approval or full gate is claimed.

PR08 hostile-container exploration now verifies the forged-completion case for
the encrypted path: 22 checks passed, with an actual held transaction preventing
a successful revocation claim until independently reconciled. This narrows FW-08
but does not close it: formal repeated runs, uncertain issuance/crash recovery and
all internal workload/session/network handles still need their specified proofs.

PR08 expanded validation is in progress. Three exploratory real PostgreSQL
in-flight update/revocation races passed (47.151 ms p95/max) with independent
customer continuity. A test-observer readiness failure during deliberate Vault
restart is retained; the full 100-trial and paired performance cohorts have not
yet passed. Do not close FW-08 or infer full G02/G16/G17 from these small runs.

PR08's full local run now passed76 functional checks, including100/100 revoked
request denials (85.877ms p95),100 tamper rejections,12,000 exact measured responses,
native receipts and complete deployment restart without reseeding or auto-unseal.
The native spent-token deletion race was corrected by bounded confirmation,
with42 actual tainted lookup responses observed and no measured request failures.
The first incomplete full run remains retained as a failure. Latency is still an
open failure:147.914/9.250ms p95,1498.990% overhead against the unchanged20% target.
These component results do not close FW-08/09/10/12 or any full-product gate.

PR08 is independently reviewed and merged. Reviewer reports are retained in
`docs/evidence/pr08-independent-*.json`: 76 functional, 23 hostile and 10 extra
checks passed, with 55 unit tests. The unchanged latency target independently
FAILED at 150.916/8.647 ms p95 (1645.211% overhead). FW-08/09/10/12 remain open.
The supported export workflow is PR20 authenticated incident export; PR08
denies forbidden business bulk-export routes. No business bulk-export feature
is silently deferred or assumed by the benchmark contract.

PR09 local encrypted-backup and isolated-recovery implementation is in progress.
FW-03/04 remain deferred/not tested for independent destination and custody.
Local restore results will be recorded separately from full G11 acceptance;
artifact recovery joins this path in PR10.

PR09 initially demonstrated a real encrypted Raft/resource snapshot restored
into a fresh authentication domain. The completed three-restore results are
recorded below; independent review remains pending.
Backups deliberately quiesce applications and require explicit resume; no
zero-downtime claim is made. Native snapshots retain encrypted authentication
state, so recovery resets auth before exposure. Independent storage/custody,
whole-history rollback protection and artifact recovery remain FW-02–04/PR10.

Backup integration follow-ups remain explicit: PR10 adds actual artifact payload
recovery; PR11/12 repeat backup path denial from actual decoy containers; PR17
integrates signed backup audit into the live response pipeline; PR22/23 construct
the paired destructive/recovery baseline and validate full evidence/availability.
The fresh unprotected baseline generated by recovery is not a measured matched
recovery baseline. These local integration tests are NOT TESTED, separate from
FW-03/04 independent storage and custody requirements.

FW-05 observed environment finding (PR09): Docker Desktop refused host TCP port
53935 even though WSL's local socket check had found it free. The retained
`docs/evidence/pr09-wrong-key-stage-failure.json` is a failed run, not a wrong-key
security denial. A temporary owned container now checks actual Desktop loopback
publication at bootstrap and is removed immediately. This is not a permanent
reservation, firewall test or portable-Linux result. Native Linux validation is
still NOT TESTED in PR25; later startup bind races must remain explicit failures.

PR09 local result: `docs/evidence/pr09-backup.json` passed 63 native checks and
three exact ciphertext/plaintext restores (6/6/5 records), including real key
rotation, deletion and source-directory unavailability. Recovery took
29.59/30.59/33.05 seconds. Old credentials, corrupted repository data, missing/wrong
unseal material and unavailable audit storage were rejected as intended. This
does not close FW-02–05 or G11: independent destination/custody, artifact recovery,
actual decoy-container tests and native Linux remain untested. All 76 resource and 23 hostile regression checks passed; the smaller latency
cohort still FAILED (127.829/10.935 ms p95; 1068.952% overhead). Separate PR review
is pending.

PR09 independent review of `d8bacd9` requested changes for two local defects:
failed resume left applications live behind maintenance state, and the audit
verifier accepted unsigned extra envelope fields. These are current PR blockers,
not deferred infrastructure. Fixes now require durable pre-start resume authority,
verified cleanup on failure and exact audit schema validation. Unit tests (67), six focused native resume-fault checks and all 69 expanded
backup checks passed, including three exact restores (32.44/32.06/29.16 s). Both
failed resumes left zero owned containers and retained maintenance; signed audit
shape checks reject unsigned metadata. Separate exact-head re-review remains
required before merge. Do not
merge PR09 or move these defects into an infrastructure deferral.
