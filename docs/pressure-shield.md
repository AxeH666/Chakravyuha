Current status (25 October 2026): PR13 merged at reviewed head `f16ea1b`.
EA-01 permits dependent implementation with the retained503 limitation. A fresh
one-shot verification passed127 unit/88 native checks and recovery; see
`evidence/pr13-once-verification.json`. Historical validation notes follow;
references to pending review below describe those earlier stages.

# Pressure Shield

PR13 is undergoing independent re-review after the blocking stream-capacity finding.
Its correction passes44 local native stream tests and36 session regression checks;
current127 unit tests pass. The final full pressure/recovery rerun is complete and PASS:
88/88 native checks at current source,1,000 actions in23.879s with40/40 exact
legitimate parallel reads and real correlated429 refusals,2,523 signed records and215
native receipts,86 source hashes,customer_a source200/restored403,both deployments
cleaned (project chakravyuh-pressure-79f3c338,17:49:56Z-17:56:24Z,EXIT=0;
/tmp/chakravyuh-pr13-final-rerun.json). The retained earlier run that failed only on
one legitimate read (503) (project chakravyuh-pressure-6495b16e) is a
CONFIRMED low-frequency, load-dependent availability ceiling on the trusted independent-fence
path (authorization_server.py:106, "backend result disagrees with independent effect proof"),
with native protected-DB lock-timeout and capability-denied events in the same window and the
response failing closed (0 out-of-scope bytes); the exact causal chain is UNRESOLVED and the
failed run is NOT marked passing. CONFIRMED observations are kept separate from HYPOTHESES in
LIMITATIONS.md. This is not a merely cosmetic flake and not a proven single-cause anomaly. Earlier127 unit/local-TLS/build and91 integrated native checks are retained
below. Shared-component regressions and the corrected timing observer pass. Independent
review remains pending. No full product PASS is claimed; G16 full remains NOT TESTED.
The full local fixture is `chakravyuh.pressure_lab`. Older per-component fixtures
remain useful regression/baseline environments and do not include Layer 3.

The pre-change test demonstrates why client-selected query timeouts were not an
adequate compromised-service boundary. A single fixed expression allocating at
most two 160 MiB strings inside the owned 256 MiB PostgreSQL cgroup triggered
`oom_kill=1`, and one of 20 simultaneous sibling reads returned 503. Nineteen
reads returned exact records, often at about one second. All owned containers
were removed. See `evidence/pr13-prechange-shared-db-risk.json` and its retained
probe source; the earlier launcher error is separate. This is a recorded failure,
not a passed availability gate.

The correction removes SQL sockets and SQL passwords from Pressure Shield
application containers. A finite `/perform` interface runs inside the existing
trusted authorization executor and connects to the real PostgreSQL database with
separate scoped roles. It accepts only a fixed operation/capability/ciphertext
schema, authenticates the application with TLS 1.3 on a read-only mounted private
Unix socket, and runs the existing parameterized native `business.perform` call.
The native transaction still checks role, resource, action, one-use grant, expiry
and exact payload and commits its receipt with the effect. It accepts no SQL,
transaction handle or timeout override. This adds a trusted data-execution role
and a TLS hop; it does not assume a compromised application's own timeout is
trustworthy. The controller retains independent native receipt/capability fencing
and scoped Vault-token revocation. Closing HTTP alone never marks an operation
finished. Controller crash reconciliation remains tracked under FW-08/12/PR18.

The interface is implemented with PostgreSQL, the existing Python runtime and
standard-library TLS/HTTP; no new framework, queue, cache or database is added.
Application compromise can still expose its own authorized data; the tests must
report that exposure separately from forbidden cross-scope bytes. The trusted
executor and its mounted database passwords are a distinct authority boundary.

Budgets use native principal attribution followed by a fresh live registry guard.
A lookup is only for quota attribution and grants no access. Keys come from the
five finite principals; new tokens/families do not reset a principal's bucket.
Defaults are 100 requests/second, burst 100 and two concurrent admissions per
principal; the synthetic administrator has 200/second and burst 200. The edge
admission consumes a token; execution independently reauthorizes and holds a
concurrency lease. Three global live admissions reserve capacity for nested
registry/audit work. These are explicit PoC tuning defaults, not locked acceptance
thresholds. Exhaustion returns a durable correlated 429; rate alone never requests
process termination or revocation. Tests and performance results determine whether
these provisional values preserve supported workflows.

Both protected and ordinary baseline Python listeners use eight bounded TLS workers,
a 16-connection backlog, a one-second TLS handshake deadline and a three-second
absolute request deadline. A verified authenticated stream receives a separate
bounded allowance so the existing five-second revocable stream remains supported.
TCP_NODELAY is applied symmetrically. Outbound HTTP deadlines include DNS, TLS,
headers and body; two bounded DNS-only workers never send late HTTP effects after
a resolver timeout. Bounded request workers wait for resolver capacity within their
original deadline; a brief overlap does not immediately refuse a legitimate request. A shared deadline thread shuts down blocked sockets. Native
DB/Vault fencing remains separate and unknown operations remain pending if it
cannot be verified. HTTP/1.0 connection-close bodies retain the absolute deadline.

Pressure-enabled backups bind `bounded-executor-v1` into the signed configuration,
restore fresh identities and the finite interface, and refuse downgrade while the
independently held local requirement marker exists. Local custody is not off-system
or independently controlled storage. FW-01–05 remain NOT TESTED/DEFERRED.

Self-validation covers real local TLS drip/handshake tests, actual container cgroup
CPU/memory/pids/tmpfs enforcement, native database lock cancellation,
compromised-service interface attacks, simultaneous legitimate traffic, the
provisional 1,000-action/60-second drill and recovery. A paired latency profile
failed the target. No benchmark padding, weaker policy,
crypto bypass, cached authorization or failed-sample filtering is permitted.

Self-review correction: each application now mounts only its own
RPC socket directory. Separate listeners reserve two workers per scope and require
the matching mTLS application identity. The native occupied-A/legitimate-B test
passed in the integrated self-run. See `reviews/pr13-self-review.md`.

Design references: [PostgreSQL resource limits](https://www.postgresql.org/docs/17/runtime-config-resource.html),
[client connection defaults and timeouts](https://www.postgresql.org/docs/17/runtime-config-client.html),
[role privileges](https://www.postgresql.org/docs/17/ddl-priv.html),
[Python HTTP client](https://docs.python.org/3.12/library/http.client.html),
[Python socket servers](https://docs.python.org/3.12/library/socketserver.html),
and [cgroup v2](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html).
Client-selected `statement_timeout`/`work_mem` are not claimed to constrain an
adversarial SQL client. Resolver threads are finite; an unresolved native DNS call
can occupy one until the system resolver returns or the controlled service is
actually restarted. That does not create a late HTTP worker. Complete outage
recovery remains FW-12/PR18.

Native BuildKit history identifies the repeated startup error as a missing parent
extraction snapshot. Compose had scheduled the same application image twice for
its evidence/session services. Startup now builds each unique image once, rejects
conflicting build definitions, then starts verified services without rebuilding.
An actual unique-image build succeeded. This is a scoped build workaround; no
global cache pruning or unrelated-container operations occurred. Fresh integrated
startup and recovery also passed. Build-history VCSRevision is the branch base for
uncommitted work; test reports retain actual source hashes. See
`evidence/pr13-native-buildkit-error.json`.

Current startup correction (26 October 2026): PR42 gives the temporary helper
64 MiB after later measured startup failures. See `desktop-port-helper-headroom.md`
for separate failed/passing cohorts. The following PR13 observation, including
`reviews/pr13-self-review.md`, remains historical and does not describe current
helper limits.

Further validation findings: a16MiB temporary port-publication probe failed OCI
initialization with a runtime-reported OOM. A32MiB probe successfully published all
13 ports and was removed. This changes only startup tooling; application, database
and baseline quotas are unchanged. An earlier load run exposed one legitimate429
among41 parallel reads: edge admission's response preceded lease release, so its
execution handoff could briefly compete with itself. The correction commits/releases
preliminary admission before sending200 and allows a bounded200ms global-capacity
wait. Execution always performs a new live check and keeps its fence through output.
The failed run remains evidence; the corrected self-run passed continuity. Separate
review is still required before component acceptance.

The first corrected self-run passed88 native checks: the machine-speed drill completed
1,000 actions in21,484.570ms (529 budget refusals,438 policy denials,33 permitted
reads), with38/38 exact legitimate parallel responses. Trap pressure preserved
35/35 exact reads and compromised-business pressure preserved32/32 other-service
reads. Verified2,511 signed records and1,375 protected response correlations.
The backup recorded6 ciphertext rows; the new-interface restore check returned
exact customer_a and source200/restored403 for the same token. Both owned
deployments were removed. This is one local restoration, not full independent G11.
See `evidence/pr13-pressure-self.json`; all85 source fingerprints remain attached.
Full baseline profiling remains exploratory and G16 remains failed/unresolved.

Reproduce the integrated local check from the repository root:

```bash
.venv/bin/python -m chakravyuh.pressure_probe
```

It creates uniquely named owned containers, uses real encrypted data and native
enforcement, verifies a fresh recovery, then removes its owned runtime resources.
Private state and failure evidence remain under ignored `.local/` directories.
`--samples 100` adds exploratory paired measurements; it does not meet the locked
full benchmark denominator. `--no-recovery` omits recovery and cannot establish it.
The legacy resource regression uses `--samples 10 --trials 10` only for shared
functional regression coverage, not full revocation/performance gate acceptance.

Shared self-regressions currently pass 36 session, 23 hostile database, 76
reduced-count resource, 110 native network and 69 backup checks. The latter
restored 6/6/5 records exactly in35.443/34.054/35.055 seconds; all six deployments
were removed. Its original per-response latency_ms field contains headers and is
invalid as latency proof. The monotonic observer correction passed three actual encrypted-read checks in
the final91-check run. Original source attribution is retained against e271dc5. The resource run logged a transient trusted-role
connection-limit refusal and recovered. The final simultaneous broker/supervisor/
reconciliation pool topology remains untested under FW-12/14 and PR18; this
component run does not establish reserved capacity for that future topology.

Final self-validation after the measurement-only correction passed91 checks at85
unchanged current source hashes. The drill completed1,000 actual actions in
26,543.636ms (500 budget refusals,462 policy denials,38 permitted reads), with43/43
exact parallel legitimate responses. Native Trap and compromised-service pressure
preserved30/30 and29/29 sibling reads. Verified2,566 signed records,1,372 main
protected-response correlations and all three additional timing-observer
correlations. Recovery preserved customer_a and source200/restored403 for the same
old token; both deployments cleaned. See `evidence/pr13-pressure-final-self.json`
and `evidence/pr13-final-self-reconciliation.json`. Independent review is pending.
