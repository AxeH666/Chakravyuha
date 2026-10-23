# PR 05 self-review

Scope: real Envoy/OPA authorization for finite synthetic read resources, workload
identity binding, a bounded execution guard, independent backend policy checks,
closed audit context and a matched fixture baseline. Business databases/mutations,
Vault, world routing and complete product acceptance remain later components.
The single fixture contains every synthetic record; it is not evidence of
compromised-business-process data isolation. PR 06 must establish separate actual
services/DB roles, followed by independent Vault enforcement in PRs 07–08.

Reviewed trust separation: only the trusted authorizer has registry credentials;
fixture applications hold query-only policy certificates. OPA APIs default deny,
and no configured identity may mutate policy/data. Envoy replaces caller XFCC;
only its mTLS identity can call the adapter. Backend reads require the executor's
certificate and repeat resource policy. The executor repeats live session checks
and holds the existing principal/family fence through actual bounded backend read
and response. Edge admission cannot authorize execution after a revoked epoch.
Neither DRONA nor arbitrary role/subject headers receive authority.

Reviewed parsing and evidence: exact finite paths, no aliases/query parameters,
closed methods and typed policy response/revision; bounded responses; strict TLS
1.3 and project-CA validation. Audit commits precede protected output. Pooled
connections reuse transports only; every checkout retains the original transaction,
lock and fresh-row semantics. Real deferred COMMIT failures exercise admission and
execution audit rollback through the pooled HTTP path. No authorization result is
cached. Signed events identify stage/resource/workload/revision, distinguish
admission from completion, and contain no bearer or configuration-secret value.

Development findings fixed: Envoy's default signature preferences excluded the
fixture's Ed25519 client keys; supported algorithms are now explicit. OPA's actual
version-check flag differs from an initial assumption. Baseline and protected
fixture certificates are now distinct. Client contexts trust only the project CA.
The test client's timeout must exceed the internal bounded call deadline to observe
503 responses. OPA authorization denials can be 401 rather than 403; tests record
actual statuses and verify policy remains unchanged. Initial readiness checked OPA
and baseline only; a subsequent first protected request returned 503. Readiness
now requires a durable denied response through the edge and a live backend guard,
without retrying or discarding measured matrix failures. Failed runs are retained.

Performance is an OPEN FINDING, not a passing product gate. Initial protected
p95 232.934 ms versus baseline 30.163 ms exceeded 20%. The timer included client
SSL-context creation. Corrected timers exclude that setup on both sides; bounded
DB pooling reduced absolute protected latency, but the pooled fixture still failed
at 61.082 ms versus 7.554 ms (708.569%). CPU counters recorded database throttling
in 51/66 quota periods. No padding, positive authorization cache, skipped control
or relaxed quota was introduced. FW-09 tracks profiling and the genuine PR 06
matched business benchmark. PR 05's planned exit requires early real measurement
and identification of threats to the 20% gate; it does not claim the future
business-workflow G16 result is passed. Independent review must assess this scope
and open finding explicitly before any merge.

Validation: 50 unit tests, 3 OPA policy tests, 34 authorization checks, 36 real
session/stream checks and 28 evidence-recorder regressions passed. The final
100-request-per-mode fixture cohort measured p95 56.017 ms protected versus
7.119 ms baseline (686.835% overhead): its latency target still FAILS. The session
regression retained 100 real stream revocations (p95 291.795 ms, max 387.245 ms).
The locked files retain their original SHA-256 hashes; owned test containers and
networks were removed. Self-review is not independent approval. No review or merge
is claimed for this branch yet.
