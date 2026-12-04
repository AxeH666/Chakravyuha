# Deterministic authorization boundary

PR 05 was independently reviewed and merged in [PR #5](https://github.com/AxeH666/Chakravyuha/pull/5). Local
functional checks pass, while the fixture latency target fails. No complete
product acceptance is claimed.
The fixture uses real Envoy 1.40.1, OPA 1.21.4, PostgreSQL-backed live sessions,
mTLS and actual bounded synthetic reads. It is not the PR 06 business database,
Vault integration, rotating world or complete CEO demonstration. The single
authorization fixture process contains all six synthetic records; compromise of
that process can expose its fixture contents. The current matrix proves API
credential scoping, not isolation after business-process compromise. PR 06 must
split the real-test services and DB roles; PRs 07–08 must independently constrain
decryption before those stronger attacker profiles can pass.

Envoy replaces caller certificate-forwarding headers with the authenticated
client subject and calls an mTLS external authorization adapter. All protected
routes use the filter with failure-mode allowance disabled. The adapter obtains
identity from the live opaque session, derives workload from the edge-authenticated
certificate, maps an exact path to a finite resource, and asks OPA. Caller role,
subject, prompt and model fields never grant permission. Unknown paths, methods,
identities, policy results and unavailable dependencies deny protected reads.

The request then reaches the trusted execution adapter, which repeats the live
session and policy checks. It retains the principal/family locks across the bounded
backend read and response. The earlier edge result is not a reusable grant. The
backend accepts only the execution adapter's mTLS certificate and independently
rechecks the exact subject/workload/resource policy. Application fixtures receive
no session-database credential, operator key, CA key or policy-management permission.
The execution adapter is part of the trusted policy/session boundary, not a
compromisable business application. The host, policy engine and this enforcement
boundary remain trusted as defined by the locked threat model.

| Subject | Required workload certificate | Allowed read resources |
|---|---|---|
| user-a | chakra-probe (browser fixture) | customer_a, billing_a |
| user-b | chakra-probe (browser fixture) | customer_b, billing_b |
| service-a | service-a | customer_a, customer_b, config_a |
| service-b | service-b | billing_a, billing_b, config_b |
| synthetic-admin | chakra-probe | customer_a, customer_b, billing_a, billing_b |

All mutations, bulk export, decrypt, termination and policy-management actions are
outside this read fixture and denied. PR 06 adds actual bounded business mutations;
PRs 07–08 add independent Vault permissions. The synthetic administrator has no
configuration-secret, key, policy or host authority. Application and DRONA
certificates cannot query or modify OPA. Authorizer/backend query certificates
can call only the decision endpoint, never management, arbitrary data or policy APIs.

The baseline is a separate fixture process/configuration and Envoy listener. It
uses the same synthetic records, TLS, limits and ordinary read implementation,
with policy/session controls explicitly omitted. Its certificate is distinct from
the protected backend. No request can switch a protected process into baseline mode.
The benchmark alternates order, warms both paths and retains 100 measured reads
per path. It does not add artificial work to the baseline. The fixture result is
an early risk measurement; the locked full business-request gate remains mandatory.

The harness publishes diagnostic services only on ephemeral localhost ports.
The current bridge is not an egress/Trap Chamber boundary; PRs 11–12 establish
those controls. Local owner certificates remain in ignored restrictive files.
Opaque login, CSRF and API material never enter policy input, logs or evidence.
OPA receives only finite identity/workload/resource/action values.

Admission decisions enter the durable outbox before output, with policy revision,
resource, workload, enforcement stage and correlation ID. An allowed decision is
permission to attempt a read, not proof that the client received bytes. Actual
responses and backend guards provide separate observations. The signed collector
chain retains these records. Unmeasured policy latency remains explicitly labeled;
request timing comes from the independent client clock.

```sh
uv run --frozen python -m chakravyuh.authorization_probe
uv run --frozen python -m chakravyuh.authorization_lab bootstrap --project chakravyuh-authorization
uv run --frozen python -m chakravyuh.authorization_lab up --project chakravyuh-authorization
uv run --frozen python -m chakravyuh.authorization_lab down --project chakravyuh-authorization
```

Fresh fixtures are required for schema initialization. The bootstrap command prints
localhost ports without credentials; synthetic login material stays in `.local/`.
No paid API, external target or public deployment is involved.

The Compose authorizer resolves its dependencies through Docker service
discovery on its own project network. The container-local fallback keeps an
absent service alias independent of the host's upstream DNS, and `ndots:0`
tries the service name before search suffixes. Keep externally resolved
dependencies out of this profile. Service identities still require the original
TLS checks. The request deadline, bounded resolver capacity and fail-closed
behavior still apply.

Official integration references checked during implementation:

- [OPA API security](https://www.openpolicyagent.org/docs/security): mTLS identity and query-only `system.authz` policy.
- [OPA 1.21.4 CLI source](https://github.com/open-policy-agent/opa/blob/v1.21.4/cmd/run.go): exact TLS/version-check flags.
- [Envoy external authorization](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter): fail-closed HTTP adapter and route-cache hazards.
- [Envoy TLS parameters](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto.html): explicit Ed25519 signature support; default signature preferences omitted it in the observed image.
- [Envoy stable release](https://github.com/envoyproxy/envoy/releases/tag/v1.40.1) and [OPA stable release](https://github.com/open-policy-agent/opa/releases/tag/v1.21.4): container tags resolved and pinned by digest in Compose.

Initial startup failures retained for review: OPA rejected `--disable-update-check`
(the supported flag is `--skip-version-check`); Envoy's default client-signature
request excluded Ed25519, causing actual TLS certificate-required alerts despite
a valid client certificate. Explicit modern signature algorithms fixed the TLS
integration. These were failed startup observations, not passing security tests.

Performance investigation: the first completed run passed all functional checks
but failed the fixture 20% target: protected p95 232.934 ms, baseline 30.163 ms,
overhead 672.252%. `docs/evidence/pr05-before-pooling.json` retains this result.
That preliminary timer included creation of the client's SSL context for both
paths; the corrected measurement reuses a context and excludes its setup from
both timers. It still measures fresh TLS connections, with alternating order.
The authorizer now uses a bounded pool of PostgreSQL transports (2–8 connections,
0.5-second acquisition deadline, bounded waiting). Every lease still performs
fresh reads, uses the same locks and commits or rolls back its transaction;
no session or policy authorization result is cached. Fresh outage, revocation and
commit-failure tests must validate the pooled path before review.

See the [Psycopg pool transaction contract](https://www.psycopg.org/psycopg3/docs/advanced/pool.html).
The optional pool is enabled only for the authorization executor in this PR;
other registry fixtures retain their previously tested connection lifecycle.

The pooled investigation retained in `docs/evidence/pr05-pooled-investigation.json`
measured protected p95 61.082 ms and baseline 7.554 ms, still failing the fixture
target at 708.569% overhead. Absolute protected latency improved; the corrected
baseline became faster too, so these percentages are not an apples-to-apples
before/after optimization claim. During the measured cohort, the database was
throttled in 51 of 66 cgroup quota periods (586,136 throttled microseconds). The
current 0.5-CPU database budget and repeated recorder/outbox connections warrant
further profiling with the genuine PR 06 workload. No CPU quota was relaxed to
manufacture a passing result. G16 remains NOT TESTED for the full business workflow
and the 20% threshold is unchanged; FW-09 retains this unresolved risk.

A later run caught incomplete startup readiness: the first protected matrix request
returned 503, although OPA and baseline were already available. That failed matrix
is retained in `docs/evidence/pr05-readiness-failure.json`. Readiness now requires
a durable denied response through the protected edge and an actual backend guard
response too. Matrix/cohort requests are not retried or removed to hide failures.

Final local validation: 50 unit tests, 3 OPA policy tests, 34 authorization checks,
36 session/stream regression checks and 28 evidence-recorder checks passed. The
final matched fixture cohort measured protected p95 56.017 ms versus 7.119 ms
baseline, or 686.835% overhead: **FAIL against the 20% fixture target**. Raw trials,
negative/positive responses, source/image identifiers, signed checkpoint and prior
failures are in `docs/evidence/pr05-*`. The full business-request G16 gate remains
NOT TESTED and cannot be claimed passed from these fixture results.

PR06 adds a separate [business deployment](business-testbed.md) using this same
trusted executor with exact mutation grants and registered business operations.
The original authorization fixture remains read-only; business mutation grants
require operator-mounted `business_enabled` policy data.
