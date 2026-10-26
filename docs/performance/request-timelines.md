# Correlated request timelines

Product source: `5e1822e36a76afd64a23b5e3c56ebfafec1796ae`. Source and measurement references: [investigation](latency-investigation-2026-10-26.md), [raw research extracts](evidence/README.md).

The seven conceptual layers are not seven serial proxy hops. The diagrams below show the measured business path and its control dependencies. A normal direct customer request does not wait for an LLM call.

## Request and control dependencies

```mermaid
flowchart LR
  C[Legitimate client] -->|mutual TLS| E[Envoy gateway]
  E -->|preliminary admission| A[Trusted authorizer]
  E -->|separately guarded execution| A
  A -->|fresh identity and row fences| S[(PostgreSQL control DB<br/>sessions, operations, durable outbox)]
  A -->|finite policy query| O[OPA]
  A -->|scoped one-use grants and Transit| V[Independent Vault<br/>Raft storage and native audit]
  A -->|bounded request| B[Business service]
  B -->|independent policy query| O
  B -->|resource topology: finite SQL| DB[(Protected PostgreSQL<br/>capability, effect and receipt)]
  B -->|Pressure topology: Unix TLS| X[Trusted finite DB executor]
  X --> DB
  A -->|prepare, fence and read receipt| DB
  S -.->|asynchronous delivery| EC[Signed evidence collector]
  EC --> S
  EC -.->|redacted observations| D[DRONA external API or offline path]
  D -.->|proposal, no direct authority| R[Independent response broker]
  OP[Operator approval] -.-> R
  R -.->|live registry revocation| S
  R -.-> NV[Native outcome verifier]
  NV -.->|fresh handle closure proof| DB
  NV -.->|fresh credential closure proof| V
  R -.->|exact owned process/network actions| RT[Runtime supervisor and isolation controls]
  W[Rotating World / Hall of Mirrors / Trap / Treasury route] -.->|separate routing and projection path| A
```

Solid arrows describe dependencies exercised by the latency fixtures, including the alternative Pressure executor path. Dashed arrows show control/asynchronous or other route dependencies; those are not an additional measured synchronous LLM/broker cost. Default broker policy requires operator approval for the applicable finite actions. DRONA has no authority to bypass native authorization, Vault or process ownership checks.

Silent Watchman evidence, Rotating Gates identity/revocation, Pressure Shield budgets and Escape Barrier restrictions interact with this path. Hall of Mirrors, Trap Chamber and Poisoned Treasury are separate deception/containment paths. A direct encrypted-resource latency cohort is therefore not all-seven-layer acceptance. See the existing component documentation for those paths rather than inferring their latency from this test.

## Normal read sequence

```mermaid
sequenceDiagram
  participant C as Client
  participant E as Envoy
  participant A as Authorizer
  participant P as Control PostgreSQL
  participant O as OPA
  participant V as Vault
  participant B as Business service
  participant DB as Protected PostgreSQL
  C->>E: Fresh mutual TLS and credential
  E->>A: Edge admission
  A->>P: Live principal/family/credential locks and durable admission
  A->>O: Policy decision
  A->>P: Durable policy evidence
  A-->>E: Preliminary allow after edge guard release
  E->>A: Execution request; fresh live guard
  A->>P: Fresh live guard and durable admission
  A->>O: Execution policy decision
  A->>P: Durable policy evidence and operation registration
  A->>P: Journal preparing state
  A->>DB: Create and lock one-use DB capability
  A->>P: Journal recovery parent before issuing authority
  A->>V: Create exact-resource one-use decrypt grant
  A->>P: Journal issued grant and prepared state
  A->>B: Finite request and DB capability
  B->>O: Independent policy decision
  B->>DB: Effect and independent receipt, committed together
  Note over B,DB: Pressure mode performs this through the Unix TLS executor
  B-->>A: Ciphertext and context
  A->>DB: Fence native capability and verify receipt/digest
  A->>V: Decrypt using one-use grant
  A->>DB: Idempotent close/fence
  A->>V: Positive control, revoke, target lookup, positive control
  A->>P: Durable closed journal and finished operation
  A-->>E: Verified fields only, while live guard is held
  E-->>C: Complete response
  Note over A,P: Final guard transaction releases after output
```

For an **update**, encryption and verified Vault closure occur inside preparation, before the business mutation. The business effect commits ciphertext and receipt atomically. Later close still verifies/fences the database and journals closure, but does not repeat an already verified Vault closure. This explains why similarly sized reads and updates can have different timing distributions.

The sequence diagram groups adjacent operations for readability; the tables and raw spans preserve their actual timing.

## Actual example timings

Examples come from T2 at concurrency one, near each route's median. Times are milliseconds from client start. Nested intervals are **inclusive** and overlap; do not add the table rows. The separate exclusive timeline in `request-examples.json` assigns every elapsed interval once. All clocks share the verified kernel boot domain. Output after the client completes is not part of client latency.

### customer_read

Trace `5c46990f5c1b442ebbba003153acb1de`; complete client latency **133.510 ms**.

| Service / stage | Observed operation | Start ms | End ms | Inclusive ms |
|---|---|---:|---:|---:|
| authorizer / edge | `http.handler` | 6.157 | 19.293 | 13.137 |
| authorizer / edge | `http.outbound → policy /v1/data/chakra/decision` | 9.783 | 14.916 | 5.133 |
| authorizer / edge | `runtime.authorization_server.record` | 14.939 | 17.448 | 2.510 |
| authorizer / edge | `runtime.authorization_server.respond` | 18.973 | 19.281 | 0.308 |
| authorizer / execution | `http.handler` | 22.034 | 133.773 | 111.739 |
| authorizer / execution | `http.outbound → policy /v1/data/chakra/decision` | 26.488 | 31.982 | 5.494 |
| authorizer / execution | `runtime.authorization_server.record` | 32.005 | 34.122 | 2.117 |
| authorizer / execution | `Registry.begin_operation` | 34.130 | 37.274 | 3.144 |
| authorizer / execution | `ResourceAccess.prepare` | 37.283 | 78.078 | 40.794 |
| authorizer / execution | `vault.call auth/token/create/one-decrypt-customer_a` | 43.653 | 71.815 | 28.163 |
| authorizer / execution | `http.outbound → business-a /customers/a` | 78.098 | 91.277 | 13.179 |
| business-a / execution | `http.handler` | 83.239 | 90.698 | 7.459 |
| business-a / execution | `http.outbound → policy /v1/data/chakra/decision` | 83.496 | 87.794 | 4.298 |
| authorizer / execution | `ResourceAccess.fence` | 91.299 | 93.597 | 2.298 |
| authorizer / execution | `vault.call transit/decrypt/customer_a` | 93.640 | 105.381 | 11.741 |
| authorizer / execution | `ResourceAccess.close` | 105.424 | 130.643 | 25.219 |
| authorizer / execution | `ResourceAccess.fence` | 105.428 | 107.679 | 2.251 |
| authorizer / execution | `vault.call auth/token/lookup-accessor` | 108.524 | 110.693 | 2.169 |
| authorizer / execution | `vault.call auth/token/revoke-accessor` | 110.707 | 112.196 | 1.489 |
| authorizer / execution | `vault.call auth/token/lookup-accessor` | 112.203 | 127.013 | 14.810 |
| authorizer / execution | `vault.call auth/token/lookup-accessor` | 127.027 | 128.729 | 1.702 |
| authorizer / execution | `Registry.finish_operation` | 130.650 | 132.415 | 1.765 |
| authorizer / execution | `runtime.authorization_server.respond` | 132.427 | 132.647 | 0.219 |

Exclusive category totals for this same request:

| Category | ms |
|---|---:|
| Vault.grant | 28.163 |
| authorizer.db.commit | 20.535 |
| Vault.revocation_verification | 20.169 |
| OPA.call | 14.926 |
| authorizer.db.execute | 14.270 |
| Vault.transit | 11.741 |
| inbound_TLS | 5.980 |
| authorizer.other | 5.428 |
| Envoy_client_network_residual | 3.100 |
| client_TCP_TLS | 3.071 |
| business_transport | 2.276 |
| business.db.commit | 1.683 |
| business.other | 1.016 |
| business.db.execute | 0.821 |
| authorizer.db.pool_acquire | 0.300 |
| business.db.pool_acquire | 0.019 |
| admission_wait | 0.012 |
| **Total** | **133.510** |

### customer_update

Trace `bd846e5947fe4e979eefc5924748dc8e`; complete client latency **112.063 ms**.

| Service / stage | Observed operation | Start ms | End ms | Inclusive ms |
|---|---|---:|---:|---:|
| authorizer / edge | `http.handler` | 4.436 | 16.673 | 12.237 |
| authorizer / edge | `http.outbound → policy /v1/data/chakra/decision` | 8.301 | 13.138 | 4.836 |
| authorizer / edge | `runtime.authorization_server.record` | 13.159 | 15.454 | 2.295 |
| authorizer / edge | `runtime.authorization_server.respond` | 16.468 | 16.666 | 0.197 |
| authorizer / execution | `http.handler` | 19.596 | 112.222 | 92.626 |
| authorizer / execution | `http.outbound → policy /v1/data/chakra/decision` | 22.881 | 27.272 | 4.391 |
| authorizer / execution | `runtime.authorization_server.record` | 27.293 | 29.380 | 2.087 |
| authorizer / execution | `Registry.begin_operation` | 29.387 | 32.007 | 2.621 |
| authorizer / execution | `ResourceAccess.prepare` | 32.016 | 91.911 | 59.895 |
| authorizer / execution | `vault.call auth/token/create/one-encrypt-customer_a` | 36.638 | 53.900 | 17.262 |
| authorizer / execution | `vault.call transit/encrypt/customer_a` | 55.921 | 70.379 | 14.457 |
| authorizer / execution | `vault.call auth/token/lookup-accessor` | 70.419 | 71.991 | 1.572 |
| authorizer / execution | `vault.call auth/token/revoke-accessor` | 72.000 | 73.146 | 1.146 |
| authorizer / execution | `vault.call auth/token/lookup-accessor` | 73.153 | 85.451 | 12.298 |
| authorizer / execution | `vault.call auth/token/lookup-accessor` | 85.458 | 87.146 | 1.688 |
| authorizer / execution | `http.outbound → business-a /customers/a` | 91.935 | 103.745 | 11.810 |
| business-a / execution | `http.handler` | 96.446 | 103.368 | 6.922 |
| business-a / execution | `http.outbound → policy /v1/data/chakra/decision` | 96.779 | 100.830 | 4.051 |
| authorizer / execution | `ResourceAccess.fence` | 103.763 | 105.682 | 1.919 |
| authorizer / execution | `ResourceAccess.close` | 105.696 | 109.595 | 3.899 |
| authorizer / execution | `ResourceAccess.fence` | 105.700 | 107.321 | 1.622 |
| authorizer / execution | `Registry.finish_operation` | 109.600 | 111.015 | 1.415 |
| authorizer / execution | `runtime.authorization_server.respond` | 111.028 | 111.280 | 0.252 |

Exclusive category totals for this same request:

| Category | ms |
|---|---:|
| authorizer.db.commit | 17.897 |
| Vault.grant | 17.262 |
| Vault.revocation_verification | 16.704 |
| Vault.transit | 14.457 |
| OPA.call | 13.278 |
| authorizer.db.execute | 11.999 |
| inbound_TLS | 5.439 |
| authorizer.other | 5.177 |
| Envoy_client_network_residual | 2.932 |
| business_transport | 1.740 |
| client_TCP_TLS | 1.718 |
| business.db.commit | 1.447 |
| business.other | 0.995 |
| business.db.execute | 0.739 |
| authorizer.db.pool_acquire | 0.250 |
| business.db.pool_acquire | 0.017 |
| admission_wait | 0.012 |
| **Total** | **112.063** |

## Source anchors

* `runtime/authorization_server.py`: edge/execution guards, policy, resource preparation, business request, native proof validation, decrypt, close and response.
* `chakravyuh/sessions.py`: principal/family lock order, live checks, durable admission, operation registration and revocation.
* `chakravyuh/resource_access.py`: recovery journal, capability preparation, native effect fence and idempotent close.
* `chakravyuh/resource_vault.py`: one-use grants, bounded controller credential, positive-control revocation verification.
* `runtime/business_server.py` and `runtime/data_executor.py`: actual business effect and Pressure-mode finite database boundary.
* `chakravyuh/transport_budget.py`: absolute transport deadlines and bounded Vault transport reuse.
* `runtime/resource-init.sql`: native capability/effect/receipt enforcement.

Line references for SQL shapes are retained in `evidence/source-query-catalog.json`. They refer to the measured revision, not an assurance that future source line numbers will stay fixed.
