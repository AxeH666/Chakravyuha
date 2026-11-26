# Twenty exact-key response

Package 3 connects the workload-attributed ingress event to an opt-in credential response on the owned Twenty workspace. The checked action is `revoke_registered_credential` under `owned-application-credential-v2`. It produces scoped evidence that one native key lost a named set of previously successful reads. The historical Docker workload and fixture-session policies retain their own outcome contracts.

## Security authority

The owner signs an exact deployment, workspace, incident, binding revision, credential, sibling, resource, writer audience and time window. The broker accepts a fresh signed ingress mismatch and a separately signed native positive control for the same key and its sibling. An independent operator signature binds the exact request and policy with its own expiry. An operator can inspect the exact credential, workspace, deployment, origin digest and evidence references through the broker preview. The broker claims the target durably before transport. The writer uses a separate TLS 1.3 control network, authenticates the broker role and verifies the grant, source, preflight, ticket and approval independently.

The writer uses a fixed private IPv4 endpoint from the owner-verified native instance binding. It confirms the native workspace, reads state for the enrolled key and calls `revokeApiKey` for that exact ID. The workspace-level key and webhook permission belongs to a dedicated standard session. The writer has a read-only root filesystem, no daemon socket and a dedicated durable claim/receipt directory. This boundary depends on the private owner deployment and exclusive cooperating lifecycle and management writers. The native permission retains its workspace-wide scope if the writer process or account is compromised.

The verifier has a separately provisioned metadata-reader API key and two test read credentials. Native Twenty refused the reader's attempted revocation of the disposable excluded control key. The verifier checks exact native revocation state and makes fresh direct-origin reads while the target credential has time remaining before expiry. The distinct business container holds its own Member session and reports completed normal work. Source, operator, broker, writer, verifier and business signers are distinct. The lab owner remains a common operational trust root, and synthetic approval timing describes this harness. Both writer and verifier bind the workspace and issuer. The owner checks the exact native deployment before dispatch and after readback. The private application link uses stock Twenty HTTP on the owned network. Same-IP substitution by a host administrator exceeds this scope. Cooperating owner lifecycle writers serialize changes during response. A write already accepted by Twenty remains in flight during retirement. The reader and excluded lab keys have bounded expiry and remain separately managed by the lab owner.

## Native qualification

The clean final native run used code at `4f5e898e95f782f0deffe2fc5184b321d2da777c`. Earlier native success attempts are retained with their original proofs and tested code. The preliminary review required stricter origin, historical authority and output validation. The revised writer refused a changed-origin descriptor on its real mTLS route before claiming the request. The key and sibling still passed fresh reads on the original private origin. It performed 20 successful or explicitly checked provisioning operations, two real security violations and two independently verified native key revocations. Both denied ingress responses were empty 403s against a genuine, initially usable credential. The separate writer-client certificate was refused when used outside the broker role. The broker refused the foreign grant, missing or expired approval, wrong signer, approval for another request and replay. Actual claim count remained one per tested key.

| Trial | Event to proposal ready | Synthetic approval wait | Native write response | Dispatch to first independent denied sample | Dispatch to final verified result |
|---|---:|---:|---:|---:|---:|
| Normal reply | 1,804.596 ms | 23.155 ms | 21.444 ms | 4,164.834 ms | 7,246.455 ms |
| Completed reply deliberately lost | 1,944.417 ms | 17.952 ms | 12.162 ms | 10,410.932 ms | 13,507.689 ms |

The native timings separate the actual write response from the later independent readback. First-denial samples are observed times in this small cohort, including orchestration and the delayed observation schedule. The locked 100-run revocation target remains a separate acceptance gate. The lost-reply trial restarted the owned writer and reopened the broker state. Both returned the same recorded receipt. Replay was refused and verification completed without a second broker dispatch or completed writer claim.

Both keys returned 403 with zero protected record bytes on all **three** fresh probes per trial. Every paired sibling read returned the exact company. The independent Member completed two business create/update/readback workflows per trial, including two committed writes in each response interval. The zero-record-byte oracle requires Twenty's exact bounded revoked-key denial envelope and rejects unexpected JSON. The frozen export binds the signed ingress chain, attributed violation, verified preflight, operator approval, writer ticket, native receipt, the business workflow's signed write/readback times, verifier observations and broker checkpoint. Reconciliation rechecks original witness, grant and operator authority at the signed dispatch time. A missing event or replaced approval keeps the result unknown. Its public-only verification checks that all artifacts agree on the same authority and effect.

## Reproduce

Use the owned private origin from [the ingress runbook](TWENTY_INGRESS.md), with the dedicated disposable lab workspace. The response harness provisions fresh test keys and sessions using normal Twenty metadata interfaces. It uses two distinct native target keys and holds each grant in a finite window. The application database and business fixtures remain owner-managed.

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_response.py /path/to/private/fixture
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_performance.py /path/to/private/fixture \
  --native-run /path/to/retained/private/native-run
```

The independent offline verifier takes an original trial document and owner-pinned keys, the expected witness count/head and broker checkpoint hash supplied separately from the document. Private role profiles, bearer tokens and signer keys stay in restrictive owner-side files.

```sh
PYTHONPATH=. .venv/bin/python tools/verify_twenty_response.py \
  --trial /path/to/revocation-trial.json --trust /path/to/pinned-public-trust.json
```

## Coverage after the first three packages

| Layer | Qualified Twenty scope and remaining gap |
|---|---|
| 7 Silent Watchman | Signed credential/workload mismatch and observed empty denial on the one enrolled read. Broader app, admin, job, file, data and runtime attribution remains open. |
| 6 Rotating Gates | Native object permissions, authenticated machine enrollment, fixed ingress and verified revocation of two named keys. Browser and refresh sessions, file and export capabilities, workspace depth and downstream handles require separate evidence. |
| 5 Hall of Mirrors | Existing fixture and router patterns are available. Twenty session routing and coherent synthetic views remain open. |
| 4 Trap Chamber | Docker D1–D6 evidence supplies bounded runtime observation and the authorized instance action. Twenty decoy separation and native production-path denial remain open. |
| 3 Pressure Shield | The matched request performance gate remains FAIL on the qualified WSL2/Docker Desktop host. Per-principal request and worker limits on Twenty require their own qualification. |
| 2 Escape Barrier | Package 2 checked the held machine segments against the private origin. Role-to-role application paths, external egress, established connections and persistence through topology changes remain open. |
| 1 Poisoned Treasury | Existing scoped Vault and Treasury capabilities are available. Native protection of selected CRM data, key custody, decoys and independent backup/restore require distinct integration. |

## Matched ingress performance — FAIL

Two complete, fixed-rate cohorts ran on the owned Docker Desktop/WSL2 host. Each ran one separate direct-origin block and three alternating gateway pairs at 1 Hz. Every block retained 20 warm-ups and 120 scheduled application and independent-control reads with a 2 s deadline. The six paired arms use the same TLS client, application record, image, native instance, cache warm-up and offered load. The baseline is a separate listener in the test edge that admits only the same enrolled client certificate. The protected listener adds per-request OPA authorization and durable signed decisions. The response integration remained idle without an active writer grant in both arms. Docker CLI launch elapsed time is outside the timed requests.

| Cohort | Pair | Baseline p95 | Protected p95 | Overhead | Paired result |
|---|---:|---:|---:|---:|---|
| Original bind mount and per-check connection | 1 | 31.494 ms | 59.800 ms | 89.88% | FAIL |
| Original bind mount and per-check connection | 2 | 29.381 ms | 60.647 ms | 106.41% | FAIL |
| Original bind mount and per-check connection | 3 | 27.648 ms | 63.544 ms | 129.83% | FAIL |
| Durable WAL and bounded authenticated connection reuse | 1 | 30.548 ms | 46.846 ms | 53.35% | FAIL |
| Durable WAL and bounded authenticated connection reuse | 2 | 31.507 ms | 49.082 ms | 55.78% | FAIL |
| Durable WAL and bounded authenticated connection reuse | 3 | 28.522 ms | 44.776 ms | 56.99% | FAIL |

The separate direct baselines were 27.429 ms and 26.300 ms at p95. Every measured and warm-up CRM and independent-control read was correct in both full cohorts. The gate requires at most **20%** overhead in **each** pair and remains failed. Current response authority changes affect idle or action-only modules that are outside the timed request path. The evidence retains the exact measured commits, synchronous path hashes and invocation, source/configuration bindings and raw hashes. The entire revised response build still needs full matched performance qualification.

A separate diagnostic measured signed-journal p95 at 11.126 ms on the original bind mount, 9.125 ms on the original journal mode with a local volume, and 5.249 ms with durable WAL on local Docker storage. The correction kept SQLite `EXTRA` synchronous commits, per-request policy checks, signed event and tip validation, private ownership and bounded storage. Native witness files were archived with their WAL recovery state before cleanup. The authenticated connection may be reused within its short idle window while the handler rechecks the certificate lifetime, binding, policy and journal on every request. A later serialized-connection trial worsened the short timing and was removed. Small timing diagnostics remain characterization.

Performance is a bounded open limitation for this host and integration. The scoped native effect can progress after independent review of the disposition. The 20% gate, all samples, existing authority and locked acceptance remain binding. Any recovery that changes approved security authority or architecture requires owner review. No change to a threshold or evidence requirement is part of this component.

[Native results, failed paired cohorts and signed proof](../evidence/twenty-credential-response-qualification.json) · [Docker volume storage](https://docs.docker.com/engine/storage/volumes/) · [SQLite durability settings](https://sqlite.org/pragma.html#pragma_synchronous)
