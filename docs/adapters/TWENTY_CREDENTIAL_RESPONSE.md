# Twenty exact-key response

Package 3 connects the workload-attributed ingress event to an opt-in credential response on the owned Twenty workspace. The checked action is `revoke_registered_credential` under `owned-application-credential-v1`. It produces scoped evidence that one native key lost a named set of previously successful reads. The historical Docker workload and fixture-session policies retain their own outcome contracts.

## Security authority

The owner signs an exact deployment, workspace, incident, binding revision, credential, sibling, resource, writer audience and time window. The broker accepts a fresh signed ingress mismatch and a separately signed native positive control for the same key and its sibling. An independent operator signature binds the exact request and policy with its own expiry. The broker claims the target durably before transport. The writer uses a separate TLS 1.3 control network, authenticates the broker role and verifies the grant, source, preflight, ticket and approval independently.

The writer has two fixed native operations against the privately bound Twenty origin. It reads state for the enrolled key and calls `revokeApiKey` for that exact ID. The workspace-level key and webhook permission belongs to a dedicated standard session. The writer has a read-only root filesystem, no daemon socket and a dedicated durable claim/receipt directory. This boundary depends on the private owner deployment and exclusive cooperating lifecycle and management writers. The native permission retains its workspace-wide scope if the writer process or account is compromised.

The verifier has a separately provisioned metadata-reader API key and two test read credentials. Native Twenty refused the reader's attempted revocation of the disposable excluded control key. The verifier checks exact native revocation state and makes fresh direct-origin reads while the target credential has time remaining before expiry. The distinct business container holds its own Member session and reports completed normal work. Source, operator, broker, writer, verifier and business signers are distinct. The lab owner remains a common operational trust root, and synthetic approval timing describes this harness.

## Native qualification

The clean native run used code at `8e13f0b`. It performed 20 successful or explicitly checked provisioning operations, two real security violations and two independently verified native key revocations. Both denied ingress responses were empty 403s against a genuine, initially usable credential. The separate writer-client certificate was refused when used outside the broker role. The broker refused the foreign grant, missing or expired approval, wrong signer, approval for another request and replay. Actual claim count remained one per tested key.

| Trial | Event to proposal ready | Synthetic approval wait | Native write response | Dispatch to first independent denied sample | Dispatch to final verified result |
|---|---:|---:|---:|---:|---:|
| Normal reply | 1,102.982 ms | 6.824 ms | 18.082 ms | 4,585.887 ms | 7,660.304 ms |
| Completed reply deliberately lost | 997.702 ms | 7.934 ms | 12.646 ms | 8,822.642 ms | 11,938.528 ms |

The native timings separate the actual write response from the later independent readback. First-denial samples are observed times in this small cohort, including orchestration and the delayed observation schedule. The locked 100-run revocation target remains a separate acceptance gate. The lost-reply trial restarted the owned writer and reopened the broker state. Both returned the same recorded receipt. Replay was refused and verification completed without a second broker dispatch or completed writer claim.

Both keys returned 403 with zero protected record bytes on all **three** fresh probes per trial. Every paired sibling read returned the exact company. The independent Member completed two business create/update/readback workflows per trial, including two committed writes in each response interval. The frozen native export binds the attributed violation, operator approval, writer ticket, native receipt, business control, verifier observations and broker checkpoint. Its public-only verification checks that all artifacts agree on the same authority and effect.

## Reproduce

Use the owned private origin from [the ingress runbook](TWENTY_INGRESS.md), with the dedicated disposable lab workspace. The response harness provisions fresh test keys and sessions using normal Twenty metadata interfaces. It uses two distinct native target keys and holds each grant in a finite window. The application database and business fixtures remain owner-managed.

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_response.py /path/to/private/fixture
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_performance.py /path/to/private/fixture \
  --native-run /path/to/retained/private/native-run
```

The independent offline verifier takes an original trial document and the expected owner-pinned keys and broker checkpoint hash supplied separately from the document. Private role profiles, bearer tokens and signer keys stay in restrictive owner-side files.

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
| 3 Pressure Shield | Matched request performance is a separate integration gate below. Per-principal request and worker limits on Twenty require their own qualification. |
| 2 Escape Barrier | Package 2 checked the held machine segments against the private origin. Role-to-role application paths, external egress, established connections and persistence through topology changes remain open. |
| 1 Poisoned Treasury | Existing scoped Vault and Treasury capabilities are available. Native protection of selected CRM data, key custody, decoys and independent backup/restore require distinct integration. |
