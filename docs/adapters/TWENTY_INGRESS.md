# Twenty workload-bound ingress

Package 2 qualifies one company read through the existing Envoy/OPA authorization pattern. The owned reference fixture uses stock Twenty with its application publication withdrawn. The origin verifier reaches the unpublished server on the application network. Machine clients reach only the gateway on a separate internal bridge. Envoy and the authorizer communicate on their own bridge, and the authorizer and OPA use a third internal bridge.

## Authority

Envoy requires a client certificate, replaces the forwarded certificate header, and authenticates to the authorization listener with its own certificate. The listener requires the enrolled Envoy role. It uses the certificate digest Envoy supplied and a keyed comparison of the exact presented bearer to find the owner-signed enrollment. OPA receives only the resolved credential and workload references, action and resource. It checks a single versioned rule. The listener separately checks that the verdict agrees with the signed binding. A valid request is forwarded unchanged in its business semantics to Twenty, which retains native authentication and authorization. Direct access and CRM administration remain scoped to the separate origin network and deployment owner.

The authorizer signs its decision into the existing transactional journal with a new source domain. The closed observation contains the deployment, workspace, policy revision, incident, credential ID, enrolled and presented workload references, timestamps and verdict. A separate response probe captures the HTTP status and whether the response contained protected data. The owner pins the source keys and chain tails for public-only historical verification. No writer credential or Docker socket enters the gateway or authorizer. The underlying Docker host and the application network remain trusted at this stage.

## Native result

The corrected clean attempt `0af41280da294fe3b406ed2a99aba525` at `5bc367fe4d2cac29a035ea3b88cff6df7cc13a0b` passed **21 named checks**, including two separate direct-origin reachability probes. The frozen startup check recorded **503 then 200** before the qualification started.

- The verifier reached the exact seeded company with each integration key and a separate native Member session. Through Envoy, each enrolled workload read the company with its assigned key.
- A different authenticated workload presented the valid target key and received **403 with an empty response body**. A forged forwarded certificate and correlation header still produced a separately correlated denial attributed to the actual peer.
- Missing or duplicate bearer context, the valid but unenrolled Member bearer, query variants, metadata and PATCH were refused. The missing client certificate failed the TLS path.
- The wrong workload failed to reach the server's private IP from its actual container. Resolution of the host-access name failed from that internal segment. Docker readback confirmed zero application or helper publications after the owner recreation, and the verifier retained a positive native origin control.
- Pausing the owned OPA process produced a fail-closed **503**, while the separate Member read at the origin remained correct. The sibling read recovered after OPA resumed. Retiring the binding produced 403 on the previously successful gateway path.
- The verified historical export links the empty 403 to one exact signed mismatch and includes seven signed ingress decisions. The native key still passed its direct CRM check during the run. A subsequent response requires a fresh event on an active binding and independent approval. [Qualification evidence, original signed entries and public trust inputs](../evidence/twenty-ingress-qualification.json)

The first native attempt, `0ed6741a03114176a013dd189467ddd1`, reached the mismatch, header-forgery and exact-record controls, then failed the PATCH assertion because Envoy returned 503. Unsupported methods now return explicit 403. A subsequent candidate failed Python syntax checking before fixture activity. A later cohort passed; a cleanup-hardening candidate then recorded a 503 on its first authorized read before the protected route was ready. The final protocol retained readiness separately and ran every qualification check once. All native attempts and cleanup hashes are indexed in the evidence.

The app server was recreated only during the initial owner topology change. Its three siblings kept their identities and start times, and the seeded company remained correct. The dedicated reference origin remains private for the next stage. The six ingress/helper containers and three task networks were removed after the frozen run. The evidence covers Layer 7 attribution and Layer 6 enforcement on one read path, with Layer 2 evidence for that ingress bypass boundary. Broader egress, jobs, file paths and lateral access remain outside this run.

## Reproduce and verify

Run after [native principal qualification](TWENTY_PRINCIPAL_CONTROLS.md) against the isolated fixture. The command makes an approved owner topology change on the first run and records the new native server ID. Retain the private fixture and attempt directory for review.

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_ingress.py /path/to/private/fixture
```

The attempt directory holds separate `incident.json`, `trust.json` and `tails.json`. Obtain the trust inputs from the owner independently of the report transport. The verifier uses public keys and hashes.

```sh
PYTHONPATH=. .venv/bin/python tools/verify_twenty_ingress.py \
  --report /path/to/incident.json --trust /path/to/trust.json --tails /path/to/tails.json
```

The pinned components and their existing contracts are documented in the [authorization fixture](../authorization.md). [Envoy external authorization](https://www.envoyproxy.io/docs/envoy/v1.40.1/configuration/http/http_filters/ext_authz_filter) · [Forwarded client certificates](https://www.envoyproxy.io/docs/envoy/v1.40.1/configuration/http/http_conn_man/headers#x-forwarded-client-cert)
