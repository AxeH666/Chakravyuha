# CHAKRAVYUH consolidation and integration status

27 November 2026. ChakraView is merged. The owner approved a new origin profile for the combined Twenty demonstration after a read-only topology check. Full acceptance remains incomplete.

## Demonstrate ChakraView

From the prepared checkout, run `.venv/bin/python -m chakravyuh.system_replay`. Choose Twenty CRM or Paperless-ngx, expand a registered component, follow its configured dependencies and open **Investigate incident**. The viewer verifies the original signed captures against owner trust and tail pins before presentation. Each application has three distinct authorized workload stops and four verification events, including reconciliation. Seven registered components appear for Twenty and ten for Paperless. Current protection is explicitly unknown in replay. Use `--check` to verify both layouts in headless Chromium. [Setup and scope](EVIDENCE_VIEWER.md)

[PR #144](https://github.com/AxeH666/Chakravyuha/pull/144) delivered the operator views. Its final pushed source passed 38 focused tests, 34 native checks and 22 viewer/API/export checks. All grants retired and all owned fixtures were removed. Initial independent review blocked an uncertain reset becoming available after a refresh failure. The earlier native timestamp failure also remains recorded. [PR #145](https://github.com/AxeH666/Chakravyuha/pull/145) delivered the two-system walkthrough. Its final head passed 40 focused tests and the two-system browser check. Review caught a mutable report reference and an incorrect display timestamp. The earlier 39-test run with one observation-context error remains recorded.

## Twenty origin preflight and decision

On the retained private-origin fixture, both historical credential-response trials verified against their separate owner trust files. Both signed grants matched the workspace and the digest of the native deployment. A fresh Docker readback found the expected running server, worker, PostgreSQL and Redis, with one shared origin network, precisely four peers and zero published service ports. This records network membership and historical revocations. The matched origin digest was `79d71b9480a257e3dc50f303ea3498f931e30c3c5cde9980149b08854f2bfc76`. Present credential status and a combined protection outcome were untested.

```sh
PYTHONPATH=. .venv/bin/python tools/inspect_twenty_response_origin.py \
  /home/axehe/chakravyuh-labs/twenty-system-controls-02 \
  .local/twenty-response/5f5ab91c85dd4242a06d94d898e42a57
```

The existing native verifier requires all services on the same unpublished network. The qualified worker isolation topology requires separate server and worker networks. Its qualifier recreates all four native workloads, which changes the origin digest bound into the grants, preflights, writer receipts and independent proofs. Replacing one topology under the earlier grant would invalidate the authority and the evidence. The proposed opt-in profile uses a fresh owned fixture, an unpublished server, separate server and worker paths to PostgreSQL and Redis, and explicit access for the gateway and approved response roles. Before a key mutation it must match the signed peer and network identities, refuse a changed origin, and demonstrate native reachability for each allowed peer and separation for the worker. The owner approved this opt-in profile on 27 November. The first native qualification failed on the database and Redis paths. [Private origin verification](../../tools/twenty_ingress_lab.py) · [Worker topology](TWENTY_NETWORK_PRESSURE.md) · [Owner decision record](../../pending_answers.md)

### Segmented deployment qualification

On a fresh pinned Twenty v2.63.0 fixture, five exact workloads occupied three internal networks with zero published ports. The credential-free readback role received HTTP 200 from the CRM. The server and worker each connected to their required PostgreSQL and Redis endpoints. The worker could not connect to either CRM interface. **Both PostgreSQL and Redis could reach the CRM on its server-data interface.** Each returned HTTP 200 on `GET /healthz` from a probe sharing only that service's network namespace. These two unexpected positive controls failed the proposed origin requirement. No response grant was issued. This check did not exercise authenticated CRM operations.

Reproduce on the prepared Docker Desktop host with the release Compose file used for the existing Twenty qualifications. The command creates a fresh owned fixture, removes it after the check and returns exit code 1 when the origin boundary fails. Its private attempt ledger is under `.local/twenty-segmented/attempts/`.

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_segmented_origin.py \
  --upstream /home/axehe/chakravyuh-labs/twenty-system-controls-02/compose.yml
```

Attempt `8ad16bc743a24f39812e82c77d59d746` ran at clean revision `6c10b47`. Startup took 131.58 seconds. All owned workloads, networks and labelled volumes were absent after cleanup. An earlier preparation failure at `56a52b6` occurred before Compose started and its private failure receipt was retained. The proposed correction requires a fixed, one-shot ingress guard in the disposable CRM server namespace. The existing guard only accepts two named business fixture slots.

### Guarded origin

The owner authorized a fixed one-shot network guard on 27 November. Add `--guarded` to the segmented deployment command above. This mode starts the unprivileged server entrypoint waiting on a private FIFO. The owner checks the peer set, immutable server identity and private namespace, then starts the digest-pinned guard with only CAP_NET_ADMIN in that namespace. It creates an exclusive nftables table in one transaction. The owner compares the ordered kernel rules to an independent structural expectation before releasing the stock Twenty entrypoint. The guard has exited by that point.

Attempt `829810a698844a7688145654fdc9bb9a` at clean revision `f27198d` passed 13 of 13 native path checks. The approved readback returned HTTP 200. All six forbidden TCP connections failed, including both previously reachable data-tier paths. Four server/worker dependency connections and two data-service controls succeeded. Startup took 120.825 seconds. A separate inventory confirmed zero remaining owned workloads, networks or volumes. This component qualifies the network boundary with one readback peer. Named response roles, signed origin enrollment, business continuity and the combined seven-layer outcome still require integrated verification.

### Guarded workspace enrollment

Add `--guarded --enroll-workspace` to the segmented qualification command to create an isolated, synthetic workspace. A dedicated owner provisioner is the only remote peer allowed to reach the CRM port during setup. The independent readback profile above remains available separately. Each native setup request checks the enrolled Docker identities before passing credentials through a private pipe. The registry signs the exact infrastructure inventory. Separate observer signatures bind native reads before and after enrollment. The owner and observer share the local host. The protected application, private account files and historical evidence have separate lifetimes.

This qualification checks the two scoped company-reader keys, the dedicated management user's limited access and five ordinary business create/update/readback workflows. Both private-network and application controls must pass. The fixture registry is retired and the entire deployment is removed after the run. The private `guarded-bootstrap.json` file holds historical setup material and grants no broker authority. This procedure exercises owner bootstrap. The subsequent response deployment needs its own verified roles and signed origin.

## Verified coverage and gaps

These results come from separate native qualifications. Only the two credential-response trials above were reverified against the running origin. A single integrated seven-layer Twenty run remains outstanding.

| Twenty layer | Retained evidence | Remaining scope |
|---|---|---|
| 7 Silent Watchman | Signed ingress evidence attributes a workload/key mismatch. | Wider browser, worker and application coverage. |
| 6 Rotating Gates | Two authorized exact-key revocations with separate writer and verifier. Sibling access and legitimate business work continued. | Row-level entitlement remains blocked. Attachment lookup and CSV field confidentiality failed. |
| 5 Hall of Mirrors | An isolated synthetic canary was readable. | An eligible CRM session routed through coherent synthetic reads and reconnect remains untested. |
| 4 Trap Chamber | A non-root, read-only decoy with dropped capabilities could read its synthetic data. | Decoy-to-CRM and Vault reachability lack positive-control qualification. |
| 3 Pressure Shield | Six worker runs completed under a measured 0.25-CPU quota. A normal run completed after quota restoration. | Multi-worker fairness and combined-deployment continuity. |
| 2 Escape Barrier | The isolated worker retained its DB/Redis paths. The tested worker-to-server and external paths were denied. | Server egress remains open. The tested network profile conflicts with the credential origin. |
| 1 Poisoned Treasury | An opaque synthetic reference used scoped Vault Transit. Authorized decryption succeeded and cross-service decryption received 403. | Coherent DB/file restoration, retired authority and independent custody. |

[Ingress](TWENTY_INGRESS.md) · [Credential response and failed p95 cohorts](TWENTY_CREDENTIAL_RESPONSE.md) · [Data transfers](TWENTY_DATA_TRANSFER.md) · [Network and pressure](TWENTY_NETWORK_PRESSURE.md) · [Vault and deception](TWENTY_VAULT_DECOY.md)

## Deployment and remaining stages

- **Onboarding.** Prior prepared-host measurements from completed inventory to helper enrollment and first native observation were 6.588 seconds for Twenty and 6.888 seconds for Paperless. Fresh installation, human steps, total setup time and time to first independently verified protection remain unmeasured. [Measurement boundaries](PAPERLESS_REUSE.md)
- **Paperless.** Historical native policy qualification removed one document grant with the owner writer. Target metadata and original download were denied, while the sibling remained readable. Broker-mediated document restriction, independent effect verification and recovery are pending. [Policy evidence](PAPERLESS_POLICY.md)
- **Android.** The owner approved the scenario in principle. Physical work-profile compatibility, exact-app suspension authority, independent device-side verification and explicit owner permission for enrollment, containment and recovery remain prerequisites. No device action was taken.
- **Performance.** The three matched Twenty ingress p95 overhead results remain failures at 53.35%, 55.78% and 56.99% against the 20% limit. Optimization remains deferred.
