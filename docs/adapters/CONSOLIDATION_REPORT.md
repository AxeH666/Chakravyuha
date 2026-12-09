# CHAKRAVYUH consolidation and integration status

**30 November 2026.** This report records the earlier software consolidation milestones, including the seven-layer Twenty demonstration, measured onboarding and broker-mediated Paperless recovery. The current roadmap starts with wireless Android protection. The foreground file baseline passed on the OPPO. [Six-stage progress](ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) · [Physical receipt](../evidence/android-live-file-baseline.json)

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

The independently reviewed workspace run at `779f945` passed all 13 network checks and completed 59 application operations, including expected denials. The owner registry bound 11 assets and 18 configured relationships. Five workloads, three internal networks and three data volumes each supplied a matched signed observation before and after bootstrap. Both scoped keys were qualified and the Member completed five business workflows. Startup took 109.990 s. After network qualification, registration, principal setup and both inventory reads together took 53.834 s, of which principal setup and checks took 52.449 s. These prepared-host measurements preceded fresh installation and the first independently verified broker response. The registration retired and all owned resources were absent after cleanup. [PR #148](https://github.com/AxeH666/Chakravyuha/pull/148) · [PR #149](https://github.com/AxeH666/Chakravyuha/pull/149) · [Later onboarding measurement](#fresh-guarded-twenty-onboarding)

### Clock continuity before broker dispatch

A preceding run at `cbaff75` completed all 59 application operations, then failed observation verification. The separately retained owner and observer public keys authenticate the worker entry at sequence 13. Its native receipt time preceded its recorded time by 226,838,491 ns. The envelope digest is `c410a827fc32514dc974237a2886c0914eb8aeedd50000823c546871422b732f`. The verifier rejected the entry. Registration retirement and resource cleanup succeeded. The earlier mixed-source exploration remains excluded. Independent review also blocked a separate peer-substitution gap at the same revision. The final source binds the exact path-qualified topology to enrollment.

A passive WSL preflight took 5,954 samples over 120.004 s. Four successive wall-clock readings moved backwards while the elapsed clock advanced. The largest observed reversal was 262.924 ms. Run `.venv/bin/python tools/observe_authority_clock.py --seconds 120` to repeat. Exit 1 indicates an observed reversal in that interval. An interval without a reversal establishes only what was sampled.

A second capture ran the same sampler concurrently on WSL and inside a digest-pinned container with no network, capabilities or mounted storage. Over 90 s, WSL recorded 3 backward steps in 4,469 samples and the container recorded 3 in 4,467 samples. The largest steps were −260.632340 ms and −260.656168 ms respectively. The largest absolute wall-versus-elapsed interval difference was about 3.009 s in each environment. Both samplers returned 1. The owner-scoped inventory after container exit was empty. These paired samples cover the environments used for broker and writer processes. They establish a clock discontinuity in both environments without dispatching a ticket or identifying its underlying cause.

The credential broker and the separate writer evaluate the signed grant, approval and ticket expiration against wall time. They enforce durable single-use claims. Those claims prevent repeating a claimed action. The current time checks do not establish that an unused authorization stays expired following a backward wall-clock step. No expired grant use was observed, and the guarded deployment received no response grant. Keeping a strict expiration bound across component restarts requires a decision on the authority's recovery behavior. A proposed local safeguard retains signed UTC deadlines, additionally bounds live authority by elapsed time, and requires a fresh grant if continuity is lost. [Broker validity checks](../../chakravyuh/adapters/credential_response.py) · [Independent writer checks](../../runtime/twenty_credential_writer.py)

## Verified coverage and gaps

The final guarded Twenty run exercised all seven layers and a native database-and-file restore on a separately enrolled destination. Each row describes its qualified effect and the broader validations that remain open. [Integrated run](#native-twenty-database-and-file-recovery)

| Twenty layer | Retained evidence | Remaining scope |
|---|---|---|
| 7 Silent Watchman | Signed ingress evidence attributes a workload/key mismatch. | Wider browser, worker and application coverage. |
| 6 Rotating Gates | Two authorized exact-key revocations with separate writer and verifier. Sibling access and legitimate business work continued. | Row-level entitlement remains blocked. Attachment lookup and CSV field confidentiality failed. |
| 5 Hall of Mirrors | An eligible native Twenty Member followed synthetic links and retained ticket state through 50 reconnect pairs. An ordinary Member continued to read the real Company, and route retirement denied the routed Member. | Broader application routes, world rotation on this integration and the remaining release qualifications. |
| 4 Trap Chamber | The isolated synthetic world served exact linked records. The sandbox could reach neither the guarded CRM nor Vault listener while both exact destinations answered approved controls. | Broader qualified path matrix and eligible-session classes. |
| 3 Pressure Shield | One guarded worker exposed an effective 0.25-CPU cap. A baseline, six queued workflows and a follow-up completed. Their eight effects remained accessible after guarded response. Historical separate evidence covers quota restoration. | Multi-worker fairness, sustained workload and dynamic quota recovery on the combined deployment. |
| 2 Escape Barrier | The isolated worker retained its DB/Redis paths. Six forbidden data-tier and worker paths were denied on the guarded deployment, and the four exact response roles retained their allowed access. | Broader egress coverage, including server egress. |
| 1 Poisoned Treasury | The guarded workspace retained its exact synthetic Vault reference after broker revocation. Vault verified scoped decryption, cross-service denial, tested identity retirement and unrelated-service continuity. A separate guarded destination restored one exact native Company and attachment and denied the still-unexpired source credentials. | Integrated traceable decoys, independent custody and the full mandatory restore cohort. |

[Ingress](TWENTY_INGRESS.md) · [Credential response and failed p95 cohorts](TWENTY_CREDENTIAL_RESPONSE.md) · [Data transfers](TWENTY_DATA_TRANSFER.md) · [Network and pressure](TWENTY_NETWORK_PRESSURE.md) · [Vault and deception](TWENTY_VAULT_DECOY.md)

## Deployment and remaining stages

- **Onboarding.** A fresh Twenty checkout and empty Python cache reached the first independently verified exact-key response in 304.472 seconds on the prepared Docker host. A separate Linux host and initial Docker and helper-image provisioning remain unmeasured. [Reproduction and boundaries](#fresh-guarded-twenty-onboarding)
- **Paperless.** The native writer applied separately authorized restriction and recovery to one synthetic user's exact document grant. A separate read-only verifier measured target metadata and download at 404 and 403 with zero protected bytes during restriction. Both reads returned 200 with the exact original after recovery. The sibling and unaffected reader stayed available. [Reproduction and boundaries](PAPERLESS_POLICY.md#broker-authorized-document-restriction-and-recovery)
- **Android.** The private Wi-Fi gateway experiment stopped after reachability. On the separate app path the OPPO subsequently denied three unauthenticated file requests while the main laptop retained access. [Gateway results and failures](ANDROID_INBOUND_PROTECTION.md#what-happened-on-29-november) · [Foreground file receipt](../evidence/android-live-file-baseline.json)

- **Performance.** The three matched Twenty ingress p95 overhead results remain failures at 53.35%, 55.78% and 56.99% against the 20% limit. Optimization remains deferred.

## Opt-in credential expiry safeguard

The owner authorized the local recovery change. On a qualified existing private response fixture, run the following with its owner-only enrollment directory. The command provisions disposable native credentials and exercises exact-key revocation. Each strict grant signs an independent challenge from both live enforcement processes. A changed clock or restarted process requires fresh owner authority for a write. Archived receipts retain their original validation context.

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_response.py "$owned_private_response_fixture" --elapsed
```

Both enforcement points read native UTC for signed evidence. They also check the elapsed interval against the signed expiry and refuse a clock discontinuity detected by the kernel or by bracketed UTC and boot-time sampling. The Linux monitor uses an unprivileged absolute timer with cancellation on clock changes. [Linux timerfd semantics](https://man7.org/linux/man-pages/man2/timerfd_create.2.html)

PR #151 merged at `b635a44`. On reviewed source `923e951`, the original private response fixture passed four native attempts including changed-origin refusal and two independently verified revocations. Both archived proofs verified against separate owner trust files. Cleanup completed for all four attempts.

The opt-in segmented response command uses the same pinned release Compose file as guarded enrollment. It provisions keys on a fresh workspace, retires the bootstrap provisioner and server, and retains the workspace, worker, database and storage. The replacement server starts behind a new one-shot ingress guard. The owner checks the gateway, writer, readback and business peers and data-tier separation before issuing a fresh grant.

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_segmented_origin.py --response \
  --upstream /home/axehe/chakravyuh-labs/twenty-system-controls-02/compose.yml
```

Exploratory attempt `c31a934e457e4025a7e00d0cb54d6145` reached approval on the segmented workspace, then the broker refused before transport. It made zero native claims. All owned resources were removed. Its five-peer exploratory configuration included a separate ingress verifier. The revised profile gives direct verification access only to the scoped readback role.

### Segmented response qualification stopped at clock continuity

PR #152 was open at this failed qualification checkpoint. It later merged after the recovered-clock run below. The independent reviewer approved source `9199bcd998f5ee324caa6e126a6725a4608c0517` after requiring the original signed registration to be authenticated across the transition and the exact second revision to be verified in the archive. The reviewed source passed 47 Twenty-focused tests and 10 deadline and credential tests. The reviewer ran 18 focused checks independently. The stopped predecessor run is retained. [Later verified response](#guarded-twenty-exact-credential-response-verified)

On the clean reviewed commit, attempt `23c50505a3f94112a027c6c11d9f22e1` registered 11 bootstrap components and 18 relationships, verified 22 signed infrastructure observations, and enrolled the synthetic workspace. On this prepared host startup took 114.892 s. Enrollment and observation took another 61.570 s, including 60.197 s for principal enrollment. These measurements end before registered enforcement. The second registration preserved the worker, database, Redis, networks and storage. Each of the four authorized peers received HTTP 200 from the CRM. All six forbidden data-tier/worker connections failed. Connecting one extra, credential-free peer caused the membership check to refuse, and the peer itself could not reach the CRM. Removing it restored the exact origin.

The operator approved the exact credential request. The broker then invalidated its live clock epoch and marked the request stale. The archived grant, source, preflight and operator signature validate at the journal's refusal timestamp, with 48.725 seconds left on the approval. There were zero transport attempts, zero durable broker claims and zero writer claims. No protected credential effect was verified on the segmented system. Both resource inventories were empty after cleanup.

A separate passive check on WSL observed four kernel timer cancellations in 2,974 samples over 60.001 s. One wall-time interval went backwards by 616.967 ms while boot time advanced 20.196 ms. The largest wall-versus-boot interval difference was 2.969 s. The service reported NTP synchronized. The capture establishes real discontinuities during that later minute. Their underlying cause and the magnitude of the particular grant-time event are unknown. At this checkpoint, stable timekeeping for both the broker and writer and coordinated shared-host repair were still required. Onboarding, Paperless and physical Android qualification were pending. [Redacted native results](../evidence/twenty-guarded-response-qualification.json) · [PR #152](https://github.com/AxeH666/Chakravyuha/pull/152) · [Current stage status](#deployment-and-remaining-stages)

### Windows, WSL and Docker clock maintenance

The owner authorized maintenance on 27 November 2026. Windows Time reported stratum 0, Local CMOS Clock and no successful synchronization. Six read-only measurements against two NTP peers put the host approximately 2.97–2.99 seconds behind. Windows denied the resync command with `0x80070005` and reported cancellation of the UAC elevation request.

Ubuntu 24.04 had an active NTP client alongside WSL host synchronization. Its adjusted clock tick was 9,167 µs against a nominal 10,000 µs. Temporarily stopping the Ubuntu time service allowed the rate to converge. Across a subsequent 155.006 seconds of raw monotonic time, boot time advanced 155.003 seconds. Five kernel clock-change notifications still occurred, spaced 30 seconds apart. In the docker-desktop namespace kernel counters recorded three entries to `settimeofday` in 72 seconds for the monitored PID 59 `/init` task group, including inherited tasks. The three comparison groups counted zero. These counters locate syscall entries. They do not record return values, establish binary provenance or exclude other writers. [Ubuntu WSL time synchronization](https://ubuntu.com/wsl/docs/stable/explanation/time-sync/) · [Related Docker Desktop report](https://github.com/docker/desktop-feedback/issues/761)

Separate 180-second signing workloads in WSL and the pinned Docker image each observed six kernel cancellations and lost their live authority epoch. They verified 179,904 and 179,232 synthetic signatures respectively. All 12 read-only health checks against the enrolled Twenty origin returned HTTP 200. No application grant was issued. The Ubuntu time service was restored to active and enabled. All 58 container IDs, the same 15 running IDs, 54 volume names, 22 network IDs and 10 existing health statuses matched the maintenance inventory. The original failed qualification ledger still matched its published digest. Maintenance requested no Docker, WSL or application restart. Inventory and health were checked at the beginning and end. [Redacted maintenance evidence](../evidence/twenty-host-clock-maintenance.json)

At this checkpoint, an elevated Windows time resync and a supported correction for the recurring guest clock changes were outstanding. The next qualification required stable loaded continuity checks at both enforcement points before a new owner-signed response. [Later maintenance result](#docker-desktop-4990-recovery-and-loaded-clock-qualification)

### Loaded qualification after Windows synchronized

On 27 November, Windows Time reported automatic startup, a synchronized external source and stratum 5. With Ubuntu NTP active, each 180-second signing workload recorded eight cancellations and invalidated its live authority epoch. After temporarily stopping Ubuntu's time client and allowing 105 seconds for the guest rate to settle, each 180-second workload still recorded six cancellations. WSL verified 182,208 and 178,976 signatures across the two trials. Docker verified 181,728 and 178,816. The second pair retained the approximately 30-second pattern. The Ubuntu time service was restored and the 58-container, 54-volume and 22-network inventories and 10 health statuses matched. No application grant was issued. [Redacted workload evidence](../evidence/twenty-clock-after-windows-resync.json)

Docker Desktop 4.99.0 lists the fix for issue #761 and ships Engine 29.9.3. The maintenance candidate requires a quiesced, verified copy of the current Docker data disk before the in-place upgrade. Fresh enrollment must qualify the new exact engine identity and preserve the existing signed evidence. Both the WSL broker and container writer need a passing loaded continuity check before the next application grant. [Docker Desktop 4.99.0 release notes](https://docs.docker.com/desktop/release-notes/#4990) · [Docker Desktop backup and restore](https://docs.docker.com/desktop/settings-and-maintenance/backup-and-restore/)

The 4.99.0 update and the 4.46.0 rollback installer passed SHA-256 and Windows Authenticode verification. The 15 inventoried workloads were stopped in dependency order. Desktop's shutdown command timed out or returned an error on the first two attempts. On the third attempt, Windows still denied an exclusive open of `docker_data.vhdx` after the targeted Docker distribution stopped. The upgrade stopped at the backup gate. Recovery returned the same 58 containers, 15 running IDs and 54 volume names. All 10 health statuses matched. Docker recreated the default bridge on restart and the other 21 network IDs matched. The Windows-side backup helper passed a small-file round-trip test. A verified cold copy was still required at this checkpoint. [Later verified backup and upgrade](#docker-desktop-4990-recovery-and-loaded-clock-qualification)

### Docker Desktop 4.99.0 recovery and loaded clock qualification

The Windows runner verified a fresh 68.1 GiB application data disk copy before the in-place upgrade. Docker Desktop 4.99.0 initially failed to register its regenerated runtime VHDX with Windows HCS. The same error recurred after the owner's Windows restart. A verified copy of the runtime VHDX registered on the system drive, but Docker selected the configured data root on D:. Setting the current Windows user as owner and granting that user explicit access on the single regenerated runtime VHDX allowed registration at the configured path. The data VHDX stayed in place. Ubuntu integration was restored using Docker Desktop's settings.

Docker Engine 29.9.3 reports API 1.56. The adapter continues to send requests through the fixed 1.51 endpoint. The new exact version and API pair supports fresh owner-signed registrations. The prior pair remains valid for historical verification. A live observer still compares the entire signed engine identity before inspecting a component. All 58 container IDs, 15 running IDs, 54 volumes, 19 custom network IDs, 22 network names and 10 health statuses matched after the probe was removed. An earlier inventory read overlapped the temporary clock probe and recorded the extra container as a mismatch.

The simultaneous 180-second WSL and Docker signing tests verified 183,776 and 182,752 signatures. Both recorded zero clock cancellations, and both strict authority epochs remained valid. These checks did not issue an application grant. The next check is a fresh signed Twenty qualification. [Redacted recovery and loaded evidence](../evidence/twenty-clock-desktop-499-recovery.json)

### Guarded Twenty exact-credential response verified

Native attempt `2a54eb16f33040bca25f1d8bad594a9b` passed on clean source `6ddb2edc1a2a902bdcb8db179d37c4f3ae8dc7ae` after the clock repair. The fresh segmented deployment registered 11 bootstrap components and 18 relationships, verified 22 signed infrastructure observations, ran 59 bootstrap application checks and 20 operational checks, and obtained HTTP 200 on all four authorized peer paths. The six prohibited data-tier and worker connections and the unenrolled peer failed as expected. Six operator-context refusals passed.

The fresh owner grant and fixture operator signature authorized one exact credential revocation. The broker dispatched once and the native writer recorded one claim. Separate native readback returned HTTP 403 with zero record bytes for the target on all three attempts. All three sibling reads returned the expected record with HTTP 200. Eight normal business operations completed concurrently, including two creates, two updates and four reads. The standalone verifier accepted the archived signed chain. The registry was retired and the owned application and response inventories were empty after cleanup. Prepared-host startup took 77.963 s and enrollment with observation took 45.490 s. These figures exclude installation and precede initial verified protection. [Native response evidence](../evidence/twenty-guarded-response-after-desktop-499.json)

This run qualified the guarded response path on one Twenty deployment. The later sections record its Vault, deception, worker and recovery follow-ups. The failed clock, confidentiality and performance cohorts remain part of the acceptance record.

### Guarded Twenty and scoped Vault continuity

Add `--treasury` to `--response` to qualify a synthetic Vault reference on the same guarded workspace. The CRM stores the digest of ciphertext as a Company reference. The Vault fixture holds the encryption key under its scoped mTLS policies. The guarded response's independent readback role verifies the exact record with the unaffected sibling credential after the broker revokes the target key.

Vault allows service-a to decrypt its exact ciphertext and denies service-b access to that ciphertext. Service-b decrypts its own control before and after the Vault operator removes the exact service-a certificate role and identity. The retired service-a token receives HTTP 403 and a fresh login receives HTTP 400. The operator token is then revoked and its lookup is denied. The native audit records and signed readback bind these outcomes to the credential trial. The demo uses a separate Vault runtime with owner-only custody on the same host. The first attempt failed on a probe import after verifying CRM revocation. The second captured all 11 expected audit pairs and failed when the operator's existing policy refused `revoke-self`. Both attempts retired their owned resources.

Use the protected paths saved for the fixture. The verifier checks the signed response and Treasury envelopes, the exact ciphertext file and the original Vault request/response audit pairs against the fixture's public certificates. Keep the raw archive and owner trust in private storage.

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_segmented_origin.py \
  --response --treasury --upstream /path/to/pinned-twenty/compose.yml

PYTHONPATH=. .venv/bin/python tools/verify_twenty_response.py \
  --trial "$TWENTY_RUN/response/credential-trial.json" \
  --trust "$TWENTY_RUN/response/owner-trust.json" \
  --treasury "$TWENTY_RUN/response/treasury.json" \
  --treasury-ciphertext "$TWENTY_RUN/treasury.ciphertext" \
  --vault-state "$VAULT_RUN"
```

The scope of this qualification was one synthetic reference on one guarded workspace. The native application confidentiality failures, independent custody requirement and deferred ingress performance gate remain in the acceptance record.

The successor at clean source `4bcdeac` passed the 52 focused tests and native attempt `7857dd9d25a542ac82ebb6c76518ca9b`. The standalone verifier accepted the retained archive after cleanup. The attempt recorded one native writer claim, 11 matched Treasury audit pairs and empty ownership-scoped inventories. Prepared-host startup took 88.302 s and bootstrap enrollment with observations took 53.030 s. These phases do not measure fresh onboarding. [Redacted evidence](../evidence/twenty-guarded-treasury.json) · [PR #153](https://github.com/AxeH666/Chakravyuha/pull/153)

### Guarded Twenty and the isolated synthetic world

Add `--world-isolation` to the guarded `--response --treasury` command. The existing Trap Chamber runs a finite synthetic dataset on a separate sandbox with no network. The owner reads the synthetic company, a linked person and the company again across separate connections. The sandbox receives no CRM or Vault credentials.

The approved readback namespace gets HTTP 200 from the exact guarded CRM origin. A second control reaches the exact Vault listener over TCP. The sandbox receives a native network-unreachable error against both of those destinations. The same CRM credential verifier signs a fresh successful Company read while the sandbox is active. The signed private record binds the Treasury proof, the protected origin, the tested listeners and the sandbox start identity. Sandbox, Vault, CRM and response fixture inventories are then checked for cleanup.

This run qualified three synthetic reads and isolation from two native destinations on one guarded deployment. The later sections record the worker, routing and recovery follow-ups. Independent custody remains open.

The revised source `09fb37c` passed 28 focused tests and clean native attempt `a9bc8fb18f984e9089da265e7c14a7aa`. Both sandbox connections failed with `ENETUNREACH`. The world chain contains four signed observations, including its startup read. The earlier `0dddbe5` runtime run also passed, while independent review blocked that proof until the previously qualified role epochs and full Treasury envelope were bound to the network observations. Both inventories verified cleanup. [Redacted evidence](../evidence/twenty-guarded-world.json) · [PR #154](https://github.com/AxeH666/Chakravyuha/pull/154)

### Fixed worker pressure on guarded Twenty

Add `--worker-pressure` to the guarded `--response --treasury --world-isolation` command. The disposable deployment starts with the worker capped at 0.25 CPU. Both Docker and the effective cgroup quota are checked throughout the qualification. The signed worker binding, including its CPU cap, carries into the operational registration.

During bootstrap, the owner provisioner creates one synthetic workflow and runs a single baseline job, a six-job burst and one follow-up job. The pressure-only owner path admits eight fixed GraphQL operation documents. Its other guarded origin checks still apply. The existing independent readback role later verifies that all eight Company effects are present after the exact-key response. That receipt names the signed response checkpoint and the verified origin.

The first native run refused the workflow creation request at the standard bootstrap route gate. It issued no broker grant and cleaned up all owned resources. The scoped successor preserves that refusal when the pressure option is disabled. The qualification exercises one worker with a fixed cap. Quota restoration, multi-worker fairness, production load and the deferred performance target retain their separate evidence requirements.

Clean source `05a70f8` passed 28 focused tests and native attempt `7401d8186251486eab367a4f58f55a34`. All six burst jobs were sampled `ENQUEUED`, all eight jobs reached `COMPLETED` and all eight distinct Company effects were verified under the surviving sibling credential after exact-key response. The combined native run also verified the Vault and world controls and retired all owned fixtures. [Redacted evidence](../evidence/twenty-guarded-pressure.json) · [PR #155](https://github.com/AxeH666/Chakravyuha/pull/155)

### Eligible Twenty session routing and reconnect

Add `--world-routing` to the guarded `--response --treasury --world-isolation --worker-pressure` command. The disposable fixture enrolls a dedicated native Member during its original invitation window and verifies the invitation closes. A local mTLS listener uses the signed eligibility policy and the existing sandbox. Every admission rechecks the qualified native origin before and after a live Twenty request. The signed admission binds the specific Member, request nonce, workspace and origin. The synthetic sandbox receives only the routed path and finite synthetic changes.

The qualification follows four linked reads through the routed view. It then writes and reads back one synthetic ticket across 50 separate reconnect pairs. An ordinary Member reads the exact real Company before, during and after the route. The router refuses an unenrolled credential and refuses the eligible session after the operator retires the route. The same native Twenty and Vault deployments remain separated from the sandbox. The resulting proof binds the signed eligibility and journal, the admissions and the synthetic world observations to the earlier isolation evidence.

The router in this demonstration listens locally and serves one fixed native Company read. Broader native routes, production rollout, full release cohorts and independently administered custody retain their existing evidence requirements.

Clean source `fb852e7` passed 68 focused tests and native attempt `4a79bd4d77de47f68ece73068b224eed`. All 100 state-dependent observations passed. All four linked reads and three ordinary CRM controls returned 200. The unenrolled session received 401 and the retired route received 503 with zero CRM or decoy data. The earlier qualification refused an invitation after closure, issued no broker grant, and cleaned up. The corrected fixture enrolls the test Member during its existing invitation window and retains the closure. The successful run verified the guarded response, Vault, sandbox and worker effects, and retired all owned resources. [Redacted evidence](../evidence/twenty-guarded-routing.json) · [PR #156](https://github.com/AxeH666/Chakravyuha/pull/156)

### Native Twenty database-and-file recovery

Add `--recovery` to the guarded `--response --treasury --world-isolation --worker-pressure --world-routing` command. The source fixture creates and reads one exact native Company attachment. Recovery verifies the previously qualified response and checkpoint, stops its signed server and worker, and captures one paired PostgreSQL dump and attachment volume. The owner signs the pair and stores it in the pinned Restic repository. The encrypted repository and private recovery custody reside on this host.

The first native attempt imported and started an isolated destination. Its revoked key received 403, but the source's other API key received 200 despite a new application secret. The source and destination were both cleaned up. Twenty also stores asymmetric signing authority in PostgreSQL. The corrected import retains the signed backup and omits only the native `core.signingKey` table's data entry during destination import. It verifies the empty signing table before guarded application activation. The new instance receives a fresh application secret and database password. Its application data key is recovered from private custody. [Pinned Twenty key-management implementation](https://github.com/twentyhq/twenty/blob/6a5ccbf30d98029b5bc01103a432db3be9cc4a5e/packages/twenty-server/src/engine/core-modules/jwt/services/jwt-key-manager.service.ts)

A separate, prebound verifier checks a new Member login, the exact Company and attachment, and denial of the still-unexpired source API keys, Member session and attachment capability. The verifier signs the observed file digest and byte count and records each native response. The destination registry and all owned source, destination, Vault and decoy resources are retired. Independent off-host custody, external disaster recovery, broader native confidentiality and the full release gates retain their separate requirements.

Clean source `b42b3fd` passed 45 focused tests and native attempt `06267290438e4d42a274fa6b1801fc9b`. The fresh Member received HTTP 200 for the Company and the exact 57-byte attachment. The old Member session and both old API keys received 401 while unexpired. The old attachment capability received 403 under the same condition. This completes the scoped, integrated Twenty demonstration with one native database-and-file recovery. The full acceptance scorecard still records the restore cohort, independent custody, untested and failed protections, and the deferred performance gate. [Redacted evidence](../evidence/twenty-guarded-recovery.json) · [PR #157](https://github.com/AxeH666/Chakravyuha/pull/157)

## Fresh guarded Twenty onboarding

The launcher takes one checkout with Git, Python 3.12, `uv`, and access to a Linux Docker Engine and Compose over `/var/run/docker.sock`. It installs the frozen Python dependencies and downloads the exact Twenty Compose revision over HTTPS. An offline Compose copy can be supplied with `--upstream`, which enforces the same SHA-256. Docker may fetch missing published images by digest.

The launcher requires two existing qualified helper images on the attached engine. Use their exact release tags to export them from a prepared engine with the containerd image store. First verify both image IDs against these pins, then save and checksum the bundle in an owner-controlled directory:

```sh
guard_sha='sha256:37479b14b3c6c89001176dfa47e607a1e4c3a9d90e6b1fb6aa88eacd73609865'
evidence_sha='sha256:265680bc684a1ad4d8607902f134dc734816652d15c077ee47ad9bfef32f7386'
umask 077
test "$(docker image inspect --format '{{.Id}}' chakravyuh-network-guard:pr12)" = "$guard_sha" &&
test "$(docker image inspect --format '{{.Id}}' chakravyuh-evidence:pr03)" = "$evidence_sha" &&
docker image save --output qualified-helpers.tar chakravyuh-network-guard:pr12 chakravyuh-evidence:pr03 &&
sha256sum qualified-helpers.tar > qualified-helpers.tar.sha256
```

Copy the bundle from that owner-controlled source and verify the recorded hash before loading it into the target containerd image store. Run the launcher from the new checkout. It checks the exact name-and-digest references again and refuses mismatches.

```sh
sha256sum --check qualified-helpers.tar.sha256 && docker image load --input qualified-helpers.tar
python3 tools/onboard_twenty.py --fresh-dependencies
```

The qualified host exported a 60,290,560-byte archive. On the same containerd-backed daemon, each image was also saved under a unique temporary name, removed under that name and reloaded. Both digests resolved under their restored names. The test removed its temporary tags and checked the original qualified tags again. The later standard-Linux rehearsal used a separate daemon with both helper images already provisioned.

The printed measurement covers installation through independent verification of the exact native trial after cleanup. The local ledger separates locked dependency installation, Compose acquisition, image preparation, fixture work and archive verification. Add `--full-demo` to request the Treasury, world, worker and restore checks described above.

The first checkout exited before Docker preflight because the launcher used an unsupported file-open argument. The correction added a regression for private failure logs. Its native run `ee6d781e8b2a40d4b0307b1058d48e1f` completed in 292.121 seconds including checkout. Review withheld acceptance of that launcher head after identifying that it could accept a valid archive from another run. The corrected launcher sends one bounded snapshot to the independent verifier and checks the exact attempt, trial bytes, signed registration, origin digest in the signed grant, deployment, workspace and owner. Two real retained archive pairs both passed for their own runs and were refused when substituted into each other's run.

Clean source `ae11853` passed 15 focused tests and native attempt `91e2880b8877436fb1897117547ab248`. A fresh shallow checkout took 2.039 seconds using local Git transport. The one launcher invocation took 302.363 seconds, including 13.595 seconds for the locked Python install, 25.378 seconds for the pinned upstream recipe, 262.025 seconds for owned deployment and response, and 0.276 seconds for archive verification. The checkout-through-verification wall duration was 304.472 seconds. The broker recorded one operator-authorized write, independent evidence confirmed exact-key revocation and continued sibling reads, and cleanup completed before the final verification.

The run used Python 3.12.3, uv 0.10.9, Docker Engine 29.9.3 and Docker Compose 5.7.0. It reused all seven pinned runtime images and downloaded Python dependencies into an empty cache. Host and Docker installation, release image transfer and remote Git clone time are outside this measurement. The short prepared-host enrollment timings of 6.588 seconds for Twenty and 6.888 seconds for Paperless measured a later, narrower step. [Redacted measurement](../evidence/twenty-fresh-onboarding.json) · [Earlier measurement boundaries](PAPERLESS_REUSE.md) · [PR #158](https://github.com/AxeH666/Chakravyuha/pull/158)

### Prepared standard-Linux rehearsal

On 10 December 2026, a fresh checkout of `bbccd0e` ran the launcher in a restricted Ubuntu 24.04.5 LTS VM using the guest's own Docker daemon. The launcher created a new virtual environment with a staged uv cache, read the pinned local Twenty Compose recipe and reused seven verified images. The non-root runner had temporary Docker access inside the guest. This run used one owned synthetic Twenty workspace with local approval and signing roles.

The target and sibling credentials could both read before the response. One signed operator approval produced one persisted writer claim. The distinct readback signer recorded three target HTTP 403 responses with zero protected bytes and three permitted sibling reads. A separate signer attested to two completed business workflows. The launcher verified the signed archive after removing the fixture. A second offline verification accepted the retained archive and refused altered trial bytes and a substituted workspace.

The launcher took 232.895 seconds from invocation through verification, including 231.286 seconds for the owned deployment and response and 0.205 seconds for archive verification. Preparation and transfer of the checkout, VM, images and dependency cache are outside this timing. The first image import left five public images without names. Their exact names and digests were resolved and checked before runtime. An interrupted native attempt produced no final protection proof. Its VM state was retained before its two scope-labelled fixture groups were removed.

The successful fixture left no guest containers, volumes or extra networks and no application listener on the reserved guest port. The guest was powered off and reset to the qualification entry snapshot after preserving both attempts. The standard-Linux preflight reported `READY_TO_MEASURE`. Full platform qualification, the customer-controlled cold installation and activation cohort, independent customer administration and custody remain open. [Redacted measurement](../evidence/stage6-native-twenty-first-protection.json)

## Paperless broker integration

The owner-scoped Paperless fixture qualified one direct view restriction and complete ACL restoration. The two isolated roles used distinct keys and native credentials. The broker refused a substituted binding, dispatch before approval and an expired approval. It reconciled a deliberately dropped response using the original durable receipt and the separately signed live readback. Both signed operations verified offline after cleanup. Clean source `c9d521b` passed 35 focused tests and native attempt `52eb9c76444740d191e37b29160b7bc9`. [Commands and scope](PAPERLESS_POLICY.md#broker-authorized-document-restriction-and-recovery) · [Redacted results](../evidence/paperless-broker-qualification.json) · [PR #159](https://github.com/AxeH666/Chakravyuha/pull/159)
