# Scoped grants for the enrolled Android file

**Component 1.2 · PR #191, source ready for consent-gated physical qualification.** Independent reviewer consolidation_pr_review cleared runtime `ff7dc627cc7cc0d515369af713f187a3af11daa9` with zero blocking findings and 42 independently passing tests. The implementation's broader 69-test regression also passed. These are host/off-device results. Component 1.1's named denial, exact laptop reads and all failed attempts remain the baseline. The grant implementation extends the same installation and file. Physical grant, revocation and recovery qualification have not run. PR #191 stays draft and unmerged. [Current progress](ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) · [Named-client baseline](../evidence/android-named-client-checkpoint.json)

## Authority and enforcement

An owner-signed grant identifies the existing signed file registration, installation, exact resource, read operation, client certificate, expected policy revision, validity and live broker/writer/issuer epochs. The operator signs a separate approval. The existing response broker reserves the revision durably before producing one dispatch. A separate writer verifies owner, operator and broker signatures, checks live enrollment under the existing lifecycle lock and commits one policy revision. Recovery names a verified revocation and requires fresh owner and operator approval. Mutable grant state stays outside the APK.

The issuer holds its read signing key and public role keys. It verifies the complete owner/operator dispatch and matching writer evidence for each request. It has no writer private key. The issuer rejects rollback and revision collisions, and its process epoch fences grants after a restart. Writer receipts establish a policy change. Independently captured phone observations, external client bytes, an explicit retired-grant probe and exact laptop reads establish the declared native effect.

The phone is the final file release boundary. It derives the caller from the TLS certificate, creates a fresh request ID and nonce, and verifies a signed decision bound to the enrolled file binding, phone session, control channel, caller fingerprint, request path, revision and grant reference. A supplied X-Chakra-Grant reference must match current authority. Before releasing bytes, the phone checks file integrity, the owner-armed session, the channel and revision fence, and the 300 ms request lifetime. Existing stricter freshness is retained. No protected read uses a cached permit or an offline allowance.

The bounded local fixture uses a host-initiated, pinned and mutually authenticated TLS channel to the phone's existing port 45443. It adds no inbound Windows listener or global firewall change. Three worker threads, two queued jobs and five owned sockets bound connection state. Separate connections serve the policy channel and the two clients. Losing the authority channel cancels pending decisions. New reads fail closed. The main laptop has independent permissions, so a scoped iPhone revocation preserves its permitted reads while authority remains healthy.

This is the current fixture transport. Endpoint and role configuration belong to the enrolled deployment. The host owner remains trusted and administers the private role directories. The fixture establishes neither independently administered evidence custody nor a general customer administration service. The owner's Stage 3 operating-model checkpoint governs later commercial architecture decisions. [Owner checkpoint](ANDROID_WIRELESS_STAGE_1_PLAN.md#owner-checkpoint-after-stage-3)

## Preparation and private roles

From the reviewed repository use the existing pinned Python, Android SDK, JDK and signing key. The preparation command creates a new owner-private fixture, reuses the existing reader, iPhone and policy identities, and adds a distinct read-authority TLS certificate. It does not reenroll the phone or replace its private file.

```sh
.venv/bin/python -m tools.android_file_grant_lab prepare \
  --fixture "$GRANT_FIXTURE" \
  --enrollment .local/android-file-registration/owned
```

Build with the existing tools/build_android_camera.sh, CHAKRA_ANDROID_COMPONENT=compat and CHAKRA_ANDROID_DEMO_CONFIG pointing to material/demo.properties in that new fixture. Before any personal-phone update, present the exact APK checksum, existing release signer, requested permissions, listener and removal steps for installation consent. Version 1.6 (7) retains only INTERNET and ACCESS_NETWORK_STATE, min API 30 and target API 35. Its button is **Start file demo**. Legacy six-field and named eight-field configurations remain supported.

### Candidate identity · 2 December 2026

The uninstalled 1.6 (7) candidate has APK SHA-256 `5113e0a5d7e451ba8172d3b5e71c400bc3c2e2eb1617efd5c361bbccc1a6ce92`. Its v3 signature verifies under the existing release signer certificate SHA-256 `7a25ee9964a022e1ce91328d62e96dc8b97d0132d85365a800f982ef53982eee`. The manifest inspection confirms only INTERNET and ACCESS_NETWORK_STATE. It retains the existing org.chakravyuh.compat package, installation keys, private synthetic file and owner-started foreground Wi-Fi listener on private port 45443. No background service, device administration, USB debugging or additional permission is requested.

The candidate adds one public read-authority transport certificate. The existing laptop/iPhone transport identities and policy signer remain separate. Public fixture trust and the existing file binding are packaged for this test; general customer enrollment/trust distribution is not implemented here. Mutable grants remain outside the APK. Stopping the foreground session or authority processes denies new reads. Closing the app removes the listener; uninstalling would also remove the test file and installation identity and therefore needs separate owner direction. Installation consent and native qualification are pending. Two earlier uninstalled development builds and their logs remain retained privately and are superseded by this checksum.

Run each private role with the pinned Python. The processes use finite JSON messages over owner-controlled stdin/stdout pipes. Broker, writer and issuer load their respective private keys. The signer command loads only the selected owner, operator or verifier key. These pipes expose no network administration endpoint.

```sh
.venv/bin/python -m tools.android_file_grant_lab serve --fixture "$GRANT_FIXTURE" --role writer
.venv/bin/python -m tools.android_file_grant_lab serve --fixture "$GRANT_FIXTURE" --role broker
.venv/bin/python -m tools.android_file_grant_lab serve --fixture "$GRANT_FIXTURE" --role issuer
```

Each process emits its live epoch first. Commands contain method and arguments with exact field sets. The broker supports ingest, propose, approve, execute, ticket, get, checkpoint, reconcile and reconcile_absent. The writer supports apply, observe, receipt and absence. The issuer supports respond for the finite phone frames. The broker and writer each refuse replay or a changed expected revision. Unknown delivery holds the reservation. Retrieve the writer receipt read-only, then supply separately verified native observations. If a ticket expired without application, a signed absence readback and independent unchanged native effect may close it without another write. An expired access grant can be reconciled as expired_access_denied; that result supplies no evidence of an earlier permitted read.

The Windows bridge in tools/android_file_policy_wire.py accepts only the configured pinned phone, read-authority certificate and bounded frames. It relays frames to the issuer over private pipes. A stalled or stopped issuer cannot leave reusable phone authority. Retain role exits, refusals and every failed connection in the private attempt journal.

## Physical qualification sequence

1. Verify the current installed candidate, pinned TLS peer, original installation proof and file commitment. Start the phone's foreground window and the policy channel. Capture a signed baseline and exact laptop read with tools.android_file_grant_verify. Run three ungranted iPhone requests and retain the external receipt.
2. Present one exact grant for owner consent. Sign the finite owner grant and separate operator approval, reserve and dispatch once, and retain the writer receipt. Use the newly prepared iPhone archive with --expect allowed. Require three complete 4,096-byte reads matching the committed digest. Capture the phone's final path, revision and count, exact laptop control and a separate native stale-reference refusal before exporting the iPhone receipt. Join the raw receipt and signed observations with the read-only verifier. Only then reconcile the broker action.
3. Separately approve one exact revocation at the expected revision. Verify the same iPhone credential now receives three empty 403s. Capture the phone decision and laptop continuity. Explicitly probe the retired grant reference using the verifier's transport and the named client's test certificate. Label that probe as originating on the trusted Windows verifier. Retain any bytes already in flight and independently measured dispatch-to-denial time. After independent verification, close the revocation action.
4. Separately approve recovery referencing that verified revocation. Require three exact iPhone reads and continued laptop access. Reusing the original grant reference must still fail. Preserve distinct grant, revocation and recovery IDs and all native/client observations.
5. Exercise absent, forged, stale, wrong-owner/client/resource approvals, concurrent writes and read/revoke overlap, lost acknowledgment, restart and authority loss. Missing or conflicting evidence keeps the result unknown. Retain every refusal, timeout and continuity failure. The full two-cycle cohorts and lifecycle protocol remain component 1.3.

The iPhone archive preserves the existing private credential and pinned phone leaf. The default command expects denial. Use --expect allowed only for the explicitly granted and recovered phases. The client stores response length and SHA-256, never file contents. Both phases use actual TLS EOF accounting. Transfer the updated archive privately and preserve each raw JSONL receipt. The read-only verification tool requires three matching external records, the phone's final path and counter delta, exact sibling bytes, the approved revision and a denied retired reference. Independent device clocks support no cross-clock latency claim. Use source-local monotonic measurements for the revocation checkpoint.

Stopping the foreground phone check closes its owned sockets. Retiring the host role processes closes the policy channel and prevents new protected reads. Preserve the private evidence before removing client archives and retiring the fixture. Ordinary uninstall removes the test file and installation keys and requires owner direction. Standard Linux portability, independently administered custody and native managed-app requirements keep their existing gates.
