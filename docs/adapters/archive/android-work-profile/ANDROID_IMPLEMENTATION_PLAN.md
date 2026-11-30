# Stage 5 implementation plan for the one-phone Android demonstration

> **Historical work-profile approach.** Retained for reproduction and evidence.
> The [Stage 1 phone plan](../../ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) tracks current work. The [inbound gateway experiment](../../ANDROID_INBOUND_PROTECTION.md) is also historical.
> This document records the earlier app-based scope and does not direct the current phone setup.

**28 November 2026 · Approved for implementation.** This is the final stage of the
[five-stage consolidation](../../../../IMPLEMENTATION_PLAN.md#product-consolidation--registered-systems-in-the-operator-api).
The owner directed us to finish development and off-device checks before
connecting the phone. Physical compatibility and management authority remain
unverified. Pairing, profile provisioning and device actions require
permission for the identified handset and scope.

## The demonstration in plain language

Use the owner's Android phone as a stand-in for one connected camera. The
owner opens the test app in a work profile and explicitly enables a short test
session. The phone points at a printed test card. The camera stays closed
until an approved request arrives from the workstation.

1. The owner requests one photo. The phone takes it, and an independent
   readback confirms it reached the assigned test collection.
2. A second test account can sign in but lacks permission to take a photo.
   It sends the same request. The request is refused, and a separate observer
   verifies that the phone's camera stayed closed.
3. Temporarily give that test account permission and prove it can take a
   photo. Revoke its permission while its sign-in is still valid. The same
   request now fails, the camera stays closed, and the owner's next request
   still works.
4. With separate approvals, suspend and restore only the camera app. Verify
   that it cannot open during suspension, that a sibling work-profile app
   keeps working, and that an approved photo request succeeds after recovery.

The test models unauthorized use of a camera function through a remote
control account. The FTC's Ring case documents attackers using compromised
accounts to access live video and, in some cases, camera controls. The
demonstration uses a harmless test account, one still photo per approved
request, and synthetic data. Its coverage is the test app's remote photo path
on the owned handset. [FTC Ring case](https://www.ftc.gov/news-events/news/press-releases/2023/05/ftc-says-ring-employees-illegally-surveilled-customers-failed-stop-hackers-taking-control-users)

The existing workstation runs ChakraView and a local service with two
synthetic collections. The enrolled camera app can upload only to its own
collection. Camera command permission and upload permission are separate.

Use a disposable test work profile if the phone supports it and the owner
approves creating it. The approved work profile contains the test apps, keys
and pictures. Limit camera use to the test card. Keep the test app without
location, microphone or personal media permissions. Evidence contains the
result, relevant hashes and pseudonymous IDs. Keep personal app inventory,
accounts, contacts, messages, gallery photos and identifiers outside the
collection scope.
Preserve existing profiles and management. [Android work-profile separation](https://developer.android.com/work/guide#work-profiles)

The owner removed WhatsApp from this plan and deferred fleet monitoring and
cross-system ontology. Whole-phone malware and spyware scanning is deferred.
Show **malware posture unassessed**. The admission decision establishes the
identity and scope of one app and the attested device properties checked for
it. The phone stands in for a connected camera in this test. Device vendor and
fleet integration require their own qualification later.
[Owner scope decision](../../../../pending_answers.md#28-november-2026--one-phone-final-stage-scope)

## Gate 0 — Qualify the actual phone first

1. Identify the owned handset and record model, Android release, patch level
   and whether a work profile or enterprise manager already exists. Keep serials
   and other private identifiers in owner-local material only when necessary.
2. With permission, check Wi-Fi pairing on the same trusted lab network. A
   supported Android 11 or later phone can pair wirelessly. Use an approved USB
   data connection as the fallback, and record which method actually passed.
   Limit debugging to qualification and setup. Retire the test pairing when
   setup is complete and qualify the demo with debugging off. USB-only setup
   leaves wireless onboarding unverified.
3. Check support for a work profile and determine who owns its management
   authority. Use the owner's approved disposable profile where possible. The
   native setter must be available to a profile owner or authorized delegate
   for this profile, and the separate reader must be able to observe the exact
   package. Test DPC can qualify the native capability if approved for this
   handset. The broker-mediated outcome requires its own reviewed connector
   and evidence. A managed profile controlled by another organization requires
   its management owner's authorization. Root and device-wide management are
   out of scope. Keep physical qualification blocked if profile-scoped
   authority cannot support the demonstration.
4. Record the device-specific result and exact permitted operations. Confirm
   that the phone can supply a fresh hardware-backed key attestation that meets
   the policy. If a test app installation is required to check this, include it
   in the explicitly permitted qualification steps and keep the result pending
   until the native check passes. Keep physical qualification blocked and
   record the unmet prerequisite if hardware attestation, safe profile
   ownership or independent readback is unavailable. Use the
   [qualification record](ANDROID_QUALIFICATION.md) for the API floors,
   expected receipts and retained USB discovery history.
5. With permission for the test camera, qualify still capture on the actual
   device in a visible, unlocked foreground session. Keep the camera idle
   without a live preview between requests. Qualify a camera-open observation
   independent of the app and broker, with debugging off for the live run.
   On a compatible handset, record the Android camera-use indicator and
   app attribution from System UI using a separate observer. Check that it
   reliably detects a one-shot positive control before and after the denied
   attempts. Run one request at a time from a verified idle baseline and
   correlate the independent observer's signed record and backend readback
   with each request's bounded observation window. If the observation cannot
   establish the physical outcome, report camera access as unknown and keep
   the live protection gate open.

[Android wireless access](https://developer.android.com/tools/adb#connect-to-a-device-over-wi-fi) ·
[Work-profile provisioning](https://developer.android.com/work/dpc/build-dpc#create_a_work_profile) ·
[Android package suspension](https://developer.android.com/work/dpc/security#disable-access-to-apps) ·
[Hardware attestation verification](https://developer.android.com/privacy-and-security/security-key-attestation) ·
[Android camera-use indicators](https://source.android.com/docs/core/permissions/privacy-indicators)

## Implementation sequence after approval

Close each component with focused checks, independent review of the final
pushed commit and a verified merge before the next component. Reuse the
[adapter contract](../../ARCHITECTURE.md#common-internal-contract) for explicit
authority, signed evidence and independent readback.
[Component A build and qualification](ANDROID_ADMISSION.md) ·
[Component B remote photo qualification](ANDROID_REMOTE_PHOTO.md) ·
[Component C package containment](ANDROID_PACKAGE_CONTAINMENT.md) ·
[Component D ChakraView and evidence](ANDROID_CHAKRAVIEW.md)

| Component | Deliverable and exit check |
| --- | --- |
| **A. Admission and upload** | Create the test camera app and the two-collection lab endpoint. On a private lab link expose only the bounded HTTPS admission and upload service to the phone. The pre-enrollment route issues a fresh, single-use challenge and accepts bounded proof. An off-phone verifier checks the trusted attestation chain and revocation status, verified boot, hardware-backed key, exact app package and signer, fresh challenge and proof of key possession. Bind the attested key to the independently checked owner-approved profile enrollment and revision. Admit only when all required identity checks pass. An unverified app gets no credential or active enrollment and cannot upload. An admitted app gets a short-lived, revocable credential bound to its enrolled key and assigned collection. Enforce that association at the service for each upload. Independently verify the allowed test-card image digest, the other collection's positive control and zero writes from the forbidden camera request. |
| **B. Remote photo authorization and revocation** | Add a single remote operation to take one test photo. Use an authenticated control endpoint on the workstation and keep the phone's connection outbound to the bounded lab service. Separate sign-in from permission to take a photo. Bind that permission and every command to the exact operator, enrollment and revision, work-profile app, foreground test session and action. Verify the native camera effect against valid but unauthorized and revoked identities. Confirm continued access for the owner. |
| **C. Exact-app suspension and recovery** | Add a narrow broker profile and an explicitly approved work-profile connector for suspend and restore. Bind each signed, expiring approval and dispatch to the exact handset enrollment and revision, work profile, package and signer, intended action and evidence. Check authority, expiry and clock continuity before dispatch and again at the writer. Durably claim each action once. The sibling app may serve as a separate read-only verifier if it can inspect the exact package and has a separate identity with no management authority. Otherwise qualify a separate read-only role. Verify Android's suspension state and the target's actual fresh launch result. Verify the sibling's normal workflow at baseline, during the restriction and after recovery. Use a fresh approval for restore. For an unclear or lost reply, hold the claim and reconcile it against fresh independent state. |
| **D. ChakraView and reproduction** | Add a device-specific signed report projection to the existing account-scoped System overview and Incident investigation. The current Docker registration schema covers workloads, networks and storage. Add a minimal, version-validated Android enrollment and report mapping for the exact phone and app. Retain existing viewer contracts and exports. Show failed admission in the investigation record and add the phone to System overview only after verified enrollment. Record command denial separately from independent camera observation. Show capture, upload, revocation, suspension and recovery states only when the matching evidence exists. Finish with a private runbook, a redacted evidence export, recorded failures, and verified cleanup of the test grants and disposable artifacts. |

### Remote photo control

The owner grants Android's normal camera permission to the test app and
explicitly enables a short session on the handset. Locking, backgrounding or
closing the app, ending the session, or losing the trusted service connection
disables capture and invalidates pending requests. The app handles still
photos only. It keeps the camera closed until execution and closes it after the
single capture or error. [Android background camera restrictions](https://developer.android.com/about/versions/pie/android-9.0-changes-all#bg-sensor-access)

The workstation checks permission for each request and issues a signed,
expiring single-use command. The phone verifies its signature, target,
session, deadline and action before claiming it. The final online claim
rechecks the operator's current grant and resolves against the same authority
as revocation. Once revocation commits, an unclaimed command for that operator
cannot execute. Expired, replayed, mismatched or unverifiable commands fail
closed. An action already claimed before revocation may have started. Record
the ordering and reconcile any ambiguous outcome through independent
observation before retrying. Keep signing and operator credentials separate
from the phone's upload credential.

The private key the camera app uses to prove its enrolled identity stays in
Android Keystore. The app release-signing key is separate and stays off the
phone. The owner-controlled workstation keeps the service secrets and approval
keys on the server side under their existing independent boundaries. No
secrets belong in receipts, screenshots or client bundles. The phone receives
the narrowly scoped upload credential. The check endpoint has no route to live
applications, shared management services or Vault administration. The broker
and its independent verifier retain distinct signing identities. DRONA and the
UI consume evidence without device-management authority.
[Android Keystore](https://developer.android.com/privacy-and-security/keystore) · [Vault boundary](../../../vault.md)

Use the existing Vault for server-side Android lab secrets that the service
needs at runtime. Qualify one credential retrieval through the service's
scoped identity and deny the same retrieval from a sibling identity. Keep
service roles separate and their private material off the handset. Reuse the
existing broker and signed evidence mechanisms on their applicable paths.
The integrated seven-layer proof remains the Twenty CRM demonstration.

## Required proof on one phone

| Live check | Evidence required to pass |
| --- | --- |
| Refuse admission | Submit a deliberately incomplete check from the owned handset. The backend records the refusal, independently shows zero issued credentials and zero active enrollments for the attempt, and denies protected upload. A stale or reused challenge and a wrong key, package, signer or profile also refuse. |
| Admit and show one allowed operation | Verify the fresh native attestation, precise approved enrollment and assigned credential. The test-card upload reaches the assigned collection. A distinct readback matches the expected image digest. |
| Deny the other collection | A separately authorized lab control uploads a distinct synthetic marker through the same endpoint for the other collection, and independent readback verifies that write. The same valid camera credential is refused on that endpoint. Independent readback confirms zero writes from the forbidden camera request. |
| Prove the remote path works | In a live opted-in session, an approved operator uses the same command endpoint exercised by the denied attempts. Independent observation confirms camera access and readback confirms one new test-card image. Repeat the positive control after the denials. |
| Block a request from a signed-in account without permission | The second account has a valid session but lacks photo permission. Use the same command and enrolled app. Match the denial to its observation window. The independent observer sees no camera activation and backend readback shows zero new images for the attempt. |
| Block a previously authorized account after revocation | Prove the second test account can take a photo during an explicit grant. Revoke it while its authenticated session remains valid. Check its next request and a previously issued command that remained unclaimed at the time of revocation. Verify no camera activation and no new image for either attempt, and that the owner's capture still works. |
| Refuse invalid or unusable photo commands | Check expired, replayed and wrong-target commands, a closed session, and unavailable authority. Refusal must leave the camera closed. Treat a missing or inconclusive physical observation as unknown. |
| Refuse an unauthorized action | Wrong-target, wrong-action, expired or replayed dispatch and an action without valid approval leave Android state unchanged. Leave conflicting or unavailable verifier evidence pending. |
| Suspend one app and preserve continuity | Approval and exactly one native write are recorded. The setter reports no failed package. The read-only verifier observes suspension and the camera app's own activity fails to resume on a fresh launch. The sibling app and its expected work-profile workflow still work. |
| Restore the same app | A separate signed approval restores the target, the verifier sees unsuspension and the target activity resumes. A permitted upload succeeds and the forbidden collection still refuses access. A lost reply reconciles from the original claim using a fresh independent observation. |
| Show evidence and clean up | Verify the redacted export after cleanup against separately retained trust and checkpoints. End the camera session, revoke the test command grants and retire the upload credential. Verify they no longer authorize commands or uploads. Remove only the test authorizations and artifacts created for the run with the owner's approval. Record the exact source, role keys, checked identities, pass and fail counts, and the prepared host and handset versions. |

Report protected remote photo requests, backend collection access and Android
app suspension as separate results. Android suspension qualifies a fresh launch
restriction for the exact package. Attacks on Android itself, use by other apps
and other device control paths remain outside this demonstration. The broader
status reports retain the locked V1 acceptance gaps and failed performance
measurements. Performance optimization stays deferred. [Consolidation evidence and gaps](../../CONSOLIDATION_REPORT.md)
