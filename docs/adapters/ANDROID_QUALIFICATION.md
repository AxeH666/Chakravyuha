# Android connected-device qualification

**Physical outcome: BLOCKED on access to an identified, owner-authorized test handset.** On 27 November 2026, Windows reported zero present Android/ADB Plug-and-Play matches. `usbipd list` succeeded and returned zero Android-named devices and zero Android-named WSL attachments. WSL exposed no Android/ADB USB product and neither Windows nor WSL had an ADB listener. ADB was absent from the command paths and standard SDK locations checked. These observations establish that the current session has no usable device connection. Handset support, existing management, package scope, attestation, restriction and recovery remain untested. No handset was enrolled or modified.

## Compatibility and authority

| Check | Evidence required on the selected device |
| --- | --- |
| Physical access | Owner identifies the spare handset and connects it using a data-capable USB connection. Record model and Android release, and keep device serials out of the shared report. |
| Work profile | Record Android API level and security patch. Verify `FEATURE_MANAGED_USERS` and that managed-profile provisioning is supported and allowed, or verify the identity and authority of an existing approved profile owner. Preserve all existing accounts and management. |
| Device-side authority | Profile owners can suspend packages from API 24. The `DELEGATION_PACKAGE_ACCESS` scope for a writer in the same profile is available from API 26. Verify the exact management app and signer, profile enrollment and tested app package and signer. The package must be installed and eligible for suspension. Require the setter's unsuccessful-package list to be empty. |
| Independent verifier | The separate same-profile reader can use `PackageManager.isPackageSuspended(String)` from API 29. It needs visibility of the exact installed package on versions that filter package queries. Make a fresh foreground launch attempt and check whether the target activity itself resumes. Older API levels require a separately qualified independent readback path. An unavailable package, questionable profile or ambiguous state leaves the result unknown. |
| Enrollment identity | Verify a fresh attestation challenge off-device, the published root and revocation status, hardware security level, verified boot, and the application package and signer. Bind the enrolled key to this work profile and the assigned local service. |

An Android profile owner or delegate can manage multiple eligible packages in
its profile. The proposed connector must enforce the **one signed test package**
allowlist and reject other packages, profile identities and actions. Use a new
disposable work profile on an owned spare device where supported. An existing
enterprise-managed profile requires authorization from its management owner
before it can supply any authority. The supported platform and applicable
management paths are described by Android. [Work-profile provisioning](https://developer.android.com/work/dpc/build-dpc#create_a_work_profile) · [Package suspension authority](https://developer.android.com/reference/android/app/admin/DevicePolicyManager#setPackagesSuspended(android.content.ComponentName,%20java.lang.String[],%20boolean)) · [Delegated package access](https://developer.android.com/reference/android/app/admin/DevicePolicyManager#DELEGATION_PACKAGE_ACCESS) · [Independent package state API](https://developer.android.com/reference/android/content/pm/PackageManager#isPackageSuspended(java.lang.String)) · [Off-device key attestation](https://developer.android.com/privacy-and-security/security-key-attestation)

The local Android Enterprise Device Policy Controller path is the candidate
for the lab. An owner-operated Test DPC action can exercise native suspension
authority on the selected profile. A reviewed management connector must
verify broker signatures and expiry and enforce single use before invoking
the same Android authority to establish broker-mediated physical containment.
Hosted Android Management API eligibility has not been established for this
project. Google restricts it to specified classes of providers and permitted
uses. [Google's permissible usage](https://developers.google.com/android/management/permissible-usage)

## Ordered demonstration after qualification

1. Obtain explicit owner permission for the identified device and exact test package, including disposable work-profile enrollment, exact-package suspension, separately approved recovery and cleanup of the created test enrollment. Record the approved authority and scope before device changes.
2. Establish the baseline. The enrolled test camera app submits a synthetic image to its assigned local collection. Its request to the forbidden synthetic collection is denied, and independent backend readback confirms zero added documents. Pin the sibling app and workflow as positive controls.
3. Require a fresh signed broker grant and separate operator approval for the work-profile package. Bind the action to device enrollment, profile, package and signer. Reject wrong targets, replay and stale or expired evidence. A lost or uncertain response remains pending until independent device-side readback reconciles it.
4. Verify the Android OS reports suspension and a fresh launch attempt fails to resume the test app's own activity. Android can present a system suspension dialog in that attempt. Verify that the sibling in the same profile and the allowed backend workflow remain available. Record server-side enforcement and device-side outcomes independently in ChakraView.
5. Use a separate signed recovery action scoped to the same package. Check unsuspension, successful resumption of the test app's own foreground activity and an authorized upload, with continued forbidden-collection denial. Retire only the test artifacts and recheck the authorized boundary.

The next required input is an identified owner-controlled Android test handset
with a physical data connection and its existing work-profile status. After
read-only compatibility and authority checks, the exact package and requested
device permissions can be recorded for the demonstration.
