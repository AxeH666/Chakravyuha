# Android connected-device qualification

> **Historical work-profile approach.** Retained for reproduction and evidence.
> The [Stage 1 phone plan](../../ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) tracks current work. The [inbound gateway experiment](../../ANDROID_INBOUND_PROTECTION.md) is also historical.
> This document records the earlier app-based scope and does not direct the current phone setup.

## Final handset checkpoint for this approach

On 28 November 2026, the owner identified an OPPO F21 Pro (CPH2363, Android
14/API 34). Wi-Fi debugging worked. Android reported the approved temporary
work profile active and Test DPC v9.0.12 as its profile owner. No device
owner was reported. Android denied the scoped debugging installer access to
the work profile, the owner's Test DPC installer was disabled, and native
readback confirmed the restriction on unknown-source installs. The signed
camera APK was staged in Downloads and matched its build digest. Package
readback found no installed camera app.

Windows reached the WSL lab listener. A temporary phone-to-Windows probe
observed no connection. The active Windows Public firewall default was
inbound block. Firewall configuration was left intact. The private records
retain the attempted installer and reachability diagnostics. Hardware-backed
admission, native capture, package suspension and recovery remain untested.
These checks occurred before the shift to inbound network protection.

## Earlier qualification plan and status

**Physical qualification: BLOCKED on access to an identified, owner-authorized test handset.** Wi-Fi and USB are candidate connections for the handset compatibility check. Handset support, existing management, package scope, attestation, restriction and recovery remain untested.

The owner approved the [Stage 5 implementation plan](ANDROID_IMPLEMENTATION_PLAN.md)
and requested off-device completion before connecting the handset. Its scope
is one phone, a work-profile camera app, a sibling control and synthetic test
data. The [live runbook](ANDROID_CHAKRAVIEW.md) covers remote photo permission,
revocation and the final ChakraView evidence. The delegate build requires
Android 13 or later. Whole-phone malware posture remains unassessed.

## Qualification access over Wi-Fi or USB

On a compatible Android phone running Android 11 or later, Wireless Debugging
can provide initial diagnostic access if the workstation and phone can reach
each other on the same trusted Wi-Fi network. Pairing requires the owner's
one-time approval on the handset. USB data is the fallback for qualification.
Record the selected method and its observed result on the actual phone.
[Android Wireless Debugging requirements](https://developer.android.com/tools/adb#connect-to-a-device-over-wi-fi)

The diagnostic connection lets us inspect the phone and check compatibility.
Work-profile enrollment establishes management authority separately. An approved
profile owner or delegate carries out the exact-app action after a separately
signed broker grant and operator approval. The implementation plan and
device-specific permissions are required before device changes begin.

### Retained USB discovery and host preparation

On 27 November 2026, Windows reported zero Android/ADB Plug-and-Play matches.
`usbipd list` returned zero Android-named devices and WSL attachments. WSL
exposed no Android/ADB USB product, and both environments had zero ADB listeners.
ADB was absent from the command paths and standard SDK locations checked.
Later, an isolated WSL copy of ADB passed its version check offline. Subsequent
USB discovery found no handset. This history applies to USB discovery and
host preparation. Wireless pairing awaits qualification on the selected device.

## Compatibility and authority

| Check | Evidence required on the selected device |
| --- | --- |
| Physical handset access | Owner identifies their test handset and approves access over supported Wi-Fi pairing or a USB data connection. Record the model, Android release and confirmed connection method. Keep serials and pairing codes out of the shared report. |
| Work profile | Record Android API level and security patch. Verify `FEATURE_MANAGED_USERS` and that managed-profile provisioning is supported and allowed, or verify the identity and authority of an existing approved profile owner. Preserve all existing accounts and management. |
| Device-side authority | Profile owners can suspend packages from API 24. The `DELEGATION_PACKAGE_ACCESS` scope for a writer in the same profile is available from API 26. Verify the exact management app and signer, profile enrollment and tested app package and signer. The package must be installed and eligible for suspension. Require the setter's unsuccessful-package list to be empty. |
| Independent verifier | The separate same-profile reader can use `PackageManager.isPackageSuspended(String)` from API 29. It needs visibility of the exact installed package on versions that filter package queries. Make a fresh foreground launch attempt and check whether the target activity itself resumes. Older API levels require a separately qualified independent readback path. An unavailable package, questionable profile or ambiguous state leaves the result unknown. |
| Enrollment identity | Verify a fresh attestation challenge off-device, the published root and revocation status, hardware security level, verified boot, and the application package and signer. Bind the enrolled key to this work profile and the assigned local service. |

An Android profile owner or delegate can manage multiple eligible packages in
its profile. The proposed connector must enforce the **one signed test package**
allowlist and reject other packages, profile identities and actions. Use a new
disposable work profile on the owner's handset where supported and approved.
An existing enterprise-managed profile requires authorization from its
management owner before it can supply any authority. The supported platform and applicable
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
2. Establish the baseline. An incomplete identity check is refused before access is issued. After verified admission, the test camera app submits a photo of a printed test card to its assigned local collection. A separately authorized control uploads a synthetic marker to the other collection through the same endpoint, and independent backend readback verifies that write. The test camera app's request to that collection is denied, and independent readback confirms zero writes from that request. Pin the sibling app and workflow as positive controls.
3. Require a fresh signed broker grant and separate operator approval for the work-profile package. Bind the action to device enrollment, profile, package and signer. Reject wrong targets, replay and stale or expired evidence. A lost or uncertain response remains pending until independent device-side readback reconciles it.
4. Verify the Android OS reports suspension and a fresh launch attempt fails to resume the test app's own activity. Android can present a system suspension dialog in that attempt. Verify that the sibling app in the same profile can still complete its own expected workflow. Record server-side enforcement and device-side outcomes independently in ChakraView.
5. Use a separate signed recovery action scoped to the same package. Check unsuspension, successful resumption of the test app's own foreground activity and an authorized upload, with continued forbidden-collection denial. Retire only the test artifacts and recheck the authorized boundary.

The next required input is an identified owner-controlled Android test handset,
its Android release and existing work-profile status, and a way to authorize
the diagnostic connection. After read-only compatibility and authority checks,
record the exact package and requested device permissions for the demonstration.
