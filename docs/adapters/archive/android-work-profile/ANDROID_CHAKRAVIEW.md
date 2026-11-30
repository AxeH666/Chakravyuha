# The one-phone live ChakraView demonstration

> **Historical work-profile approach.** Retained for reproduction and evidence.
> The [Stage 1 phone plan](../../ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) tracks current work. The [inbound gateway experiment](../../ANDROID_INBOUND_PROTECTION.md) is also historical.
> This document records the earlier app-based scope and does not direct the current phone setup.

The Android lab uses the existing loopback OperatorAPI, account-scoped
system inventory, signed incident export and System overview and Incident
investigation layouts. Its evidence mode and exact enrollment binding are
pinned by an owner-signed registration. The phone appears in System overview
only after a verified signed admission record. The investigation timeline can
show a refusal before enrollment.

The system uses separate backend, camera observer and broker-evidence sources.
Denied requests remain backend observations until independent camera readback
matches the same request. Package effects are imported from the existing
broker's signed journal and separately supplied checkpoint. An unavailable
or contradictory observation stays unverified. An off-device fixture is
labelled as such and reports no verified handset effects.
[Stage 5 acceptance plan](ANDROID_IMPLEMENTATION_PLAN.md)

## Prepare the signed report

Create the camera fixture using the [admission runbook](ANDROID_ADMISSION.md).
Run the [Vault and remote-capture setup](ANDROID_REMOTE_PHOTO.md). Before
starting the Android HTTPS service, create a private report instance beneath
the repository's `.local` directory.

```sh
PYTHONPATH=. .venv/bin/python tools/android_camera_view.py \
  --directory "$LAB_ANDROID_REPORT" init --camera-fixture "$LAB_FIXTURE"
```

Start the camera HTTPS service with both `--photo-vault-manifest` and
`--android-evidence "$LAB_ANDROID_REPORT"`. The HTTPS service records
admission, scoped uploads and photo requests using only its backend evidence
key. Open the presenter's browser after admission when the system should be
shown in inventory. Opening earlier shows only the admission investigation.
The report updates as signed evidence arrives.

```sh
PYTHONPATH=. .venv/bin/python tools/android_camera_view.py \
  --directory "$LAB_ANDROID_REPORT" show
```

## Demonstrate real effects

1. Pair and qualify the exact handset on the approved private Wi-Fi network.
   Confirm Android 13 or later for the native delegate, supported work-profile
   provisioning, genuine hardware-backed attestation and an independent
   camera-use observer. Preserve existing management and personal content.
   Disconnect debugging before running any outcome checks.
2. Show refusal before enrollment, successful admission and scoped upload.
   Prove the separate positive-control identity can write to the same
   collection whose upload the enrolled phone is denied.
3. Show an approved photo, an authenticated guest's denial, temporary grant
   and successful guest photo, revocation and denial while the guest account
   remains signed in, then a final approved owner photo. Use
   `guest-photo --android-evidence "$LAB_ANDROID_REPORT"` to record grant
   changes. Record the actual native camera-use window for each request.
4. Run [broker suspension and recovery](ANDROID_PACKAGE_CONTAINMENT.md).
   Show an independently witnessed failed camera launch and continued sibling
   usability. Restore only with separate approval and verify another allowed
   photo. Do not reissue an ambiguous native effect.
5. Save the evidence, retire the approved test credentials and stop only
   owned fixtures. Remove a disposable profile only with the owner's
   approval and after verified native restoration or owner cleanup.

The independent observer provides a private JSON document with the exact
`request` ID, `camera` value of `activated` or `idle`, `started_ns`, `observed_ns`
and `evidence_sha256` of a private native observation artifact. Use the
approved camera-use indicator and an observed positive control. The window
must begin before the original request and end after its original terminal
record. Reading or retrying a historical request preserves its time and
cannot refresh its proof. The output exposes only hashes and scoped events. The
observer's signing operation reads command and image state from the camera
database in read-only mode. It does not hold the backend signing key.

```sh
PYTHONPATH=. .venv/bin/python tools/android_camera_view.py \
  --directory "$LAB_ANDROID_REPORT" observe --native-observation "$LAB_OBSERVATION" \
  --native-artifact "$LAB_NATIVE_ARTIFACT"
PYTHONPATH=. .venv/bin/python tools/android_camera_view.py \
  --directory "$LAB_ANDROID_REPORT" broker-event --broker-fixture "$LAB_PACKAGE_FIXTURE" \
  --request "$LAB_PACKAGE_REQUEST" --checkpoint "$LAB_BROKER_CHECKPOINT"
```

The broker checkpoint comes from the broker's `checkpoint` operation after
the recorded native decision. Before the first import, the owner uses
`pin-broker --broker-fixture "$LAB_PACKAGE_FIXTURE"` to bind that exact
broker's public key to this report. Record each package proof before moving to the
next operation. For a previously issued camera command invalidated by
revocation, the backend operator can refresh its persisted state with
`record-photo --request`. This operation does not sign native camera evidence.

Verify an archived report using the owner's independently retained pins and
trusted registration directory. The report file does not supply its own
trusted key or expected source tails.

```sh
PYTHONPATH=. .venv/bin/python tools/android_camera_view.py \
  --directory "$LAB_ANDROID_REPORT" export --report "$LAB_EXPORT" --pins "$LAB_PINS"
PYTHONPATH=. .venv/bin/python tools/android_camera_view.py \
  --directory "$LAB_ANDROID_REPORT" verify-export --report "$LAB_EXPORT" --pins "$LAB_PINS"
```

## Current qualification

The off-device viewer tests use synthetic records to exercise both ChakraView
layouts, account isolation, signed export and fail-closed verification. The
existing Twenty and Paperless captures remain independently verified
historical results. Native Android limits, live physical timing, Wi-Fi
onboarding time and the owner's device permissions await the handset phase.
This host uses WSL NAT. Qualify the phone's reachability before opening the
lab listener to Wi-Fi. Any host-side relay or firewall change requires its
own confirmed, private, exact-scope setup.
