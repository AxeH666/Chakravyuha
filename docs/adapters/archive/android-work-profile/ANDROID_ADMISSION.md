# Android lab admission and upload

> **Historical work-profile approach.** Retained for reproduction and evidence.
> The [Stage 1 phone plan](../../ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) tracks current work. The [inbound gateway experiment](../../ANDROID_INBOUND_PROTECTION.md) is also historical.
> This document records the earlier app-based scope and does not direct the current phone setup.

Stage 5 component A builds the opt-in Android onboarding client, the off-device
attestation verifier and the two-collection lab service. The client sends a
synthetic marker in this component. The subsequent remote photo component
adds the approved, foreground camera operation.
[Stage 5 scope and gates](ANDROID_IMPLEMENTATION_PLAN.md)

## Build from a checkout

Use Linux amd64, the repository's Python environment, JDK 21 and Gradle 8.10.
Keep the tool downloads, signer and generated APK in ignored owner-local
storage. The Android build uses AOSP Android 15 prebuilts with pinned artifact
hashes. The verifier uses the upstream Android Key Attestation v0.4 source
with its published trust anchors. The bridge requires fresh Google certificate
status over TLS and refuses software attestation, unlocked boot and a package,
version or signer outside the one-app policy.
[AOSP API 35](https://android.googlesource.com/platform/prebuilts/sdk/+/refs/tags/android-15.0.0_r1/) ·
[Android Key Attestation v0.4](https://github.com/android/keyattestation/releases/tag/v0.4)

```sh
umask 077
mkdir -p .local/android-build
.venv/bin/python tools/prepare_android_aosp.py .local/android-build/sdk
git clone --depth 1 --branch v0.4 https://github.com/android/keyattestation \
  .local/android-build/keyattestation
test "$(git -C .local/android-build/keyattestation rev-parse HEAD)" = \
  '621149c4ebaeeea844d6f43098687c73c4d370a3'
gradle --no-daemon -p runtime/android/attestation \
  -PandroidAttestationSource="$PWD/.local/android-build/keyattestation" installDist
```

Point `JAVA_HOME` and the front of `PATH` to the checked JDK 21. Create a
new disposable release signer or use the approved lab signer. The scripts
print only public fingerprints and paths. Keep the signer password off the
command line. The APK output directory must be new.

```sh
keytool -genkeypair -storetype PKCS12 -keyalg EC -groupname secp256r1 \
  -keystore .local/android-build/camera-lab.p12 -alias camera-lab \
  -dname 'CN=Chakra Camera Lab' -validity 30
bash tools/build_android_camera.sh .local/android-build/sdk \
  .local/android-build/camera-lab.p12 .local/android-build/camera-apk
```

## Lab boundary

The service binds to an explicit loopback or private IPv4 lab interface. Before
the handset run, qualify reachability on an isolated authorized network, using
the lab certificate pin and the exact IP in its SAN. Read the approved work
profile, exact package and release signer on the device before authorizing
enrollment. An Android attestation alone does not identify the work-profile
instance. The operator compares the nonce and key fingerprint displayed by
the app in that qualified profile before the owner signs the binding.

The setup command expects a new owner-only fixture directory. `LAB_PROFILE`
is the test profile's assigned pseudonymous binding. Use the public
certificate fingerprint printed by the APK signer as `LAB_SIGNER`. Select
the actual approved lab address as `LAB_ADDRESS`.

```sh
PYTHONPATH=. .venv/bin/python tools/android_camera_setup.py init \
  --fixture .local/android-build/fixture --address "$LAB_ADDRESS" \
  --profile "$LAB_PROFILE" --package org.chakravyuh.camera --signer "$LAB_SIGNER"
PYTHONPATH=. .venv/bin/python tools/android_camera_lab.py \
  --fixture .local/android-build/fixture --bind "$LAB_ADDRESS" --port 9443 \
  --attestation-verifier runtime/android/attestation/build/install/chakravyuh-android-attestation/bin/chakravyuh-android-attestation
```

Enter the exact HTTPS origin and displayed lab certificate fingerprint in
the app. **Prepare enrollment** generates the Android Keystore key. After
independently checking the app's displayed nonce and key fingerprint, the
owner signs the enrollment with `tools/android_camera_setup.py approve`.
Pass the same fixture path with `--nonce`, `--key-sha256` and
`--expires-ns` from the prepared challenge. **Finish enrollment** completes
the attestation. The server issues one ten-minute upload credential. Upload
requires the matching private key and a fresh one-use nonce. The server
restricts writes to the credential's exact collection. A separate
owner-configured test identity uses the same upload endpoint for the other
collection.

Run the phone app's normal marker upload first. For the other collection,
have the control operator upload a distinct, synthetic JPEG using the
fixture's separate identity. The phone's **Try the other lab collection**
button sends a correctly signed upload with the enrolled phone key. It
displays the refused request ID. Read back the control receipt and the camera
request through the read-only database connection without returning image
contents. Confirm that the control marker is present and the denied request
is absent.

```sh
PYTHONPATH=. .venv/bin/python tools/android_camera_setup.py control \
  --fixture .local/android-build/fixture --address "$LAB_ADDRESS" \
  --synthetic-marker "$LAB_CONTROL_JPEG"
PYTHONPATH=. .venv/bin/python tools/android_camera_setup.py readback \
  --fixture .local/android-build/fixture --request "$LAB_REQUEST_ID"
```

Retire the fixture before tearing down the service. Retirement permanently
fences pending attestation and both upload roles across restart. The retired
database remains available for read-only evidence. If the app or service
restarts during an active run, retire the old fixture, clear the app's lab
keys with its cleanup button, and create a fresh fixture with new grants.

```sh
PYTHONPATH=. .venv/bin/python tools/android_camera_setup.py retire \
  --fixture .local/android-build/fixture
```

## Off-device verification

```sh
.venv/bin/python -m unittest tests.test_android_admission tests.test_authority_clock
```

The tests use a synthetic attestation/key role to check enrollment binding,
expiry, replay, TLS endpoint handling, scoped writes and readback. Native
Android attestation, Wi-Fi reachability and exact work-profile authority on the
owner's handset require the physical qualification. The app carries no camera
permission in this component.
