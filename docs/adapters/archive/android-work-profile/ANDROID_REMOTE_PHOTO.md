# Android lab remote photo authorization

> **Historical work-profile approach.** Retained for reproduction and evidence.
> The [Stage 1 phone plan](../../ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) tracks current work. The [inbound gateway experiment](../../ANDROID_INBOUND_PROTECTION.md) is also historical.
> This document records the earlier app-based scope and does not direct the current phone setup.

Stage 5 component B adds one remote still-photo request for the enrolled work
profile app. The owner opens the app, grants Android camera permission, points
the rear camera at the synthetic card and enables a two-minute session. The
app keeps the camera closed while it waits. Stop, lock and backgrounding end
the local session. No live stream or lock-screen camera path is provided.
[Stage 5 plan](ANDROID_IMPLEMENTATION_PLAN.md) · [Admission and APK build](ANDROID_ADMISSION.md)

## Authorization and evidence

- The workstation has two distinct test identities. The owner can request a
  photo. The guest can sign in and view its status. The fixture owner grants
  and revokes the guest's photo permission locally.
- A fresh, signed command binds one action to the exact enrollment, issuer
  revision, device session and initiating operator. The app validates the
  signature against the separately supplied signing-key fingerprint.
- A separate online claim checks the current permission generation in the
  same SQLite transaction as revocation. A command unclaimed at revocation
  stays ineligible after a later grant. A valid claim starts a bounded
  one-shot operation. The handset anchors the signed remaining time to its
  monotonic clock before the claim request. Its wall clock can only shorten
  the result. A dedicated TLS heartbeat stays active during camera access.
  It rechecks current authority on each pulse. The app requires a fresh pulse
  before opening and firing the shutter. It closes the device once loss is
  detected. A missing first pulse or a lost watch disarms the session. Recovery
  requires a new explicit opt-in and session. Silent failure has a 300 ms
  pulse freshness window and an in-flight
  Camera2 operation can finish before Android processes closure. Physical
  cutoff timing remains unmeasured.
- Each intentional request uses a caller-generated ID scoped to the operator
  and session. Retry or inspect with the same ID after a lost reply. This
  returns the original state, including revocation, without queuing another photo.
- The captured image is re-encoded in memory and uploaded once under that
  exact request. The app requests camera access and has no location,
  microphone or personal-media permission. The read-only database command
  verifies stored bytes and records the command-linked digest. A separate
  observer must verify physical camera access during the handset test.

## Owner-local preparation and demonstration

The owned Vault helper starts a fresh, isolated instance with exact paths.
The provisioner can wrap the photo signing key. The service can decrypt only
its one path. Both authenticate using different mTLS identities and revoke
the short-lived Vault token after use. The phone receives only the public
key and signed commands. Prepare and clean up the Vault instance using the
manifest or project name returned by the helper.

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_android_photo_vault.py prepare
PYTHONPATH=. .venv/bin/python tools/android_camera_setup.py prepare-photo \
  --fixture "$LAB_FIXTURE" --vault-manifest "$LAB_VAULT_MANIFEST"
```

Start the admission service with `--photo-vault-manifest "$LAB_VAULT_MANIFEST"`.
Run the existing app enrollment procedure. Supply the printed photo key
fingerprint to the phone and enable the session. Record the pseudonymous
session ID displayed in the app. Use `request-photo` without a session to
show each identity's sign-in status. With a session it submits the one photo
request. The local owner can change the guest's permission with
`guest-photo {grant,revoke}`.

```sh
LAB_PHOTO_REQUEST="$(.venv/bin/python -c 'import secrets; print(secrets.token_hex(16))')"
PYTHONPATH=. .venv/bin/python tools/android_camera_setup.py request-photo \
  --fixture "$LAB_FIXTURE" --address "$LAB_ADDRESS" --operator owner \
  --session "$LAB_CAMERA_SESSION" --request-id "$LAB_PHOTO_REQUEST"
PYTHONPATH=. .venv/bin/python tools/android_camera_setup.py readback \
  --fixture "$LAB_FIXTURE" --photo-request "$LAB_PHOTO_REQUEST"
```

Run the owner positive control, guest denial, temporary guest grant and
positive control, guest revocation while signed in, and a final owner positive
control. Record the independent camera observer with the request IDs. If the
owner stops the session or the phone leaves the foreground, enable a new session
with explicit permission. Afterward retire the camera fixture, clear the test
keys and stop only the Vault project created for this run.

## Scope of verification

A fresh owned native Vault fixture retrieved the wrapped key through the
photo service's role. A distinct sibling with a valid Vault login received
HTTP 403 for the exact ciphertext and path. The photo service could still
retrieve the matching key after that refusal. Owned Docker resources were
removed. Local application tests cover grant, previously fetched command
revocation, replay, expiry, session closure and one request-bound upload.
Local JVM checks also cover clock skew, delayed claims and stale heartbeats.
Camera activity, wireless reachability and effects on the physical handset remain
unverified.

```sh
.venv/bin/python -m unittest tests.test_android_photo tests.test_android_admission tests.test_authority_clock
PYTHONPATH=. .venv/bin/python tools/qualify_android_photo_vault.py qualify
```
