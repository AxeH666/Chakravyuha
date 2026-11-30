# Work-profile camera containment and recovery

> **Historical work-profile approach.** Retained for reproduction and evidence.
> The [Stage 1 phone plan](../../ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) tracks current work. The [inbound gateway experiment](../../ANDROID_INBOUND_PROTECTION.md) is also historical.
> This document records the earlier app-based scope and does not direct the current phone setup.

Stage 5 component C adapts the existing response broker to one exact
work-profile camera package. The signed operation names are
`suspend_test_package` and `restore_test_package`. The broker requires
an owner grant, independent preflight and separate operator approval.
The writer claims each dispatch durably before asking Android to suspend
or restore the one signed camera APK. A native writer receipt and
separately signed physical observation are required to verify the effect.
[Stage 5 plan](ANDROID_IMPLEMENTATION_PLAN.md) · [Physical qualification](ANDROID_QUALIFICATION.md)

## Build and permissions

Use the same pinned AOSP tools and owner-approved release signer as the
camera APK. Build `delegate` and `observer` into new, private directories.
The delegate uses native Ed25519 verification, available on Android 13
and later. This is a physical qualification floor for this build.

```sh
CHAKRA_ANDROID_COMPONENT=delegate bash tools/build_android_camera.sh \
  "$LAB_SDK" "$LAB_KEYSTORE" .local/android-build/delegate
CHAKRA_ANDROID_COMPONENT=observer bash tools/build_android_camera.sh \
  "$LAB_SDK" "$LAB_KEYSTORE" .local/android-build/observer
```

Install only after the owner approves the identified device, setup path,
profiles and exact apps. The selected profile owner must grant the
`Package access` delegation to the delegate inside the disposable work
profile. Google Test DPC supports this delegation in its Generic delegation
screen. Confirm the exact delegation in the installed release. Use the
native owner-approved work-profile flow. No root or device-wide enrollment is
needed. The observer app receives no delegation. Both apps check that they
are in the work profile. Stop if existing management or handset capabilities
cannot support this boundary.
[Test DPC source and setup](https://github.com/googlesamples/android-testdpc) ·
[Android delegation and suspension](https://developer.android.com/reference/android/app/admin/DevicePolicyManager#DELEGATION_PACKAGE_ACCESS)

The platform grants package access within the managed profile. The writer
restricts its own call to `org.chakravyuh.camera` and checks the installed
signer and expected native state. Keep installation and updates to these
test APKs under the owner's exclusive control during the run. Package
replacement during an action leaves the observed effect unverified.

## Owner-local broker sequence

Use a private directory beneath the repository's `.local` directory.
Keep the owner, operator, broker and independent verifier keys separate.
The writer's private key lives in Android Keystore. The broker configuration
pins the public writer key observed on the handset and reads the existing
camera enrollment through a read-only connection. Initialization pins the
admission database's binding to its owner and control configuration, and the
exact enrolled camera key. Later checks require both pins in a single
database observation. The operator provides the
signed grant and observation artifacts through the owner-local console.
The only input to the delegate's native action path is a signed broker ticket
transferred through the trusted lab operator. The APK itself has no network
permission.

```sh
PYTHONPATH=. .venv/bin/python tools/android_package_lab.py init \
  --camera-fixture "$LAB_FIXTURE" --fixture "$LAB_PACKAGE_FIXTURE"
PYTHONPATH=. .venv/bin/python tools/android_package_lab.py serve \
  --fixture "$LAB_PACKAGE_FIXTURE" --writer-key "$LAB_WRITER_PUBLIC_DER"
```

1. On the phone, input the exact authority JSON emitted by `init`. Prepare
   a writer challenge and capture the public key and nonce. Verify the signer
   of the installed delegate and the exact camera in the work profile.
2. Keep the local broker console open to retain its clock epoch. The owner
   signs the one action, exact binding hash, observed writer nonce and finite
   time window. The independent verifier signs the preflight for the same
   nonce and binding after checking native camera state and sibling usability.
3. Ingest the two signed envelopes, then propose their exact action using
   `action`, `binding_sha256`, `grant_id` and `preflight_id`. The separate
   operator signs the returned request ID, policy ID and approval expiration.
   Approve, execute and obtain that ticket. Transfer it to the delegate
   while its mandate is live. Prefer a prepared artifact exchange to manual
   retyping. A proposal that expires before the broker allocates a ticket
   can be replaced with fresh evidence and authority.
4. Read the delegate's durable signed receipt. Separately read the native
   suspension state in the observer app and try a fresh camera launch.
   Confirm the target's actual activity result and continued sibling
   usability. The launch request returning success is insufficient. The
   independent operator signs this observation and passes both envelopes
   to `reconcile`. The verified state requires both.
5. Repeat with a fresh nonce, separately approved restore and the verified
   restriction request as the recovery parent. Confirm a fresh camera
   launch and authorized test photo after recovery. Recover before ending
   management or retiring the test profile.

The console accepts one JSON record per line with `method` and `arguments`.
Use `ingest` with `envelope`, `propose` with `payload`, `approve` with
`request_id` and `envelope`, `execute` and `ticket` with `request_id`,
then `reconcile` with `request_id`, `receipt` and `observation`.
The signing helper takes the finite JSON value on standard input and
outputs the signed envelope. Available role/event pairs are owner/grant,
operator/approval, and verifier/preflight or verifier/readback.
Exact fields and domains live in
[the broker policy](../../../../chakravyuh/adapters/android_package.py).

The broker issues at most one ticket per action in this fixture. Once a
ticket is allocated, timeout or uncertain delivery holds the original claim.
Read the durable writer receipt and get fresh independent observation to
reconcile. Absent either, keep the claim pending. After the original ticket
expires the owner and verifier check and record the actual native state of
the exact test package. If it needs emergency restoration, the separately
authorized profile owner restores it natively and records owner cleanup.
Retain the old broker journal. Repeat a failed run only in a fresh explicitly
enrolled fixture after that reconciliation and cleanup.
Drain or expire an outstanding ticket before retiring the camera fixture.
The offline ticket remains a capability for its bounded writer window once
delivered. In an emergency the approved profile owner can remove the
delegate's package-access scope, which Android checks at the native writer.

## Qualification boundary

Off-device broker tests cover separate approval, lost or conflicting proof,
recovery authority, retirement fencing and expiry. The first harness run
used a temporary directory outside the repository's private `.local` root.
The existing broker correctly refused it before dispatch. The corrected
harness uses `.local` and leaves the storage rule enabled. Both APKs build
and their signatures verify. Android's actual delegated authority, native
application effects and wireless delivery await the physical handset check.
