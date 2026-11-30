# First wireless compatibility check

The owner approved the ordinary Android personal profile for this experiment, subject to explicit consent for the presented APK. Their About device screens show OPPO F21 Pro CPH2363, Android 14, ColorOS 14.0, build `CPH2363_14.0.0.3100(EX01C10P02)`. The retained API level is 34. Use the existing private Wi-Fi for the laptop, OPPO and iPhone. Keep the home router and host firewall settings intact.

Builds below are chronological. The physical file baseline used version **1.4 (5)**. Its APK digest, tested revision and measured responses are in the [baseline receipt](../evidence/android-live-file-baseline.json). Follow the [Stage 1 table](ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) for qualification status.

## Package and removal

This package description and the steps immediately below apply to the initial 1.1 compatibility check.

- App label **Chakra Wi-Fi Check**, package `org.chakravyuh.compat`, version 1.1 (2), min API 30 and target 35.
- The owner-local APK is v3 signed. Signer **CN=Owned Android Lab Build**. SHA-256 of the signer certificate is `7a25ee9964a022e1ce91328d62e96dc8b97d0132d85365a800f982ef53982eee`. Verify the separately presented SHA-256 of the actual APK. Re-signing can change its digest.
- Two ordinary manifest permissions are required. INTERNET opens the TLS socket. ACCESS_NETWORK_STATE selects the active Wi-Fi and its private IPv4 address. No runtime permission dialog is expected on Android 14.
- The listener starts only on **Start check**, binds one private Wi-Fi IPv4 address on TCP 45443 and lasts at most five minutes in the foreground. Leaving the Activity, pressing Stop or losing the selected Wi-Fi ends the session. One app-private Keystore TLS key persists until uninstall. The one-session laptop code and small challenge history are memory-only. This key supplies a compatibility TLS identity. Hardware-backed admission still requires real off-device attestation.
- To remove, tap **Stop check**, then long-press the app icon → **App info → Uninstall**. Remove the temporary iPhone LocalSend favorite and delete the APK from phone Downloads. Restore any per-source installer permission temporarily enabled by the owner. The personal-profile app leaves the previous work profile untouched.

## Owner steps after explicit consent

1. Copy the verified APK from Windows Downloads into the OPPO personal Downloads. Use an already working transfer method such as LocalSend, or an ordinary USB file copy if convenient. The test itself uses Wi-Fi. In the personal **Files** app, tap the APK, confirm the label and tap **Install → Open**. If Android offers a per-source installation setting, review the named source before allowing this one install, then restore its previous setting. If an administrator, verifier or device policy blocks it, stop and record the exact notice. Keep Android security checks enabled.
2. Tap **Start check** and leave the OPPO on this screen. It shows its Wi-Fi address, port and public TLS certificate digest. Keep **Show private laptop code** hidden until the laptop prompts. Enter the code only into the local laptop verifier.
3. On the laptop use the supplied Python 3 verifier from the same private network, for example `py -3 "%USERPROFILE%\Downloads\Chakra-WiFi-Check\android_wifi_check.py"` in Windows Command Prompt. Enter the phone's Wi-Fi address. Compare the entire certificate digest on the laptop with the phone. Type **MATCH** only when identical. Reveal the private code on the phone and enter it at the hidden laptop prompt. One run makes five fresh TLS connections and requires a refusal with the wrong code, three exact fresh challenge echoes and refusal of a duplicate. The operator can retain the five redacted JSON result lines. Never share the private code.
4. On the iPhone open **LocalSend → Send → Favorites** (star) **→ Add favorite**. Leave the name blank so LocalSend uses the reply. Enter the Android address and port **45443**. Leave LocalSend encryption enabled and tap **Confirm**. Allow local-network access if iOS asks and you consent. The iPhone should list a new **Chakra-…** name. Compare its complete suffix with **Lookup … answered** on the OPPO. Record both values and the direct request outcome. There is no file to select or send. Remove the test favorite after recording the result. Older clients use the info lookup. LocalSend 1.19 uses a fixed-length JSON POST to the v2 register route. The app discards the sender metadata and returns only the public lookup response. The random label corroborates the observed path. It does not enroll or authenticate the iPhone as a protected-resource principal. If this LocalSend version lacks custom-port favorites, report its version and available controls.
5. Tap **Stop check**. A fresh laptop connection should now fail before any request. Record any timeout, bind error or disagreement at the actual leg. A stopped or unreachable listener provides no verified protection result.

[LocalSend protocol](https://github.com/localsend/protocol) · [Older LocalSend favorite lookup](https://github.com/localsend/localsend/blob/v1.17.0/app/lib/widget/dialogs/favorite_edit_dialog.dart) · [LocalSend 1.19 favorite lookup](https://github.com/localsend/localsend/blob/v1.19.0/app/lib/widget/dialogs/favorite_edit_dialog.dart) · [Stage 1 protocol and progress](ANDROID_WIRELESS_STAGE_1_PLAN.md)

## Reproduction and scope

Use the existing owner-local Android toolchain and signing procedure with the compatibility component selected. The signing store and its password remain private.

```sh
CHAKRA_ANDROID_COMPONENT=compat bash tools/build_android_camera.sh "$ANDROID_SDK_ROOT" "$SIGNING_STORE" "$OUTPUT_DIR" "$PASSWORD_FILE"
"$ANDROID_SDK_ROOT/build-tools/35.0.0/apksigner" verify --verbose --print-certs "$OUTPUT_DIR/compat-lab.apk"
"$ANDROID_SDK_ROOT/build-tools/35.0.0/aapt2" dump permissions "$OUTPUT_DIR/compat-lab.apk"
sha256sum "$OUTPUT_DIR/compat-lab.apk"
.venv/bin/python -m unittest -v tests.test_android_wifi_check
```

Set JAVA_HOME to the pinned lab JDK 21 for the build and the off-device TLS tests. The JVM integration checks run on loopback using the APK's request handler, the actual laptop client and a disposable TLS certificate. The enrolled-device attestation, Android KeyStore handshake, iPhone behavior, app installation and idle/background security properties need separate physical evidence. The resource checkpoint will require an authenticated iPhone client with independent byte measurement. The LocalSend lookup qualifies only the controlled external request. A successful compatibility run is a prerequisite to secure enrollment, file protection and broker integration.

## Physical observations on 30 November

On 1.0 (`f7b71cb`), Windows verified the OPPO certificate over TLS 1.3. All five laptop controls passed. LocalSend on the iPhone displayed HTTP 400 during Favorites discovery. After the 1.1 APK (`68aaaaf`) was provided, the iPhone Favorites screenshot showed the fresh label and the owner checked it against the live OPPO display. One matching request/response pair was observed. Windows independently verified the same OPPO certificate and a wrong-code 403 with zero response bytes. Private observations remain in the owner-local evidence directory.

This establishes a working direct wireless route for a controlled external request and a separately verified laptop connection. The evidence for the iPhone consists of its displayed reply and the owner's comparison. The LocalSend operation has no protected-file permission or independent file-content measurement. Remaining repetitions and the production-path enrollment, access, revocation, continuity, recovery and native management requirements retain their own gates.

The 1.1 successor passed all five main laptop controls. The first connection after the laptop stop prompt still matched the OPPO certificate. After the operator tapped **Stop check**, two fresh Windows connections to the same address and port were refused. The compatibility listener is down. Package uninstall and key deletion have separate evidence requirements. [Redacted physical results](../evidence/android-wireless-compatibility.json)

## One-time hardware identity check

Version **1.2 (3)** adds **Check hardware identity once**. It uses the same personal-profile package, signer, two permissions and removal procedure described above. Use an in-place update so the main laptop can verify the previously observed OPPO TLS certificate. To remove it, long-press **Chakra Wi-Fi Check**, select **Uninstall** and confirm. The iPhone is idle during this check.

After reviewing and consenting to this APK, open it from **Files → Downloads**, tap **Update → Open**, then **Check hardware identity once → Show private laptop code**. Enter the fresh code only in the main laptop's local hidden prompt. Leave the app visible until the laptop reports the result. Tap **Stop check** to close the listener.

The main laptop authenticates the phone's pinned TLS certificate before sending the code and a fresh challenge. Android Keystore creates a temporary signing key. The OPPO returns its certificate chain and a signature binding the challenge to that TLS certificate. The app requests deletion of the temporary key before returning the proof. After an interrupted run it checks for a leftover key at the next start. Native deletion after a crash still requires observation. The existing off-device verifier checks Google's trust anchors and public revocation list, verified locked boot, hardware security levels, app package, signer, minimum version, challenge and key possession. Certificates are processed locally. The verifier fetches the public status list without uploading the chain. Keep codes and raw chains out of logs.

Use the repo Python environment with the existing attestation verifier built using its pinned source and JDK. On WSL set JAVA_HOME to that JDK. Pass the previously verified certificate pin and signer separately. The optional Windows Python executable runs only the Wi-Fi transport on the main laptop. Manual invocation prompts locally for the code.

```sh
.venv/bin/python -m tools.android_hardware_check --address "$PHONE_IP" \
  --tls-pin "$VERIFIED_PHONE_PIN" --apk-signer "$VERIFIED_APK_SIGNER" \
  --verifier "$ATTESTATION_VERIFIER" --windows-python "$NATIVE_WINDOWS_PYTHON"
```

A successful result qualifies a temporary key for this installed build and this challenge. Enrollment requires a separate persistent installation key, owner binding and registration. A refusal or an unavailable verifier leaves hardware identity unverified and grants no access.

## Measured iPhone wireless check

With the OPPO running the existing foreground **Start check**, the iPhone makes three public lookup requests and three paired unauthenticated probe requests. It authenticates the previously checked OPPO leaf certificate on each connection, then records the HTTP result, actual body length and digest. Three distinct response labels corroborate fresh lookups. A connection failure has no HTTP denial status. Only the public diagnostic protocol is exercised. A known 4,096-byte protected-file read, client identity, signed read request and grant lifecycle still require the resource package.

The main laptop prepares a standard-library Python archive from reviewed source and the verified OPPO address and pin:

```sh
.venv/bin/python -m tools.prepare_iphone_wifi_check chakra.pyz --address "$PHONE_IP" --tls-pin "$VERIFIED_PHONE_PIN"
```

Transfer the archive locally to the iPhone. In Files save it in **On My iPhone → a-Shell mini**. Enter `python3 ~/Documents/chakra.pyz` in a-Shell mini while the OPPO is showing its active Wi-Fi address. Allow local network access if prompted. The client saves a new receipt in its working directory and reports its filename. Preserve that receipt for the main laptop. No private pairing code is used. A successful run for this client qualifies the actual iPhone TLS path and measurement of the public response and empty denial. Earlier LocalSend failures and the owner-matched lookup retain their own results.

## Private file and installation key

Version 1.3 (4) uses the existing personal-profile package, signer, Wi-Fi listener and two network permissions. **Prepare private test file** creates one 4,096-byte random fixture in the app's private no-backup directory. The screen displays its local length and SHA-256 after rereading it. Subsequent preparations compare the reread file against its separately stored initial commitment and the operator can compare the main laptop receipt. A failed or interrupted first key generation can resume in place. A missing previously committed key fails closed. The app rejects a damaged file and a missing file with an existing key record.

For this mode, the main laptop verifier accepts `--prepare-file` in addition to the hardware-check arguments above. After checking the approved OPPO TLS pin, it sends a fresh challenge with the private on-screen code. The app consumes the one permitted proof request. It rereads the file and signs its length, digest, TLS pin, creation challenge and fresh request challenge with the persistent Android Keystore installation key. The main laptop verifies the hardware attestation, app identity and signature. A reused installation key retains its original attestation challenge and must prove possession for each fresh request. Record whether this particular run created the key. Compare the file digest on the main laptop with the local OPPO display before using it as the expected content.

Only the commitment and proof cross the network. The endpoint has no file download operation in this version. The subsequent owner-signed registration, file-read authority and broker do not accept a preparation receipt as a grant. Long-press **Chakra Wi-Fi Check → Uninstall** to remove the app and its local data. Unenrollment from a later registered system also requires registry retirement. Verify removal separately.

## Owner registration on the main laptop

The local registration ceremony uses the 1.3 preparation mode and existing pinned wireless path. Use the witnessed SHA-256, verified installation-key SHA-256, APK signer and approved TLS certificate from the physical preparation. Create the fixture in a new private directory with a dedicated registry owner key. The key signs only this lab registry. No registry writer or owner key is sent to a phone or exposed over HTTP.

```sh
.venv/bin/python -m tools.android_file_enroll "$FIXTURE" prepare \
  --file-sha256 "$WITNESSED_FILE_HASH" --key-sha256 "$INSTALLATION_KEY_HASH" \
  --apk-signer "$VERIFIED_APK_SIGNER" --tls-pin "$VERIFIED_PHONE_PIN"
.venv/bin/python -m tools.android_file_enroll "$FIXTURE" enroll \
  --address "$PHONE_IP" --windows-python "$NATIVE_WINDOWS_PYTHON" --verifier "$ATTESTATION_VERIFIER"
.venv/bin/python -m tools.android_file_enroll "$FIXTURE" status
```

After the owner approves the exact installation and file, the main laptop issues a fresh in-process invitation. The OPPO must answer it with the previously witnessed key and file. The main laptop rechecks hardware attestation and proof of possession and checks the 120-second deadline inside the existing registry transaction. A process restart discards the pending challenge. Readback verifies the owner's signature on the committed registration. A retry after an uncertain result starts with **status**. The revision-one enrollment can succeed only once for this system ID. Separate client grants and an on-phone enforcement path are still required.

The **retire** subcommand requires explicit confirmation for the current signed registration and preserves its history. Retirement of a registry record alone cannot establish phone-side removal or invalidate an unverified external handle.

## Live private-file baseline with no typed pairing code

Version 1.4 adds a foreground **Start file demo · allow main laptop only** button. The owner-signed APK contains a public fixture binding, the main laptop reader certificate and the public key of the scoped read authority. The private credentials stay on the main laptop. The package, installation key, app-private file, Wi-Fi certificate and two ordinary permissions carry forward from 1.3. Removal is **long-press Chakra Wi-Fi Check → Uninstall**. Retire the separate registration as part of final cleanup.

The button approves registration and temporary baseline reads for that exact laptop and file. It arms a five-minute listener. The OPPO authenticates the laptop using its pinned client certificate before answering a fresh enrollment challenge. The main laptop independently verifies the previous hardware-backed installation key and file digest through the existing registration ceremony. For every file read the OPPO issues a new challenge on the reader's TLS connection. The main laptop verifies the current owner-signed registration under its lifecycle lock and signs the exact binding, registration digest, operation path and challenge with the separate read-authority key. Android checks the signature, foreground session and active network, limits challenge age to 300 ms, and checks the digest of the actual private bytes immediately before release. A missing credential, absent authority, expired proof or changed file cannot yield a successful protected read. Keep uncertain delivery and bytes already in flight explicit.

On this mode only, **GET /probe/{fresh nonce}** is the registered private-file read handler for all clients. The public lookup remains a separate diagnostic. Both clients use the same file handler. The existing iPhone script measures the public lookup and three anonymous file refusals without receiving any new credential. This case demonstrates anonymous access. A separately registered iPhone with an explicit grant, subsequent broker revocation/recovery, background availability and native Android management remain separate gates.

Using an already prepared local file-enrollment fixture, run `python -m tools.android_live_file "$FIXTURE" prepare` once with the repo Python to provision the distinct demo keys and two-day reader certificate. Build the compatibility app with `CHAKRA_ANDROID_DEMO_CONFIG="$FIXTURE/file-demo/demo.properties"`. Package only that public config file. Set JAVA_HOME to the attestation JDK and run:

```sh
.venv/bin/python -m tools.android_live_file "$FIXTURE" run --address "$PHONE_IP" \
  --verifier "$ATTESTATION_VERIFIER" --windows-python "$NATIVE_WINDOWS_PYTHON"
```

The runner waits for the owner’s tap. It checks a complete authorized file download against the original witnessed digest. When the OPPO reports delivery, run the existing `python3 chakra.pyz` on the iPhone. The runner checks the OPPO's anonymous refusal counter and verifies another independent laptop read. Preserve the external iPhone measurement as well as the laptop's private JSONL journal. A timeout or an uncollected iPhone result leaves the respective outcome incomplete. **Stop check** closes this session. No private pairing code is typed.
