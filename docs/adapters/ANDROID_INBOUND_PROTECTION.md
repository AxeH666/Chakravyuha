# Stage 5 — Block an incoming connection to one Android phone

**Historical gateway experiment.** “Stage 5” on this page refers to the earlier consolidation proposal. The [current six-stage roadmap](ANDROID_WIRELESS_STAGE_1_PLAN.md#six-stage-progress) puts the Android resource checkpoint in Stage 1. Its on-device result is recorded in the [file receipt](../evidence/android-live-file-baseline.json).

**Scope accepted on 28 November 2026. A real message reached the Android on the private Wi-Fi by 29 November. The physical block remains NOT TESTED.**

[Owner decision](../../pending_answers.md#28-november-2026--inbound-phone-protection)

## What we want to see

Someone uses another device to reach a service on the OPPO without permission.
Chakravyuh should detect that request, enforce the owner’s approved access rule
and show the attempt and its outcome in ChakraView. The owner should have to
do nothing on the phone during the attempt. An approved device must still
reach the same service. A successful run would cover this one path.

## What happened on 29 November

The current setup has one main Windows laptop, one iPhone 15 and one Android. The spare laptop and additional phone from the earlier plan are unavailable. The iPhone sent the request. LocalSend on the Android gave us a harmless way to see whether it arrived.

| Attempt | Observed result |
| --- | --- |
| Home router | Login attempts failed and access was temporarily locked. We could not check its firewall controls. No router settings were changed. |
| Earlier two-laptop setup | The spare laptop could ping the phone. The Windows HTTPS check failed during connection setup and returned no HTTP response. The main laptop's temporary route test also failed to connect to the LocalSend port. The cause is unresolved. No Chakravyuh rule was active. |
| Isolated Docker network | The first request timed out before any rule was applied. The test service saw no request. That setup could not establish a working starting point. Its four test containers and two test networks were removed. |
| Separate Linux test with simulated devices | All six checks passed. Both sources reached the service initially, only the allowed source got through with the rule active, and both got through after removal. The service saw no request from the restricted source during the block. |
| Real iPhone and Android on the laptop's private Wi-Fi | The owner saw the iPhone's LocalSend message arrive. With a filter for the two phones and TCP port 53317, Windows counted 127 packets received and 102 sent on the private adapter. The message was delivered during observation. Monitoring stopped and its filter was removed. |
| Follow-up wireless test | The temporary hotspot stopped before either phone joined. No blocking rule was applied. The test is paused. |

The real-phone observation was recorded against source `b66f928`. The private run folder `.local/physical-path-checks/run-ECBwrk3Q/` holds the physical observation, Windows counters and separate Docker and Linux results. The earlier route and HTTPS failures and the follow-up hotspot closure come from the session. The [archived Android work-profile test](archive/android-work-profile/ANDROID_QUALIFICATION.md#final-handset-checkpoint-for-this-approach) also ended before protection could be tested because Android refused the test app installation.

## What remains for the wireless test

The laptop can see traffic on its private Wi-Fi. We still need to establish where it can enforce a rule on traffic between the two phones. Joining the same Wi-Fi allows the phones to communicate directly. A successful test needs the iPhone's request to cross a point Chakravyuh controls before it reaches the Android.

Use an existing firewall on the gateway if it can apply the exact rule and
report which request it blocked. Chakravyuh makes the access decision and
records the verified result.

Use synthetic data and a harmless service that needs no root or weakened
phone settings. The proposed protection needs no VPN, USB debugging or Android
work profile. Select the test service and how to observe it before the live run.

## Prerequisites before the phone joins

- Identify a dedicated, owner-authorized Wi-Fi network and firewall. Put the
  phone and the requesting test machine on separate segments. The approved
  source and the requesting source must each reach the phone only through
  the enrolled gateway. Qualify the actual path and applicable address
  families. Keep the fixture isolated from public and personal networks.
- Identify and authorize the exact phone, test service, approved and
  unapproved test sources, gateway, policy location and permitted change.
  Confirm that the selected service can independently report its own
  reachability without exposing personal content. A network association
  alone establishes connectivity.
- Verify the gateway's read and write interfaces before implementation
  relies on them. Give the writer access only to the dedicated fixture rule.
  The separate verifier has read-only access. No changes to the shared
  Windows, WSL, Docker or household firewall are implied by this plan.
- Confirm the owner's permission for the selected setup, exact rule and
  reversible recovery. Obtain fresh, separate signed approvals for the
  block and restoration. Approval of the scope and this documentation
  does not grant either action.

## Demonstration and acceptance

| Step | Required observation |
| --- | --- |
| Join and identify | Verify that the enrolled phone is on the protected test segment and the expected gateway is in its inbound path. Measure the Wi-Fi onboarding time during the physical run. |
| Establish a baseline | The harmless test service answers from each test source through the same gateway with the demo rule inactive. Correlate both connections with independent service-side or phone-side observations. |
| Block | The broker checks the signed approval, target binding, expiry and single-use state. The dedicated writer checks the expected current rule state and applies one rule matching the unapproved test source, enrolled phone, transport and test service. |
| Detect and verify | With the rule active, make a fresh request from the unapproved source. Record the observed attempt, its destination and the rule that matched. Independent rule readback and correlated observations before and after the gateway show the attempt was dropped. A fresh approved connection to the same service succeeds. Retain timeouts, discrepancies and failed controls. |
| Recover | A separate signed approval restores the exact baseline rule state. Both test sources can again reach the same test service within the isolated lab. Independently verify restoration and retire the owned test artifacts. |
| Present | System overview shows the connected phone and gateway, with verified coverage restricted to the observed path. Incident investigation shows the inbound attempt, approved change, independent result, approved access and recovery. Missing or conflicting evidence stays unverified. |

Reuse the existing authorization, response broker, signed evidence and
ChakraView contracts. Qualify the gateway's response profile and refuse stale
topology, changed device identity or an unexpected current rule state.
Keep signing material and service credentials behind
their existing protection boundaries. DRONA and the UI have no direct
firewall authority. A writer receipt, firewall log alone or unavailable
endpoint cannot prove the effect. Record the tested source revision and
fixture identity, failed runs, observations and cleanup. Retain only
necessary test connection metadata and result hashes in the shared report.

## Current state and limits

A harmless test service and a working phone-to-phone connection have been observed. Physical blocking remains **NOT TESTED**. No broker-authorized rule, independently verified denial, continued approved access during a block, or restoration has been observed on this path. A successful demonstration would cover one service on the enrolled Wi-Fi. Whole-phone protection, mobile data and other physical devices remain untested.

The earlier app-based path is archived with its off-device results and
handset setup failures. Its Wi-Fi debugging, temporary Work profile and
failed app installation supply no evidence for this inbound milestone.
Performance optimization remains deferred and locked V1 acceptance is
tracked separately.
[Archived qualification](archive/android-work-profile/ANDROID_QUALIFICATION.md) ·
[Network adapter contract](ARCHITECTURE.md#interfaces-for-subsequent-families) ·
[Consolidation status](CONSOLIDATION_REPORT.md#deployment-and-remaining-stages)
