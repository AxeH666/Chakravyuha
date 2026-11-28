# Stage 5 — Block an incoming connection to one Android phone

**Scope accepted on 28 November 2026. Documentation only. Gateway and handset
path unqualified. No inbound block has been verified.**
[Owner decision](../../pending_answers.md#28-november-2026--inbound-phone-protection)

## What we want to see

Someone uses another device to reach a service on the OPPO without permission.
Chakravyuh should detect that request, enforce the owner’s approved access rule
and show the attempt and its outcome in ChakraView. The owner should have to
do nothing on the phone during the attempt. An approved device must still
reach the same service. A successful run would cover this one path.

## Equipment we already have

| Available equipment | Proposed job in this test |
| --- | --- |
| OPPO F21 Pro | The protected phone. Join the private test Wi-Fi and run a harmless test service that can report an incoming request. |
| Main Windows laptop | Run Chakravyuh and ChakraView. |
| Second laptop | Candidate to run the private test Wi-Fi and enforce Chakravyuh’s rule. First check its operating system, network connections and ability to keep both test sources on a separate side from the OPPO. |
| iPhone and another Android phone | Candidate approved and unapproved test sources. Both must be able to make a fresh request to the same service. |

The owner has no spare router. The second laptop is a candidate for the gateway
role. Its suitability and the routes from both source devices still need to be
verified. Simply joining all devices to one hotspot can let them reach each
other directly. Both sources must pass through the point Chakravyuh controls.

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

The handset and candidate test devices are available. A qualified gateway, harmless test service,
independent observation path and scoped owner permission for their use are
pending. The current Android result is **NOT TESTED**. Successful proof
would establish prevention of one incoming connection on the enrolled lab
network. Attacks outside that network, attacks inside permitted connections,
whole-phone protection, malware posture and exact-app control have separate
qualification requirements.

The earlier app-based path is archived with its off-device results and
handset setup failures. Its Wi-Fi debugging, temporary Work profile and
failed app installation supply no evidence for this inbound milestone.
Performance optimization remains deferred and locked V1 acceptance is
tracked separately.
[Archived qualification](archive/android-work-profile/ANDROID_QUALIFICATION.md) ·
[Network adapter contract](ARCHITECTURE.md#interfaces-for-subsequent-families) ·
[Consolidation status](CONSOLIDATION_REPORT.md#deployment-and-remaining-stages)
