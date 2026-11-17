# Juice Shop live DRONA self-review — 17 November 2026

One component: explicit live-provider mode for the existing Juice Shop runner and
ChakraView radar. Default offline behavior remains available. No change to broker
policy, operator approval requirements, guard registry, authorization, Vault,
containment adapters or existing historical signed artifacts.

The new adapter reuses the owner-selected private configuration, ledger, cost
reservation, receipt writer, evaluation lease, transport deadline and worker
cleanup. Preflight makes no provider call. A single invocation permits one trial
and one assessment, with failures charged and no automatic retry or provider
fallback. Existing pending/halt/aggregate caps are preserved. Owner authorized
paid calls and answered "no limit, make it work"; the implementation nevertheless
retains the existing finite aggregate ledger ceiling.

Live-only native 200/403 positive/negative authorization controls support the
existing signed target-observation format. The Treasury event, verified native
foothold, actual runner-relay attestation and target mapping provide context;
only family-bound Treasury evidence authorizes a broker proposal. A live output
secret scan must complete with zero known secret matches before proposal.
Non-actionable, missing, rejected or unverified model output is retained and
stops the action chain. No forced containment recommendation is implemented.

Radar live labels require a matching one-attempt HTTP-200 receipt, provider
response, worker cleanup, accepted analysis and zero-match scan. Failed live
attempts stay unverified. Original signed context remains canonical JSON text.
Tests exposed a producer-reference aliasing defect in the observer; captured
facts are now detached before signing, so later caller mutations cannot rewrite
prior signed entries. The initial failed test is retained in the development
record; no paid attempt was made during it.

Focused verification: 83 tests PASS after the second correction; JS syntax and
diff checks PASS. Exhibition regressions (47) PASS. Independent exact-head review
follows before any paid recording. The old successful video was renamed
`CHAKRAVYUH_OLD_Without_Live_DRONA_Offline_Fixture_2026-11-17.mkv`; SHA-256 remains
`cb3066b2aa6f0de99396a54f596034a71f0a7ca49e8a058f99258d6365603ebd`.

Live model behavior remains untested for this new runner until the authorized
recorded call. A review-only recommendation is valid model output and cannot be
relabelled containment. Synthetic approval, declared foothold, relay transport,
local custody and standard Linux limits remain explicit; V1 stays incomplete.

Initial independent review BLOCKED `84be482` on unsafe provider text reaching the
signed observer/UI after scan rejection. Corrected: nonzero/unknown scans return
fixed public unavailable text and empty recommendations/evidence; full rejected
output stays private. Regression checks use actual observer capture and view,
not merely the returned analysis dict. Requested-live mode is now recorded before
preflight, and absent/unverified analyses cannot be relabelled offline. Paid
accounting remains explicitly unresolved if assessment does not return a receipt.
No paid call has occurred during implementation or review.

Second independent review BLOCKED `37f9c7f` on the remaining publication branch:
a zero-match scan with an unverified receipt still returned the provider narrative
and recommendations, which were signed and displayed. Corrected at the signing
boundary: `assess` withholds text whenever the receipt is unverified, and
`projection` replaces unverified live analysis with fixed unavailable text and
empty recommendations/evidence/requests before signing. Tests now assert the
actual signed `events.json`, `view()` and the signed export contain no unverified
narrative or recommendation. The scan-raising case is tested; `drona` stays
`LIVE_PROVIDER_REQUESTED` until a durable receipt exists. The UI distinguishes
live, unverified and offline labels. No paid call has occurred.
