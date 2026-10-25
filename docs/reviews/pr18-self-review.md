# PR18 self-review

Author assessment, not independent approval. Initial implementation `7074bee`,
final production source `271cc66`;
base `52482ac`. Designated DeepSeek review of the final pushed head is required.

- Runtime proposals retain the closed broker schema, registered family/epoch,
  actual signed evidence and independent operator approval. A second signature
  check at dispatch binds stored approvals to request, policy and freshness.
- Supervisor constructor inputs are trusted owner registrations. Before dispatch
  and again in the native stop path, exact owned identity, immutable configuration,
  current generation and permitted controlled-agent slot are checked. No host
  PID, arbitrary Docker operation, creation or remote process handle is exposed.
- The broker durably claims execution, revokes the expected epoch, then performs
  the finite stop. A missing dependency/receipt does not become a successful
  outcome. Fresh reconciliation combines native API/database/Vault and actual
  exited/PID-zero observations. A live restarted container invalidates current
  verification; historical journal records remain intact.
- Remote neutralization never asserts process termination. The native fixture
  uses a separate real TLS client process with increasing request heartbeats;
  only fixture cleanup owns its process handle, after outcome observations.
- Quarantine uses a verified stop inside the existing network-less confinement.
  Cancellation remains native family/stream revocation, with existing session
  regression coverage; no new arbitrary cancellation interface was invented.
- PR17 follow-ups N1/N2/N3/O2 are implemented: stale state, stored-approval checks,
  separate Treasury domain/key and A/B user/service verifier scope. Other native
  identities stay unsupported/fail closed. O3/O4 are bounded JSON rejection and
  policy-derived evidence age. Public mutable owner configuration and verifier
  lock/timeout availability remain PR20/FW-18 work.
- 194 unit tests passed. The reduced exploratory run passed 21 native checks,
  2 local stops, 2 remote outcomes and 5 benign reads, with exact cleanup. This
  run is retained, labelled exploratory and is not the 100/100/500 cohort.
  Full committed-source run at `7074bee` passed 21 checks: 100/100 local
  stops, 100/100 remote outcomes, 500/500 exact benign reads. Local dispatch
  p95 2600.375 ms/max 2630.958 ms; trigger p95 2848.291 ms/max 2882.324 ms;
  remote trigger p95 366.155 ms/max 464.830 ms. All five quantitative component
  checks passed and all three owned fixtures were cleaned. The later `921ff4b`
  changes only the native probe, adding an actual dispatch-time checkpoint
  outage after revocation; production and unit-test source are unchanged.
  Its 26-check reduced run passed. Treasury (46), broker (33, including
  500 exact benign reads), and session-pressure (44) regressions passed at
  `921ff4b`, with verified cleanup. Self-review then caught service-b using
  an ungranted customer endpoint for its fresh denial. `271cc66` selects
  its allowed billing endpoint and adds native service-a/service-b positive
  controls plus detailed failed-stop observations. This change affects the
  service-b branch; the full user cohorts did not exercise that branch.
  The final focused native run passed 30 checks, including service-a and
  service-b 200 positive controls followed by native handle proof and 403
  denials, with verified cleanup. The final 194-test suite passed again.
  The earlier full cohort is not relabelled as executed at the later commit.
  All seven decompressed reports were scanned for known fixture credentials
  and private markers; source hashes and signed broker chains were verified.

Acceptance limits: local custody, WSL2/Desktop only, no live DRONA, incomplete
full benign/admin/Treasury-reader mix, no independent storage, finite journals,
and no complete all-instruction crash reconciliation. The trigger is owner-
enabled decoy engagement, not proof of stolen-token misuse. Full acceptance and
prior failed latency/availability observations remain incomplete; no enforcement
assertion or quantitative target was weakened. FW-19 rollback is unused.
