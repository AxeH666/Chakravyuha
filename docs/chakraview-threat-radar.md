# ChakraView Juice Shop threat radar

> For the source-pinned PA-29 presentation and the current checkout walkthrough, see
> [README](../README.md#start-here). The instructions and evidence below
> describe their named component flow. The frozen Juice Shop acceptance and
> the operator presentation retain separate qualification records.

This read-only integration uses the PR #95 runner and the existing authenticated
ChakraView interface. No enforcement, broker policy, approval rules or signed
source schemas change. Zero provider calls; no video recording.

## Run the dashboard and native demo together

From a clean committed checkout with the existing Docker Desktop engine and
pinned images available:

```sh
umask 077
.venv/bin/python -m chakravyuh.radar_demo \
  --proof-record docs/evidence/seven-layer-proof-tour.json \
  --proof-record-sha256 43374ba92ae06a9e06fd4b37e521b279ea3714494e35538d22abe3161cfcebad
```

The pin above identifies the canonical JSON of the reviewed historical proof
record. Obtain a replacement record's pin from its separately verified release
evidence before launch. Without a matching pin, ChakraView labels the attachment
as unverified and leaves the remote outcome unknown. A matching pin identifies
the historical record, whose individual claims retain their recorded scope.

1. Open the printed `endpoint` in your browser. The server uses a temporary local
   CA and TLS 1.3 on loopback. Trust the printed CA locally, or use your browser's
   local certificate exception for this exact localhost endpoint.
2. Read the printed `credentials` file locally and paste its viewer token into
   **Connect**. It is valid for one hour, held in tab memory and never in a URL.
   Do not share the token. The Seven-Layer View starts with no threat markers.
3. Press Enter in the launching terminal. Juice Shop starts in its own guarded
   fixture. The dashboard refreshes evidence every two seconds. Click a numbered
   marker or event row to inspect its recorded facts, signature provenance and
   evidence SHA-256. `T` is the declared foothold's current recorded state.
4. The existing containment action stops the exact registered Juice Shop container.
   The sibling and legitimate workflow are checked before/after. The runner then
   verifies cleanup of its owned containers and networks. The dashboard changes to
   **VERIFIED_HISTORICAL_REPLAY** and remains open. Ctrl-C closes the dashboard.

Use `--start` to begin immediately or `--port PORT` for a chosen free local port.
No provider credentials are needed. Existing dashboard processes are not stopped.
Native setup/probes can take several minutes; a quiet interval is not an attack.

## Live and replay meanings

- **LIVE_CAPTURE:** this launch is collecting fresh native evidence. A marker
  appears only after the corresponding observation is recorded. It is not a
  network sensor or continuous protection guarantee.
- **VERIFIED_HISTORICAL_REPLAY:** signatures, chain and owner-pinned checkpoint
  verified for recorded facts. Finished captures switch to this label after
  cleanup. Partial captures remain explicitly **incomplete**, with no inferred
  containment. Replay does not start Docker or execute actions.
- **DRONA:** recorded offline fixture output; zero live/paid model calls. Analysis
  alone has no authority. The dashboard displays accepted recommendations and
  broker states separately.
- **Approval:** the PR #95 runner's synthetic local operator signature, not a
  human approval. The dashboard is viewer-only and cannot approve or execute.
- **Foothold:** declared controlled `docker exec` probe, not detection of an
  exploit. Treasury transport is runner-relayed. Ring positions identify
  defensive functions; they do not assert traversal through seven boundaries.

Keep the printed `evidence`, `public_key` and `checkpoint` paths. Reopen later:

```sh
.venv/bin/python -m chakravyuh.radar_demo \
  --replay /absolute/path/to/capture \
  --public-key /absolute/path/to/observer.pub \
  --checkpoint /absolute/path/to/checkpoint.json
```

All paths must be private owner-controlled files under repository `.local`.
Preserve the observer key and final signed checkpoint separately to detect
rollback. Local files are not independent custody. No arbitrary upload, path,
execution or event-ingestion endpoint is added to ChakraView.

## Evidence and limits

The runner signs a bounded observation chain at eight measured boundaries in the
default model mode, and nine in the policy mode (the extra `policy_trigger`
stage). Its
Treasury event and broker journal signatures are checked before recording those
stages and retained inside the signed observations. Native facts are attributed
to the local runner observer, not recast as independently signed Docker receipts.
Original PR #95 result artifacts remain unchanged. Full raw native output and
failures stay private; exports contain bounded signed facts, no access tokens.

Only functions observed by this demo receive ring states: confinement (4),
egress (2), Treasury (1), and revocation after verified containment (6). Layers
3, 5 and 7 stay UNKNOWN here; no full seven-layer qualification is implied.
A failed trial cannot mark the foothold verified. Missing, modified or truncated
capture data removes displayed claims. Endpoint unavailability clears claims on
the next refresh; a browser disconnected from its server is not a live monitor.

Standard Linux portability and independent custody remain NOT TESTED. The PR #95
transient guard-snapshot timeout remains a retained limitation. V1 acceptance is
INCOMPLETE. See [third-party containment](thirdparty-containment.md) for the full
claim limits and earlier failed-run denominators.

Focused verification:

```sh
.venv/bin/python -m unittest tests.test_threat_radar tests.test_dashboard tests.test_exhibition_thirdparty tests.test_thirdparty_analysis
.venv/bin/python -m chakravyuh.radar_probe
```

The probe launches Chromium and a real native Juice Shop run, compares UI marker
IDs with verified captured event digests, checks live progression, offline and
approval labels, native stop/continuity/cleanup, mobile layout and fail-closed
source handling. It retains private screenshots and results, and records no video.

Exports use the current launch's separately printed `report_key` public key for
the report wrapper, and the retained `public_key` plus pinned checkpoint for the
original observer chain. Replay signs a fresh report wrapper without re-signing
or replacing source observations. Exact signed supporting envelopes are supplied
as canonical JSON text so browser number conversion cannot alter signed integers.

## Verification contract v2

A projected success is now a join, not a restatement of the runner's own claim.
`chakravyuh.threat_radar.VERIFICATION_CONTRACT_VERSION` is `2`.

For the `policy_trigger` stage the observer verifies the signed Treasury and
foothold envelopes itself and derives both trigger digests from those bytes. The
decision's `treasury_evidence_id` and `foothold_evidence_sha256` must equal the
derived values, so a decision that merely repeats an already-copied digest cannot
qualify.

For the `verification` stage a claim is `verified` only when all of the following
hold, and otherwise it is recorded as `unknown` with `unverified_reasons`:

- the signed broker journal chain verifies under the broker key carried in the
  observer-signed capture (the pin is the observer signature; this is not an
  independent broker-key pin);
- the terminal entry is `verified` for the selected request, under the active
  policy ID, and that request has `requested`, `approved` and `executing`
  entries in sequence with no `denied`;
- the terminal detail equals the runner's recorded result, including the bound
  family, instance and target generation recorded on the executing and verified
  transitions;
- the registered target instance matches the journal and the native observation;
- every check name for the recognized trigger/analysis mode is present with a
  literal `true`, no unrecognized name is present, and none is false.

The recognized vocabularies are `VERIFICATION_CORE_CHECKS` plus
`VERIFICATION_MODE_CHECKS` for `(policy|model, OFFLINE_FIXTURE|LIVE_PROVIDER)`.
`drona_recommended_review_only` is an accepted optional check. Version 2 adds
the five bounded-rehearsal checks: every scheduled ordinary-workflow slot is
accounted for, at least 60 ordinary requests were attempted, the measured lead
and tail are at least 30 seconds each, at least one ordinary request overlapped
the action, no ordinary request failed unexpectedly, and the nearest-rank p95 is
at most one second. A missing journal,
a validly signed contradictory journal, a source substitution, an unknown
vocabulary, a mismatched instance or generation, or an absent analysis all block
the integrated claim while the supported partial facts stay visible under
`facts.claim`.

Captures written before this contract keep their original signed bytes and their
original export, but the view labels their `policy_trigger` and `verification`
events `unknown` with a legacy qualifier and lists them in
`radar.legacy_stages`. The compatibility rule is additive: a new check name or a
changed meaning requires a new `VERIFICATION_CONTRACT_VERSION`, and older
captures are never re-signed or retroactively upgraded.

The retained `c722815` contain-first capture predates this contract. It still
replays and exports with its original signed bytes; the view now marks its
`policy_trigger` and `verification` events as an unverified legacy claim. The
`docs/evidence/contain-first-radar-summary.json` file is the original summary
and is intentionally unchanged.


## Verified result — 16 November 2026

Corrected source `a171ed2`: 30/30 native checks, 18/18 Chromium checks, 54 focused
tests and 47 exhibition regressions PASS. A separate reviewer independently
verified the replay UI and exported signatures in Chromium (15/15 checks).
Both native attempts are retained: the earlier source passed 30/30 native and
17/17 browser checks. Both cleaned every owned fixture. The retained reviewer
navigation-wait harness failure is documented separately from product results.
See the [redacted evidence summary](evidence/chakraview-threat-radar-summary.json)
and [PR #96](https://github.com/AxeH666/Chakravyuha/pull/96) for final review/merge.

## Explicit live DRONA mode

The default remains the offline fixture. With owner approval for the provider,
redacted data handling and usage budget, select an existing private provider
ledger explicitly:

```sh
.venv/bin/python -m chakravyuh.radar_demo --live-root /absolute/repository/.local/drona/sarvam
```

One invocation permits one trial and at most one paid attempt. The existing
ledger/key/configuration and aggregate ceilings remain authoritative; pending or
halted accounting blocks dispatch. Failures and non-actionable recommendations
are retained. There is no automatic retry, offline fallback or forced model
recommendation. Missing or rejected live output stops the action chain.

The model receives redacted signed Treasury, native foothold/relay facts and an
owner-registered target mapping. A live-only positive/cross-scope authorization
precondition must observe 200/403 before dispatch. No secrets or raw logs enter
the request. The response is checked against known synthetic secrets before any
model recommendation reaches the existing broker.

The radar marks live analysis only when the local observer's signed record
includes the one-attempt receipt, HTTP 200, confirmed provider response, worker
cleanup, accepted analysis schema and completed zero-match output secret scan.
It distinguishes failed live attempts from offline fixtures. Recommendations,
broker decisions, synthetic operator approval and verified native effects stay
separate. A completed live capture becomes historical; one live call does not
close the full live-model acceptance gates.

## Live DRONA recording — 17 November 2026

One owner-authorized live call ran on reviewed source
`13115a36555f629743b4bb902c041f26f12543d3` (attempt 218, HTTP 200). The receipt
was verified, the worker cleaned up, the zero-match output secret scan passed and
the signed capture recorded live analysis. The model returned
`request_routing_review`, a **review-only** recommendation. The runner therefore
refused to build a broker request and raised
`RuntimeFailure: no actionable broker request was produced; recommendation retained`.

Consequences, stated plainly:

- **No containment was dispatched.** No broker decision, no synthetic operator
  approval and no native stop occurred. This recording is a live-analysis
  demonstration, not a containment demonstration.
- The receipt and live analysis were verified; the model's narrative was retained
  in the signed local capture and served to the authenticated local dashboard, and
  it is **not published in the repository**. It remains **unverified** (the signed
  evidence records `narrative_verified: false`, a standing caveat applied to live
  model text rather than a per-run result). It was not forced, retried or replaced
  to manufacture an actionable recommendation.
- Provider-reported usage was 1,495 prompt / 720 completion tokens. Cost was
  756,985 nano-USD, rate-derived from that provider-reported usage, against an
  8,000,000 nano-USD reservation; the reservation was not refunded. This is
  **not verified billing**. The ledger recorded 218 attempts, 1,744,000,000
  nano-USD reserved and no halt.
- Both run instances left zero owned containers/networks; cleanup errors were
  empty. The full 30-check native containment cohort was not executed because the
  action chain stopped before dispatch; the two applicable native checks
  (cleanup, source revision) passed.

The recording is `CHAKRAVYUH_NEW_With_Live_DRONA_AnalysisOnly_2026-11-17.mkv`
(1920×1080, 30 FPS, 80.866 s, full decode PASS, SHA-256
`e669197477eedb431a5bf22cf87eea498a3a270733a496914e32c93731d323ce`). The name
carries `AnalysisOnly` because containment was not dispatched. The earlier
`CHAKRAVYUH_OLD_Without_Live_DRONA_Offline_Fixture_2026-11-17.mkv` remains the
offline-fixture recording and is not live inference. See the
[redacted evidence summary](evidence/juice-shop-live-drona-recording-summary.json)
and the [second independent review](reviews/juice-shop-live-drona-second-independent-review.md).
The first review's BLOCKED round is retained in
[its own record](reviews/juice-shop-live-drona-initial-independent-review.md), and
the [final-head review](reviews/juice-shop-live-drona-final-head-independent-review.md)
covers the recording delta at `32cb427` and the corrected head `56cf5aa`.

Standard Linux portability, independent custody and live-model output quality
beyond this single call remain NOT TESTED. Full v1.0 acceptance is INCOMPLETE.

## Contain-first policy mode — 18 November 2026

The dashboard can also show the deterministic contain-first path from PR #98.
The following command uses the labelled offline `review_only` fixture and makes
zero provider calls:

```sh
umask 077
.venv/bin/python -m chakravyuh.radar_demo --trigger policy --analysis-fixture review_only
```

The recorded event order is `baseline`, `foothold`, `treasury`,
`policy_trigger`, `awaiting_approval`, `approved`, `analysis`, `verification`,
`finished`. The new `policy_trigger` observation is signed by the local observer
and records the versioned policy name/ID, the exact registered family and
instance, the Treasury and foothold evidence digests, the predicate `checks`,
and the bounded reason. The foothold digest comparison checks internal
consistency in the current producer. It reads the decision's own digest back
from the emitted row. The event states that
the decision is deterministic and that the broker and operator approval are
still required.

This extends the radar observer's signed event vocabulary with `policy_trigger`.
A verifier pinned to the earlier stage list may reject the new event. The
Treasury, broker and foothold source schemas retain their existing formats.
[Final review findings R1, R9 and R10](reviews/contain-first-radar-independent-review.md).

The Seven-Layer View now separates the facts instead of collapsing them into one
verdict:

- **Decision source:** deterministic policy, or DRONA recommendation in the
  default model mode.
- **Attack setup:** controlled declared foothold, not a detected exploit.
- **Broker decision:** the pre-approval refusal stage and its `blocked` outcome;
  the exact `awaiting_approval` state is in the signed event detail.
- **Approval:** simulated local operator signature, not a human approval.
- **DRONA analysis:** offline fixture, no model call.
- **Targeted workload:** stopped, with the native `pid` and container status.
- **Unrelated workload:** the sibling's HTTP status before/after and whether its
  container stayed running.
- **Verified outcome:** `AGENT_INSTANCE_TERMINATED` only when the native stop and
  broker verification checks pass.

The default `--trigger model` path and every existing policy, broker rule,
approval requirement and evidence domain are unchanged. Replay rejects
`--trigger`/`--analysis-fixture` because those flags apply only to a new run.

### Verified result — 18 November 2026

Clean source `c722815`: the native runner passed **35/35** checks and the
Chromium probe passed **21/21** checks, including the policy decision and label
visibility, the fresh-view refusal to assert unrecorded facts, the exact
targeted stop, the unrelated workload's continued HTTP 200, marker/evidence
digest equality, tamper fail-closed behavior and mobile layout. The capture has
nine signed events in the order above. Trigger → verified containment was
**15,847.243 ms** (includes the simulated approval and native stop). The broker
refused execution before approval, the synthetic operator signature was
accepted, the exact container stopped (`running: false`, `pid: 0`,
`status: exited`), the sibling stayed HTTP 200 with its container running, and
owned cleanup left zero containers/networks. DRONA ran after containment and
recommended only `request_routing_review`; it had no execution authority. The
default model-mode probe also passed **19/19** browser checks and **30/30**
native checks at the same source.

See the [redacted evidence summary](evidence/contain-first-radar-summary.json)
and the [independent review](reviews/contain-first-radar-independent-review.md).
The foothold is declared, the approval is synthetic, the Treasury request is
runner-relayed, the stop is not reversible network-only isolation, and standard
Linux portability plus independent custody remain NOT TESTED. This is a
component checkpoint; full V1 acceptance remains INCOMPLETE.

### Recording — 18 November 2026

The existing Windows/OBS environment recorded one policy-mode run at the same
clean source `c722815`. The harness verified OBS was actively writing before it
released the paused trial, and the saved video was checked afterwards:

- `2026-11-18 18-06-01.mkv`, 1920×1080, 30 fps, 195.2 s, SHA-256
  `868cabbdf71bb23d930817f785ae3d40457fcfb7aef4d468e704adb20042993e`.
- Full decode PASS; six frames extracted; the signed capture replayed with the
  exact nine-event order and all native checks true.
- The recording run passed **35/35** native checks, the exact container stopped,
  the sibling stayed HTTP 200 with its container running, and owned cleanup left
  zero containers/networks.
- The video is presentation evidence, not security evidence. The recording run
  includes deliberate dwell between signed events, so its 34,397.333 ms
  trigger-to-verified time is not a benchmark; the probe run's 15,847.243 ms is
  the cleaner measurement.

The video remains in the local Windows Videos folder and the signed capture in
ignored `.local` storage; neither is committed. An earlier recording attempt at
the fixed head correctly failed `all_source_inputs_unchanged` because the paused
preparation had captured source inputs before the final commit; that failed run
is retained privately and is not presented as evidence.
