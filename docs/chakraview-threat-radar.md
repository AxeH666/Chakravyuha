# ChakraView Juice Shop threat radar

This read-only integration uses the PR #95 runner and the existing authenticated
ChakraView interface. No enforcement, broker policy, approval rules or signed
source schemas change. Zero provider calls; no video recording.

## Run the dashboard and native demo together

From a clean committed checkout with the existing Docker Desktop engine and
pinned images available:

```sh
umask 077
.venv/bin/python -m chakravyuh.radar_demo
```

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

The runner signs a bounded observation chain at eight measured boundaries. Its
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
