# Local Chakra dashboard

The full ChakraView dashboard serves nine screens from the loopback TLS operator API. The system
overview shows the selected system, evidence mode, layer map, coverage and
recorded outcomes. Expand a component in the inventory for its registration
and observations. The Security layers screen pairs the map with textual
evidence for each ring. The same shell serves the authenticated operator and
read-only viewers. The system replay opens in native fullscreen. Press F11 to toggle window mode.
Run `.venv/bin/python -m chakravyuh.system_replay --check-fullscreen` on the attached display
to verify that the authenticated page fills the monitor.

The [installed console](customer-distribution.md) has a separate historical
profile. With `--browser`, it offers System overview, Incident investigation,
Security layers, DRONA Guardian and Incident Reports. The installed accounts
have viewer access. A signed past action leaves current protection unknown.
The full dashboard replay below exercises all nine screens.

Run `.venv/bin/python -m chakravyuh.system_replay --check` to open the two
pinned system captures in headless Chromium and check navigation and layout at
1920×1080, 1440×900, 1280×720 and 393×851.
The SVG has exactly seven concentric defensive rings, ordered 7 outside to 1
inside; DRONA is at their exact center and Vault is outside the rings. Changes
in verified active route versions trigger motion; reduced-motion preferences
are respected. Missing sources and unavailable dependencies remain UNKNOWN.

The owner setup starts real, uniquely owned Docker fixtures:

```sh
.venv/bin/python -m chakravyuh.dashboard_lab serve
```

Startup prints the localhost URL, CA path and private state/credential paths,
never credential values. Trust only that locally generated CA for this demo.
Read the viewer or operator token from the printed private credentials file and
paste it into the login form. Tokens remain in browser memory; no browser storage
or cookies are used. Ctrl-C cleans only this setup's labeled exact native IDs.
Business credentials expire after 300 seconds; start a fresh fixture for another
session. Historical evidence remains labeled historical after expiry.

The operator can submit an independently signed approval for the registered local
stop request. Generate a 60-second approval from the local owner terminal:

```sh
.venv/bin/python -m chakravyuh.dashboard_lab approve --state PRIVATE_STATE_DIR --request REGISTERED_REQUEST_ID --output PRIVATE_APPROVAL_FILE
```

Paste that receipt into the approval dialog, inspect the displayed request and
instance, then execute. HTTP routes never receive or expose the approval private key. The local owner
setup and API share a process/account; this is not OS-level key isolation.
The separately registered remote request has deterministic policy approval;
its result describes protected access loss, not killing a remote process.
Reset archives evidence before replacing only the registered disposable instance;
it does not revive old credentials or routes. Reconciliation is explicit and
point-in-time; a historical verified label is not a continuing guarantee.

Reports verify collector, broker, runtime, owner parsed-record observations,
routing, Treasury and world signatures before projection. Source keys/domains
cannot be assigned to two incidents in one API registry. Generic owner-supplied
callbacks must declare their source identities; they are trusted code, not HTTP
or model inputs. Pressure/network streams and complete Vault proof are not wired
into this dashboard fixture. An observed ring indicates historical signed
records, not complete layer acceptance. Exported record-byte counts are not
whole-response or wire disclosure measurements. Synthetic previews are compared
with owner provenance and omit inactive synthetic credential strings.

DRONA defaults offline. The XSS browser fixture supplies an explicitly labeled
crafted schema reply and does not contact a provider. PA-01 live-provider
approval remains open. The scenario-runner screen was initially disabled pending
component 22 attaches an owner-registered runner. This is not full eight-screen
functional acceptance or a full G14/G15/G20 PASS.

Browser verification uses pinned Playwright 1.64.1 and its Chromium revision:

```sh
uv sync --frozen
PLAYWRIGHT_BROWSERS_PATH="$PWD/.local/playwright-browsers" .venv/bin/python -m playwright install chromium
.venv/bin/python -m chakravyuh.dashboard_probe > PRIVATE_REPORT_FILE
```

See the [official Playwright Python instructions](https://playwright.dev/python/docs/intro).
Browser traces contain authenticated requests and stay under restrictive ignored
`.local/pr21-dashboard/`; only reviewed reports and screenshots may be published. Reports retain local paths; failed reports also retain
diagnostic tracebacks after known-secret scanning; raw browser traces remain private.

Implementation choice: local JavaScript/SVG and the existing bounded Python TLS
API replace the planning candidates React/TypeScript/FastAPI/SSE. The locked spec
§22 identifies these as candidates, not hard requirements. Explicit refresh keeps
historical evidence distinct from fresh authenticated reconciliation and avoids
adding a second authorization or streaming stack. No locked gate is changed.

Browser endpoint compatibility: the internal fixture certificates use Ed25519.
Chromium rejected the initial dashboard handshake with
`ERR_SSL_VERSION_OR_CIPHER_MISMATCH`. The owner setup now creates a separate
P-256 ECDSA local CA/leaf for the browser endpoint, retaining TLS 1.3 and all
internal mTLS/evidence keys. The automated browser trusts only that fixture's
pinned leaf SPKI for its local self-signed test setup; ordinary demo users use
the printed browser CA. No global browser trust or host certificate store is
modified. Failed traces remain private and each browser run has a unique path.

Signed JSON crosses the browser as exact text: nanosecond integers exceed
JavaScript's safe integer range. Approval text is decoded by the existing strict
bounded Python decoder; JSON/HTML downloads retain the exact server response.
The UI parses ordinary read projections for display only, never regenerates a
signed export. The native browser run caught and retained the earlier rounded
approval rejection before this correction.

The final native Chromium run at `30a2fa7` passed 36 checks, including a real
failed-stop dependency fault (no dispatch/success), verified local termination,
remote revocation with three denied reads from the still-running same process,
exact legitimate work, signature-valid downloaded report, registered reset and
fresh reconciliation removing the retired-runtime result. 214 unit tests passed
at `4189c75`; later changes were mobile CSS and probe coverage. The complete
retention index is `docs/evidence/pr21-dashboard-summary.json`; six failed runs
and the earlier 32-check PASS remain available alongside the final PASS.

Registered trigger evidence must be at most 120 seconds old at approval and
execution. Generate the approval and execute promptly after startup; expiry is
not extended by refreshing the UI. Start a fresh owned setup for another demo.
This preserves broker freshness checks instead of making historical observations
new authority. The browser and incident exports remain historical thereafter.

World record counts include owner health/preview traffic and are not attacker
engagement counts. The first two passing exports had an empty routing decision
stream; their rotation category came from world observations and the UI verified
router bindings separately. New routed-request checks are retained at their own
source revision. Screen checks establish navigation/rendering and loaded read
models, not complete scenario/cryptographic acceptance for every screen.

After DeepSeek's initial review, `13264c5` passed 214 unit and 41 native/browser
checks. The added routed workspace reads produce two real signed routing
records. The browser observes seven actual ring animations after a native route
change, proves expired operator mutation clears stale authentication/evidence,
checks known credential/private-note absence, and verifies reset leaves both
worlds and legitimate work intact while removing the old instance. Prior six
FAIL and two PASS runs remain unchanged; this is the third retained PASS.

Component 22 attaches the finite scenario runner; see [execution and evidence boundaries](scenario-runner.md). Operator launches create separate owned fixtures, and the browser exports signed collection manifests. The observer now separates owner health/preview traffic from routed/Treasury session activity; legacy events remain unattributed.
