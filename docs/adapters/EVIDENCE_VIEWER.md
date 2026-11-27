# Adapter incident evidence and viewer

D4 connects the Docker adapter to the existing `incident_report.Source`,
`build` and `verify` pipeline and the existing incident-scoped Operator API.
It creates no collector, Treasury, session-family or trap fixture for an
ordinary application. The new profile retains its separate policy and outcome.
The original two outcome descriptions and default v3 paths remain available.

## Sources and trust

An owner constructs `AdapterReport` with six independently pinned authority
keys, owner-signed historical registrations, actual source loaders, a private
capture journal and report signer. `AdapterVerifier` uses only public keys and
registrations for offline verification. It has no runtime, daemon credential,
source writer, signing key or execution interface.

The incident contains the actual signed native observation stream, the actual
workload broker journal/checkpoint and a separate signed capture stream.
Capture records preserve the signed registration, suspension window, approval,
preflight and native receipt alongside the finite request intent. Three sample
records plus the original signed verification seal reconstruct the exact
independent verifier proof. They use the existing 8 KiB per-entry journal
limit. Incomplete capture remains partial and cannot supply a verified outcome.
Larger inventories whose samples exceed that bound remain unsupported by this
pilot export until separately qualified.

Every verified broker event must have matching signed authority, fresh original
running evidence, a reachable precondition, a durable claim, a correctly bound
receipt and a complete independently signed proof with valid chronology. The
offline reader repeats these checks after verifying every stream and pinned
tail. A report signer cannot make a broker claim into complete effect evidence.
The download supplies no trusted keys or tail anchors to its own verifier.

All adapter streams classify only runtime evidence. Unobserved network, Vault,
sessions, rotation and exposure stay unknown. Native snapshots can populate a
Silent Watchman observation row with its exact scope. They supply no evidence
that the other six layers protected an independently deployed application.

Local signatures and externally captured count/head pins protect the recorded
provenance within this host's custody. Independent off-system custody remains
unavailable under the existing owner decision. A verified export is a historical
snapshot. It is never a lease on current protection or workload state.

## Current verification and display

`WorkloadActions` wraps the existing broker for the owner-created incident.
The ordinary Operator API account/incident grants and mutation checks apply.
Before dispatch it records the actual owner registration/window, preflight,
approval and intent. Reconciliation obtains the helper receipt and calls the
separately configured verifier. The HTTP client supplies only the already
registered request ID, never an observation, signer, proof, URL or target.
Unavailable verifier/capture data downgrades the current result to unknown
effect. Reconciliation never repeats the stop.

The viewer displays system/component, registration revision, exact native ID,
source, evidence reference and source timestamp. Its five-second default display
staleness interval affects presentation only. Refresh reads signed journals and
does not query the daemon. Stale records retain their historical state while
current identity/state becomes unknown. Disconnect clears incident state and
the tab's credential. Unsupported layers and Vault remain unknown.

`WORKLOAD_INSTANCE_STOPPED` says the owned workload was stopped under an
authorized suspension rule. It asserts neither intrusion detection nor
credential revocation. `AGENT_INSTANCE_TERMINATED` and `INTRUSION_NEUTRALIZED`
keep their historical explanations and independent proof requirements. No
DRONA provider is attached to this adapter viewer. Analysis is unavailable.

## Reproduction and offline review

The native viewer check runs inside the disposable owned D3 qualification.
It uses separate TLS roles, an actual stopped HTTP workload, reachable sibling
and application control, the real loopback TLS Operator API and pinned Chromium.
It does not create a Twenty application action grant.

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_workload_stop.py \
  --with-viewer --output .local/adapter-d4/native-NEW.json
```

The owner keeps raw evidence, tokens, keys and browser output in restrictive
ignored storage. It captures public trust and stream tails separately from the
download. An offline reviewer can then run:

```sh
PYTHONPATH=. .venv/bin/python tools/verify_adapter_incident.py \
  --trust OWNER_PINNED_PUBLIC_TRUST.json \
  --tails OWNER_PINNED_TAILS.json --report DOWNLOADED_INCIDENT.json
```

Trust names the incident, six source public keys, capture/report public keys,
owner-signed registrations and optional Operator API audit public key. It
contains no private signing keys or bearer tokens. Obtain it and the expected
tails through the owner's trusted channel. A failed check returns unverified.

Focused regression uses the original broker, dashboard and Operator API tests
alongside adapter export tests. Historical v3 replay remains a separate check.

```sh
.venv/bin/python -m unittest tests.test_adapter_report \
  tests.test_docker_adapter tests.test_workload_broker \
  tests.test_operator tests.test_dashboard
```

## Retained development result

The first two native D4 attempts each passed 18 actual browser/API/export
checks and then failed the replacement-endpoint fixture. The first lacked the
explicit subnet Docker requires for a requested IP. The second established that
Docker still reserves the stopped container's address. All grants retired,
listeners closed and owned containers/networks were removed after both failed
attempts. Both remain failed with their original evidence.

The corrected qualifier uses the exact direct native endpoint for the real
stop proof. A separate owned malformed HTTP server establishes native response
classification. Focused automated tests establish that a reachable-invalid
response cannot verify the stop. Same-published-endpoint substitution remains
NOT TESTED here and belongs to the D5 application qualification. No synthetic
negative sample is represented as a real target observation.

The corrected run must complete qualification and final-head independent review
before merge. D5 Twenty and D6 Paperless remain subsequent components. Full
locked V1 acceptance remains incomplete.


## Corrected result — 25 November 2026

Corrected runtime `206539a` passed 34 native and all 19 browser/API/export
checks from a clean committed source tree. All ten runtime/tool/UI hashes
matched at completion. The focused suite passed 77/77, including four
chronology/binding regressions. The standalone public-key reader verified the
download after the listener closed. All grants retired and no owned fixtures
remained. Source timing, current registration, overlapping contradictions and
missing current samples now preserve truthful current-state uncertainty.

Prior head `cf7540a` was independently BLOCKED on append-order projection,
despite its 73 focused and 1,156 full tests and passing native cohort. That
finding was corrected. Two earlier native attempts failed replacement setup;
all four attempts retain their original verdicts, source, dirty flag and cleanup.
The reviewer accepted the bounded endpoint-substitution deferral for D4 and
required native follow-up in D5. Corrected full regression and final pushed-head
re-review are recorded on PR #130 before merge.

The verifier-loss case injects an owner-side OSError. Actual stop, identity,
authority, readback, helper interruption, browser and export use owned resources.
Same-published-endpoint native substitution remains D5, with focused proof
refusal and native malformed-response classification passing here.
[Evidence and all attempts](../evidence/adapter-d4-evidence-viewer.json)

[Captured viewer](../evidence/adapter-d4-viewer.png) is a rendering artifact,
with no separate native authority. Its stale component rows and historical
workload-stop record refer to the underlying signed evidence.

Implementation references: [Python HTTP response API](https://docs.python.org/3.12/library/http.client.html#http.client.HTTPResponse.read),
[Socket resolution](https://docs.python.org/3.12/library/socket.html#socket.getaddrinfo),
[Ed25519 verification](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/).

### Registered systems in ChakraView

An authenticated GET to `/api/systems` returns a `systems` object keyed by owner-registered system ID. Each value lists only the incident IDs granted to the caller. Reports with no system binding are available through `/api/incidents`. For adapter incidents the existing view includes `adapter.registration` with system ID, latest pinned revision, signed registration digest and configured relationships. Read current component state from the timestamped native observations. A historical registration can appear after a deployment has been retired.

Open the local Operator API address from the owner setup and connect with the scoped viewer token. **System overview** lists the registered systems in the account grant. Choose a system and incident to inspect its signed deployment project, registered components and configured dependencies. Expand a component for native identity, observation time and evidence. Each registration describes the infrastructure pinned by that incident. Coverage, including unobserved layers, and historical verified workload stops apply to the selected incident. Choose **Incident investigation** for its timeline. Granted incidents without a registration appear in a separate selector entry. Disconnect clears the evidence from the tab.

### Open both registered application captures

On the supported WSL2 development host, the replay uses a graphical display for its normal window. From a checkout with Python 3.12, uv, OpenSSL and Chromium's system libraries, install the pinned environment and matching browser if needed.

```sh
uv sync --frozen
PLAYWRIGHT_BROWSERS_PATH="$PWD/.local/playwright-browsers" .venv/bin/python -m playwright install chromium
.venv/bin/python -m chakravyuh.system_replay --check
.venv/bin/python -m chakravyuh.system_replay
```

The launcher checks separate owner trust and tail pins against the bundled D5 and D6 exports, verifies the original streams and native proofs, and opens a viewer-only loopback TLS session. It requires no application account, Docker access or model credential. The system selector covers seven registered Twenty components and ten Paperless components. Each capture includes four signed verifications across three distinct workload-stop requests. The host is the shared custody boundary for these historical records. The launcher measures no present-day enforcement or customer installation time.
