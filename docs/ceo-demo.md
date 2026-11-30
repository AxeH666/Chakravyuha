# Reproducible local CEO demonstration

> For the source-pinned PA-29 presentation and the current checkout walkthrough, see
> [README](../README.md#start-here). The instructions and evidence below
> describe their named component flow. The frozen Juice Shop acceptance and
> the operator presentation retain separate qualification records.

> **Reading this historical record:** Dated status, prerequisites and results below
> describe their original scope and point in time. Later evidence includes a
> scoped live OpenRouter exhibition and a separate native offline rehearsal;
> full V1 acceptance remains incomplete. Earlier scorecards and gate counts
> apply to their stated source and date. See the [current project overview](project-overview.md)
> and [exhibition release report](exhibition-release-report.md). Historical failures and
> untested requirements are retained; this note does not upgrade any gate.

This package demonstrates actual local controls and exports their evidence.
Full v1.0 acceptance is **INCOMPLETE**, release-ready is **false**. The historical
scorecard retains G14/G16 FAIL, G15 PASS only for its declared local rotation
cohort, and 17 gates NOT TESTED. A successful walkthrough is not certification,
a universal security score or completed portable Linux acceptance.

Use the existing WSL2/Docker Desktop setup, a clean full clone and Python 3.12+.
The runtime fixtures are synthetic and uniquely owned. Do not use real data or
external targets. Existing runtime/component documents describe initial setup.
From the repository:

```sh
uv sync --frozen
PLAYWRIGHT_BROWSERS_PATH="$PWD/.local/playwright-browsers" .venv/bin/python -m playwright install chromium
docker build -f runtime/PQC.Dockerfile -t chakravyuh-pqc:pr24 .
.venv/bin/python -m chakravyuh.demo preflight
```

Preflight reads runtime metadata, checks the four core runtime package versions
against uv.lock, the committed source, PQC image availability and Chromium
executable. It does not install anything or prove isolation. Keep native builds
and suites serialized; do not run other component CLIs while a demo is active.
The demo's own lease prevents concurrent interactive/automated demos; the child
scenario runner retains its separate shared native lease. These are cooperating
owner workflows, not an OS-wide scheduler. Exit 2 means refused/unknown; inspect
the reported reason and retained private evidence.

For the interactive presentation:

```sh
.venv/bin/python -m chakravyuh.demo start
```

Startup prints the loopback HTTPS URL, local CA and private credential paths, not
credential values. Trust that specific local CA, open the URL and paste the viewer
token from the printed private file. The browser retains tokens only in memory.
Use the operator token for registered controls. Business credentials last 300 s;
trigger evidence lasts 120 s. Perform the actions promptly or start a fresh demo.
Never extend those limits merely to complete a presentation.

| Screen / step | Show and verify |
|---|---|
| Overview | Historical signed evidence and explicit unavailable sources; it is not a live global assurance score. |
| Seven layers | Exactly seven concentric defensive rings, DRONA at their center, Vault independently outside. Missing Pressure/Escape dashboard streams remain UNKNOWN. |
| Rotating World | Registered world/version bindings and motion after a verified route change. Synthetic state is distinguished from protected records. |
| Deception | Synthetic lineage and mixed Treasury views, with independent authorization still protecting real records. |
| DRONA / response | Offline analysis and independently authorized registered actions. Generate the local stop approval using the command below; show verified local termination separately from remote protected-access loss. |
| Simulation | Finite A–T/BO scenario selection, real native child execution and signed result export; no arbitrary target/command input. |
| Independent Vault | Available observations and explicit missing coverage; no claim that the browser has Vault authority or complete Vault telemetry. |
| Incident reports | Download signed JSON/HTML, inspect evidence links and preserved failures. These are historical snapshots. |

Generate the local stop approval in a second owner terminal using paths and the
registered request ID printed by startup:

```sh
.venv/bin/python -m chakravyuh.dashboard_lab approve --state PRIVATE_STATE_DIR --request REGISTERED_REQUEST_ID --output PRIVATE_APPROVAL_FILE
```

The output path must be under restrictive ignored `.local/`. Paste its exact JSON
into the dashboard approval dialog, verify the registered intent and execute.
`AGENT_INSTANCE_TERMINATED` requires the owned instance actually stopped.
`INTRUSION_NEUTRALIZED` means the remote process remains alive but protected access
was revoked. A denied/unknown/expired outcome must stay visible; do not narrate it
as success. This interactive flow uses local/offline analysis. The separate historical OpenRouter
chain passed with synthetic approval; Sarvam has not reproduced that containment.
No new paid call is authorized by this runbook.

Disposable reset uses the same authenticated API, archives first and targets the
registered instance only. It does not renew credentials or restore old routes:

```sh
.venv/bin/python -m chakravyuh.demo reset --state PRIVATE_STATE_DIR
```

The registered reset is bound to its original instance; repeated reset attempts
fail closed after replacement. For a complete fresh scenario, Ctrl-C the start
terminal, verify its cleanup result, then start again. Never broadly prune Docker.
If a process crashes, `.local/demo/active.json` remains. Reconcile the exact owned
fixture IDs and any child runner marker before recovery; deleting a marker is
not cleanup proof. No automatic crash-recovery claim is made.

For a recorded, reproducible walkthrough, stop the interactive demo first:

```sh
.venv/bin/python -m chakravyuh.demo run
```

This executes the real Chromium/native dashboard probe, then the two-container
PQC probe. It includes a deliberately failed stop with no success label, a native
evidence outage, verified local termination, remote denied reads from the same
running process, legitimate work, a real scenario launch, signed report download,
disposable reset and stale reset refusal. Each probe cleans its fixtures; the
wrapper independently queries the newly created instance labels. Unknown cleanup
stops progress. No failed attempt is silently retried. Raw reports, logs and
browser traces remain private. The historical scorecard is independently rebuilt
from its reviewed artifact catalogue; its cohorts are not re-run or pooled.

The output prints a run ID, package path, detached public-key path and fingerprint.
Exit 0 means the finite walkthrough/PQC checks and package integrity passed,
**not** product acceptance. Exit 1 means a completed collection with failed or
unknown checks; exit 2 means a refused/interrupted/invalid run. The generated
`index.html` is a static recorded walkthrough with actual screenshots and links,
not a replacement for the live application and not a prerecorded success video.

```sh
.venv/bin/python -m chakravyuh.demo verify --run-id RUN_ID
.venv/bin/python -m chakravyuh.demo export --run-id RUN_ID
```

Export creates a new private `.local/demo/exports/RUN_ID` directory exclusively.
It contains only the allowlisted signed manifest, fresh walkthrough checks,
PQC report, collection/cleanup observations, historical scorecard, runbook,
optional incident/trust snapshot and selected screenshots. It never recursively
copies state directories, keys, credentials, raw logs or authenticated browser
traces. Repeated export refuses to overwrite the retained pack. Review before
sharing; no upload/public deployment occurs.

For a transferred pack, pin the public key fingerprint separately from the pack:

```python
from pathlib import Path
from chakravyuh.demo_pack import verify
result = verify(Path("RECEIVED_PACK_DIRECTORY"), Path("SEPARATELY_PINNED_PUBLIC_KEY").read_bytes(), "RUN_ID")
print(result)
```

The verifier rejects changed/missing/extra files, symlinks, traversal names,
wrong run identities/keys, inconsistent success claims and signature-chain
corruption. It verifies collection integrity and embedded producer chains; it
does not recreate native effects, establish latest state, infer secret absence
from a signature or create independent custody. The package key delegates trust
to the embedded native source keys; a key supplied only by an untrusted pack is
not a separate trust anchor. Local owner observations and screenshots remain
clearly distinguished from signed producer receipts.

Remaining work is tracked in `LIMITATIONS.md` and `Future Work.md`: complete
scenario-specific baseline parity and whole-output exposure accounting, live
DRONA/model cohorts, full-layer dashboard telemetry, comprehensive quantitative
qualification, independent custody/recovery and standard Linux. No mandatory
requirement or failed historical sample is removed by this demonstration.

## Retained execution

The first package run at `744e926` retained a failed walkthrough: CLI reset lacked
the API's required request marker. The API refused it; cleanup passed. The client
fix at `01ece3b` added the marker and a regression test without changing the API.
At that source, 309 unit tests, 49 fresh browser/native checks and 24 fresh PQC
checks passed. Both native reports and the failed pack remain retained.

The reviewed public example is [the recorded walkthrough](evidence/pr26-demo-pack/index.html).
Its detached public key is `evidence/pr26-demo-signing.pub`; the manifest and
`evidence/pr26-demo-summary.json` bind hashes, exact revisions and run identity.
The final exact-head independent review and merge disposition are recorded in the
[component's GitHub PR25](https://github.com/AxeH666/Chakravyuha/pull/25); the complete transcript is also retained privately at
`.local/pr26-demo/final-review.md` to avoid modifying an already approved head.
