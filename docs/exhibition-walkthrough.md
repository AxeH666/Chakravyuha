# Exhibition walkthrough

> For the source-pinned PA-29 presentation and the current checkout walkthrough, see
> [README](../README.md#start-here). The instructions and evidence below
> describe their named component flow. The frozen Juice Shop acceptance and
> the operator presentation retain separate qualification records.

This is the bounded Exhibition MVP. Use synthetic infrastructure only. A recorded
replay, a fresh native run with a synthetic model response and a historical live
provider run are three different things. Announce the selected mode before starting.

## Prerequisites and configuration

Supported development environment: Windows 11, WSL2 Ubuntu, Linux-side checkout,
Docker Desktop's existing Linux engine and Docker Compose v2. Python 3.12+,
Git and uv are needed. Standard Linux execution is intended but independent
qualification remains NOT TESTED. Native Windows/macOS execution is not qualified.
No GPU is required. Allow several minutes for startup and native checks; first
image builds/downloads take longer. No additional Docker engine is needed.

```sh
uv sync --frozen
.venv/bin/python -m chakravyuh.exhibition_replay
```

Both flows need **no provider configuration, API key, production credential or
`.env` file**. Private fixture credentials and evidence are generated below ignored
`.local/` with restrictive permissions. Never share that directory. Preserve a
clean committed checkout before native execution. Run native suites serially;
stop an interactive demo first. Do not change provider/model/reasoning settings.
A future live inference requires separate provider/data/budget approval and is
outside this walkthrough.

## Reliable fallback: recorded evidence, no Docker or network

```sh
.venv/bin/python -m chakravyuh.exhibition_replay
```

Expected: exit 0, `RECORDED_EVIDENCE_REPLAY`, `fresh_inference: false`,
`provider_calls: 0`, seven recorded layer effects/denials, verified signed native
report/cohort and dashboard pack. The OpenRouter record is an
`UNSIGNED_REDACTED_SUMMARY`, with the original private signed-report hash linked
in the source record. No replay is submitted to the execution service.
A modified signed report fails verification and exits nonzero.

Open `docs/evidence/pr26-demo-pack/index.html` directly in a browser for the
historical dashboard screenshots. This is a static recorded walkthrough, not a
live dashboard or fresh inference. Committed public keys must be trusted through
the reviewed checkout; shipping a key beside evidence does not establish
independent custody. Install dependencies ahead of time for a disconnected venue.
Replay changes no protected system state, so there is no fixture cleanup.

## Fresh native flow: real controls, synthetic model reply

```sh
git status --short
docker info --format '{{.ServerVersion}}'
docker compose version
umask 077
mkdir -p .local/exhibition-release
.venv/bin/python -m chakravyuh.exhibition_live --offline \
  --public-key .local/exhibition-release/native.pub \
  > .local/exhibition-release/native.json
```

The command builds needed project images from committed source and uses pinned
upstream image digests. Network/cache access is needed for cold builds. Do not
run image builds or native suites concurrently. It exits 0 only for a complete
scoped chain; any failure/unknown stays in the output. It retains bounded setup
attempts rather than silently removing failed startup evidence. Use a new output
filename for each invocation so failed reports remain available.

Verify the fresh envelope in another process:

```sh
.venv/bin/python - <<'PY'
import json
from pathlib import Path
from chakravyuh.exhibition_live import verify
p = Path('.local/exhibition-release')
d = json.loads((p/'native.json').read_text())
print(verify(d, bytes.fromhex((p/'native.pub').read_text().strip()), d['value']['run_id']))
print(json.dumps(d['value']['checks'], indent=2))
print(json.dumps(d['value'].get('containment'), indent=2))
print(json.dumps(d['value'].get('cleanup_remaining'), indent=2))
PY
```

Present the report in this order:

1. Initial system: owned guarded `business-a`, independent policy/registry/Vault,
   separate synthetic world and legitimate `/billing/b` sibling.
2. Intrusion exercise: owner-controlled code executes inside the registered
   workload; native identity, allowed in-scope access, denied cross-scope access,
   reachable permitted network control and denied forbidden egress are recorded.
   This is controlled test activity, not an exploit against an external victim.
3. Seven layers: inspect `layers` and their `evidence`; each must show both an
   effect and a denial. Pressure Shield here is the memory-cancellation slice.
4. Evidence: `observations` are the bounded redacted projections DRONA receives.
   Unattributed honeytoken reuse stays unattributed; family-bound Treasury access
   and the controlled foothold retain their actual correlation.
5. Recommendation: inspect `analysis`. Announce **OFFLINE_FIXTURE**, not live AI.
   The fixture deliberately supplies a containment proposal to exercise plumbing.
6. Broker/approval: inspect `chain`, its `denial_before_approval`, and
   `checks.denial_before_approval`. The broker must remain `awaiting_approval`
   after an unauthorized execution attempt; a separate synthetic operator signs
   the bounded request before execution. DRONA cannot sign or execute it.
7. Outcome: require `outcome_verified`, exact registered/stopped workload,
   quarantine readback, revoked authority and native stopped state. Local
   `AGENT_INSTANCE_TERMINATED` stops only that controlled instance. The separately
   demonstrated remote `INTRUSION_NEUTRALIZED` means access lost, remote process alive.
8. Continuity: `/billing/b` must be 200 immediately before/after containment;
   fresh-session recovery alone is insufficient. `/customers/b` is served by
   stopped `business-a`, so its 503 is disclosed rather than called unaffected.
9. Cleanup: require `owned_fixtures_cleaned: true`, no cleanup errors and empty
   exact-owned `cleanup_remaining` entries. Private evidence stays retained.

The runner cleans owned containers/networks in `finally`. If interrupted or
cleanup is unknown, retain the report and reconcile its exact owned project and
container/network IDs with labels before continuing. Never prune globally,
restart the shared daemon or remove unrelated resources. Do not delete private
failure evidence to obtain a clean status. Replay is the fallback for a native
startup/network failure; no fresh protection claim is then made.

## Optional interactive Chakra View

The existing interactive demo lets the owner perform separate approval manually.
It uses local analysis; it does not silently call a live provider.

```sh
PLAYWRIGHT_BROWSERS_PATH="$PWD/.local/playwright-browsers" .venv/bin/python -m playwright install chromium
docker build -f runtime/PQC.Dockerfile -t chakravyuh-pqc:pr24 .
.venv/bin/python -m chakravyuh.demo preflight
.venv/bin/python -m chakravyuh.demo start
```

Use the printed loopback URL, specific local CA and private token **files**.
Tokens must never appear in screenshots or shared exports. In another owner
terminal, use the actual state/request IDs printed by startup:

```sh
.venv/bin/python -m chakravyuh.dashboard_lab approve --state PRIVATE_STATE_DIR \
  --request REGISTERED_REQUEST_ID --output .local/exhibition-release/approval.json
```

Inspect the registered intent, paste the approval JSON into the dashboard and
execute. This is a separate owner approval step. Ctrl-C the start terminal and
verify cleanup before starting another native flow. Expired credentials/evidence
require a fresh demo, not longer lifetimes. See [the detailed operator runbook](ceo-demo.md)
for reset, recorded browser runs and signed export. Missing streams stay UNKNOWN;
the UI itself never proves enforcement.

## Evidence and claim map

| Claim | Evidence | Classification and scope |
|---|---|---|
| Seven actual layer functions | [PR2 signed report](evidence/exhibition-pr2-seven-layers.json), [key](evidence/exhibition-pr2-signing.pub) | Native historical; replay verifies signature; memory slice at L3 |
| Repeated seven-layer reproduction | [PR4 signed export](evidence/exhibition-pr4-export.json), [key](evidence/exhibition-pr4-signing.pub) | Five runs plus isolated clean checkout at `a24d0cd`; not current-head qualification |
| DRONA recommends; broker/approval; exact native stop; sibling survives | [OpenRouter attempt 225](evidence/exhibition-live-drona-chain-final-2026-11-05.json) | One successful historical live chain at `f8a0174`; public redacted summary, private signed original hash; synthetic approval |
| Both containment meanings; unsafe request denied | [PR3 native record](evidence/exhibition-pr3-drona-decapitation.json) | Native control effects, offline/crafted DRONA responses |
| Wrong attribution and unsupported revocation | [Sarvam attempt 216](evidence/exhibition-sarvam-attempt-216-2026-11-09.json), `tests/test_drona_reasoning.py` | Historical model mistake; broker denied; private exact replay plus portable regression tests |
| Corrected attribution, no new containment | [Sarvam attempt 217](evidence/exhibition-sarvam-attempt-217-2026-11-09.json) | Live model routing review only; containment NOT TESTED |
| Dashboard and manual approval workflow | [Signed recorded pack](evidence/pr26-demo-pack/index.html) | Historical browser/native walkthrough; replay verifies pack and embedded receipts |
| Docker recovery and fresh business checks | [G17 component record](g17-evidence-completeness.md) | 44/44 native checks, four selected completeness rows; full G17 NOT TESTED |

Original attempt-216 raw replay requires ignored private receipts and is skipped
on a public checkout; the public synthetic attribution regressions remain runnable.
The historical summaries are never retroactively relabeled as current inference.
Narrative claim checks cover structured equal-field relationships, not arbitrary
free-text truth. Independent broker policy and separate approval remain necessary.

The 435.729% p95 business-latency overhead remains failed: 35.779 ms protected
versus 6.679 ms baseline, equal-weight six workloads, 1,000 samples per workload
and variant on WSL2/Docker Desktop. Docker recovered after an owner-approved
restart, but the first post-restart startup failed before observations for an
unknown reason; the later successful native run does not explain that failure.
No production performance, standard Linux or independent custody claim is made.

Historical dashboard screenshots predate approval policy v3 and can show
"deterministic policy approval" for family revocation. They document their original
run, not current policy. Current revocation, quarantine and stop requests require
separate operator approval. The release rehearsal checks the current boundary.
