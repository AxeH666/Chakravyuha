# Twenty CRM D1 deployment and baseline

D1 uses the official Twenty v2.63.0 Compose deployment independently of the
CHAKRAVYUH fixture runtime. The owner approved the adapter working direction
on 25 November 2026 and requested deployment and baseline results before D2.
The [architecture](ARCHITECTURE.md) and [implementation plan](IMPLEMENTATION_PLAN.md)
record the approved boundaries.

## Results on 25 November 2026

The independently deployed system is `twenty-d1-19f2a054`, available on the
prepared host at `http://127.0.0.1:23000`. The external owner directory is
`/home/axehe/chakravyuh-labs/twenty-d1-19f2a054`. Its `private/account.json`
contains the synthetic account credentials. Its `private/deployment.json`
contains the exact Compose invocation. Both are local restrictive files.
There is one private project network, two named data volumes and four running
containers. Server, PostgreSQL and Redis have healthy native checks. The
upstream worker has no health check; its process is running. Background job
completion and browser business workflows were outside this API cohort.

Five authenticated company create/read/update/readback workflows passed.
All five unauthenticated read controls returned 403. After a deployment-owner
restart of the same server, the saved company remained correct, all sibling
IDs/start times stayed unchanged, and five further update/readback/restore
workflows passed. Recovery from restart command to direct health/readback
completed in **82.995 s**, including a recorded period of unavailable health
responses. These are normal application and persistence observations.

| Block | Correct / scheduled | p50 ms | p95 ms | Maximum ms |
|---|---|---|---|---|
| 1 | 120 / 120 | 39.214 | 57.155 | 71.542 |
| 2 | 120 / 120 | 39.772 | 57.725 | 63.443 |
| 3 | 120 / 120 | 39.111 | 61.595 | 624.233 |

The combined 360 reads have p50 **39.595 ms**, p95 **57.786 ms** and maximum
**624.233 ms**. The maximum sample remains included; its cause is unestablished.
All **60/60 warm-up reads** also passed. No measured error, late request,
wrong content or missed slot occurred. Each block completed 120 successful
reads per 120 s, the declared offered load of **1 request/s**. Capacity at
higher load and protected overhead remain unmeasured.

| Service | Mean CPU cores across blocks, range | Largest observed cgroup memory |
|---|---|---|
| server | 0.0290–0.0406 | 773.07 MiB |
| worker | 0.0056–0.0077 | 745.08 MiB |
| PostgreSQL | 0.0116–0.0122 | 166.80 MiB |
| Redis | 0.0093–0.0097 | 17.93 MiB |

Each service has 121 native counter samples per block. The longest collection
interval was 1.046 s. CPU uses cumulative CPU-time delta divided by observed
wall interval. Memory includes cache. Per-service maxima need not be
simultaneous. The environment was Docker Desktop Engine 28.4.0, API 1.51,
Compose 2.39.2-desktop.1, cgroup v2, eight engine CPUs and 24,897,609,728 bytes
of engine memory on WSL2. No adapter or protected arm was attached.

The first virgin Compose startup failed after **118.807 s** when initialization
outlasted the upstream health retry window. The same server subsequently
reported healthy. After the startup-grace and local-feature configuration
correction, the second Compose startup passed in **83.643 s**. A business seed
before workspace activation returned 500. Two private-recorder path/permission
preparation failures, a truncated official-source fetch and a counter-collector
preflight error are retained. They occurred before the measured baseline.
[Redacted native summary, all measured latencies and retained observations](../evidence/adapter-d1-twenty-baseline.json)

The source of the measured runner is `19f42b47a047445aa96134135cee9ca198e63c86`;
its SHA-256 is recorded in the artifact. The final documentation adds results
around that same runner. Focused sampling/attempt tests passed **21/21**.
Five private-profile/origin refusal smokes passed, and the native counter
preflight read all four exact targets. The evidence summary is owner-generated
and unsigned. Private raw baseline JSON is bound by SHA-256. It supports this
local D1 result and carries no new G01–G20 or independent-custody credit.
At this D1 checkpoint, D2 was unstarted pending return of these results.
The later [D5 qualification](TWENTY_QUALIFICATION.md) records application
containment and matched overhead; this unattached baseline retains its original scope.

## Deployment recipe

The source revision is `6a5ccbf30d98029b5bc01103a432db3be9cc4a5e`. Obtain
`packages/twenty-docker/docker-compose.yml` and `.env.example` from that exact
official revision. Keep the deployment directory outside this repository and
make its credentials and evidence directories private. Use a unique Compose
project and deployment ID, with ownership labels on each container, network
and volume. Resolve and pin the linux/amd64 manifest for Twenty, PostgreSQL 16
and Redis before starting. Retain both the upstream index and platform
digests. The D1 artifact records the selected immutable references and the exact
non-secret Compose/port override. For a fresh run replace its project/deployment
labels and choose an available loopback port before creating resources.
[Official pinned Compose](https://github.com/twentyhq/twenty/blob/6a5ccbf30d98029b5bc01103a432db3be9cc4a5e/packages/twenty-docker/docker-compose.yml)

Supply generated values for the PostgreSQL password, encryption key and app
secret in a private environment file. Set local storage and a loopback server
URL. Do not forward default PostgreSQL credentials or publish database/cache
ports. Replace the official server port list using Compose's explicit
`!override`, binding only `127.0.0.1:PORT:3000`. Check Windows exclusions
and local port availability before startup.

Use the following overrides consistently in baseline and any later comparison.

| Service | CPU cap | Memory cap | Other D1 configuration |
|---|---|---|---|
| server | 2 cores | 2 GiB | restart disabled, 256 PID limit, upstream 120 s stop grace, 180 s health start period |
| worker | 1 core | 1 GiB | restart disabled, 256 PID limit, upstream worker command and shared local-data volume |
| db | 1 core | 512 MiB | PostgreSQL 16, private named database volume, upstream health check |
| redis | 0.5 core | 128 MiB | Pinned Redis, upstream noeviction command and health check |

All four services have bounded json-file logs (10 MiB, two files) and no restart
policy. Server and worker use environment-only configuration with telemetry,
analytics, billing and marketplace catalog sync disabled. Email uses the local
logger driver. Logic functions and code interpreter are disabled. No external
accounts or model keys are supplied. These settings limit enabled features.
Network egress enforcement is outside D1. The base upstream image is used
without application source changes.

Run the owned Compose project with `up -d --wait --wait-timeout 300`.
Record every startup attempt, selected IDs, platform/image identity, actual
health and configuration hashes. Inspect only the exact owned project.
The first D1 startup failed because initial migration and cron registration
outlasted the upstream health retry window. The same server later became
healthy. The 180 s start period was added in the external override, retaining
the failed attempt.

## Business workflow and measurement

Create the synthetic workspace and account through Twenty's normal
`/metadata` GraphQL mutations. The pinned release uses `signUp`,
`signUpInNewWorkspace`, `getAuthTokensFromLoginToken` and
`activateWorkspace`. Complete activation before using the business REST API.
A seed request before activation returned HTTP 500 with no data source.
That request is retained separately from the subsequent successful workflows.

Perform five synthetic company workflows through `/rest/companies`.
Each creates a company, reads its ID/name, updates the name, reads the persisted
change and checks that an unauthenticated read is refused. Preserve statuses
and timings. Keep the workspace session token only in the restrictive local
profile. The tested identity is the owner of the synthetic workspace. This
does not establish third-party row-level security or low-privilege behavior.

The baseline runner takes a private JSON profile with the loopback origin,
workspace token, seeded company ID/name, unique project/deployment identity,
and four native container bindings. Each binding records service, full
container ID, image ID and native start time. The runner checks those bindings
before and after measurement. The profile and environment files are outside
Git.

From the CHAKRAVYUH checkout, run the pinned tool against the owner-supplied
profile and a fresh private output path.

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_docker_adapter.py \
  --profile /ABSOLUTE/PRIVATE/baseline-profile.json \
  --output /ABSOLUTE/PRIVATE/baseline-01.json
```

The measurement is three blocks, each with 20 separate warm-up reads followed
by 120 scheduled measured reads at 1/s, one in flight and a 2 s deadline.
An exact seeded company ID and name must match. Errors, wrong content,
timeouts, late and missed slots are retained. There are no sample retries.
Report nearest-rank p50/p95, maximum and successful requests per 120 s block.

The deployment owner samples only the four exact IDs through the local Engine
stats API at a target 1 s cadence. Retain cumulative CPU time, system CPU time,
online CPU count, cgroup memory usage and sample timestamps. Derive CPU cores
from consecutive native counter deltas and report actual collection intervals.
Memory includes cgroup cache. The runner has owner-level read access to the
existing daemon for this measurement. It installs no host service and issues
no runtime mutations.

After measurement, the owner may restart the exact server as a deployment
recovery check. Record the old and new start time, direct health and readback
of the same saved company, with unchanged sibling IDs. This maintenance action
supplies D1 recovery evidence. It has no broker authority and earns no adapter
containment outcome.

The lab stack is retained only as the independently deployed D1 target.
Its owner manifest records exact IDs and credential locations. Teardown uses
the unique Compose project after ownership verification. Keep failed evidence
and check exact remaining containers, networks and volumes after teardown.
The shared daemon and unrelated resources stay outside the deployment's scope.


The owner supplies a trusted deployment profile. Its four actual services and
full native IDs were distinct in this cohort and independently checked.
The current peripheral runner checks four bindings but does not reject
duplicate bindings in an incorrectly prepared profile. Uniqueness validation
is a deferred robustness improvement before broader profile automation.
