# Docker registration and native observation

D2 merged in [PR #128](https://github.com/AxeH666/Chakravyuha/pull/128) at
`413e44b`. D3 adds a separately enabled [owned workload-stop profile](WORKLOAD_STOP.md).
The default read interface below retains its observation-only permissions.

D2 implements owner enrollment and a private read interface for Docker Engine
28.4.0 / API 1.51 on Linux with cgroup v2. Each system retains its own project,
deployment identity, components and configured dependencies. Supported versions
are explicit; drift or unavailable readback produces changed or unknown state.

## Owner enrollment

The deployment owner supplies an inventory containing a generated stable
`system_id`, adapter ID, scope, components and relationships. Scope identifies
the exact owner label, deployment ID and Compose project. Components supply a
logical ID, kind and full native ID. Supported kinds are workload containers,
networks and storage volumes. Relationships use `depends_on` or `attached_to`
and explicitly configured provenance.

`docker.enroll` reads the exact supplied native objects, checks ownership,
pinned workload images and service instance cardinality, and signs the native
bindings with the owner's enrollment key. `Registry.enroll` atomically assigns
native identities to the registered system and advances its revision once.
Conflicting ownership, duplicate aliases/IDs, unknown fields and unsupported
schemas fail. Historical revisions remain after retirement.

Only the local owner writes the private registry. The helper opens it read-only
on each request, so retirement and revision changes take effect without
restarting the helper. An observer cannot register a target or supply its own
daemon address, selector, signing key or lifecycle action.

## Permissions and data

The trusted helper has the local Docker socket and its restricted schema
implementation. Its daemon credential is broad. Container isolation and
authenticated clients bound the interface exposed to observers; the helper,
daemon and deployment owner remain trust roots.
[Docker daemon access](https://docs.docker.com/engine/security/protect-access/)

The qualified topology uses an internal, task-owned Docker bridge. The helper
and separate observer/verifier containers use TLS 1.3 with a private lab CA.
The helper checks the authenticated certificate role. Each client has only its
own leaf key and CA certificate. Observer and verifier run as UID 1000 with all
capabilities dropped, a read-only root filesystem, no Docker socket or host
credentials and no published ports. The helper alone receives the socket and
a supplementary group matching its actual GID. No host accounts, daemon
configuration or global firewall rules change.
[Docker bridge networking](https://docs.docker.com/engine/network/drivers/bridge/) ·
[Python 3.12 TLS verification](https://docs.python.org/3.12/library/ssl.html#ssl.SSLContext.verify_mode)

The helper accepts only a bounded POST to `/observe` with either
`{"operation":"describe"}` or
`{"operation":"observe","component":"ENROLLED_ALIAS"}`.
Additional fields, raw Docker routes, unsupported operations and unknown roles
are refused. Missing client certificates fail at TLS authentication.
There is no action interface in D2.

Native projections omit environment values, command arguments, raw logs, health
output, host filesystem paths and application records. Workload observations
contain exact identity, native status/PID, bounded health status, image identity,
start/finish times and enrolled network/storage attachments. A mismatch,
unexpected replica or restarted instance stays changed. Missing or partial
native data stays unknown. Configuration dependencies apply to their active
registration revision. Observed attachments and configured dependencies provide
context; reachability, authorization and compromise require separate evidence.

## Evidence and client verification

The helper appends closed `adapter-observation-v1` records using the existing
transactional `DecisionLog` with a distinct signing domain. Source identity,
registration digest/revision, native ID, sample/receive time, uncertainty,
sequence and previous hash remain bound to the signature. Native snapshots
leave intervening activity unknown. This implementation provides no complete
Docker event-history claim.

The client uses `verify_observation` with independently pinned registration
and observation keys. It checks signature, finite schema, exact registration
and component, timestamp freshness, state consistency and missing facts.
Whole-stream verification additionally needs its separately captured count/head.
D4 will connect these sources to the existing incident exporter and viewer.
Observer certificates confer read access and supply no signing or broker authority.

## Reproduce the native qualification

Prepare a private owner inventory for an owned deployment and a fresh result
path under ignored local evidence. The native qualifier uses the pinned,
already cached repository evidence runtime image. It creates a uniquely
labeled internal network and ephemeral helper/client containers. The supplied
application stays outside that fixture lifecycle.

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_docker_observation.py \
  --inventory .local/adapter-d2/inventory.json \
  --output .local/adapter-d2/native-NEW.json
```

The qualifier verifies exact application/service/network/volume identities,
separate verifier readback, operation/role/private-field refusals, missing
certificates, actual observer socket/key/registry access refusals, retirement
and recovery, a controlled mismatching registration and an actual helper
without a daemon socket. It preserves the latter as signed unknown telemetry.
The owner-signed start-time mismatch is a fixture fault; the application is
untouched. Test helpers are removed by verified exact ID and their network
inventory is checked afterward. Application resources remain owned and retained.

Focused contract tests run with the existing journal regressions.

```sh
.venv/bin/python -m unittest tests.test_docker_adapter tests.test_decision_log
```

D2 supports scoped observation. Authorized workload-stop execution belongs to
D3. Real-intrusion detection, application session authority and the seven-layer
protections require their specified integrations and qualification.


## D2 native result — 25 November 2026

The source-frozen qualification at `fc63537` passed 25 native checks against
Twenty's four workload instances, one network and two storage volumes. Its ten
signed journal entries include matched observations, a deliberately mismatched
owner registration and missing-daemon telemetry. All four registration revisions
are retained so each historical observation can be checked against its original
binding. The full chain, per-record signature/schema and external count/head
verified. All task helper/client containers and the private network were removed.
The separately deployed application remained running.

Two earlier diagnostic runs passed 21 and 25 checks and remain indexed with
their exact source/dirty status and hashes. The D1 workspace token later expired
during an owner application check and returned 401. Normal Twenty credential
login renewed it; an exact company read then passed. The original D1 baseline
samples and failed session observation are retained.
[Signed qualification and attempt index](../evidence/adapter-d2-observation.json)

Focused registration, permission, drift, malformed-observation, journal and
concurrency checks passed 27/27. The full regression and separate review results
are recorded on the D2 PR. This qualifies the described local observation
boundary. Native snapshots cannot prove unobserved events or arbitrary
application-level authorization.
