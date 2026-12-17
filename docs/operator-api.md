# Operator API and incident reports

`OperatorAPI` is an owner-configured loopback TLS 1.3 service over the existing
broker and native disposable lifecycle. Owner registrations bind each incident
to its exact request IDs, report callback and optional reset adapter. Viewers
can read only granted incidents; operators additionally submit signed approvals,
execute already registered requests, reconcile them, and reset the exact
registered disposable instance after evidence is archived. No endpoint accepts
shell commands, paths, arbitrary target IDs, new policies, decrypt requests or
success assertions. The API does not possess the operator approval private key.

The [installed historical console](customer-distribution.md) grants viewer
access only. Its five screens show past observations. The action routes
described here require a separately configured operator service.

Accounts use random 256-bit bearer secrets, SHA-256 stored comparisons, expiry,
role and explicit incident grants. Credentials remain in ignored private owner
storage and memory. No cookie authentication, query-string credentials or CORS
is supported. Exact Host/Origin checks, a required custom mutation marker,
closed JSON bodies and duplicate-header rejection protect browser use. The
shared TLS transport bounds workers, headers and connection deadlines. An HTTP
timeout means unknown; it does not prove an authorized native action was canceled.

Mutation admission rechecks account expiry after the audit-lock wait and immediately before native dispatch. If the account expires after durable reservation, the journal records the denial for retries. [Dispatch change and reviewed tests](https://github.com/AxeH666/Chakravyuha/pull/177)

Routes:

- `GET /api/incidents`: granted IDs only.
- `GET /api/incidents/<id>/report` or `report.html`: signed historical snapshot.
- `GET /api/incidents/<id>/actions`: explicitly historical broker state.
- `POST .../approve`: operation ID, request ID and genuine signed broker approval.
- `POST .../execute` or `reconcile`: operation ID and registered request ID.
- `POST .../reset`: operation ID and expected immutable sandbox ID.

All mutations require operator role and `X-Chakra-Request: 1`. A durable audit
record precedes dispatch. Reusing an operation ID returns its original result;
a lost result remains unknown rather than replaying effects. Reuse with changed
body, actor, incident or action is rejected. Replayed responses are historical;
use a new reconcile operation to obtain a fresh point-in-time observation.
Under policy v3, `approval_authority` is `operator_signature` when a separate
approval is stored and `none` otherwise. No current evidence kind automatically
authorizes disruption; prior deterministic-policy results retain their historical
policy and must not be relabelled.
A denied proposal remains denied; new evidence is needed for a distinct proposal.

Broker target registration is validated, immutable across reopen, and unavailable
to HTTP/model callers. Transient pre-dispatch dependencies preserve approval,
which is revalidated on retry; stale context/approval still prevents dispatch.
Native pre-fence rejection differs from a lost dispatch result. Every reconcile
still performs native checks; only identical persisted state is coalesced to
prevent polling from needlessly consuming the signed journal.

`NativeReport` verifies live collector signatures/checkpoint and response
correlations, the broker chain, the owner runtime registry and owner-process
parsed response-record observations. The export preserves signed source streams plus
the selected incident’s audit chain, excluding other incidents. Native fixture
streams are owner-assigned as a whole to one incident; per-request partitioning
of a shared fixture is not claimed. Download verification requires separately pinned public keys
and tails; keys embedded in a document cannot authenticate themselves. Derived
coverage and byte totals are recomputed; missing network/rotation/DRONA evidence
is UNKNOWN. Native per-source validators accept only redacted telemetry. No
protected response bodies, credentials or signing private keys are included.
HTML is escaped text with a restrictive CSP, not executable evidence markup.
A snapshot records observations, not a complete acceptance PASS or current state.
The observer’s exposure scope is its explicitly measured JSON record fields,
not wire bytes, whole-response marker scans or every request ever handled by
the system. Zero out-of-scope record bytes is a construction observation from
the classified responses, not an independent full-disclosure measurement. Independent off-host custody remains deferred.

Reset uses the existing owner-locked stop/remove/create lifecycle, also accepting
an already verified stopped instance. It cannot change another instance or revive
old credentials. Old routing/supervisor bindings remain invalid; no automatic
rollback or successor registration occurs. Lost reset replies require inspecting
native state rather than blindly retrying under a new operation ID.

Local proof command (owned synthetic fixtures only):

```sh
umask 077
mkdir -p .local/operator-proof
.venv/bin/python -m unittest discover -s tests -q
.venv/bin/python -m chakravyuh.operator_probe > .local/operator-proof/native.json
```

The native probe exercises real TLS authentication/IDOR/CSRF denials, signed
approval, checkpoint outage, actual revocation and stop, exact legitimate reads,
signed JSON/HTML export and native reset. A standalone operator startup and the
scenario-launch binding follow in the dashboard/demo components; the API is
currently embedded by owner code. Native Linux, all-layer aggregation, sustained
journal/lock pressure, full false-positive cohorts and live DRONA remain open.

Known integration limits from DeepSeek review at `b2f1cd7`: an immutable family
registration cannot advance after that family renews its epoch. Re-registering
that same family or reopening with its new epoch is refused; use a newly logged-
in family until a fresh-evidence-bound owner update is implemented (FW-18).
Two incidents must not share a broker/native fixture: whole-stream exports would
otherwise include both incidents’ metadata. This is an owner configuration
contract, not yet enforced by the constructor. Full Vault/network/rotation/DRONA
export coverage is NOT TESTED. A fresh wrong-target reset is currently returned
as unknown (without effect), while changed-target replay is 409. GET reads are
not audited. These boundaries remain visible during dashboard integration.

## Owner-scoped inventory

`GET /api/inventory` returns `system-inventory-v1`. A local startup supplies the
inventory sources and each account's explicit pairs of owner-key digest and
system ID. The service loads only granted sources, even when account incident
grants are empty. The legacy system-selector and incident APIs retain their
existing semantics. Inventory exposes no writer or broker permission.

The Docker registry reader verifies the original signed active revision on use.
An unavailable binding yields unknown. The pinned software replay and agent
viewer publish historical inventory with unknown current protection. The
agent viewer's `--inventory-only` mode grants the inventory without registering
an incident. The current UI is focused on incident views. The inventory API is
available through its existing authenticated TLS service.

An inventory read shares one 1.75-second lookup budget across its granted
sources. A busy SQLite registry waits at most the remaining budget. Inventory
reads use the ordinary TLS request timeout, and an exhausted lookup budget
returns unavailable.

`GET /api/inventory/<owner_id>/<system_id>/relationships` returns typed facts
from that granted system. The optional `start` selects an opaque object ID and
follows recorded outgoing edges up to three steps. The response includes at
most 64 combined nodes and edges, with a truncation flag. It gives the
registration or report digest, available native wire or task receipt digests,
and historical or configured provenance. Raw task tokens, native instance IDs
and protected records stay out of this projection. A retired Docker registration
cannot return a current relationship view. Cross-system correlation, monitored
freshness and effective policy claims require further qualification.

Owner-signed `inventory-site-v1` configuration can group known systems at a
site. Local startup supplies the owner public key, signed envelope and
independently retained digest in `Inventory(site_registrations=...)`. Each
envelope has `schema`, `site_id`, `label` and a list of `systems` owned by that
key. The API returns site metadata only through a granted member system and
never lists the site's other members. Site membership is configured topology.
It confers no system grants, native identity or response authority.

A relationship-only account can use `RelationshipScope` to select opaque object
IDs separately for every granted system. An empty selection exposes the system
node. The read model excludes facts with hidden endpoints before traversal and
result limits, and it omits the top-level source digest and unsupported-edge
count for this view. The profile also withholds source-wide binding and fact
digests, native instance fingerprints, feed health, and legacy incident exports.
It consolidates facts that differ only in withheld evidence references. The
endpoint returns the same unavailable response for a hidden or absent start
object. Existing system-grant accounts keep their original relationship views.

`GET /api/inventory/<owner_id>/<system_id>/analysis-context` prepares offline
input for DRONA using the same authorized, minimized projection. The optional
`start` uses the same scope and traversal limits. The response labels configured
and observed facts, reports truncation and retains unknown current authority.
Object aliases and citations are local to the returned context. Original
identifiers, receipt digests, record content and model prompts stay out of the
prepared context. Identical projected relations collapse into one contextual
fact. This route returns offline status, an input digest and an empty
recommendation list. The signed source and incident archives remain available
through their existing authorized readers.

The local operator process can supply `registered_agent` with the path to the
task configuration, the owner public key, deployment ID and a separately
retained signed-configuration digest. The reader verifies the finite native
task schema on each read, including its deployment, signature and exact pin.
If the configured artifact is replaced or unavailable, inventory reports an
unknown enrollment and withholds the relationship projection. An operator
activates a replacement by updating the trusted local configuration. Agent
and task identifiers in the read model are opaque. The view reports assigned
relationships and validity intervals. Observed activity and current protection
require separate native evidence.

The historical Android file viewer can grant a signed archived system entry
when started with `show --pins` and a separately retained registration and
source-tail pin file.
Its relationship view contains only the enrolled installation and the one
registered file with their system membership. The entry exposes opaque IDs and
reports historical enrollment and unknown current authority. Archives cannot
activate a live registration or supply collector health. The existing
`tools.android_file_view show --pins PATH --check` exercises these routes over
authenticated local HTTPS. The original incident viewer works without pins.

`GET /api/inventory/<owner_id>/<system_id>/feeds` reports signed collector
health for the expressly granted active registration. Local collector code
submits the closed `feed-heartbeat-v1` envelope to `FeedHealth.record` using an
individually pinned key. No HTTP ingestion route is exposed. The existing local
startup must supply the feed journal explicitly.

A ready heartbeat carries its signed observation time, sequence, epoch, current
registration digest and evidence reference. The journal records conflicting
envelopes and retains late arrivals without filling an assumed gap. A source
restarts forward from its next epoch. Duplicate delivery cannot postpone
staleness. Registration replacement, stale or delayed input, denied access,
clock discontinuity and capacity yield unknown. A fresh authentic heartbeat can
establish collector health. Verified protection still requires its own native
evidence. Journal storage is bounded at 8,192 records for this implementation.

The local monitor latches clock discontinuity until its process restarts and
receives a fresh signed observation. A record retained during lost continuity
keeps the source degraded until its next signed epoch. The signed head checks
detect mismatches in the local projection. Whole-database rollback resistance
requires an independently administered checkpoint and remains open.

A restored receipt remains historical until the same local journal instance
that serves the read commits a fresh signed feed head. A duplicate of the
persisted head cannot establish activity after restart or wall-clock correction.

The local `DockerFeedCollector` uses the existing read-only helper with the
observer's mTLS credentials. Bind it to one approved component, an owner-signed
registration and separate pinned observer and feed keys. The collector verifies
the exact signed native receipt against that binding and requires a fresh
observation from the request window. It records a digest reference to the native
helper journal. Denied or unavailable observation becomes an explicit unknown
health state. Run one writer per feed, using the next signed epoch on restart,
and give the collector the same journal instance the API uses for its feed view.
Only the helper has daemon socket access. The collector cannot administer or
execute a response. [Repeat the isolated one-feed scope](../tools/qualify_docker_feed.py).

At four feeds and one heartbeat every five seconds per feed, an empty 8,192-entry
journal reaches its cap in about 2 hours 51 minutes before conflicts are counted.
Plan a reviewed retention and recovery procedure before long-running operation.

The local `AgentFeedCollector` samples the enrolled Docker authorizer and
requires a fresh signed readback that the exact workload is running. It also
verifies the pinned task configuration and the independently configured native
journal key. Read access belongs on the task configuration file and journal
only. Keep the issuer's private keys and write mounts out of the collector.
Each source receipt retains the signed native checkpoint and the workload
observation and configuration digests in the separate collector journal. The
agent's authorization and sessions do not depend on any collector result.

The collector verifies up to 64 advancing signed journal records per sample,
starting at genesis or an independently verified locally pinned anchor. Lost
continuity, unreadable source evidence or excess backlog prevents a healthy
result. Use independently held current pins when restoring a collector. Healthy
source readback attests the enrolled process and readable signed sources.
Native business/session availability and measured authorization performance
require their own evidence.

## Customer response and recovery controls

Local startup can set an incident's `customer_workflow` to `response` or
`recovery`. Recovery requires the existing recovery broker. These workflows
use only broker requests the trusted startup already scoped to the incident.
The `request` POST records ownership of one of those requests using the normal
operation ID and request ID fields. It requires the broker to be awaiting
signed approval. It accepts no target, action or policy text.

A `requester` account starts the response workflow. A `recovery` account starts
the recovery workflow. A separately configured `approver` submits the original
signed approval. The requesting account dispatches after the service records
that different approver. The broker independently checks the approval, request
scope and effect. The account names are stable customer principal identifiers.
The existing local account configuration is the current identity trust input.

A broker outage or missing durable approval leaves dispatch unavailable or its
outcome unknown. Reusing the same operation ID returns its recorded result.
During an outage the customer uses its authorized native recovery procedure
and reconciles status when the broker is available again.

The customer workflow and broker binding persist in the private operator store.
The service refuses a legacy route or a changed workflow for a pinned incident
or broker. Authorized customer operations use the existing bounded native
response window. If approval commits at the broker before the operator store
records it, customer dispatch stays blocked. Reconciliation reports the stored
broker status and the unknown native outcome. Use the approved native recovery
procedure in that case. The current interface provides no approval-record repair.

Enrollment and legacy dispatch admission serialize in the shared operator
store. A legacy operation reserves its in-flight status before broker dispatch.
Customer enrollment is refused while relevant work is reserved or its outcome
remains unknown. The supported transition first resolves the outstanding native
work. Older lab services and separate operator stores require their own approved
migration procedure.

A broker result of `executed` retains the reservation because independent native
proof can still be unavailable. Later status reconciliation does not automatically
release an unresolved legacy reservation. Its retirement is part of the approved
operator-store migration procedure.

## Customer software and agent investigation

The local customer console serves verified software and agent incident archives
over the existing authenticated loopback TLS API. It accepts only viewers.
A viewer can list their enrolled systems and cases, see source-backed relations,
request offline DRONA input, and retrieve the original signed report. Protection
and current authority remain unknown. Records from separate deployments remain
separate cases, including when a viewer can see both.

Place the site directory under the checkout's private `.local` directory. It
holds `server.crt`, `server.key`, a raw 32-byte Ed25519 `audit.key`, the owner
catalogue `console.json`, and each enrolled archive as `<archive-id>.json`.
Use the customer's TLS trust and include localhost in the certificate. Each
software archive contains `public_trust`, `pinned_tails` and `report` from the
existing export. An agent archive contains `public_trust` from the public
agent-verifier configuration and its original `report`. The owner checks the
source identities and original pins before enrolling archives.

Sign the catalogue using the site owner's Ed25519 key and the existing
`chakravyuh.evidence.signed` envelope with `chakravyuh.customer_console.DOMAIN`.
The catalogue value has schema `customer-console-v1` and fields
`site_package_sha256`, `tls_sha256` (certificate bytes), `audit_key_sha256`
(raw public key), `archives` and `accounts`. Archive entries, keyed by a
32-character lowercase hex ID, contain `kind` (`docker` or `agent`), `label`
and `sha256` (exact file bytes). Account entries contain `name`,
`token_sha256`, `expires_ns` (Unix nanoseconds) and a list of `archives`.
Keep the owner signing key and account bearer tokens outside the server state.
Select the latest catalogue digest from the trusted owner handoff before launch.
Use private permissions for all state files and directories.

```sh
.venv/bin/python -m chakravyuh.customer_console \
  --directory .local/customer-console --site-package .local/customer-site.zip \
  --site-source "$EXPECTED_SITE_COMMIT" --release-key .local/trusted-site.pub \
  --owner-key .local/customer-owner.pub --catalogue-sha256 "$OWNER_SELECTED_CATALOGUE_SHA256"
```

Use `GET /api/inventory`, `GET /api/incidents`, and the per-incident
`/view` and `/report` routes. Each system's `/relationships` and
`/analysis-context` use the same account grants. [Site input verification](customer-site-package.md)
