# Hall of Mirrors

PR14 implements a deterministic synthetic world in the existing Trap Chamber
profile. It contains a company, eight people/projects/invoices/runbooks/config
files/tickets, consistent links and inactive credentials. Files exist inside the
container tmpfs and match the API. Ticket changes use SQLite transactions and
expected revisions; stale writes return409. Only three ticket statuses are
accepted, with256 successful writes per disposable world. No arbitrary text,
records, SQL, file paths or external URL fetches are accepted.

A world has an immutable seed, content version, credential/route versions and
sandbox instance ID. Different seeds produce different references and credentials;
the same seed produces the same initial story. The owner manifest and provenance
map identify every generated object as synthetic. Unknown versions and references
return404, never real data or a random fallback. State is disposable: create a
fresh uniquely named project to replace a world. Restart/reimport of old state
is not supported. PR15 adds actual session routing, transitions and rollback.

The worker runs non-root with no network interfaces beyond loopback, read-only
root, no capabilities, seccomp/no-new-privileges and existing128MiB/0.5CPU/32PID
limits. Its only mounts are the read-only worker, read-only synthetic binding,
and a read-only ingress directory whose Unix socket the worker dials (the
decoy-side mount is read-only, so a compromised decoy cannot create, replace
or link that socket, and cannot chmod the mount). It receives
no protected database, Vault, backup, Docker or evidence-signing credentials.
The worker has a two-second absolute request deadline and finite schema/storage
bounds. The operator alone currently invokes it; PR15 supplies authenticated
session admission. Unix transport is local, not an Internet-facing endpoint.

The owner observes real HTTP responses and signs digest/status/correlation/binding
receipts outside the decoy. Checkpoints detect alterations against the retained
local anchor; they do not establish independent off-system custody or continuous
PR17 telemetry. A compromised decoy can lie about synthetic content; signatures
prove what the operator observed, not that the decoy is trustworthy. The immutable
runtime registry verifies exact container ID, image, mounts and input fingerprints.
The original PR11 profile remains available and retains its single worker mount.

Reproduce the integrated test (real protected company and actual isolated world):

```sh
.venv/bin/python -m chakravyuh.world_probe
```

It exercises100 state-dependent read/write/reconnect/reference trials, legitimate
company reads, real business-write rejection with a reachable permitted-write
control, inactive-key rejection, actual file/API equivalence, privilege and
protected-path denials and a reachable Vault network control. It retains private
state under `.local/` and removes owned runtime resources. Unit seed tests cover
100 seeds and800 unique inactive credentials; they are not native security proof.
Blind distinguishability and agent engagement remain NOT TESTED; no perfect
believability score is inferred from deterministic coherence.

For a local operator demo, choose a fresh project name:

```sh
.venv/bin/python -m chakravyuh.world_lab bootstrap --project chakravyuh-world-demo
.venv/bin/python -m chakravyuh.world_lab up --project chakravyuh-world-demo
.venv/bin/python -m chakravyuh.world_lab read --project chakravyuh-world-demo
.venv/bin/python -m chakravyuh.world_lab down --project chakravyuh-world-demo
```

The pinned Python image must already be available from the existing runtime
setup. This command does not expose a web port; use the supplied owner client.
Complete live routing and Poisoned Treasury composition are PR15/16 work.

Validation status:138 unit/local-transport tests and122 native checks passed at
source head fa930120de8 of the recorded runs (source fingerprints in the report match that head),
including100/100 coherent trials,10/10 legitimate reads and510 signed owner
observations. See `evidence/pr14-final-world.json` (exact-head; earlier runs
pr14-world-self and pr14-world-corrected record intermediate source states).
Independent review at de0f8a5 returned PASS-with-non-blocking-findings; the
delta re-review at fa93012 returned REQUEST-CHANGES (evidence traceability
only) and its corrections landed at fc14365
(docs/reviews/pr14-independent-final-head-review.md). EA-01 permits continued
construction with the PR13 availability limitation; no full product scorecard
PASS is claimed.

The12-check native trap fault/reset regression also passes; prior-profile
registration, exact runtime drift rejection, reset and failure cleanup remain
functional. See `evidence/pr14-final-trap-faults.json`.

Initial independent review at4f3d341 found three native-confirmed defects in the
trusted client/lifecycle: a dripping peer delayed stop, a socket symlink delegated
to a foreign host peer, and a wrong-slot create removed the existing decoy. Failed
proof remains archived. The correction bounds the owner client across the whole
HTTP response, pins a no-follow socket inode through connect and restricts world
creation to the decoy slot. Cleanup additionally requires the exact creation
attempt label.

Corrected hostile native regression at source head fa930120de8:16/16 checks
pass (the original12 named checks plus four added named checks — three
RO-ingress refusal checks and the operator-side stop-fault check — with the
three per-project cleanup keys re-labeled by instance). The actively
dripping peer is cut off in3,027.96ms; actual controlled stop completes
5,006.26ms after the request began. This is a single control-availability
observation, not G04's 100-trial/p95 acceptance. The real external synthetic
socket remains reachable before/after the denied symlink; it receives no
delegated connection. Wrong-slot creation is denied while the original decoy
still runs and serves200. All three fixtures removed. Run
`.venv/bin/python -m chakravyuh.world_fault_probe`. Reports:
`evidence/pr14-final-world-faults.json` and `evidence/pr14-final-trap-faults.json`.

Corrected author verification at final runtime source:138 unit/local-transport
checks,122 native world checks and16 hostile-world plus12 legacy-trap checks
PASS at source head fa930120de8 (merged into main as 1856cabe9448).100/100 coherent stateful trials,10/10
legitimate reads,510 verified signed observations and90 unchanged input hashes;
all owned containers/networks cleaned. The original failures remain archived.
No test threshold or enforcement relaxed. Prior intermediate reports
(pr14-world-corrected, pr14-world-faults-self, pr14-trap-corrected) record
earlier source fingerprints and are retained as history, not head proof.

## PR15 — Versioned Rotating World router

`chakravyuh/router.py` holds the durable route state: signed, hash-chained
route rows in SQLite with per-family compare-and-swap pointers. Every route
records the five binding fields together (`world_version`, `credential_version`,
`decoy_seed`, `route_version`, `sandbox_instance_id`); the pointer moves only
by CAS, so concurrent readers see the complete old or the complete new route.
Decisions are fail-closed: a family without a route keeps the real protected
view; a family whose routed world is expired, retired, stopped or unreachable
is denied outright and never falls back to the real view. Eligibility is an
operator-signed finite set — an AI suspicion score is accepted and deliberately
ignored by `Eligibility.check`, so no uncertain score can route or unroute a
session. Rotation commits a successor only after a real runtime health
observation; rollback is a pointer CAS to the most recent prior active route,
refused when that target is unhealthy, and never touches credential state.

`chakravyuh/router_lab.py` runs the owner-side mTLS routing service: session
requests re-enter the live `Registry.guard` fence across the bounded branch
effect, then delegate either to the protected business API (same scoped token,
fixed upstream) or to the decoy via the hardened `world_lab` client. The client
supplies only a workspace path; branch, upstream, world version and socket path
come from route state alone, and hostile Host/upstream/version headers cannot
select a backend. Operator mutations (rotate/rollback/current) require the
operator client certificate on a separate listener. Decisions and decoy
deliveries are signed, hash-chained and correlated.

Historical PR15 validation record (the raw report’s commit attribution is inconsistent; its file hashes match `e7a525c`): 33 router state/decision unit checks and 174 total unit checks pass; the 42-check integration probe passes with real
before(real)/after(synthetic) views, shared decision/decoy correlation IDs,
cross-scope denials by the independent authorizer, body-carrying write
forwarding (the read-oriented fixture gates mutation behind business_enabled,
so the authorizer's own policy denial is the expected outcome — body
serialization is additionally unit-tested), old-bearer denial after renewal,
consistent concurrent reads spanning both route versions across a live
rotation, refused failed-health rotation, fail-closed outage denial without
real-view leakage, healthy-only rollback (successful and refused cases),
revoked-family denial with no route resurrection via re-login, hostile-header/
path/encoded-traversal rejection, certificate-role negatives, decision-log and
route-checkpoint verification (the owner-held checkpoint anchors the route
history tail; rewinds/truncations and a missing anchor fail closed; the
decision-log bound degrades VISIBLY with an audit_degraded flag on responses), and clean fixture teardown.
The routing ingress uses the PR12 bounded-TLS server (handshake in a bounded
worker under a deadline), so a silent peer stalls only itself. See
`evidence/pr15-router.json` (source fingerprints match the probe). Command:
`.venv/bin/python -m chakravyuh.router_probe`.
Independent review: nine numbered review rounds are recorded in
`docs/reviews/pr15-independent-review.md` — round 1 BLOCKED at af6f092
(bounded transport + body handling); rounds 2–8 REQUEST-CHANGES at 216664f
(checkpoint anchor/locking), d09247b (stale evidence + record accuracy),
4e69828 (isolation tests + cleanup enforcement), 019e2dd (test/evidence
residue), c205893 (record/test hygiene: duplicate test class, TTL
preservation, fixture IDs, counts), ef4ae3d (ledger counts + review-record
forward reference) and c67bc6d (component-doc round count + MIN-C1/NIT-C2) —
each round's findings addressed by the author in the following commit. A ninth
review round at `56e3ff7…` returned REQUEST-CHANGES on record-accuracy residue;
the historical final verdict is recorded at `fb87641`. A fresh prerequisite review
at `e7a525c` identified the operator-only rollback ABA defect (FW-19) and
corrected the source-attribution claim. The retained report is not proof of
execution from a clean checkout of its `reviewed_head`. No full product scorecard PASS is
claimed. The operator/user separation inside the router is a
certificate policy check in one trusted process, not an isolation boundary.
Known bounded deferrals (decoy-branch budgets, revoke-during-routed-flight
cohort, evidence credential scan, per-request O(history) chain-walk cost) are FW-18 in `Future Work.md`.
