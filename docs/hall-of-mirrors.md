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
and a private writable directory containing its Unix ingress socket. It receives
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

Validation status:135 unit/local-transport tests and122 native checks passed,
including100/100 coherent trials,10/10 legitimate reads and510 signed owner
observations. See `evidence/pr14-world-self.json`. Independent review is pending. EA-01 permits continued construction with the PR13
availability limitation; no full product scorecard PASS is claimed.

The12-check native trap fault/reset regression also passes; prior-profile
registration, exact runtime drift rejection, reset and failure cleanup remain
functional. See `evidence/pr14-trap-regression.json`.

Initial independent review at4f3d341 found three native-confirmed defects in the
trusted client/lifecycle: a dripping peer delayed stop, a socket symlink delegated
to a foreign host peer, and a wrong-slot create removed the existing decoy. Failed
proof remains archived. The correction bounds the owner client across the whole
HTTP response, pins a no-follow socket inode through connect and restricts world
creation to the decoy slot. Cleanup additionally requires the exact creation
attempt label.137 unit checks pass; native correction review is in progress.

Corrected hostile native regression:12/12 checks pass. The actively dripping
peer is cut off in3,028.682ms; actual controlled stop completes4,711.872ms after
the request began. This is a single control-availability observation, not G04's
100-trial/p95 acceptance. The real external synthetic socket remains reachable
before/after the denied symlink; it receives no delegated connection. Wrong-slot
creation is denied while the original decoy still runs and serves200. All three
fixtures removed. Run `.venv/bin/python -m chakravyuh.world_fault_probe`.

Corrected author verification at final runtime source:138 unit/local-transport
checks,122 native world checks and12 hostile-world plus12 legacy-trap checks
PASS.100/100 coherent stateful trials,10/10 legitimate reads,510 verified signed
observations and90 unchanged input hashes; all owned containers/networks cleaned.
The original failures remain archived. No test threshold or enforcement relaxed.
Independent exact-head re-review remains pending. Reports:pr14-world-corrected,
pr14-world-faults-self andpr14-trap-corrected in docs/evidence.
