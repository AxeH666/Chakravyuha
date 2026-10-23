# Silent Watchman recorder component

The recorder authenticates producer certificates, projects submitted events into
a closed vocabulary, and appends signed records to PostgreSQL. It produces real
timelines from exercised requests. It does not infer containment, attribute an
attack, or make a complete security-action verdict. Later components add their
typed events and independent effect verifiers.

```sh
uv sync --frozen
uv run --frozen python -m unittest discover -s tests -v
uv run --frozen python -m chakravyuh.evidence_lab verify
```

This uses the existing Docker engine and creates a unique disposable project.
The test uses real mTLS, PostgreSQL grants, signatures, concurrency, database
outage/restart and a deliberately full **2 MiB tmpfs tablespace**. It does not fill
the host disk. Cleanup removes only owned containers/networks; private reports,
database state and local signing/recovery material remain under ignored `.local/`.

For a persistent local recorder:

```sh
uv run --frozen python -m chakravyuh.evidence_lab bootstrap
uv run --frozen python -m chakravyuh.evidence_lab up
curl --cacert .local/chakravyuh-evidence/pki/ca.crt --cert .local/chakravyuh-evidence/pki/operator.crt --key .local/chakravyuh-evidence/pki/operator.key https://localhost:19443/health
uv run --frozen python -m chakravyuh.evidence_lab down
```

Leaf certificates expire after two days. Use a new project for a disposable run;
never delete a project holding required evidence without an operator-controlled
verified export. `down` preserves database state and private files. Bootstrap
refuses to replace existing state. The default project contains synthetic data
only and is not a production collector.

## Boundaries and protocol

The operator certificate may read `/bundle` and `/health`. The registered producer
certificate may POST `/events` and retrieve only its own signed receipt through
`/receipts/{correlation_id}`. Receipt lookup supports lost-acknowledgement recovery
and does not grant history/export access. Its certificate determines the producer; a
contradictory producer assertion is rejected. Clients cannot update or delete
records through the API. The database writer can SELECT/INSERT only and cannot
UPDATE, DELETE, TRUNCATE, DROP or create arbitrary tables. It holds neither the DB
administrator password nor the receipt-signing key. The collector has its own
signing key; a compromised producer cannot mint collector signatures.

PostgreSQL has `network_mode: none` and no TCP listener. Collector connections use
a narrowly shared Unix socket with mode 0700, SCRAM authentication and an enclosing
operator-owned state directory with mode 0700. PostgreSQL's official entrypoint
sets the socket directory itself to 03775; socket permissions and private parent
remain enforced. The DB data directory is not mounted into the collector. The
operator/Docker administrator and DB root remain trusted boundaries.

Events require a positive producer sequence, 32-character hexadecimal correlation
ID, bounded status/latency numbers and allowlisted kind/outcome/resource/subject.
Reviewed lifecycle action/timing-status fields support the session registry.
`not_measured` explicitly distinguishes an unavailable latency from a measurement.
Raw headers, paths, bodies, prompts and extra fields are dropped **before** signing,
database insertion or export. This finite vocabulary intentionally requires a
reviewed schema extension when another control is integrated. Correlation IDs and
numbers are metadata, not a defense against a malicious producer's covert channel.
No raw protected secrets should ever be submitted.

An advisory transaction lock serializes append and sequence checks. A replay or
gap receives HTTP 409 and a signed rejection record; it cannot silently become an
accepted event. Each committed event is Ed25519-signed with a format-specific
domain separator and linked by SHA-256 to its predecessor. The response carries a
signed checkpoint only after transaction commit. Storage errors return 503 with
`evidence: unknown`; health never infers write availability from a successful read.
Absence of events does not establish complete coverage. The current stream has a
100,000-record limit; reaching it is a visible failure requiring a fresh authorized
stream and retention of the exported predecessor, not silent history deletion.

The implementation uses established [PyCA Ed25519](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/)
and [PostgreSQL grants](https://www.postgresql.org/docs/17/sql-grant.html).
Dependencies are frozen in `uv.lock` and hash-checked container requirements.
The official [PostgreSQL image entrypoint](https://github.com/docker-library/postgres/blob/master/docker-entrypoint.sh)
explains its temporary initialization server; readiness checks the final PID 1
process before considering database queries ready.

## Verification and storage independence

Verification requires an explicitly pinned public key and a caller-held latest
checkpoint. A bundle cannot pick its own trusted key or silently replace the
expected checkpoint. Altered records, broken links, missing tails, substituted
checkpoints, wrong keys and rollback against a newer checkpoint are rejected.
Signatures authenticate producer statements and detect alteration; they do not
prove the truth of a compromised producer's claim. Future scorecards must compare
those statements with actual policy/Vault/runtime/access probes.

```sh
uv run --frozen python -m chakravyuh.evidence /path/to/bundle.json --public-key /path/to/signing.pub --checkpoint /path/to/held-checkpoint.json
```

Public keys use raw 32-byte Ed25519 format. The integration run saves these files
under its private project directory. Exports stream a consistent DB snapshot;
the offline CLI permits up to 128 MiB with strict duplicate/numeric/depth checks.
A partial export is invalid JSON or lacks a valid matching checkpoint and cannot
pass verification. The PR 01 envelope format retains its original 4 MiB limit.

The local copy protocol verifies the bundle/held checkpoint, creates a new
content-addressed file exclusively, fsyncs file and directory, then signs a receipt
with a separate operator-held key. An existing copy cannot be overwritten through
this function. The file owner can still alter/delete same-host files; signed
verification can detect alteration, but this is **not off-system protection**.
Receipt verification binds the bundle digest and checkpoint digest. The independent
destination and custody tests remain FW-02, with status DEFERRED/NOT TESTED.

Recorded component results and public verification material are under
`docs/evidence/pr03-*`. Retained failures document the initial socket-path mismatch
and temporary-server readiness race. Product acceptance, complete source coverage,
full G10 ciphertext/evidence cohorts, and off-system protection remain NOT TESTED.
The 100 modified-signature regression cases are a component result only.

PR06's larger business cohort exposed slow receipt recovery at scale. An exact
source/correlation expression index now supports the existing source-bound lookup;
append-only role privileges and cryptographic verification are unchanged. A
partial pending-outbox index and removal of the busy-loop idle delay improve
session delivery without dropping events or acknowledging an unverified receipt.
The retained failed run and final validation are documented in
[business testbed](business-testbed.md). Existing private schemas are not silently
migrated; create fresh fixtures for the revised schema.

The recorder server now uses a bounded three-connection PostgreSQL pool, and the
session delivery worker has a separate two-connection pool. These reuse
connections only: each event/receipt query retains its transaction, source-bound
lookup, advisory locks and cryptographic verification. Session HTTP guards do not
share the delivery pool. CLI/direct Recorder users retain the default unpooled
lifecycle. Pool outages/timeouts remain unknown/pending, never successful evidence.
