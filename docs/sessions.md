# Live session registry

The registry stores opaque credential digests in PostgreSQL. Fixed synthetic
identities are `user-a`, `user-b`, `service-a`, `service-b` and `synthetic-admin`.
The last is a business administrator, not a host, policy or Vault administrator.
Operator API authority comes from its mTLS certificate, never a caller role header.

Credentials have a finite lifetime and a lineage/family epoch. Renewal invalidates
the prior credential. Family revocation fences admissions, then waits for registered
operations to acknowledge actual closure. Disabling a principal additionally fences
its bootstrap credential and all families. Database unavailability denies admission.
No positive authorization cache or model decision can override the current rows.

```sh
uv run --frozen python -m chakravyuh.session_lab
uv run --frozen python -m chakravyuh.session_probe
```

The first exercises the real database contract; the second exercises actual TLS
requests, cookies/CSRF, stream EOF, fresh access probes and signed evidence delivery.
Both create unique owned Docker projects and retain private state under `.local/`.
They are component development commands, not the full PoC or CEO demonstration.
PR 04 passed separate AI review and merged; its review and scoped evidence are
linked in the implementation ledger.

To retain a local synthetic registry between requests:

```sh
uv run --frozen python -m chakravyuh.session_lab bootstrap --project chakravyuh-session
uv run --frozen python -m chakravyuh.session_lab up --project chakravyuh-session
curl --cacert .local/chakravyuh-session/pki/ca.crt --cert .local/chakravyuh-session/pki/operator.crt --key .local/chakravyuh-session/pki/operator.key https://localhost:19444/health
uv run --frozen python -m chakravyuh.session_lab down --project chakravyuh-session
```

Use a fresh project for a fresh fixture. Existing database schemas are not silently
rewritten. Bootstrap stores synthetic login material in the private ignored
`bootstrap-credentials.json`; the integration harness handles it without printing
or logging it. The evidence listener uses 19443 and the registry uses 19444 by
default; optional `--port`/`--session-port` select distinct free localhost ports.

The bounded `/stream` endpoint holds the current principal/family fence through
each output chunk. A revoke waits for that bounded effect to finish, commits a new
epoch, and requires the real socket to close before acknowledging a drained
operation. A client may receive bytes already emitted before the fence; the test
records emission and observed EOF separately rather than claiming buffered bytes
vanished. Fresh protected requests must fail after the registry receipt.

The HTTP probe repeats 100 active-stream revocations and fresh denials, recording
raw monotonic timestamps and p95/max latency. These measurements cover the registry
and registered HTTP streams only. **The locked end-to-end revocation gate remains
NOT TESTED** until Vault tokens, application/DB connections, queued work and runtime
handles are integrated and separately probed. Native Linux also remains deferred.

Cookie mutations require the exact configured Origin and a matching CSRF secret.
Cookies have Secure, HttpOnly, SameSite=Strict and Path=/ attributes with the
`__Host-` prefix. Header/cookie credential ambiguity is rejected. API bearer requests
use the same live registry checks. Raw bootstrap/session/CSRF credentials never
enter the evidence outbox; hashes are not used as bearer tokens.

Credential mutations commit their audit event in the same registry transaction.
Guarded responses instead commit an admission event in a separate transaction
while retaining the principal/family locks, before transmitting any protected
bytes. A failed audit commit blocks the response or closes the stream without a
new frame. `admit` records permission to attempt an effect with status 200; it does
not assert that the client received the response or that an effect completed.
The client probe independently records actual responses and stream frames. A separate
worker sends a minimal event over mTLS to the recorder and verifies its signature.
Delivery sequence numbers are separate from internal PostgreSQL sequence numbers,
which may have rollback gaps. A producer may retrieve only its own signed receipt
by correlation ID. This recovers a remote commit whose local acknowledgement was
lost without appending a duplicate event. It does not grant producer history/export
access. Outage leaves a visible pending count; pending evidence is not complete.
Unmeasured event latency is explicitly labeled `not_measured`; actual request and
revocation timings are collected by the independent client probe.

A process crash may close the socket before persisting its operation acknowledgement.
The registry intentionally leaves that operation pending; a restarted process is
not proof that an old process exited. Runtime-backed reconciliation belongs with
PR 18 and must precede complete acceptance. See FW-08 in `../Future Work.md`.

This component adds a narrow closed event vocabulary and source-bound receipt lookup
to PR 03. Authenticated event statements are not independent proof of their effect;
the probe compares them with actual HTTP, socket and database observations.

Recorded local validation: 47 regression tests, 16 DB-core checks, 36 HTTP checks
and 28 evidence-recorder regression checks passed. The 100-stream HTTP cohort
observed p95 282.080 ms and maximum 304.381 ms for revoke plus fresh denial; this
is a registry measurement, not the complete locked end-to-end gate. Raw trials,
request correlations, source digests and retained failure are in `docs/evidence/`.
Fixture TLS certificates expire after two days; fresh disposable projects generate
new material. Full production certificate lifecycle is not claimed.

The PR06 [business deployment](business-testbed.md) also registers protected
operations. Unconfirmed business execution keeps revocation pending; confirmed
responses close registration. This does not resolve all downstream handles or
crash reconciliation in FW-08.
