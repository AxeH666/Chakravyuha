# Registered runtime supervisor (component 18)

The broker executes a stop or quarantine only after evidence, policy, target,
epoch and signed operator approval checks. It records execution intent durably,
revokes the approved session family (including renewed descendants), then calls
the owner-registered supervisor. Caller text cannot supply a Docker command,
manifest, host PID, process handle, image or network. Runtime targets must be
the `controlled-agent` disposable slot with matching immutable descriptor,
current generation, exact container ID, ownership labels and confinement.
Unknown targets, decoys and critical services cannot enter this operation.

Quarantine conservatively stops the registered network-less instance. Family
revocation cancels protected session authority; there is no separate arbitrary
request-kill tool. No model proposal creates, restarts or removes a workload.
The fixture owner's cleanup is separate from the response supervisor.

`AGENT_INSTANCE_TERMINATED` requires native exited/PID-zero observation and a
matching signed runtime lifecycle record, plus native registry revocation,
closed database capabilities, actual Vault accessor denial with positive
controls, and a fresh protected API denial. `INTRUSION_NEUTRALIZED` is emitted
for verified family-access revocation after those access checks pass, including
when the family has an associated controlled container. That access-only action
never proves process termination. The process may still run.

`get()` returns the last recorded observation, not a continuous runtime claim.
`reconcile()` performs fresh verification, including for previously verified
requests. A restarted container or unavailable verifier downgrades the current
state to executed/unverified without deleting the historical verified record.
A lost receipt after actual stop is closed from fresh native observations;
the stop command is not blindly replayed. A failed/uncertain dispatch stays
unverified. This is not a claim of complete crash reconciliation at every
instruction boundary.

PR17 review follow-ups: dispatch records `stale` without an effect when context
or approval is no longer valid; stored approvals are verified again with their
request/policy/expiry bindings; Treasury observations have their own signing
domain and a separate key in the integrations; native handle verification
supports both A and B user/service scopes and the existing synthetic-admin
principal. Lookup authorities follow each operation's resource-service scope;
missing resource/accessor context remains unverified.
Non-JSON proposals receive a bounded denial. Journal capacity and lock-held
dependency calls remain known availability limits (FW-18).

Run the full fixed component cohorts using the existing Docker Desktop engine:

```sh
umask 077
mkdir -p .local/supervisor-proof
.venv/bin/python -m unittest discover -s tests -q
.venv/bin/python -m chakravyuh.supervisor_probe > .local/supervisor-proof/report.json 2> .local/supervisor-proof/run.log
```

The defaults plan 100 local stops, 100 remote neutralizations and 500 benign
business sessions. Every attempted row is retained, including failures; an
aborted run has an incomplete denominator and cannot pass. `--trials` and
`--benign` permit smaller diagnostic runs labelled reduced exploratory. Timing
uses monotonic clocks and nearest-rank p50/p95/max; quantitative targets remain
separate from functional checks, including p95 local stop ≤3 s and trigger
p95 ≤5 s/max ≤15 s. Timings include actual confirmation work. No baseline is
padded, no failed sample is filtered, and no target is changed.

Local trials bind a live disposable process to a renewed family, deliver a
real Treasury view, execute the approved stop, and test original/renewed token
re-entry. Remote trials use a separate child process making real TLS reads;
its PID and request heartbeat advance after revocation while each request is
denied. The supervisor never receives that child process handle. Its later
termination is fixture cleanup, not a defensive remote-kill outcome.

Additional native faults remove the controller checkpoint both before dispatch
and after real revocation immediately before the stop call. A failed stop keeps
the instance running and the outcome unverified; checkpoint restoration alone
cannot verify it. Explicit owner repair stops that exact fixture, after which
fresh reconciliation succeeds. Other faults reopen
the controller after a real stop with a missing receipt, and actually restart
a previously stopped container. A successful quarantine uses the same finite
registered stop path. The benign component cohort includes forged stop
proposals while the runtime adapter is present; the broader legitimate-admin
and Treasury-reader mix remains PR22/23. Policy v3 requires a separate operator
signature for revocation as well as stop/quarantine. The fixture signs each
positive trial explicitly. Its timings do not measure a human decision or
qualify an unattended trigger: G01 remains NOT TESTED with unchanged thresholds.
Full v1.0 acceptance, independent custody, standard Linux and live DRONA remain
incomplete regardless of these scoped results.

Historical PR18 review findings included conflated pre-dispatch dependency and
stale-authority states, plus journal growth on unchanged reconciliation. The
operator integration now preserves still-valid approval across pre-dispatch
dependency outages and coalesces identical reconciliation results. Dispatch with
an unverified result still does not prove revocation or stop took effect.
Sustained journal/lock pressure and complete crash-boundary recovery remain
incomplete; see FW-18 and LIMITATIONS.md.

A family-only revoke with a registered local instance reports
`INTRUSION_NEUTRALIZED` after verified access fencing. It has not proved that
local process stopped and cannot report `AGENT_INSTANCE_TERMINATED`.
Re-verification after the fixture owner's out-of-band restart/repair proves
that the instance is currently stopped with blocked access; it does not claim
that the broker executed a second stop or signed an authorization for that
owner repair. The historical runtime receipt remains from the initial action.
