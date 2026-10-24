# PR12 self-review — R12-01 corrected locally; separate re-review pending

Base: `39eb59f4ed015925d9890a27132b9aa17e1dab9c` (`main`, independently approved
PR11 merge). Branch: `feat/12-escape-barrier`. No independent PR12 approval or
merge is claimed. Initial independent review of `254b1d5` requested changes
for R12-01; this self-review covers that test-only correction as well.

Protected business workloads now run in actual default-deny network namespaces,
with authoritative-only lab DNS and a finite owner controller. The controller
signs authorization before effects and completion only after native policy,
identity, namespace and socket/runtime observations. Recovery retains the boundary
and rejects downgrade to older otherwise-valid backups.

Self-review corrections:

- Validate private mounts and encrypted seed before any control/DB startup.
- Prevent second-stage Compose recreation of verified guards; verify actual
  workload namespace before/after admission. Restarted guards cannot claim a
  different retained workload namespace.
- Use nft text input, atomic private-table replacement and independently expected
  native JSON. Preserve unknown expressions; normalize only counters/handles.
- Copy CoreDNS without upstream file-capability xattrs instead of adding privilege.
  Both matched gateways use IPv4 DNS for their actual IPv4 upstream listeners;
  prohibited IPv6 remains natively tested.
- Preserve explicit Vault unseal after full shutdown. Require source200/restored403
  with the same token, rather than treating natural expiry as restore protection.
- WSL silently skips unsupported socket destruction. Require an explicit full
  workload CID before optional stop fallback, then verify immutable identity,
  exit/PID zero and empty established sockets. Service downtime is explicit.
- Canonicalize only Engine's unordered mount-map observation; retain all mount
  attributes, multiplicity and ordered configuration. Actual eight-inspection
  diagnostics and changed-mount/command tests preserve this distinction.
- Real post-effect checkpoint failure leaves the operation unverified and blocks
  readiness/reuse, even after actual networking enforcement and runtime exit.

Initial frozen-source validation at `254b1d5`:

| Suite | Result |
|---|---|
| Unit schema/cryptography/policy | 114 PASS |
| Native network/lifecycle | 108 coded checks passed; guard-exit claim superseded by R12-01; 100 service outbound + 100 lateral + 100 Trap Chamber attempts |
| Native privilege/drift/custody faults | 19 PASS |
| Guarded backup maintenance/downgrade/restore | 13 PASS; exact data; old token source200/restored403 |
| Legacy backup regression | 69 PASS; three exact restores; six deployments cleaned |

Network tests include IPv6, direct IP, owned host-gateway listener, TCP/UDP DNS,
embedded-DNS bypass, reachable positives, deny counters, sink nonce absence,
retained TLS, scoped stop, fresh denial, sibling continuity, guard death/restart
and fresh namespace recreation. Fault tests use actual capabilities, real nft
transactions and real filesystem custody faults; no simulated security result.

All initial reports match 78 source hashes at `254b1d5`. The correction changes
only `escape_probe.py` and `network_probe.py`; 76 current inputs remain identical.
`pr12-correction-provenance.json` verifies every captured hash against that Git
head and identifies both changed test files. Enforcement code is unchanged. Reconciliation verifies 30
network registry signatures and actual journal/checkpoint correspondence; the
legacy regression verifies 21 backup audit signatures. All owned containers and
networks from final tests are removed. See `docs/evidence/pr12-reconciliation.json`
and the linked reports in `docs/escape-barrier.md`.

Guarded restoration took 94,871.324 ms through access checks. Complete quarantine
measured 9,711.099 ms in one run. These are observations, not 100-trial performance
passes. FW-14 retains the network response-time risk; existing G16 FAIL remains.
The earlier concurrent recovery run failed its still-valid-source-token assertion;
its report is retained. The isolated rerun changed neither token lifetime nor
assertion, and a status/timing-only observer records actual responses. No proven
root cause is invented from that later pass.

Historical failed runs retain their original results/source fingerprints. Locked
specification hashes are unchanged; Markdown links and `git diff --check` pass.
The staged known-secret scan passed against 48,063 private values/encodings;
its report is retained and the final staged tree is rechecked before commit.

Remaining acceptance boundaries: standard Linux and daemon-wide restart,
independent storage/custody, continuous native-denial ingestion, crash reconciliation,
full attack/benign and latency cohorts, DRONA and both Agent Decapitation outcomes.
FW-13 retains kernel-only socket destruction; WSL uses real authorized stop.
The review scope is this local network component, not full product acceptance.

R12-01 correction: check the sink from the independent unguarded probe immediately
before and after the guard-exit denial. Both finite test fixtures now last at most
900 seconds. Do not infer enforcement from a failed connection to a dead listener.

Correction self-validation passed 114 unit tests and 29 native lifecycle checks.
An additional real dead-listener run verifies 19 successful preceding observations
and the expected failed positive control; it makes no guard-exit denial claim.
That outer regression PASS means the invalid evidence was correctly rejected,
not that the unavailable destination was blocked by the firewall. Both actual
owned deployments were cleaned. Reconciliation verifies 78 current source hashes
per report, 20 signatures, and actual journal/checkpoint correspondence. See
`pr12-corrected-lifecycle.json`, `pr12-dead-listener-regression.json`,
`pr12-correction-reconciliation.json` and the retained reproduction script.

The separate reviewer must close R12-01 at the new pushed head and complete the
corrected full network suite and remaining review. No independent approval is
claimed by this self-review.
