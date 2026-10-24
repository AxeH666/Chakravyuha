# PR12 self-review — local checks PASS; independent review pending

Base: `39eb59f4ed015925d9890a27132b9aa17e1dab9c` (`main`, independently approved
PR11 merge). Branch: `feat/12-escape-barrier`. No independent PR12 approval or
merge is claimed in this pre-push self-review.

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

Final frozen-source validation:

| Suite | Result |
|---|---|
| Unit schema/cryptography/policy | 114 PASS |
| Native network/lifecycle | 108 PASS; 100 service outbound + 100 lateral + 100 Trap Chamber attempts |
| Native privilege/drift/custody faults | 19 PASS |
| Guarded backup maintenance/downgrade/restore | 13 PASS; exact data; old token source200/restored403 |
| Legacy backup regression | 69 PASS; three exact restores; six deployments cleaned |

Network tests include IPv6, direct IP, owned host-gateway listener, TCP/UDP DNS,
embedded-DNS bypass, reachable positives, deny counters, sink nonce absence,
retained TLS, scoped stop, fresh denial, sibling continuity, guard death/restart
and fresh namespace recreation. Fault tests use actual capabilities, real nft
transactions and real filesystem custody faults; no simulated security result.

All final reports match 78 unchanged source hashes. Reconciliation verifies 30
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
