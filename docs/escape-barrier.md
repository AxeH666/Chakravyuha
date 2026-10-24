# Escape Barrier — local component validation

PR12 is independently approved and merged at `f513eaa` (approved head `046acab`).
Independent validation passes 114 unit, 110 network, 19 native fault, 13 guarded
recovery and 69 legacy-backup checks, plus actual dead-sink rejection. R12-01 is
closed; its original failure and correction history remain below.
Full product, portable-Linux and latency acceptance are not claimed. The network
suite retains 100 prohibited service egress, 100 lateral and 100 Trap Chamber
attempts with reachable positive controls and native observations.

The design keeps Trap Chamber workloads network-disabled. Protected
business workloads receive their own guarded network namespace, allowing the
existing authenticated ingress and exact required policy/DNS flows while denying
other outbound traffic. A trusted guard holds only NET_ADMIN in that private
namespace; the application holds no capabilities. The guard has no network
listener, protected credentials, host namespace, Docker socket or host firewall
access. Its Docker owner remains a trusted controller boundary.

Rules use nftables in the owned container namespace, not Docker's global firewall
backend. Startup installs a default-deny policy before a workload is admitted.
Policy changes must be atomic, independently observed and correlated to signed
control records. Quarantine must block established traffic as well as fresh
connections; native socket teardown and subsequent denied attempts must be
verified, using an explicitly authorized exact-workload stop if kernel socket
destruction is unavailable. No client-supplied firewall text or arbitrary container target is allowed.

CoreDNS is selected for authoritative local synthetic DNS without external
forwarding, instead of adding a custom DNS server. Actual package/image pins and
runtime observations are retained in the evidence files. This adds no
cloud service, daemon setting, host-wide firewall change or GPU requirement.

The integration must preserve enforced networking after backup recovery and
refuse downgrade to older configurations that omit a required barrier. Recovery
starts only after fresh credentials and the required network boundary are ready.
Older component fixture formats remain supported within their original scope.

Required adverse cases include namespace recreation/restart, missing or changed
rules, DNS exfiltration attempts, IPv6/direct-IP paths, controlled host-gateway
destinations, and retained connections. Never treat an unreachable positive
control as a successful denial. A daemon-wide restart on this shared Desktop
installation would disrupt unrelated workloads and is not authorized; retain
that exact deferred check for PR25 rather than claiming it was tested locally.

Official references used for the design:

- [Docker network behavior](https://docs.docker.com/engine/network/) and
  [bridge semantics](https://docs.docker.com/engine/network/drivers/bridge/).
- [nftables chains and hook priorities](https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains)
  and [atomic rule replacement](https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement).
- [CoreDNS authoritative zone files](https://coredns.io/plugins/file/) and
  [official releases](https://github.com/coredns/coredns/releases).

Standard Linux, independent evidence custody and full product acceptance remain
NOT TESTED. The existing G16 latency FAIL is unchanged. See `Future Work.md` for
the required validation and `pending_answers.md` for the already-recorded live
DRONA prerequisites; no repeated infrastructure question is needed.

Local implementation under validation:

- `escape_lab` admits only finite business slots and active/quarantine modes.
  No public API, LLM tool, arbitrary Docker target or caller firewall text exists.
  Guard startup loads quarantine before applications join; application startup
  verifies exact container/image/namespace identities, peer addresses and native
  policies. Existing workloads have no capabilities and retain mTLS and scoped
  DB enforcement. Guards have only NET_ADMIN, no mounts and no network listener.
- `escape_policy` compiles the small IPv4 policy and independently constructs its
  expected native JSON. Every policy transaction deletes and recreates only the
  private `inet chakra_escape` table atomically, then compares every native rule,
  expression, hook, priority and default policy. Only counters and handles are
  excluded from identity. Blanket established/loopback allowances are absent.
  Replies to inbound authenticated business TCP sessions remain permitted; this
  network control does not claim to inspect or prevent misuse of authorized data
  within an allowed application response.
- `escape_registry` signs authorization before effects and verified observations
  afterward. Each record binds exact guard CID/image/runtime hash, namespace,
  peers, rule hash, native hash and correlation. An external-to-workload private
  checkpoint detects tail loss. A partial or unwritable checkpoint blocks reuse.
  All custody still shares the local owner's failure boundary (FW-02/03).
- CoreDNS 1.15.0 serves only `chakra.test` with explicit policy/business/control
  names. Unknown local names return NXDOMAIN; outside names are REFUSED. There is
  no recursive forwarder, query logging or real secret in a zone. Decoys remain
  network-disabled until their finite world interface exists in PR14/15; an
  unimplemented decoy DNS name is absent, not a fictitious reachable service.
- Owned network IPv6 setup happens before guard startup. Actual dual-stack probes
  test default-deny behavior; no global Docker IPv6/firewall setting is changed.
  Debian bookworm tools are pinned to nftables `1.0.6-2+deb12u2` and iproute2
  `6.1.0-3`. The upstream CoreDNS binary is copied without file-capability xattrs
  so it executes under cap-drop ALL rather than broadening DNS privileges.
- Quarantine replaces allowlists and destroys actual established TCP sockets using
  namespace-local `ss -K -t` where supported. If sockets remain, it may stop only
  the exact pre-bound workload whose full CID was explicitly supplied with
  `--expected-workload-id`. It verifies immutable identity, actual stopped state,
  PID zero and an empty established-TCP readback. Observed live sockets without
  that authorization are refused before effects. A later race or observation
  failure can leave enforced quarantine with an unverified operation; it never
  silently stops another workload. This fallback causes service downtime. Both paths produce `NAMESPACE_FENCED`, not either Agent Decapitation outcome. PR18
  still must independently prove credential lineage and runtime/access outcomes.
- A guarded backup records its required boundary in signed configuration. A
  separately held requirement marker rejects older otherwise-valid snapshots
  before creating a destination. Fresh recovery creates new guard custody and
  namespace bindings; source IDs never authorize restored processes. Maintenance
  resume is audited and reapplies/observes networking before application startup.

Reproduction commands (results remain subject to the current validation status):

```sh
.venv/bin/python -m unittest discover -s tests
.venv/bin/python -m chakravyuh.escape_probe
.venv/bin/python -m chakravyuh.escape_fault_probe
.venv/bin/python -m chakravyuh.escape_recovery_probe
```

For a new owned manual fixture:

```sh
.venv/bin/python -m chakravyuh.escape_lab bootstrap --project chakravyuh-escape-demo
.venv/bin/python -m chakravyuh.escape_lab prepare --project chakravyuh-escape-demo
.venv/bin/python -m chakravyuh.artifact_lab seed --project chakravyuh-escape-demo
.venv/bin/python -m chakravyuh.escape_lab up --project chakravyuh-escape-demo
.venv/bin/python -m chakravyuh.escape_lab inspect --project chakravyuh-escape-demo
.venv/bin/python -m chakravyuh.escape_lab down --project chakravyuh-escape-demo
```

Quarantine requires `--slot business-a|business-b` and `--expected-id` with the
full current guard CID from native inspection. On this WSL kernel, also supply
`--expected-workload-id` with the full current business-container CID to authorize
the bounded stop fallback when live TCP sockets exist. Reconfiguration requires stopped
protected workloads; backup maintenance requires the audited `backup_lab resume`
path. A custody mismatch is an unresolved operation, never an instruction to
manually manufacture a passing checkpoint. Continuous ingestion/reconciliation
belongs to PR17/18 and remains tracked in FW-08/FW-10.

Early validation findings are preserved rather than relabeled as passing runs:

| Observation | Correction or boundary |
|---|---|
| Native namespace capability probe denied a reachable owned TCP listener | Actual nftables support confirmed; not the full matrix |
| Compose reports `CAP_NET_ADMIN`; upstream CoreDNS file capabilities prevented execution under cap-drop ALL | Exact capability-name normalization; copy DNS binary without those xattrs |
| Text rules supplied with nft JSON-input mode returned success without the intended policy | Use text input mode and compare independent native JSON expectations; never trust command success alone |
| A second Compose build could recreate a just-verified namespace | Create/build controls first; application admission uses no-build/no-recreate plus pre/post native identity checks |
| Adding a live IPv6 interface emitted neighbor advertisements that default-deny rejected | Create the owned IPv6-capable bridge before guards and workloads start |
| Both gateways returned 503 after IPv6 DNS answers became available, while direct business listeners returned 403 | Set both Envoy gateway paths to V4_ONLY for their actual IPv4 upstream listeners; retain native IPv6 denial tests |
| The test script was absent from the deliberately finite business image | Feed the fixed test script through owned Docker exec stdin; add no test mount, listener or capability to the application |

The gateway correction follows Envoy's documented
[DNS lookup family behavior](https://www.envoyproxy.io/docs/envoy/latest/api-v3/config/cluster/v3/cluster.proto.html#enum-config-cluster-v3-cluster-dnslookupfamily).
Native diagnostic evidence is retained in `docs/evidence/pr12-*failure.json`,
`pr12-dual-stack-gateway-diagnostic.json` and
`pr12-live-ipv6-attachment-observation.json`. Final local evidence uses frozen source inputs; the final independent review passed
at `046acab` and PR12 merged as `f513eaa`. Historical failures retain their original source hashes and results.

Denominators are explicit: the network suite exercises 100 prohibited outbound
attempts from a real compromised-service test process, 100 lateral attempts, and
an additional 100 prohibited Trap Chamber attempts for the local G06 prerequisite.
These are repeated attempts across named destination/protocol classes, not a claim
of 100 distinct hosts or universal network coverage. Full BO-LATERAL, G06 and G20
acceptance still requires the later complete attack harness, DRONA-offline reruns
and standard-Linux validation. The protected DB uses only a Unix socket; a TCP5432
sink is labeled synthetic and is never represented as a real database listener.

A full deployment shutdown seals Vault. Explicitly start/unseal it using the
existing owner Vault workflow before resuming a previously prepared instance;
Escape Barrier startup never unseals a key service automatically. Fresh recovery
performs its already-defined isolated authentication reset/unseal ceremony.

Native socket teardown limitation: the owned diagnostic retained established
sockets after successful `ss -K` and `ss -K -t`, both before and after quarantine.
The published [WSL 6.6.87.2 kernel configuration](https://raw.githubusercontent.com/microsoft/WSL2-Linux-Kernel/linux-msft-wsl-6.6.87.2/arch/x86/configs/config-wsl)
disables `CONFIG_INET_DIAG_DESTROY`, consistent with that observation. The
[ss manual](https://man7.org/linux/man-pages/man8/ss.8.html) documents silent skipping
of unsupported socket closure. The failure is preserved in
`pr12-native-socket-destroy-diagnostic.json` and
`pr12-initial-established-teardown-failure.json`. No kernel or daemon change was
made. The explicit stop fallback is real runtime enforcement, leaves the other
business service running, and does not claim either Agent Decapitation outcome.
The kernel-only path must still be exercised on standard Linux (FW-13/PR25).

Native Engine inspection also returned the same workload mounts in varying list
order. Workload identity canonicalizes that unordered map observation while
retaining all mount attributes, multiplicity and ordered command/configuration
fields. The native observation and unit tests retain the distinction between
reordering and a changed writable mount or command.

Initial frozen-source native result at `254b1d5`: 108 coded checks passed, including 100 prohibited service
outbound attempts, 100 lateral attempts and 100 Trap Chamber attempts, all with
reachable positives. Quarantine used the explicitly authorized exact-workload
stop; runtime exit, PID zero, empty sockets, fresh denial and sibling availability
were independently observed. The original guard-death denial claim had R12-01
and is superseded by the corrected lifecycle evidence. Restarted namespace
mismatch was refused; fresh recreation restored legitimate access.
All test-owned containers/networks were removed. See
[`pr12-native-network.json`](evidence/pr12-native-network.json).

The single complete quarantine operation measured **9,711.099 ms**. It includes
controller authorization and repeated native verification, not just Docker stop.
This is an explicit response-time integration risk (FW-14); it does not establish
the locked 100-trial containment/termination latency gates. No threshold is waived.

Initial local evidence at `254b1d5` (guard-exit proof superseded below):

| Check | Result / artifact |
|---|---|
| Unit schema, real signatures and policy identities | 114 PASS; [unit output](evidence/pr12-unit.txt) |
| Actual network matrices and lifecycle | 108 coded checks; R12-01 supersedes guard-exit claim; [network report](evidence/pr12-native-network.json) |
| Native privileges, rule drift and custody failures | 19 PASS; [fault report](evidence/pr12-native-faults.json) |
| Guarded maintenance/downgrade/restore | 13 PASS; [recovery report](evidence/pr12-native-recovery.json) |
| Prior backup functionality | 69 PASS; [legacy regression](evidence/pr12-legacy-backup.json) |
| Native source/signature/cleanup reconciliation | [30 network signatures and 78 source hashes per report](evidence/pr12-reconciliation.json) |

The guarded restore measured 94,871.324 ms through access verification. Its old
source token received 403 on the restored instance and 200 on the source. Exact
plaintext and fresh guard/namespace identity were verified; both deployments were
removed. A preceding concurrent run failed the still-valid-source-token assertion;
[that failure](evidence/pr12-concurrent-recovery-token-check-failure.json) remains
visible. The isolated rerun changed neither the 300-second token lifetime nor the
assertion. Its observational wrapper records only actual status/timing, never
credentials or plaintext; do not infer an independently proved cause for the
prior failure from the later pass.

All initial suites share the same 78 source hashes at `254b1d5`. The correction
changes two test files; the other 76 inputs and production enforcement remain
identical. [Provenance](evidence/pr12-correction-provenance.json) verifies every
original captured hash against Git rather than claiming it matches changed code. The legacy regression additionally
verified 21 backup audit signatures and cleaned six owned deployments. These local
functional results do not close independent custody, Linux, continuous ingestion,
full containment/decapitation, or either outstanding latency risk (FW-09/FW-14).

Initial independent review R12-01 blocked merge: the original guard-exit denial could accept
an expired/stopped sink. The reviewer reproduced this with real runtime stops;
no enforcement bypass was observed. The corrected test brackets the denial with
immediate unguarded positive connections and keeps both finite fixtures alive for
at most 900 seconds. A targeted regression actually stops the sink and requires
the corrected proof to fail before claiming guard-exit enforcement. Correction
self-validation and separate re-review passed; R12-01 is closed. Previous 108-check reports
remain historical; their guard-exit claim is superseded, not counted as validated
by a bare failed connection. The outbound/lateral/Trap matrices were unchanged and
already had reachable controls.

Corrected lifecycle evidence: [29 native checks](evidence/pr12-corrected-lifecycle.json)
pass with immediate reachable controls around guard-exit denial. The
[actual dead-sink regression](evidence/pr12-dead-listener-regression.json) confirms
an unavailable sink rejects the test before any denial claim. Its expected false
positive-control observation is retained explicitly. [Reconciliation](evidence/pr12-correction-reconciliation.json)
verifies 78 current inputs per report, 20 signatures and actual custody files;
both owned deployments are removed. [114 unit tests](evidence/pr12-corrected-unit.txt)
also pass. Reproduce the targeted checks with `PYTHONPATH=. .venv/bin/python
docs/evidence/pr12-lifecycle-correction-probe.py` (append `--dead` for the negative
control). The separate reviewer reran the complete corrected 110-check network suite successfully.

Final independent approval and merge are recorded in
[the review](reviews/pr12-independent-review.md). [Reconciliation](evidence/pr12-independent-fixed-reconciliation.json)
verifies all five current reports, 78 source hashes each, 38 reported network
signatures plus the preserved pending authorization, and 21 backup signatures;
all review-owned containers/networks are removed. Guarded recovery took
96,921.121 ms with source200/restored403 for the same old token. Quarantine took
5,919.610 ms once; no latency gate passes on that observation.

The post-guard-exit error was ENETUNREACH with successful immediate sink controls.
This proves no outbound path in that runtime state, not a measured post-exit nft
reject-counter increment. Normal matrices separately verify native counters.
Trusted Docker-owner peer replacement must use guarded maintenance; continuous
replacement/crash reconciliation remains FW-08/10 and PR17/18.
