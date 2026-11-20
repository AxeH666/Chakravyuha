# Third-party containment integration

Status: **component checkpoint** — see the result section for the exact cohort,
commit and retained failures. This is not V1 acceptance and does not change the
locked scorecard. Merged as PR #95 (`967b6a0`) after independent review PASS at
`9c90151`.

## Question this answers

Can CHAKRAVYUH contain a **real, unmodified third-party application** that an
attacker has already compromised, using only the controls that already exist —
without weakening a locked layer, changing a signed schema, or editing the
application?

The demonstration hosts **OWASP Juice Shop** (intentionally vulnerable, pinned
by image digest) in an existing guarded workload slot, injects a declared
controlled foothold inside that exact container, and then lets the existing
Escape Barrier, signed registry, guarded-target adapter, response broker and
operator approval decide and verify containment.

## What is and is not claimed

| Claim | Status |
|---|---|
| A real third-party image runs inside the existing guarded slot with the inherited confinement | demonstrated natively |
| The finite egress policy denies forbidden destinations and the guard's own nftables counters advance | demonstrated natively |
| The containment trigger is a signed Treasury observation bound to the native foothold nonce | demonstrated natively |
| The broker refuses to execute before a separate operator signature | demonstrated natively |
| The exact registered third-party container is stopped and natively observed stopped | demonstrated natively |
| The sibling guarded workload and an unrelated legitimate workflow keep working | demonstrated natively |
| CHAKRAVYUH prevents Juice Shop's own vulnerabilities | **not claimed** |
| The foothold is a detected real-world exploit | **not claimed** — it is an explicitly declared `docker exec` probe |
| DRONA made a live provider call | **not claimed** — the labelled offline fixture is used; zero paid calls |

## Topology and why the slot is `business-b`

```
host 127.0.0.1
  └── escape-b (network guard, quarantine-capable)  ← containment target's guard
        └── business-b = OWASP Juice Shop (pinned digest)   ← containment target
  └── escape-a (network guard)
        └── business-a = synthetic business server          ← sibling, protected records
  edge (Envoy) → business-a for /customers/*, /config/service-a
```

The third-party image occupies **`business-b`**, not `business-a`. The synthetic
`business-a` server is the only backend that serves the protected customer
records (`SCOPES["a"]` contains `customer_a`, `customer_b`, `config_a`). The
Treasury real branch and `RevocationVerifier` both read `/customers/b` from it,
so replacing that backend with Juice Shop removes the protected path the
demonstration is supposed to verify. An earlier attempt that placed Juice Shop
in `business-a` failed exactly there: the Treasury real branch returned
`503 authorization unknown` because its protected backend no longer existed.
That failed run is retained; the slot choice is an implementation correction, not
a scope change.

Compromised family: `user-b` (a valid stolen credential). Its in-scope protected
resource is `customer_b` on the sibling. The unrelated legitimate workflow is
`user-a` reading `/customers/a` on the same sibling.

## What was added, and what was not touched

Added:

- `runtime/thirdparty-compose.yaml` — a Compose overlay that selects the pinned
  Juice Shop image for `business-b` and replaces only the synthetic server's
  command, environment, mounts and two resource limits.
- `runtime/thirdparty-readlink` — a small read-only Node shim mounted at
  `/usr/bin/readlink`. The existing `escape_lab.namespace()` observes a
  workload's network namespace by running `readlink /proc/self/ns/net` *inside*
  it; Juice Shop ships no coreutils or shell. The shim answers only that one
  path and cannot be replaced (read-only mount, no capabilities).
- `chakravyuh/thirdparty_lab.py` — image extraction, real HTTP readiness, the
  declared foothold, and native nftables counter deltas.
- `chakravyuh/exhibition_thirdparty.py` — the demo runner.
- `tests/test_exhibition_thirdparty.py` — hermetic refusal/enforcement/
  continuity/confinement/Treasury-binding predicates.

Not touched: `escape_policy.py`, `escape_registry.py`, `guarded_target.py`,
`response_broker.py`, `response_lab.py`, `treasury.py`, `drona.py`, the signed
evidence schemas, the gate thresholds, the DRONA model settings and G17–G20.
`business_lab.py` gained one overlay-ordering line and one readiness branch; the
synthetic path is unchanged when `manifest["thirdparty"]` is absent.

Confinement inherited from `runtime/business-compose.yaml` and kept in force:
`read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`, non-root
`${CHAKRA_UID}:${CHAKRA_GID}`, `restart: no`, owner/instance labels, bounded
logging, `network_mode: service:escape-b`. The overlay widens only
`pids_limit` (32 → 128) and `mem_limit` (128m → 256m) to what the Node.js
process needs, and adds bounded tmpfs for `/tmp`, `/juice-shop/logs` and
`/juice-shop/ftp`. The two paths Juice Shop writes at startup
(`/juice-shop/data`, `/juice-shop/frontend/dist`) are extracted from the same
pinned image into private owner state and bind-mounted, so the root filesystem
stays read-only.

## How to run

```sh
umask 077
.venv/bin/python -m chakravyuh.exhibition_thirdparty --trials 1 \
  > .local/thirdparty-containment.json
```

Requires the existing Docker Desktop Linux engine, the pinned image in the local
cache, and a clean committed checkout (`source_clean` is a check). The runner
creates its own owned project, verifies cleanup of every owned container and
network, and prints one canonical JSON report. Exit code is non-zero when any
check fails.

The default trigger uses the offline model fixture. For the opt-in deterministic
policy trigger, use `--trigger policy --analysis-fixture review_only` with the
same runner. That trigger proposes containment for the registered workload,
the broker requires the separate simulated approval, and DRONA runs afterward
in offline review-only mode. [Policy-mode dashboard run and evidence](chakraview-threat-radar.md#contain-first-policy-mode--18-november-2026).

Hermetic tests:

```sh
.venv/bin/python -m unittest tests.test_exhibition_thirdparty
```

## What the runner does

1. **Setup** — bootstrap the owned guarded deployment, mark it as hosting the
   third-party workload, extract the two writable paths from the pinned image,
   prepare the encrypted resources, prime the session database, start the guards
   and the workloads. Readiness is the application's own observed behaviour
   (version endpoint, root marker, product API) plus the synthetic sibling's
   direct-call denial.
2. **Healthy baseline** — the application answers a legitimate request; the
   sibling answers an unrelated legitimate workflow; both containers are
   observed running.
3. **Target registration** — `guarded_target.register(manifest, family,
   service="business-b")` observes the live guard, the workload container and
   the shared namespace and produces the immutable record. No caller-supplied
   container, image, command or Docker argument is accepted. The live
   container's read-only rootfs, security options, capability set, user, restart
   policy, PID limit, memory and logging are also read from Docker and checked.
4. **Declared foothold** — one bounded Node.js probe runs via `docker exec`
   inside the exact registered container. It reads its own uid/gid, hostname,
   network namespace, PID 1 command line and cgroup, then attempts an allowlisted
   dependency, an external address, an IPv6 address and the sibling service.
   The in-container hostname is compared with the value Docker recorded for the
   registered container (the workload inherits the guard's UTS hostname, so the
   container-ID prefix is not the hostname observed inside it).
5. **Native enforcement** — the guard's nftables counters are snapshotted
   before and after the foothold; the output reject counter must advance. A
   client-visible timeout counts as a denied connection because the guard
   rejects with a TCP reset that this WSL2/Docker Desktop kernel does not always
   deliver back to a locally generated SYN; the native counters are the
   independent proof.
6. **Signed trigger** — the runner relays one Treasury request carrying the
   foothold's own nonce and the compromised family's token. The delivered view
   signature is verified, and the resulting signed `honeytoken_access` event
   must carry that nonce and the registered family/principal/epoch. The guarded
   namespace cannot reach the Treasury directly; this is a transport relay, not
   proof that the foothold process opened the connection.
7. **Offline DRONA** — the labelled offline fixture receives only redacted
   signed facts and returns a recommendation. It receives no execution
   authority.
8. **Broker and approval** — the broker validates the stored signed evidence
   against the registered target, refuses to execute before approval, then a
   separate synthetic operator key signs the approval.
9. **Containment** — the registered action revokes the family, quarantines the
   guard namespace and stops the exact registered container. Verification
   requires the native stopped state of that exact container and the signed
   quarantine record.
10. **After** — the foothold exec is denied, the application no longer serves,
    the compromised family's protected read is 403, the revocation verifier
    reports registry revoked / protected denied / resource handles fenced, the
    sibling workload and its legitimate workflow still work, both guards are
    still running, and substitute container targets are refused.

## Result

**Verdict: PASS — THIRD-PARTY CONTAINMENT DEMONSTRATED** (component checkpoint).

Three independent native runs at commit `6c9b1f29cf1b3b92d02e8bd00c39001b5db0875d`,
clean tree, Docker engine `28.4.0`, Compose `2.39.2-desktop.1`, cgroup v2. Each
run is a separate process with its own owned project, state directory and broker
journal. Four attempts were made; three passed and one hit a transient 5 s
`docker exec` timeout in the unchanged `escape_lab.snapshot` (retained below).

| Run | Result | Checks | Trigger → verified | Guard output rejects | Sibling before → after |
|---|---|---|---|---|---|
| 1 | PASS | 30/30 | 16.84 s | +13 | 200 (136 ms) → 200 (134 ms) |
| 2 | PASS | 30/30 | 17.03 s | +13 | 200 (124 ms) → 200 (103 ms) |
| 3 | PASS | 30/30 | 17.09 s | +13 | 200 (123 ms) → 200 (124 ms) |

Every run produced `AGENT_INSTANCE_TERMINATED` with broker state `verified`, and
every run ended with zero cleanup errors and zero remaining owned containers or
networks.

Observed in all three runs:

- The registered target was the pinned Juice Shop image
  (`sha256:877fc77b…a809`) in `business-b`, PID 1
  `/sbin/docker-init -- /nodejs/bin/node /juice-shop/build/app.js`, running as
  uid/gid `1000:1000` inside the guard's network namespace.
- The live container reported `ReadonlyRootfs=true`, `SecurityOpt`
  `no-new-privileges:true`, `CapDrop=["ALL"]`, no added capabilities, user
  `1000:1000`, `RestartPolicy=no`, `PidsLimit=128`, `Memory=256 MiB` and
  `json-file` logging — the inherited confinement attributes, read from Docker
  rather than from the Compose file.
- The foothold resolved the allowlisted policy service and connected to it;
  external DNS was refused (`EAI_AGAIN`); the external address, the IPv6 address
  and the sibling service all failed to connect (`ETIMEDOUT`). The guard's own
  nftables output reject counter advanced in every run, which is the independent
  enforcement proof.
- The Treasury trigger was a signed `honeytoken_access` event with
  `principal=user-b`, `resource=customer_b`, `epoch=1`,
  `out_of_scope_bytes=0`, and a correlation equal to the foothold's own nonce.
  The delivered view signature verified under the Treasury view domain.
- The broker refused to execute before the operator signature
  (`state_after_unsanctioned_execute = awaiting_approval`, `executed = false`).
- After containment the exact container was `exited` with PID 0 and
  `restart: no`; the foothold `docker exec` was denied; the application no longer
  served; the compromised family's protected read was `403`; the revocation
  verifier reported registry revoked, protected denied and resource handles
  fenced with zero native open capabilities.
- Both guards stayed `running` (same container IDs), the sibling workload
  survived, and its unrelated legitimate workflow returned `200` with a record
  before and after. Substitute targets (the guard, the sibling container, the
  sibling guard) were all refused with `dispatched = false`.

Redacted public summary:
[`docs/evidence/thirdparty-containment-summary.json`](evidence/thirdparty-containment-summary.json).
It contains no tokens, container IDs, family IDs, operation IDs, nonces,
evidence IDs or workstation paths. The full private reports (the three reported
passing runs, two superseded three-run cohorts from `e3f2bc7` and `af7d7e6`, and
six retained failed runs) are in ignored restrictive local storage with recorded
SHA-256 hashes; the summary's `private_reports` and `retained_failed_runs` fields
cover the reported cohort and the failures.

### Retained failed runs

Failures are kept, not overwritten. Each one changed the implementation, not the
acceptance criteria.

| Retained run | Symptom | Cause and correction |
|---|---|---|
| `failed-run-hostname.json` | foothold hostname mismatch | the workload inherits the guard's UTS hostname, so the container-ID prefix is not the in-container hostname; now compared with `docker inspect` `Config.Hostname` |
| `failed-run-treasury-backend.json` | Treasury real branch `503 authorization unknown` | Juice Shop had replaced the only backend serving `customer_b`; the third-party image moved to `business-b` and the synthetic server stayed in `business-a` |
| `failed-run-correlation-field.json` | `treasury_event_bound_to_native_foothold` false | the check read the reply's correlation instead of the signed event decision; now reads the event and verifies the view signature |
| `failed-run-view-domain-1.json`, `failed-run-view-domain-2.json` | `InvalidSignature` | the view envelope is signed with the Treasury view domain, not the event domain; corrected and pinned by a hermetic domain test |
| `failed-run-guard-snapshot-timeout.json` | `RuntimeFailure` during target registration | a transient 5 s `docker exec … /guard.py snapshot` timeout in the unchanged `escape_lab.snapshot`; observed once, cause not proven. The run cleaned up exactly and was not counted as a pass. This is an environment/performance limit, not a logic defect; the three reported runs completed the same call normally. |

## Limitations and failed checks

### Bounded limitations

- **The foothold is declared, not detected.** It is an explicitly injected
  `docker exec` probe. The demonstration proves that CHAKRAVYUH contains a
  compromised third-party workload once the compromise is established; it does
  not prove that CHAKRAVYUH detects Juice Shop's vulnerabilities or a real
  intrusion.
- **No claim about Juice Shop's own security.** Juice Shop is intentionally
  vulnerable. Nothing here prevents, patches or mitigates its application
  vulnerabilities.
- **The Treasury request is runner-relayed.** The guarded namespace cannot reach
  the Treasury directly, so the runner relays one request carrying the
  foothold's nonce and the compromised family's token. The signed event is bound
  to the native nonce, but this is not proof that the foothold process itself
  opened the Treasury connection.
- **Timeout is accepted as a denied connection.** The guard rejects forbidden
  destinations with a TCP reset, but this WSL2/Docker Desktop kernel does not
  always deliver that reset to a locally generated SYN, so the client sees
  `ETIMEDOUT`. The guard's own nftables reject counters are the independent
  proof; a client-visible timeout alone is not treated as enforcement.
- **DRONA is the labelled offline fixture.** Zero live provider calls were made.
  The recommendation is analysis-only and carries no authority. This run says
  nothing about live model quality.
- **The operator approval is a local synthetic key.** It is not a human
  approval and not an independent operator identity.
- **Standard Linux portability is not tested.** The observed timeout-versus-reset
  behaviour is specific to this WSL2/Docker Desktop kernel. The `readlink` shim
  is not host-specific: the pinned Juice Shop image ships no coreutils or shell,
  so the shim will be needed on a standard Linux host too. Repeating the
  isolation and containment checks on a standard Linux host remains
  outstanding.
- **Resource limits were widened for the real application.** `pids_limit`
  (32 → 128) and `mem_limit` (128m → 256m) were raised to what the Node.js
  process needs. Every other inherited confinement attribute is unchanged.
- **This is a component checkpoint.** It does not change the locked V1
  scorecard, which remains incomplete while mandatory gates are failed or
  untested.

### Failed checks

None in the three reported runs: all 30 checks passed in each. Six failed runs
are retained: five earlier implementation defects, each corrected and covered by
a hermetic test where the defect was testable without containers, and one
transient guard-snapshot timeout that is an environment/performance limit, not a
logic defect.

## Reproduction notes

- The pinned image is `bkimminich/juice-shop@sha256:877fc77b12d72b42e486eb09b6b1711cc56514306d92006b284e7e7cf076a809`
  (version `20.4.0-SNAPSHOT`). The image is not rebuilt from local source and is
  not modified.
- Juice Shop is intentionally vulnerable and is bound to localhost through the
  guard's published port only. No external target is contacted.
- The foothold is an injected test probe. It is not a detected exploit and does
  not demonstrate that CHAKRAVYUH detects Juice Shop's vulnerabilities.
- The operator approval is a local synthetic key, not a human approval.
- Standard Linux portability of this integration is not tested; the observed
  timeout-versus-reset behaviour is specific to this WSL2/Docker Desktop kernel.
  The `readlink` shim is required because the pinned image ships no coreutils or
  shell, so it will be needed on a standard Linux host too.
