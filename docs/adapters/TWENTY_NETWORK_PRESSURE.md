# Twenty project network boundaries and worker pressure

This Package 5 component applies a project-scoped Docker topology to one
disposable Twenty v2.63.0 copy and measures one bounded worker-pressure
cohort. It uses no host-wide firewall, shared-daemon restart or unrelated
workload change.

## Topology and results

| Boundary | Native evidence | Coverage |
| --- | --- | --- |
| Server dependencies | The server reaches PostgreSQL and Redis over its internal project network; internal DNS resolves `db`; the loopback origin remains healthy. | Qualified for the tested services. |
| Worker dependencies | The worker reaches PostgreSQL and Redis over its internal project network; internal DNS resolves `db`. | Qualified for the tested services. |
| Peer separation | Before the change the worker reached the server on port 3000. After the change the worker cannot reach that peer. | Qualified for the tested worker-to-server path. |
| Worker egress | Before the change the worker reached an external TCP target. After the change the same target is refused. | Qualified for the tested external IPv4 TCP target. |
| Server egress | The server retains an edge network so its loopback publication remains reachable. That edge still reached the tested external target. | **Residual:** server external egress remains open; closing it requires a supported proxy or daemon-level change and owner approval. |
| Publication | The host reaches the exact loopback origin after the topology change. | Qualified for the selected origin. |
| Worker pressure | The worker's effective cgroup quota was changed from 1 CPU to 0.25 CPU (`cpu.max` 25000/100000), six workflow runs were started, and all six reached `COMPLETED`. At the pressure sample one was completed, four were enqueued and one was running; the qualifier now requires queued or running work at that sample. The limit was restored to 1 CPU and a fresh normal run completed. | Qualified for one bounded worker cohort. |

The clean successor at source `75e5154` recorded 56 native operations with 31
explicit assertions, all passing, in 268.575 seconds. Before the topology
change the tested worker-to-server and worker-external controls were reachable.
After it, server/worker DB and Redis access, internal DNS and host publication
remained available; worker-to-server and worker-external TCP were denied. The
server's publication edge still reached the external target and is retained as
an explicit residual.

The pressure cohort used one active manual `CREATE_RECORD` workflow. At the
0.25-CPU sample, one run was `COMPLETED`, four were `ENQUEUED` and one was
`RUNNING`; all six finished `COMPLETED` with exact Company readback. A fresh run after restoring
1 CPU completed normally. This is a single-worker characterization, not a
queue-capacity or fairness benchmark.

## Reproduction

Start a fresh owner-managed copy and enroll the principals, then run the
qualifier. It writes a private Compose network override, recreates the four
project services, removes the now-unused default network, runs the dependency
and pressure checks, and restores the worker CPU limit.

```bash
PYTHONPATH=. .venv/bin/python tools/twenty_principal_lab.py "$directory" \
  --port "$port" --upstream "$pinned_d1_compose"
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_principals.py "$directory"
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_network_pressure.py "$directory"
```

The network override, cgroup samples and workflow/run readbacks stay in the
private owner ledger. Public evidence excludes tokens, resource IDs and
payloads.

After the checks, retire only this component's disposable project with exact
owner, instance and Compose project labels. Verify four containers, three
project networks, two volumes and the network peer counts before
`down --volumes`, then confirm zero remaining owned containers, networks and
volumes.

## Remaining gates

The server publication edge keeps external egress reachable; DB/Redis external
egress was not separately tested. The worker-to-server denial was measured by
service name; a direct-IP attempt was not separately recorded. No host-wide
rule or shared-daemon change was used. Queue depth/Redis counters,
`cpu.stat` throttling counters, a matched 1-CPU baseline and multi-worker
fairness are **NOT TESTED**; workflow-run status is the terminal oracle. Row-level entitlement remains
**BLOCKED**, transfer confidentiality failures remain, and the Package 3
synchronous ingress p95 gate remains **FAIL**. Vault, deception, backup and
recovery retain their later components.