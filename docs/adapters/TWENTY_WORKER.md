# Twenty native workflow worker coverage

This Package 4 component uses the stock Twenty v2.63.0 workflow runner and its
separate worker on a fresh owner-controlled copy. It creates a synthetic
Company through a native manual workflow with a `CREATE_RECORD` action. The
owner creates, activates and starts the workflow; a non-admin Member without
the native `WORKFLOWS` capability is refused the same operations. The native
worker is stopped for a second run, then restarted, to separate HTTP acceptance
and queueing from actual job execution and the persisted business result.

## Authorization and lifecycle results

| Boundary | Native evidence | Coverage |
| --- | --- | --- |
| Workflow definition | The owner creates a native workflow, adds one `CREATE_RECORD` step for a synthetic Company, sets a manual trigger and reads the version back. | Qualified for the selected manual workflow and record action. |
| Activation | The owner activates the exact version. Native readback reports `ACTIVE` and the matching last-published version. | Qualified for the selected version. |
| Authorized run | The owner starts the active version. The request returns a native workflow-run ID, the run records an enqueue time, then a start time and a terminal `COMPLETED` status. | Qualified for HTTP acceptance, native job start and terminal state. |
| Business effect | The completed run's step state is `SUCCESS` with the exact synthetic Company, `createdBy.source` `MANUAL` and the workflow ID in its context. A separate owner query returns exactly that Company by name and ID. | Qualified for the selected persisted record and one readback path. |
| Restricted principal | A non-admin Member with no `WORKFLOWS` capability receives native `FORBIDDEN` for workflow creation, workflow-version read and workflow start. | Qualified for the tested member/role configuration. |
| Worker outage and recovery | With the exact owned worker stopped, the owner's run is accepted and remains `ENQUEUED` without a start or end time, and the synthetic Company is absent. After the same worker container is started, the run reaches `COMPLETED` and the exact Company is read back. | Qualified for one owned worker outage and recovery on the tested queue. |

The HTTP mutation response is not treated as job completion. The evidence
keeps separate observations for request acceptance, the native workflow-run
record, enqueue/start/end timestamps, terminal status, step success and the
independently queried business record. A timeout without a terminal state is a
failed observation, not a success.

## Reproduction

Start a new owner-managed loopback copy from the pinned D1 recipe, enroll the
owner and business Member, then run the worker qualifier. Keep administrative
activity exclusive to the fixture while the Member role changes. The qualifier
uses the locked repository virtual environment and stops only the worker
container bound to the exact owner, instance and Compose project.

```bash
PYTHONPATH=. .venv/bin/python tools/twenty_principal_lab.py "$directory" \
  --port "$port" --upstream "$pinned_d1_compose"
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_principals.py "$directory"
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_worker.py "$directory"
```

The runner records native operation status, bounded workflow-run polls,
terminal state, business-effect attribution and source hashes. Raw workflow
and Company IDs, response bodies and the synthetic record remain in the private
owner ledger. Public evidence excludes resource IDs and workflow payloads.

After the checks, retire only this component's disposable project with exact
owner, instance and Compose project labels. Verify the four containers, one
network, both volumes and all network peers before `down --volumes`, then
confirm zero remaining owned containers, networks and volumes.

## Remaining gates

Scheduled, database-event and webhook workflows; other actions and destinations;
retry and failure policies; queue depth and pressure; broader role and
record-level coverage; database runtime versus migration authority; network
boundaries; Vault scope; deception; and recovery retain their own components.
The Package 3 matched ingress p95 gate remains **FAIL**. A custom worker, a
replacement scheduler or a changed workflow authority requires owner approval.