# Twenty database runtime and migration authority

This Package 4 component tests a fixture-only split between routine Twenty
database use and bootstrap/migration authority on the pinned stock release.
The server and worker use a non-superuser runtime role. A separate owner
identity runs the stock migration/upgrade entrypoint. The runtime role has
connect/temporary-database rights and DML, sequence and function access to the
existing core and workspace schemas, but no superuser, create-role,
create-database, replication, bypass-RLS or schema-DDL authority.

The component does not change the product deployment, the runtime process or
the upstream image. Adopting the split in the product is an authority change
and still requires owner approval.

## Native results

| Boundary | Native evidence | Coverage |
| --- | --- | --- |
| Runtime identity | Server and worker environment both name the non-superuser runtime role; `pg_stat_activity` shows active application sessions from both exact container addresses under that role; the owner password is absent from both environments. | Qualified for the tested existing workspace and running processes. |
| Runtime role attributes | PostgreSQL reports login enabled and superuser, create-role, create-database, replication and bypass-RLS all false. | Qualified for the tested role. |
| Positive control | A separate `psql` session with `application_name=qualifier_probe` authenticates as `twenty_runtime` and returns exactly that `current_user` before the denial probes. | Qualified for the runtime authentication path. |
| Migration/DDL denial | That separate runtime connection receives `permission denied` for `CREATE TABLE`, `CREATE DATABASE` and `CREATE ROLE`. It is not the application's pooled connection. | Qualified for the tested statements. |
| Metadata change | An existing-workspace `createOneField` request is refused by the native metadata migration with PostgreSQL code `42501` (`must be owner of table company`). | **Requires the owner/migration path**; not a runtime capability. |
| Business reads and writes | The owner reads the Company created before the split, creates and updates a Company after the split, and the Member reads the exact retained record. | Qualified for the selected Company path. |
| Worker jobs | Native manual workflow `CREATE_RECORD` jobs complete under the runtime role before and after migration, and each exact Company is independently read back. | Qualified for two worker jobs on the tested queue. |
| Owner migration lifecycle | Server and worker are stopped, the stock entrypoint runs the migration/upgrade path as the owner identity and exits zero, then the server and worker start again as the runtime identity. No one-off
container remains. | Qualified for the same-version stop → migrate → start invocation. |
| Retained data after migration | The pre-split Company, the post-split Company and both worker-created Companies are read back after restart. | Qualified for those four synthetic records. |

The clean successor at source `22b3cce` recorded 70 native operations with 43
explicit assertions, all passing, in 270.838 seconds. Both server and worker
started with the runtime role and migrations disabled; native
`pg_stat_activity` showed application sessions from both exact container
addresses before and after the migration restart, and the owner password was
absent from both environments. PostgreSQL reported login enabled and superuser,
create-role, create-database, replication and bypass-RLS false. The runtime
positive control returned `twenty_runtime`; the three DDL/administrative
attempts each failed with native permission denials; and the existing-workspace
field creation was refused with `must be owner of table company`.
Server and worker were then stopped, the stock owner migration path ran and
exited zero, and the server and worker restarted as the runtime identity. Both
worker jobs completed and all four retained Companies were read back after the
restart. The dirty-source exploratory attempts and both superseded clean cohorts
(`8d638a6` and `5fecbe7`) are retained separately and excluded from the current
clean cohort.
[Redacted qualification and attempt index](../evidence/twenty-database-authority-qualification.json)

The runtime role is shared by server and worker. A compromised runtime process
can still read or modify all data reachable through its broad DML grants,
including other workspaces in the same database; this component separates
routine DML from migration/administrative authority, not row or tenant
authority. Existing-workspace schema-changing metadata operations require the
owner/migration path, so they remain an owner-gated operation; the positive
owner-identity metadata change was not exercised, only the runtime refusal. The
function-execute grants were not individually audited for security-definer
privilege escalation. The migration identity remains the owner `postgres` role
and is not a runtime service identity. New workspace/schema creation, a
cross-version upgrade, server-versus-worker role separation and PostgreSQL RLS
remain open.

## Reproduction

Start a fresh owner-managed copy from the pinned D1 recipe and enroll the
principal accounts. The database qualifier creates a private runtime role,
applies the existing-schema grants, writes a private Compose override, restarts
only server and worker with that identity, then runs the normal business and
worker checks. It runs the stock owner migration entrypoint as a one-off
container and verifies that the disposable project is back to four containers.

```bash
PYTHONPATH=. .venv/bin/python tools/twenty_principal_lab.py "$directory" \
  --port "$port" --upstream "$pinned_d1_compose"
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_principals.py "$directory"
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_database_authority.py "$directory"
```

The runtime password, role grant SQL, Compose override, response bodies and
native resource IDs stay in the private owner ledger. Public evidence excludes
the password and resource identifiers.

After the checks, retire only this component's disposable project with exact
owner, instance and Compose project labels. Verify the four containers, one
network and both volume attachments before `down --volumes`, then confirm zero
remaining owned containers, networks and volumes. Both copies
showed four owned containers, one network and two volumes before `down`, and
PASS cleanup attempts with zero remaining owned objects afterward. Keep the
private runtime override, password and raw evidence.

## Remaining gates

New workspace bootstrap under the restricted role, schema-changing metadata
path separation, separate server and worker database identities, a
version-to-version upgrade, PostgreSQL row-level security, app-level
record/field/transfer failures, Vault, deception and recovery retain their own
components; project network boundaries are recorded in the subsequent
network/pressure component. The Package 3 matched
ingress p95 gate remains **FAIL**. Changing the deployed database authority or
the migration identity requires owner approval.