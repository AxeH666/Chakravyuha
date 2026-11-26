# Twenty database runtime and migration authority

This Package 4 component tests a fixture-only split between routine Twenty
database use and bootstrap/migration authority on the pinned stock release.
The server and worker use a non-superuser runtime role. A separate owner
identity runs the stock migration/upgrade entrypoint. The runtime role has
DML and sequence/function access to the existing core and workspace schemas,
but no superuser, create-role, create-database, bypass-RLS or schema-DDL
authority.

The component does not change the product deployment, the runtime process or
the upstream image. Adopting the split in the product is an authority change
and still requires owner approval.

## Native results

| Boundary | Native evidence | Coverage |
| --- | --- | --- |
| Runtime identity | Server and worker environment both name the non-superuser runtime role; both start with database migrations disabled and become healthy. | Qualified for the tested existing workspace. |
| Runtime role attributes | PostgreSQL reports login enabled and superuser, create-role, create-database and bypass-RLS all false. | Qualified for the tested role. |
| Migration/DDL denial | Through the server's database path, the runtime role receives `permission denied` for `CREATE TABLE`, `CREATE DATABASE` and `CREATE ROLE`. | Qualified for the tested statements. |
| Business reads and writes | The owner reads the Company created before the split, creates and updates a Company after the split, and the Member reads the exact retained record. | Qualified for the selected Company path. |
| Worker job | A native manual workflow `CREATE_RECORD` job completes under the runtime role and the exact Company is independently read back. | Qualified for one worker job on the tested queue. |
| Owner migration | The stock entrypoint runs the migration/upgrade path as the owner identity, exits zero and reports successful migration; no one-off container remains. | Qualified for the same-version migration invocation. |
| Retained data after migration | The pre-split Company, the post-split Company and the worker-created Company are all read back after the migration. | Qualified for those three synthetic records. |

The clean successor at source `8d638a6` recorded 45 native operations with 23
explicit assertions, all passing, in 123.611 seconds. Both server and worker
started with the runtime role and migrations disabled. PostgreSQL reported
login enabled and superuser, create-role, create-database and bypass-RLS false.
The three DDL/administrative attempts each failed with native permission
denials. The stock owner migration path exited zero and left four project
containers. The pre-split, post-split and worker-created Companies were read
back after migration. The dirty-source exploratory attempts are retained
separately and excluded from the clean cohort.
[Redacted qualification and attempt index](../evidence/twenty-database-authority-qualification.json)

The runtime role is shared by server and worker. A compromised runtime process
can still read or modify all data reachable through its broad DML grants,
including other workspaces in the same database; this component separates
routine DML from migration/administrative authority, not row or tenant
authority. The function-execute grants were not individually audited for
security-definer privilege escalation. The migration identity remains the owner
`postgres` role and is not a runtime service identity. New workspace/schema
creation, a cross-version upgrade, server-versus-worker role separation and
PostgreSQL RLS remain open.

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
network, both volumes and all network peers before `down --volumes`, then
confirm zero remaining owned containers, networks and volumes. The exploratory
and qualified copies were retired with PASS cleanup attempts and zero remaining
owned objects. Keep the private runtime override, password and raw evidence.

## Remaining gates

New workspace bootstrap under the restricted role, separate server and worker
database identities, a version-to-version upgrade, PostgreSQL row-level
security, app-level record/field/transfer failures, network boundaries, Vault,
deception and recovery retain their own components. The Package 3 matched
ingress p95 gate remains **FAIL**. Changing the deployed database authority or
the migration identity requires owner approval.