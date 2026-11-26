# Twenty browser and native data permissions

Package 4 qualifies this component on an independent stock Twenty `v2.63.0`
copy at upstream revision `6a5ccbf30d98029b5bc01103a432db3be9cc4a5e`.
Twenty owns user identity, role assignment, read and write authorization,
and persistence. The CHAKRAVYUH owner qualification drives the existing app
interfaces and records native effects. The copied origin is loopback-only.
The existing Twenty machine ingress, broker, Vault and evidence authority
contracts retain their prior scope.

The fresh deployment completed 47 recorded operations, including five browser
observations, at clean source `4ee97af7098dc0f3c02b827987f397505db59d7d`.
Native qualification took 46.976 seconds including three browser sessions and
normal profile setup. The recorded operation timings describe this run. A matched
performance cohort has its own Package 3 gate.

Independent review identified two false-pass paths in the harness. The revised
runner requires both Member browser phases and a reachable REST response with
the permitted record and restricted value omitted. Two focused tests exercise
the incomplete-evidence cases. The native repeat at clean source
`b06a748746def3a4c76f3ce16a53ccc92ad5bc4b` completed 45 operations in 27.732
seconds on the same qualified deployment after onboarding. Both Member browser
phases passed again, and the record-level gate remained blocked.

## Native coverage

| Boundary | Allowed observation | Restricted observation |
| --- | --- | --- |
| Business browser | The workspace owner signs in, follows the exact Company link, and creates a different Company. A native REST read verifies the new ID and name. The non-admin Member opens the same seeded Company before the role change, with its seeded Annual Revenue in the browser's actual detail response. | The same non-admin identity opens the exact Company with a new browser context while the scoped role is active. The detail response contains its ID and Name and no Annual Revenue value. |
| Existing Member REST and GraphQL session | The Member reads Name and Annual Revenue before assignment. With the scoped role, an explicit GraphQL selection of ID and Name succeeds. The role allows edits to Name, and native owner REST reads confirm both the REST and GraphQL changes. | REST omits the restricted field. GraphQL refuses the explicit restricted selection without delivering the seeded value. Both APIs refuse an Annual Revenue change while allowing Name changes. Owner readback confirms the restricted value survives the attempts. |
| Object and administrative scope | The owner reads the exact seeded Person and the enrolled role through separate native routes. | The scoped Member is refused the Person read and the role-administration query. Narrowing Company access to read-only refuses Name changes through REST and GraphQL using the existing Member session. Owner readback confirms the Name remains at the last allowed write. |
| Role restoration | The owner reassigns the original Member role. The same API session again reads the exact Company and Annual Revenue through both APIs. | The fixture inventory, workspace ID and closed public invite state are checked again. |
| Record-level policy | The owner invokes Twenty's supported rule operation with an empty rule list for the fresh, unassigned role. | Stock Twenty returns a native `FORBIDDEN` with `Row level permission predicate feature is disabled`. Record-level authorization remains **BLOCKED** on this deployment. |

The stock role change tests newly delivered responses. Previously delivered
plaintext can persist in client memory. Qualification covers one ordinary
business identity, two standard objects and one selected field. Browser setting
administration, session and file-link revocation, cross-workspace isolation,
broader GraphQL coverage and row-policy enforcement remain open.
The browser observation is owner-local qualification evidence. Signed machine
incident and verifier evidence remain in their existing separate pipeline.
[Native roles and entitlement](https://docs.twenty.com/user-guide/permissions-access/capabilities/permissions) ·
[Pinned role resolver](https://github.com/twentyhq/twenty/blob/6a5ccbf30d98029b5bc01103a432db3be9cc4a5e/packages/twenty-server/src/engine/metadata-modules/role/role.resolver.ts)

## Reproduce on an owner-controlled copy

Use a new directory and unused loopback port with the same pinned upstream
Compose recipe used for D1. Use the repository virtual environment, the pinned
Playwright dependency and its matching Chromium bundle. The default browser
location is `.local/playwright-browsers`. For the duration of the run, keep
role administration exclusive to the fixture owner. The script verifies
exact labels, native identities, image bindings, workspace membership and
loopback publication. It performs supported native operations with the fixture
owner and Member and restores the original Member role in its cleanup path.

```bash
PYTHONPATH=. .venv/bin/python tools/twenty_principal_lab.py "$directory" \
  --port "$port" --upstream "$pinned_d1_compose"
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_principals.py "$directory"
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_business_permissions.py "$directory"
```

Keep credentials, browser session data and the owner-local attempt directory
private. The runner records sanitized operation status, elapsed API observations,
role readback, browser results and source hashes. The exact native run and
retained preliminary failures are indexed in the public projection.
The exploratory project was retired after fresh qualification, with zero owned
containers, networks or volumes remaining. The qualified loopback copy remains
owner-managed for the subsequent business-data checks.
[Redacted qualification and attempt index](../evidence/twenty-business-permissions-qualification.json)

## Remaining Package 4 gates

- Row-level isolation requires the supported self-hosted Organization entitlement
  and a new native role/rule cohort. A substitute that changes application authority
  requires owner approval.
- File and export issuance, retrieval, expiry and previously issued capability
  behavior were addressed by the subsequent attachment/CSV component. The
  workflow worker gate was addressed by the subsequent worker component.
  PostgreSQL runtime versus migration authority was addressed by the subsequent
  fixture-only database-authority component; product adoption remains
  owner-gated, and a cross-version upgrade and recovery evidence remain open.
- The working directions for Layers 1–7 and the previously failed 20% ingress p95
  gate remain recorded on the system plan and response evidence.
  [System plan](TWENTY_SYSTEM_PROTECTION_ASSESSMENT.md) ·
  [Response and performance](TWENTY_CREDENTIAL_RESPONSE.md)
