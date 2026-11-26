# Twenty native principal controls

Package 1 of the [approved assessment and implementation plan](TWENTY_SYSTEM_PROTECTION_ASSESSMENT.md) provisions a separate stock Twenty v2.63.0 reference fixture. The original D1/D5 deployment and D6 Paperless deployment remain historical controls for their own cohorts. This fixture has a distinct Compose project, synthetic workspace and generated secrets.

## Native result

The clean qualification at `134986aab4a6425b73dea29ccb41929917768a2e`, attempt `c23052c6bc5a4f4bb166397c785bc677`, passed with **59 native operations** and unchanged native service bindings from startup through qualification. Startup completed in **120.177 seconds**. The two owner tools, stock Compose recipe, configuration overrides, dependency lock and Docker adapter are bound by hashes. [Redacted evidence and attempt index](../evidence/twenty-principal-qualification.json)

| Check | Observed result |
|---|---|
| Company business continuity | A distinct non-admin Member completed five company create, read, update and persisted readback workflows. |
| Two native machine keys | Both keys returned the same enrolled company ID and exact expected record name. The custom role permits company reads and denies general settings and writes. The owner enrolled distinct native key IDs with explicit expiry. |
| Cross-object and write refusal | Both keys received native 403 for reading an existing person and for updating the company. The owner read the person and confirmed the company was unchanged. |
| Credential management boundary | Both integration keys received GraphQL `FORBIDDEN` with no data when querying their key metadata. A separate standard user with only the key and webhook permission read both native key records, received 403 on the company read and received `FORBIDDEN` when trying to create a key. |
| Owner bootstrap | Closed public invitation after provisioning. Accounts, sessions, and bearer keys are retained exclusively in private owner-side files. |

The key and webhook permission is workspace-wide. Package 3 still has to confine the writer to one fixed operation, verify the exact credential effect, and test failure handling. The business principal uses Twenty's stock Member role. The machine role is scoped to the company object. Record-specific policy for untrusted machine access belongs to Package 2.

The preliminary fixture also passed the earlier 54-operation protocol and is included in the attempt index. Exact-owner cleanup removed that fixture’s four containers, one network and two volumes. The frozen fixture remains owner-managed. A focused-test startup attempt used an unavailable pytest module. The checks then ran under the repository's standard-library unittest runner. Neither preparation result replaces the frozen native cohort. All **34 focused tests** passed across the new refusal/Compose tests and the existing application tooling, Docker adapter, Paperless and attempt-ledger modules.

## Reproduction

Use a verified copy of the [pinned stock Compose recipe](https://github.com/twentyhq/twenty/blob/6a5ccbf30d98029b5bc01103a432db3be9cc4a5e/packages/twenty-docker/docker-compose.yml), a fresh owner-only directory outside the repository and a free local port. Reuse the existing Docker Desktop daemon. The runner pins the images using the D1 evidence, binds loopback only, checks the owner/deployment labels, and records outcomes before and after each native API request. Run both commands from the repository root.

```sh
PYTHONPATH=. .venv/bin/python tools/twenty_principal_lab.py /path/to/fresh/private/fixture \
  --upstream /path/to/pinned/compose.yml --port 23031
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_principals.py /path/to/fresh/private/fixture
```

Keep `accounts.json`, `deployment.env` and `enrollment.json` in the private fixture. The latter binds the workspace, credential expiry and native container identities for use by the next package. Never pass those values as command-line arguments, publish them, or mount the complete enrollment into a workload. The enrollment has one-day key expiry and short-lived native user sessions. Retire it on fixture teardown, expiry or change of identity. Start an independent fixture after an incomplete provisioning attempt. Retain the prior attempt and manage each project's cleanup by its exact labels and native IDs.

At this checkpoint, Layer 6 has scoped native role and access evidence. Layer 7 has owner observations from the lab run. Existing layers in the reference architecture retain their earlier scope. The signed incident, protected ingress, native response, data isolation, deception, pressure, egress and independent Vault protection require their own acceptance runs.
