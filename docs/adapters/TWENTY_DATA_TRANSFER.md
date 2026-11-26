# Twenty attachment and CSV export coverage

This Package 4 component uses the stock Twenty application and its native
worker in a separate owner-controlled copy. It checks a single synthetic
Company with a linked attachment and separately generated CSV exports. The
owner and non-admin Member use distinct native credentials. The Member role
returns to its original assignment at the end of the checks. The earlier
record-level entitlement and matched ingress performance gates remain open.

## Authorization results

| Boundary | Native evidence | Coverage |
| --- | --- | --- |
| Attachment upload | A tokenless PUT to the upload route is refused. The intended PUT succeeds, native completion returns the exact file ID and size, and the linked Company attachment carries the same file. Assigning a role without the upload capability refuses new upload setup. | Qualified for the selected upload path. |
| Attachment download | The file route refuses a request without the signed link. An already issued link returns the exact bytes without a session, including after a Member role change. After the configured lifetime the link is refused. The owner obtains a fresh link and reads the same bytes. | Signed capability and expiry are qualified. A previously issued link remains usable until expiry on this profile. |
| Attachment lookup by a restricted member | In a retained native assessment, Twenty returned the owned attachment record with a signed link to a Member assigned to a role with no CRM object grants. | **FAIL** for the intended attachment lookup boundary. The finding establishes that this role configuration cannot be relied on to make the selected attachment confidential. |
| Stock CSV export | The native worker reaches 100% and the matching session downloads the exact Company row. A request without a session and a separately authenticated session for the same Member are refused. A successful download consumes the export. | Qualified for the selected requester, record, and one-time download. |
| CSV role changes | An export issued before role narrowing is refused at download. A new Company-name export succeeds under the narrower role. Removal of the CSV grant refuses new export work. | Qualified for the measured change in requester authority. |
| CSV field confidentiality | A retained comparison found the protected synthetic field unchanged in newly generated CSV output under the restricted role. Native app data reads qualified separately in the previous component. | **FAIL** for the intended export field boundary. CSV access and field confidentiality require separate treatment. |
| CSV expiry | The same worker-generated link is refused after its native 60-second lifetime. A separate fresh export for the same owner returns the expected row. | Qualified for link expiry and a reachable positive control. |

Both retained confidentiality observations predate the clean source at
`70e098f`; the clean cohort does not re-exercise those two boundaries. They
remain separate failed coverage items with their original attempts.

This split matters for Layer 6. Signed file links and CSV downloads are
different native capabilities. The former continues to authorize a holder
after the business role changes. The latter rechecks the requester, session
token and current permission fingerprint at download. Earlier downloads and
copies remain outside active access control. Both confidentiality findings
apply to the tested stock paths. Broader files, tenant boundaries, streams
already in flight and deletion of persisted export files need their own
evidence. The stock record-level entitlement also remains **BLOCKED**, so no
row-filtering claim is made for either transfer path.
[Pinned file URL service](https://github.com/twentyhq/twenty/blob/6a5ccbf30d98029b5bc01103a432db3be9cc4a5e/packages/twenty-server/src/engine/core-modules/file/file-url/file-url.service.ts) ·
[Pinned CSV service](https://github.com/twentyhq/twenty/blob/6a5ccbf30d98029b5bc01103a432db3be9cc4a5e/packages/twenty-server/src/engine/core-modules/record-export/services/record-export.workspace-service.ts)

## Reproduction

Start a new owner-managed loopback copy from the pinned D1 recipe. The
optional 20-second fixture setting uses Twenty’s supported file-token lifetime
to observe an expiry in the native cohort. The release default is one day.
The export link keeps Twenty’s built-in 60-second lifetime. Use the existing
virtual environment and keep administrative activity exclusive to this
fixture while the Member’s role changes.

```bash
PYTHONPATH=. .venv/bin/python tools/twenty_principal_lab.py "$directory" \
  --port "$port" --upstream "$pinned_d1_compose" --file-token-lifetime-seconds 20
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_principals.py "$directory"
PYTHONPATH=. .venv/bin/python tools/qualify_twenty_data_transfer.py "$directory"
```

The command qualifies the scoped upload, bearer-link and export controls.
The retained attachment lookup and export field findings remain failed coverage items. The
tool binds the owned deployment and records response-body digests, access
results and native progress. It keeps original response bodies and synthetic
file bytes with the private owner ledger. Public evidence excludes request
tokens, links, payloads and native resource IDs.

The clean successor at source `70e098f` recorded 54 native operations with 27
explicit assertions, all passing, in 84.146 seconds. The matched fixture used
the 20-second file-link profile and Twenty's native 60-second export lifetime.
The Member's original role was read back in the success path; the retained
failure paths ended with the native original-role assignment. The predecessor
54-operation run at dirty source
`b01d5a6` is retained separately and is not counted as the clean cohort.
[Redacted qualification and attempt index](../evidence/twenty-data-transfer-qualification.json)

After the native checks, retire only this component’s disposable project with
its exact owner, instance and Compose project labels. Verify that the four
containers, one network, both volumes and all network peers belonged to the
inventoried deployment before `down --volumes`, then confirm zero remaining
owned containers, networks and volumes. Record the cleanup attempt and counts;
keep the private attempt ledger and raw receipts. Leave the separately owned
browser, system-controls, D1 and Paperless fixtures available.

Native workflow execution with a persisted business result is qualified in the
separate worker component. Database runtime and migration authority are
qualified separately in the database-authority component; protection of both
affected data transfer boundaries remains open. A replacement for native
authorization at either boundary requires owner review and approval. The
separate Vault scope in Package 6 still has its original prerequisites and
acceptance gates.
[Native worker completion](TWENTY_WORKER.md) ·
[Database authority](TWENTY_DATABASE_AUTHORITY.md)
