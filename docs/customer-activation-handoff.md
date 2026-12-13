# Customer activation handoff

Use this record when preparing a version change for an existing customer site. Confirm the approved route with the customer owner before opening a new response activation. A staged historical console can be checked and replaced independently of the activation. [Staged console replacement](customer-distribution.md#rehearse-a-staged-replacement)

## Required customer selections

| Record | What the customer supplies or approves |
|---|---|
| Site and releases | Exact site, active registration and installation, predecessor and candidate source and archive digests, and the intended rollout window. |
| Separate roles | Customer owner for activation, authorized operator and separate approver, native writer and independent verifier. Record their public trust pins through the customer's trusted channel. |
| Custody | Independently administered destination and custodian for the signed catalogue, checkpoint, activation and registration records, writer receipts and independent readbacks. Confirm retention and access for later verification. |
| Predecessor retirement | The authority to retire the old activation and registration and the observations that establish retirement. Define who checks that old dispatch authority has stopped. |
| Unresolved delivery | The person who owns read-only reconciliation for open tickets, reserved operations and missing acknowledgements. Agree how any remaining unknown outcome prevents activation or returns to the authorized native recovery procedure. |

Keep signing keys and account credentials with their role holders. Record public pins and approved digests in the handoff.

## Staging and cutover

1. Verify the original and candidate prefixes and their signed site and release pins. Use the staged preflight for the historical reader. Check both original reports, account scope and listener shutdown with the candidate. Preserve the authoritative checkpoint and report archive for use in both directions.
2. Before an authority change, inventory open request IDs and their durable status, signed approval, ticket, writer receipt and independent readback where available. For an ambiguous delivery, retain the exact ticket and journal and use read-only reconciliation. A timeout, lost acknowledgement or missing receipt leaves the disposition unresolved. Never repeat dispatch to determine whether it happened.
3. Obtain separate authorization for any activation or retirement. Bind retirement to the exact predecessor selection and archive its signed record. Verify predecessor dispatch authority and native state independently. Registration retirement is only evidence of the registration change. Keep protection status unknown until the relevant native observation is verified.
4. Proceed with the successor only when the customer-approved handoff conditions are met. It requires its own signed activation and a separate approval for each requested defensive action. Verify the first authorized scoped outcome and an unaffected business control independently. Retain the receipts, checking the customer-selected checkpoint and custody destination.
5. If startup fails during a reader-only change, use the staged replacement procedure. After an authority change, preserve the actual active/retired state and the complete signed history. A rollback of the executable cannot reinstate retired authority. If broker authority cannot be verified, the authorized customer operator uses the customer's native recovery procedure and reconciles the observed result afterward.

Complete the record only when the customer's independent verifier confirms the selected inputs, business readback and final authority state. The offline package and staged-reader evidence supports rehearsal. Live same-site activation transfer still requires the customer selections and independent custody above.

## Managed activation profile

Use `customer-handoff-v1` for a single pinned installed writer and its original persistent journal. Set `activation_profile` in its private `writer.json` and supply `--activation-profile customer-handoff-v1` to the signed `twenty-broker` launcher. Use a fresh managed journal at enrollment. The journal binding rejects a start with a different writer, trust profile or role pins. Keep the native writer identity, owner registry and writer journal in place during an activation change. All broker prefixes for the site use the same owner registry. The broker prepares and syncs the journal before sending the first activation order. Every later open requires that journal. If its database or directory is lost, keep the activation fenced for recovery. An activation recorded by an earlier version before its first broker open also requires operator reconciliation on upgrade. A writer replacement or migration of an existing legacy writer journal needs its own qualified procedure.

Configure a separate customer owner, requester, action approver, verifier and custodian. The existing `operator.pub` is the **action approver**. Place `requester.pub` and `custodian.pub` with the broker and writer public inputs. The custodian key fingerprint must match `evidence_custody` in the signed site and `custodian_sha256` in the installed writer's private site trust record. The requester and custodian must be separate from all existing writer signing roles. The profile uses public keys and site bindings. BlackKrait Qualification Site 01 is the qualification fixture label.

| Broker command | Managed behavior |
|---|---|
| `authority` with `activation_sha256` | Read the pinned writer scope and signed records for that activation. A missing record has no execution authority. |
| `epoch` | Obtain the current writer and broker process challenges for short-lived owner orders and grants. |
| `handoff` | Submit `handoff.json` with an exact owner-signed `order`. The finite actions are `activate`, `quiesce` and `retire`. |
| `archive` | Export the selected activation's signed journal checkpoint and journal records. Preserve the corresponding journal, exact tickets, writer receipts and later readback with the archive. |
| `propose` | In addition to the existing signed event and preflight, require `request.json` signed by the customer requester for that exact intent. The writer independently retains and checks the request authorization before dispatch. |

Sign the handoff order in the owner role under the `CHAKRAVYUH-SITE-HANDOFF-ORDER-v1` domain. The signed fields are `action`, `scope_sha256`, `activation_sha256`, `predecessor_sha256`, `checkpoint_sha256`, `writer_epoch` and `expires_ns`. Keep the order within two minutes and use the current writer challenge. The first activation and quiescence use null predecessor and checkpoint fields. The writer also checks the exact staged, signed activation and live grant before it accepts activation.

1. Quiesce the predecessor and verify the signed writer record. Any in-flight writer submission holds the same lock. An occupied lock leaves authority unchanged. A quiesced activation can still return status, archive, native receipts and reconciliation results.
2. Obtain an archive after quiescence and seal the exact checkpoint in the owner retirement order. Send the archive's signed checkpoint as `checkpoint` in `handoff.json`. The writer binds it to the quiesced activation. Retain the retirement record and the sealed archive at the configured destination. Keep later reconciliation records as successors to the retained checkpoint.
3. The customer verifier checks the writer's retirement record separately. The custodian verifies and retains the checkpoint and retirement record. Each signs the same `scope_sha256`, `retirement_sha256` and `checkpoint_sha256` in their own role domain, `CHAKRAVYUH-SITE-HANDOFF-VERIFIER-v1` or `CHAKRAVYUH-SITE-HANDOFF-CUSTODIAN-v1`. Supply these envelopes as `verification` and `custody` with the fresh owner order for the selected successor. The order names the retired activation and the archived checkpoint. Domain constants and canonical envelope signing use the repository's [site activation implementation](../chakravyuh/adapters/site_activation.py).
4. Keep an unresolved ticket in the predecessor journal. If the writer has a durable receipt, the predecessor can reconcile it against independent application reads even after a successor opens. A claim with no native receipt leaves managed successor activation blocked. The customer's native recovery procedure can restore business operation while the managed authority remains fenced. This profile has no qualified way to clear that writer claim. Repeating dispatch cannot reconcile a ticket. A refused successor leaves predecessor execution fenced. Any further activation requires a fresh owner authorization and may not reuse a retired activation identifier.

The isolated qualification evidence destination exercises the custodian workflow. Formal independent custody, live customer activation, native writer replacement and restore after authority-store loss retain their separate qualification requirements.

### BlackKrait Qualification Site 01 · Ubuntu result

Exact source `f6f5ca8` passed both handoff cases and 39 focused regressions in the isolated Ubuntu 24.04.5 guest. The signed release archive for that source verified and the installed writer entrypoint passed its archive startup check. The handoff cases used the real broker and writer code over loopback mTLS, separate persistent SQLite journals, signed role records and a deterministic synthetic application origin. They exercised separate requester and action approver roles, two installation prefixes sharing one owner registry, reopening the writer against its original journal and a distinct isolated test custodian.

The first case retained an exact writer receipt after a simulated reply loss. After quiescence and signed retirement, the predecessor could only reconcile the existing ticket. The replacement required a fresh owner order, separate retirement verification, custody confirmation, and its own requester and action approval. The verifier matched the pre-retirement archive as a prefix of the later predecessor journal and matched independent synthetic target and sibling reads to the retained receipt. The old activation was refused on attempted rollback. The sibling read remained available through refused startup and authority change. A separate case kept both activations fenced when a durable writer claim had no receipt.

The first qualification launcher failed before package build because its isolated script invocation could not import the source package. A later regression run found the pinned uv installation missing from its PATH. Both were retained and the final exact-source guest run used the corrected launchers. The guest shut down with an unchanged Docker image inventory and zero disk check errors. The archive and proofs remain private. Formal independent custody is blocked and native application qualification against an actual Twenty workload is still open for this new profile. [Redacted qualification evidence](evidence/blackkrait-site-handoff-qualification-20261212.json)

### 13 December 2026 · Installed journal recovery check

The isolated Ubuntu guest ran source `286e3cc` with a synthetic application,
real broker and writer journals, and loopback mutual TLS. Four handoff tests
and 40 regression tests passed. An injected directory sync error left the
writer inactive. Removing the journal directory or the database prevented
reopening. Restoring the original journal recovered the pending request
without a new dispatch.

The host verifier checked four signed lifecycle records, two signed response
receipts, the archived checkpoint and one independent readback. The guest
shut down with unchanged image inventory and no disk check errors. The
workstation also passed 267 focused tests and verified an offline install
and writer import. Live Twenty cutover and formal independent custody
remain open. [Redacted evidence](evidence/blackkrait-site-handoff-qualification-20261213.json)
