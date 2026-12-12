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
