# DRONA credential replacement after explicit deletion

> **Reading this historical record:** Dated status, prerequisites and results below
> describe their original scope and point in time. Later evidence includes a
> scoped live OpenRouter exhibition and a separate native offline rehearsal;
> full V1 acceptance remains incomplete. Earlier scorecards and gate counts
> apply to their stated source and date. See the [current project overview](project-overview.md)
> and [exhibition release report](exhibition-release-report.md). Historical failures and
> untested requirements are retained; this note does not upgrade any gate.

The owner requested deletion of the rejected local credential before entering its
replacement. The existing `replace-key` flow required the old file to remain
present, so it could not complete that sequence. The rejected file was removed
with a signed, private receipt associating the file hash at deletion time with
the failed-pilot record and unchanged budget. The original pilot did not record
a credential fingerprint, so this does not prove which key produced that401. A different replacement was subsequently stored through the existing
hidden-input setup command. Its format passed; provider authentication is **NOT
TESTED**. No credential value belongs in this document or its evidence.

The guarded deletion command now supports the same sequence:

```sh
.venv/bin/python -m chakravyuh.drona_setup remove-rejected-key
.venv/bin/python -m chakravyuh.drona_setup store-key
.venv/bin/python -m chakravyuh.drona_evaluation recover-auth
```

These commands do not call the provider. Deletion requires the original, signed
first-pilot HTTP401 to match the existing ledger: exactly one finished attempt,
USD0.008 reserved, no pending attempts, no native evaluation and no prior
credential transition. Its signed receipt is durable before unlink. It retains a
hash, not the rejected credential. This removes the local file; it does not revoke
a key at Fireworks or claim erasure of storage-device history.

Recovery accepts either the existing signed replacement evidence or exactly one
valid deletion receipt plus a different private credential. When any deletion
receipt exists, it is mandatory even if legacy replacement receipts also exist;
`replace-key` refuses that state before prompting. The deletion receipt
must match the failed pilot and carried budget. Activation binds the new key hash
and deletion receipt; subsequent loads reject a changed key or missing/changed
receipt. The original failed pilot, source plan, USD2/250-attempt ceiling and
nonrefundable reservation remain intact. No new evaluation ledger is created.

Unrecorded deletion, a restored rejected key, forged signatures, a wrong pilot or
budget, a failed unlink, concurrent lease ownership and loss of activated
provenance must fail closed. Hermetic regressions cover these conditions; they
are not native or live-provider security acceptance. The initial27 focused tests passed:20 evaluation/recovery and7 credential setup tests.
The exact tested file hashes and console-capture scope are in
`docs/evidence/drona-delete-first-recovery/validation.json`. The first review placed an evidence-only merge hold. Its exact program was
executed unchanged on2b689eb:20+7focused and420full tests passed, with matching
source hashes. Original logs/program are retained under `initial-review/`; the
program ends with grep exit1 for no pattern matches. F1remediation now prevents
legacy replacement records from skipping deletion binding. Remediated code050e0d3 passed422full tests, including22evaluation/recovery
and7setup tests; complete console and source hashes are in `remediation/`.
Fresh final-head designated review remains pending. These hermetic tests overlapped later probes of the
diagnostic native collection in an isolated worktree; no timing from those
overlapping probes is presented as an uncontaminated benchmark.

The owner explicitly chose a plain chat input after being informed that it is
visible and retained in the conversation. The supplied value was not repeated in
assistant replies, source or reports; it was transferred to the existing hidden
terminal prompt and stored with mode0600. This one-time instruction does not
change the recommended hidden local entry mechanism.

The next actual-provider step remains one budgeted compatibility pilot after
review and activation. Only a successful pilot permits the frozen210-case
evaluation, including200 adversarial cases. The retained401 is still one spent
attempt; current live adversarial denominator is zero. G18/G19 remain NOT TESTED.

An unlink failure or crash before directory sync can leave the old file and a
durable removal receipt. Recovery rejects that unchanged key and repeated
deletion is refused; preserve the state for explicit diagnosis. This bounded
availability failure is not an automatic retry path. Existing legacy replacement
activations still do not re-verify their replacement-receipt files on each load;
that pre-existing provenance limitation is deferred separately. Local signatures
do not establish independent custody or protection against the repository owner.

The initial review is not eligible for designated signoff: its parent was
FireworksDeepSeek but a helper used an unapproved default model. The original
report and audited model record are retained. The reviewer definition now pins
the approved model and denies delegation/execute/browser, preserving its prior
shell/edit denials. A fresh review is required; no earlier approval is reused.
