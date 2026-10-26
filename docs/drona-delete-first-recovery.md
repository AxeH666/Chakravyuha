# DRONA credential replacement after explicit deletion

The owner requested deletion of the rejected local credential before entering its
replacement. The existing `replace-key` flow required the old file to remain
present, so it could not complete that sequence. The rejected file was removed
with a signed, private receipt binding its hash to the failed pilot and unchanged
budget. A different replacement was subsequently stored through the existing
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
valid deletion receipt plus a different private credential. The deletion receipt
must match the failed pilot and carried budget. Activation binds the new key hash
and deletion receipt; subsequent loads reject a changed key or missing/changed
receipt. The original failed pilot, source plan, USD2/250-attempt ceiling and
nonrefundable reservation remain intact. No new evaluation ledger is created.

Unrecorded deletion, a restored rejected key, forged signatures, a wrong pilot or
budget, a failed unlink, concurrent lease ownership and loss of activated
provenance must fail closed. Hermetic regressions cover these conditions; they
are not native or live-provider security acceptance. All27 focused tests passed:20 evaluation/recovery and7 credential setup tests.
The exact tested file hashes and console-capture scope are in
`docs/evidence/drona-delete-first-recovery/validation.json`. Independent final-head
review remains pending. These hermetic tests overlapped later probes of the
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
