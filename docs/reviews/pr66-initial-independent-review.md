# PR66 V2 — initial independent review and disposition

**Reviewed head:** `5b000c1f126e4b9e571c53dec47b4703692f0b31`
**Reviewer:** `chakravyuh-reviewer` subagent (DeepSeek V4.1 Flash 1017), separate
read-only session. **Not a separate human or GitHub identity.**
**Verdict:** **BLOCKED**.

The review is retained verbatim in the session record; this table records the
blocking findings and their correction. The final head was rerun and re-signed.

## Blocking findings and disposition

| ID | Finding | Disposition |
|---|---|---|
| 1 | The F3 lost-reply arm used policy-denied `/customers/b`, leaving a stale consumed capture; the 403 was a policy denial, not upstream fencing of a 503. | Fixed: the arm clears the old capture, uses authorized `/customers/a`, requires a fresh operation/timestamp, requires a 503/403 client denial with zero record bytes, and all three replays must be denied. Tests updated. |
| 2 | F4 PASS did not gate on the v1.2 arm; a wrong-resource/action or post-expiry success would not fail. | Fixed: F4 requires exact 200, repeat 200, wrong resource/action 403, expiry 403 and zero out-of-scope bytes from `classify_vault_arm`; negative test fixture added. |
| 3 | F5 claimed receipt-digest identity without comparing receipts; the normal capture receipt was inside the window. | Fixed: the DB window opens after the normal capture; protected F5 requires identical record **and** receipt digests; native update receipt/row checks added. |
| 4 | Artifact source `ec7e840` was not the reviewed head; the verification record lacked a final-head/delta note; `source_inputs` omitted authorization/policy files. | Fixed: final artifact binds `ad07527`, the verification record names the artifact source and final-head diff command, `source_inputs` expanded to 31 files including policy/authorization/compose inputs, and the test checks both the recorded revision and the current tree. |
| 5 | The lab listener bound `0.0.0.0` on `evidence_ingress`, not only the lab network. | Fixed: the sibling binds the non-default lab interface; `wait_sibling` natively requires lab-IP 8444 reachable and evidence-IP 8444 refused. All 20 retained runs recorded `lab_bind_isolated: true`. |
| 6 | The setup retry path caught trial/security assertion failures and could replace them with a later PASS. | Fixed: only bootstrap/start failures are retried; a trial/assertion failure is retained as INCOMPLETE with its error and is never retried. Setup attempts are recorded (all 1 in the retained cohort). |
| 7 | F6 did not attempt app-side backup/artifact access; PASS was evidence-only. | Scoped: the app now makes a real unauthenticated HTTPS evidence attempt; the recorder mutual-TLS handshake refuses it (`SSLError`), so no HTTP producer-authorization decision is exercised and that escalation is NOT TESTED. The deployment has no backup service or mount, so the app-side backup arm is explicitly **NOT APPLICABLE**; the cohort owner backup capture/isolated restore is recorded separately. F6 PASS is evidence-integrity scope only. |
| 8 | F1 cross-scope denial accepted a 5xx/unknown/transport failure as zero bytes. | Fixed: protected F1 requires an observed 403, zero record bytes, and the normal 200 positive control. |
| 9 | The executor-socket absence was counted inside F4 PASS. | Scoped: executor-socket arm is NOT TESTED for the standard encrypted profile; F4 PASS covers Vault/network reachability and the host-side v1.2 arm only. |
| 10 | The signed artifact claimed a “copied” Vault leaf although the arm minted a family leaf. | Fixed: the artifact claim/comparison limits now say **minted family leaf** used from the host; the exact copied-from-operation leaf is NOT TESTED. |

## Non-blocking findings retained or addressed

- F5 authorized update now has a native receipt/row check, not only an
  application 200.
- Baseline F3 is **NOT APPLICABLE** for the capability protocol; the direct DB
  scope outcome remains recorded.
- Cohort backup/restore fixture cleanup is verified (instances and networks).
- Positive-control correlation IDs and policy status are retained.
- Per-trial evidence verification remains self-checkpointed; a producer
  whole-tail rollback is not detected without an independent checkpoint. This is
  a documented bounded limitation.
- Publishing requires `tracked_source_clean` as well as PASS/cleanup.
- The app-side F6 backup/artifact arm remains NOT APPLICABLE for this deployment;
  it is not a fabricated pass.
- Executor socket / pressure profile and the exact copied-from-operation Vault
  leaf remain NOT TESTED.

## Merge decision

The reviewed head was **not merged**. The corrected source was rerun over a full
10-pair cohort and re-signed; the final evidence-only head requires a fresh
review.
