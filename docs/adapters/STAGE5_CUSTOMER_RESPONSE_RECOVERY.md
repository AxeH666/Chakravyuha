# Native customer response and recovery for one joined case

This bounded Stage 5.2 case starts with a fresh Stage 5.1 software and agent investigation in the owned synthetic Twenty and protected API fixtures. The response concerns the agent task’s live session family. Twenty continues to enforce its own enrollment and its isolated transport. DRONA stays offline.

## Required observations

| Step | Evidence required |
| --- | --- |
| Bind the case | Reconstruct the original joined read. Send one separately authenticated, non-delegated synthetic request for a resource outside the same root task. The broader native role allows that resource. The task layer denies it with zero protected bytes. The native decision binds the exact root, execution and request. |
| Authorize the restriction | Register the exact restriction with the existing customer workflow. Require distinct requester and signed approver. Refuse attempts before approval, self-approval, wrong request role, foreign incident access and expired approval. |
| Verify the restriction | Deliberately withhold the reply after the native operation. Keep the result executing until read-only reconciliation proves the old root and its inherited delegation return zero protected bytes, the registry marks the family revoked with zero active operations and the legitimate sibling still reads. Capture a separate fresh Twenty read for the sibling Company. |
| Authorize the recovery | Use the existing issuer to prepare a separate identity and obtain a fresh owner grant. Register a new customer incident for the recovery role. Require its own signed approval and reject replay of the restriction approval. |
| Verify the recovery | Withhold the dispatch reply and reconcile from the issuer and independent native observations. Require an exact replacement read, continued denial for the retired root and delegation, and an unchanged sibling grant and fresh sibling Company read. Both brokers must dispatch exactly once across retries and reconciliation. |
| Verify and retire | Rebuild from the independently retained capture digest, signatures, streams and complete native HTTP effects. Record closed listeners and exact owned cleanup. Keep all capture data private. |

The customer accounts, signatures and lost-reply faults are synthetic fixture inputs. The HTTPS API, authority, restriction, recovery and sibling reads are real on the owned native fixture. Neither a separate external operator nor independent custody participates. This case does not claim process termination, existing resource-handle fencing, Twenty credential rotation, or live customer deployment readiness. Carry the applicable Q-04/Q-05 and D-OI-05/08/09 evidence forward without closing wider acceptance requirements.

Use the same pinned environment and fresh five-minute clock evidence as the [joined investigation](STAGE5_JOINED_INVESTIGATION.md). Run from a short, private, clean checkout, then retain the returned trust digest separately.

```sh
.venv/bin/python -m tools.qualify_stage5_customer run \
  --clock-preflight "$CLOCK_EVIDENCE" --packages "$AGENT_PACKAGES" \
  --upstream "$TWENTY_COMPOSE" --output .local/stage5-customer-run
.venv/bin/python -m tools.qualify_stage5_customer verify .local/stage5-customer-run \
  --trust-sha256 "$INDEPENDENT_CUSTOMER_EVIDENCE_DIGEST"
```
