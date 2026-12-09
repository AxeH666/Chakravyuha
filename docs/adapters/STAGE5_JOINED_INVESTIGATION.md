# Stage 5.1 joined software and agent investigation

This qualification exercises one delegated Company read with a genuine local Pydantic AI worker, the existing native task-authority fixture and a separate synthetic Twenty workspace. No customer data, provider calls, dispatch, credential revocation or recovery are part of the case. The two systems share the owner signer and have distinct deployment IDs, enforcers and native witness keys.

The agent worker has a network-none namespace and holds a task signing key. The existing protected API checks the signed execution against its live session, resource and narrower delegation. Only after an exact allowed result does the confined-tool relay ask the existing Twenty mTLS transport to read the mapped Company. The owner binds the exact root task, native Company, credential, workload and expiry in Twenty’s ingress configuration. Twenty applies that configuration and records its own signed decision. The relay records which authenticated worker packet led to the observed Twenty response and signs that bounded observation under a distinct key. Its evidence role grants no response authority. The installed agent framework receives the actual Twenty response digest, status and logical resource.

The verifier uses a separately selected trust digest, verifies the agent report and signed framework transcript, checks both native journals and confirms the Twenty response against its pinned Company digest. The operation witness is the signed worker packet and the exact Twenty response correlation. The read-side export retains the owner-scoped operation, execution, root and delegated task references, resource and both evidence pins. Its outcome describes the recorded read. Current access authority remains unknown after capture.

## Frozen cases

| Case | Native observation and required projection |
| --- | --- |
| `root-a` | Real authorized Twenty Company read. When offered as the software source for `delegated-b`, the same Company and root with a distinct signed request stays unrelated. |
| `root-b` | Real authorized billing read by the sibling under its own root and Company. |
| `delegated-b` | Real read of A’s exact Company by the narrower B execution. Evidence binds A’s root grant, B’s signed delegated task, both systems and the actual response. |
| `root-b-after` | Fresh exact sibling Company read after the delegated case. |
| Missing evidence | Withhold each selected source in turn. The projection reports `UNKNOWN` and emits no effect assertion. |
| Conflicting evidence | Supply the other native Company at the projection boundary for the selected operation. The projection reports `UNKNOWN` and emits no effect assertion. The complete capture verifier also refuses any mismatch between the signed ingress event and mapped Company. |
| Cross-owner access | Refuse a differently scoped investigation request. Verify the existing operator inventory also refuses the other owner and unauthenticated access. |

Run on the owned native migration daemon from a short, private, clean candidate checkout. The complete host-side PostgreSQL socket path, including `.s.PGSQL.5432`, must fit the Linux 107-byte limit. Use the independently verified five-minute clock gate, same pinned worker packages and images, local `qwen3:1.7b` model, and D1 Twenty Compose recipe. Keep all raw wire and framework captures private, including incomplete attempts. Run the analysis offline with the digest recorded in the original qualification output.

```sh
.venv/bin/python -m tools.qualify_stage5_joined run \
  --clock-preflight "$CLOCK_EVIDENCE" --packages .local/agent-framework/packages \
  --upstream "$TWENTY_COMPOSE" --output .local/stage5-joined-run
.venv/bin/python -m tools.qualify_stage5_joined verify .local/stage5-joined-run \
  --trust-sha256 "$INDEPENDENT_JOINED_TRUST_DIGEST"
```

The run checks native transport confinement, the existing scoped operator inventory and exact fixture retirement. This is one bounded Stage 5.1 case for Q-04, the applicable Q-05 evidence and D-OI-05/07. Stage 5.2 retains separate customer requester, approver and recovery, native response readback, and retained-authority fencing. Android, DRONA live analysis, the matched operator trial, cold customer deployment, independent custody, and the original release gates remain open.

## Native result on 9 December 2026

The fresh run at `6eb43fd6931723b9239d4a56a8a42a7c6ebe760e` passed all four planned reads on Ubuntu 24.04.5. The delegated case and sibling after-read both reached Twenty. The signed evidence verified offline. The same-Company different operation stayed `UNRELATED`, both missing-source controls and the conflicting Company control yielded `UNKNOWN`, and foreign-owner access was refused. The existing operator inventory returned 403 for a foreign owner, 401 without an account and 404 for an absent task. Eight calls went to the pinned loopback model and zero went to a remote provider. All owned container, network and volume inventories were empty after cleanup.

The initial startup stopped before any business case because the host PostgreSQL Unix socket path was 127 bytes long. The clean rerun used the same source in a shorter checkout. Both attempts and their cleanup results are retained privately. [Redacted native evidence index](../evidence/stage5-joined-software-agent.json)

### Teardown follow-up

Independent review of `18c7b24` held the merge because an evidence write error could skip teardown. The correction runs all owned teardown steps before writing ancillary evidence. Injected clock, model receipt and result receipt failures verified teardown is still attempted and the result stays incomplete.

The clean native rerun at `14bfddd3cac86cc576f513b01f6dae3fff1b1004` passed all four reads and repeated the same correlation and operator-inventory outcomes. It used 8 calls to the pinned local model and zero remote calls. Offline verification passed against the new trust pin and all owned inventories were empty. The earlier run and its capture hashes remain in the evidence index. The fresh passive clock ran for 300.075 seconds with 2,995 samples. All 173 focused regression tests passed.
