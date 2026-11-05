# PR #77 final independent review — bounded output fixes and scoped exhibition demo

**Reviewer:** independent subagent reviewer, not a human. OpenRouter
`deepseek/deepseek-v4.1-flash-1017` (DeepSeek V4.1 Flash 1017), separate review
session. No separate human reviewer identity exists. The reviewer had read-only
access and no shell/execute tool.
**Exact reviewed head:** `b102c1212c569f2e521584bc29f727403523c6ff`
(previous reviewed code head `9400adb`; live evidence code `f8a0174`).
**Verdict:** **APPROVE WITH NON-BLOCKING.**
**Merge:** PR #77 merged as `f64c58fbe2ed588de306148cfc9e72bf199919a4`;
remote and local feature branches deleted and refs pruned.

## What was reviewed

- The 52/54 truncation analysis and 262,144-byte read/400,000-byte packet and
  JSON-decode correction.
- OpenRouter `reasoning: {effort: none}`, conflicting-option rejection and
  request/receipt binding.
- Harmless signed benign evidence and independent broker enforcement.
- Bounded `await_event_clock` (broker 120-second freshness unchanged).
- Immediate `/billing/b` sibling gate; `/customers/b` topology explanation.
- Signed ledger anchor, two-call validation helper and final live demo.
- Evidence metadata/hashes, budget and scoped verdicts.

The reviewer did not independently execute tests; the author-run suite was
**121 focused tests OK** at the reviewed tree (including response-broker and
response-verification). The live call was not replayed.

## Findings and dispositions

- **N1/N5 — `/customers/b` topology.** Fixed in documentation: `customer_b`
  maps to service a, so 503 after business-a containment is expected collateral;
  the standalone positive control stops the controlled-agent sandbox, not
  business-a. The required sibling is `/billing/b` (service b).
- **N2 — immediate sibling gate.** Fixed: `sibling_ok` now requires the
  immediate post-containment `/billing/b` 200; retries/late/fresh are
  diagnostics only. Attempt 225 recorded immediate 200.
- **N3 — conflicting reasoning options.** Fixed: OpenRouter rejects a
  configuration containing both `reasoning_effort` and `reasoning`; test added.
  The derived `reasoning: {effort: none}` option is bound by the durable request
  receipt but not by the ledger configuration fingerprint (residual).
- **N4/N11/N14 — evidence metadata.** Fixed: code revision/note, source-input
  SHA-256 definition, anchor report/SHA/state, public-key hash and retained
  223/224 report paths/hashes are recorded. Live evidence remains from
  `f8a0174`; the reviewed head adds stricter post-demo corrections without a
  live replay.
- **N7/N8 — counts/authorization record.** Fixed: 52 truncated +
  2 over-length are distinguished; attempt 223 is recorded under the original
  demonstration authorization, attempts 224/225 under separate authorizations.
- **N9/N13 — `guard_quarantined`.** The public evidence cites the private
  `chain.result.result.guard_quarantined: true`; the runner containment block and
  `classify_outcome` still do not require the signed readback (inherited
  defense-in-depth residual).
- **N10 — public-key write ordering.** Inherited residual: the optional
  public-key write occurs after the cleanup check; the report itself contains the
  public key.
- **N15/N20 — coverage.** Added flat-event clock and retry-only sibling tests;
  direct `drona_validation.run` anchor/capacity/two-call/report-signing tests,
  public-key-write failure and a real-broker integration path remain coverage
  residuals.
- **N17/N18 — record heads.** The self-review now names `b102c121` for the
  121-test tree; the offline rehearsal remains at `4f7221a` and is not replayed
  on the stricter post-demo code.

## Scope statement

The reviewer accepts the **scoped Exhibition MVP live-chain PASS**: seven
layers, live `analysis_only` recommendation, broker `quarantine_instance`,
denial before approval, separate synthetic operator approval, native
`AGENT_INSTANCE_TERMINATED` of the exact registered container and `/billing/b`
sibling continuity. The live model selected local termination;
`INTRUSION_NEUTRALIZED` remains the retained PR3 native/offline outcome.
**G18, G19 and full V1 remain INCOMPLETE.** The operator approval is synthetic,
billing is unverified, and standard Linux/independent custody remain untested.
