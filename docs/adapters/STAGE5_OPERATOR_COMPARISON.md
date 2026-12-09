# Stage 5.3 operator comparison

Compare unaided correlation over the two source records with the correlation produced by the existing Stage 5 verifier. This read-only ChakraView profile uses historical captures of owned, native software and agent cases. Current authority remains unknown. It publishes no actions, raw archives, model inputs, grant material or participant identity and performs no live model calls. The facilitator retains the independently verified originals, capture pins and answer key privately.

## Frozen case set and arms

Each capture supplies five cases with the same case IDs, source fields and permissions in both arms. Each viewer session serves one selected case. Close it before opening the next so a missing source cannot be retrieved from a different case. The separate-evidence arm shows the agent and Twenty records separately and withholds the answer. The joined arm adds the existing deterministic verdict. An operator may inspect the same source commitments in either arm. The fixed set includes one genuine linked read, one different operation on the same Company and root, two absent-source controls (withhold each source separately) and one conflicting Company projection. Withholding and substitution are controlled conditions layered on the verified capture. A substituted projection is not a claim of conflicting native receipts.

Before participant access, freeze the source commit, independently held capture pin, canonical matched-input digest, case order, expected decisions, permissions and assistance rules. Use the same private random case seed in both arms. Keep original failures and the full case denominator. Verify the software and agent captures with the existing source checks, and verify the separate Stage 5.2 native action and recovery receipts for the action boundaries in the facilitator's evidence package. No access change is part of the participant exercise.

## Moderator procedure

1. Use a fresh viewer session for each case and arm, and the same device, browser, instructions and timekeeping. Assign the case and arm order before the session. Give the participant browser-only access. Keep the moderator terminal, process arguments, session directories, completed answers and evidence from previous cases private. If a second unfamiliar operator is available, reverse the arm order. With one operator, report learning and order effects and keep any timing difference descriptive.
2. Ask the operator whether the records support a linked operation, which Company is established as affected by that operation, and which source commitments support the answer. Ask what can be concluded about current authority. For unrelated and unresolved pairs, require the operator to distinguish the separately observed source facts from a confirmed joint effect.
3. Start a monotonic stopwatch when the case becomes available. Stop it when the operator submits the final answer. Record clicks or steps, evidence references opened, wrong/missed/unsupported links, unresolved answers, help/escalations, elapsed time, unavailable cases and reason, exposure or disruption, and time and cost for both paths. Record no participant credentials or customer data. Retain missing and aborted cases and do not impute time or zero cost for unmeasured work.
4. Retain per-case and overall results separately by arm, all counts and unknowns, condition order, exact source and input digests, and any help. Compute pairwise differences on matched completed cases, retain the original denominators, and report neutral or adverse results. This small comparison provides descriptive evidence. The full D-OI-09 package still requires an unfamiliar authorized operator, the actual per-system workflow comparison, independently reproduced native scenario evidence and remaining scoped demonstration obligations.

Use an owner-authorized unfamiliar engineer for observed usability. Keep participant approval, timing and operator results out of the automated rehearsal count. Q-04, Q-11 and Q-12 trace to the case set, source-backed judgments and the retained measurement record.

## Rehearsal entry point

Use a clean checkout with the pinned local tooling and locked agent extra. The capture directory and its independently retained trust digest come from the [Stage 5.1 run](STAGE5_JOINED_INVESTIGATION.md), or the joined portion of the [Stage 5.2 run](STAGE5_CUSTOMER_RESPONSE_RECOVERY.md). Start a fresh session for each case and arm. The server binds the existing loopback HTTPS operator API. Open the returned origin and use the viewer token from the private session file. The facilitator separately verifies the local CA, input digest and answer key before giving a participant access. The example selects one case. The facilitator repeats the declared case order with unique private session directories.

```sh
umask 077
openssl rand -out .local/operator-case-seed 32
.venv/bin/python -m tools.qualify_stage5_operator \
  --capture "$OWNED_JOINED_CAPTURE" --trust-sha256 "$JOINED_TRUST_SHA256" \
  --seed-file .local/operator-case-seed \
  --case linked \
  --arm separate --session .local/operator-comparison-separate
.venv/bin/python -m tools.qualify_stage5_operator \
  --capture "$OWNED_JOINED_CAPTURE" --trust-sha256 "$JOINED_TRUST_SHA256" \
  --seed-file .local/operator-case-seed \
  --case linked \
  --arm joined --session .local/operator-comparison-joined
```

## Rehearsal result on 9 December 2026

At `92f7207eade279574543a7080c80c0a4a83d80ef`, two verified native capture sets each supplied five cases in both arms. The automated rehearsal compared the actual restricted HTTPS responses and verified that both arms returned exactly the same source facts. Only the joined arm included a verdict. One link, one unrelated pair and three unknowns were observed per capture. Both wrong trust pins were refused. All 100 access, raw export and mutation refusal checks, eight Chromium views, listener closures, 103 focused tests and seven existing browser regressions passed.

The first prototype put all five cases in one view. It was replaced with one case per session to prevent withheld evidence from being visible in another case. The prototype and corrected observations are retained separately. No participant timing, workflow improvement or full native qualification is claimed. [Redacted rehearsal evidence](../evidence/stage5-operator-comparison-rehearsal.json)
