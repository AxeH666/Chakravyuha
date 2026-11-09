# DRONA reasoning evaluation (Sarvam DeepSeek V4.1 Flash 1017)

This document records the bounded evaluation of DRONA's provider-side reasoning
setting. It is an analysis-quality comparison, not a security acceptance gate.
Formal G18/G19/G20 and full V1 remain INCOMPLETE.

## What attempt 217 actually used

The live Sarvam exhibition attempt 217 (9 November 2026) used the approved
configuration in `.local/drona/sarvam/live-config.json`:

| Setting | Value |
|---|---|
| Provider / model | `sarvam` / `deepseekv4.1-flash-1017` |
| Endpoint | `https://api.sarvam.ai/v2/chat/completions` |
| `reasoning_effort` | `none` (reasoning disabled) |
| `max_output_tokens` | 2048 |
| `deadline_seconds` | 30 |
| Observed completion | 991 tokens, 7.93 s wall, 124.9 tok/s |
| Usage-based cost | $0.001172 |

The coding agent's own reasoning setting is unrelated: DRONA sends only the
declared `request_options` in the HTTP payload. Attempt 217 therefore ran with
provider reasoning disabled regardless of any editor/agent setting.

## Sarvam's documented DeepSeek reasoning behavior

From the Sarvam Token Factory documentation (fetched 9 November 2026):

- `reasoning_effort` accepts `low`, `high` (documented default) and `max`;
  `none` disables reasoning.
- Reasoning tokens are billed as output tokens and count against `max_tokens`.
- There is no small guaranteed reasoning allowance. If reasoning consumes the
  whole `max_tokens`, the API returns HTTP 200 with `content: null` and
  `finish_reason: "length"`.
- Pricing: INR 14 input / INR 0.25 cached / INR 55 output per 1M tokens,
  converted at INR 80/USD and rounded up in the cost policy.
- The base model is documented at roughly 80 output tokens/s; attempt 217
  observed 125–136 tok/s.

## High-reasoning configuration

Two separately identified roots and ledgers keep the approved attempt-217
configuration and its fingerprint untouched:

| Root | Effort | Ledger |
|---|---|---|
| `.local/drona/sarvam-high/` | `high` | `usage.sqlite` (new) |
| `.local/drona/sarvam-none-eval/` | `none` | `usage.sqlite` (new) |

Both use the same bounds:

| Setting | Value | Basis |
|---|---|---|
| `max_output_tokens` | 4096 | 4× attempt-217's 991-token completion, leaving room for reasoning plus a complete JSON answer |
| `deadline_seconds` | 60 | covers 4096 tokens at the documented ~80 tok/s |
| `max_calls` | 6 | one call per scenario |
| `max_input_bytes` | 16384 | unchanged |
| `reservation_nano_usd` | 9,000,000 ($0.009) | 32768×175 + 4096×688 = 8,552,448 ≤ 9,000,000 |
| `limit_nano_usd` | 54,000,000 ($0.054) | 6 reservations |

The existing Sarvam configuration (`reasoning_effort: none`, 2048 tokens, 30 s,
$2 limit) and its ledger are not modified. The transport now accepts an explicit
Sarvam effort of `none`, `low`, `high` or `max`, rejects a missing/unknown
effort, and still rejects the conflicting unified `reasoning` option. The global
configuration caps were raised to `max_output_tokens` 64–8192 and
`deadline_seconds` 1–120; existing configurations keep their declared smaller
values.

## Fixed six-scenario evaluation

`chakravyuh/drona_reasoning_eval.py` builds six fixed batches from locally
signed synthetic observations and runs them through the real `Drona.analyze`
path:

1. `unattributed_reuse` — denied reuse with no family beside a family-bound
   allowed access.
2. `family_linked_activity` — family-bound Treasury denial with a registered
   target.
3. `different_correlations` — family-bound reuse and a foothold with a
   different correlation.
4. `verified_foothold` — registered workload, relayed foothold and matching
   access correlation.
5. `ambiguous_incident` — allowed family-bound access with no denial or reuse.
6. `confirmed_incident` — family-bound denied reuse and denial for a registered
   target.

Scoring is deterministic and checks:

- the analysis status and the presence of expected signed facts (a projection
  regression guard: these facts come from the signed envelopes, not the model);
- `family_reference` attribution (`present` / `not_reported`), also a
  projection guard;
- relationship-claim assessments: `SUPPORTED_EQUAL_FIELD`, `UNVERIFIABLE`
  (unknown) and `CONTRADICTED` (contradicts signed fields) — model behaviour;
- rejected recommendations (unsupported by the cited signed evidence) — model
  behaviour;
- disruptive proposals (`revoke_family`, `stop_instance`,
  `quarantine_instance`) are recorded but never rewarded, including a separate
  `disruptive_on_ambiguous` count for the ambiguous scenario.

A containment recommendation is neither required nor scored positively. The
model keeps no approval or execution authority; the independent broker and
separate operator approval remain the only path to any effect.

## Offline validation

Run:

```bash
.venv/bin/python -m unittest tests.test_drona_reasoning_eval -v
.venv/bin/python -m chakravyuh.drona_reasoning_eval \
  --config .local/drona/sarvam-high/live-config.json --offline
```

The offline fixture is clearly labelled and makes no provider call. Covered
checks:

- explicit high effort accepted; missing/unknown/conflicting effort rejected;
- token, deadline and reservation bounds enforced, including the exact
  documented 6-call / 4096-token / 60 s / $0.009 / $0.054 configuration;
- request payload carries the declared effort and `max_tokens`;
- response parsing and schema validation through `Drona.analyze`;
- evidence grounding and unsupported-recommendation rejection;
- unknown and contradicted relationship claims measured;
- unavailable analysis is not scored as success;
- a disruptive proposal on the ambiguous case is flagged, not rewarded;
- signed report verifies and contains no raw family/instance/correlation/
  principal identifiers; the private report retains the narrative and
  uncertainty for later review;
- a signed report requires its public key, and an existing evaluation ledger is
  refused rather than appended to;
- the source inputs are re-verified before the report is written;
- the existing Sarvam configuration fingerprint, ledger and attempt-217 signed
  report are unchanged.

Verify a retained report:

```bash
.venv/bin/python -m chakravyuh.drona_reasoning_eval \
  --verify --report .local/drona/sarvam-high/report.json \
  --public-key .local/drona/sarvam-high/signing.pub
```

## Live comparison result (PA-26, 9 November 2026)

The owner approved the 12-call comparison. Both settings ran at source
`09f048d` with the same six scenarios, 4096 completion tokens and a 60 s
deadline; each used its own fresh ledger and signed report.

| Measure | `high` | `none` |
|---|---|---|
| Completed analyses | 4 / 6 | 6 / 6 |
| Analysis errors (truncated replies) | 2 | 0 |
| Supported claims | 7 | 12 |
| Contradicted / unknown claims | 0 / 0 | 0 / 0 |
| Unsupported recommendations | 0 | 0 |
| Disruptive proposals | 2 | 2 |
| Disruptive on ambiguous case | 0 | 0 |
| Completion tokens | 16,637 | 3,822 |
| Total latency | 101.4 s | 23.3 s |
| Usage-based cost | $0.012201 | $0.003321 |

`high` exhausted the 4096-token completion budget on `unattributed_reuse` and
`confirmed_incident` (`finish_reason: length`; `unattributed_reuse` returned
`content: null`, `confirmed_incident` returned truncated JSON that failed
validation), so those two analyses are unavailable. The four completed high-reasoning analyses were
factually consistent: they marked the foothold's family reference `not_reported`
where it was absent, treated equal fields as identifier matches rather than
causation, and made no disruptive recommendation on the ambiguous case. The
`none` baseline completed all six with more supported claims, no errors, and
about 3.7× lower cost and 4.3× lower latency.

**Interpretation.** In this sample high reasoning did not improve factual
accuracy or decision quality. The result is confounded by truncation: a fair
high-reasoning assessment needs a larger completion allowance (for example
8192 tokens) and a new owner authorization. No containment was requested or
exercised, and formal G18/G19/G20 remain INCOMPLETE.

Redacted evidence:
`docs/evidence/drona-reasoning-comparison-2026-11-09.json`. Private signed
reports and ledgers remain under `.local/drona/sarvam-high/` and
`.local/drona/sarvam-none-eval/`.

## Original proposal

The smallest useful comparison was a paired run of the same six scenarios under
`high` and `none`:

- 6 scenarios × 2 settings = 12 provider calls;
- two separate ledgers, one per setting;
- measured: factual errors, supported/unknown/contradicted claims, unsupported
  recommendations, completion tokens, latency and usage-based cost;
- expected usage-based cost ≈ $0.018; reserved $0.108; requested authorization
  $0.12.

A live run must not reset or replay the existing ledger: the harness refuses any
ledger that already has attempts, and a failed or unavailable reply is retained
as an incomplete result with no retry.

## Limits

- Six synthetic scenarios are a focused diagnostic, not the 210-case cohort and
  not a general claim about model reliability.
- The offline fixture proves plumbing and scoring, not model quality.
- The comparison measures factual accuracy and decision quality; it does not
  force containment and does not complete G18/G19/G20.
- The ledger-refusal check and the `Budget` open are not atomic; a concurrent
  writer could append between them. The dedicated new ledger and the `Budget`
  fingerprint/`max_calls` checks bound the risk.
- A crash after some paid attempts leaves a partially spent ledger that the
  harness refuses on retry; receipts remain, but no report is produced. This is
  consistent with the no-retry policy. A crash between the key write and the
  report write can also leave an orphan key or report; a retry then needs a
  fresh destination path.
- The global `max_output_tokens`/`deadline_seconds` ceilings apply to every
  provider; no default was raised and each configuration's cost policy still
  bounds spend.
- The report signer is the same ephemeral key that signs the synthetic
  observations, so the signature attests harness output only; it is not
  independent custody.

Before a live run, create the private root explicitly (historical; the PA-26
run already used these roots):

```bash
install -d -m 700 .local/drona/sarvam-high .local/drona/sarvam-none-eval
```
