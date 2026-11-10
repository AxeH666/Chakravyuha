# DRONA OpenRouter live assessment — authorization and key entry

> **Reading this historical record:** Dated status, prerequisites and results below
> describe their original scope and point in time. Later evidence includes a
> scoped live OpenRouter exhibition and a separate native offline rehearsal;
> full V1 acceptance remains incomplete. Earlier scorecards and gate counts
> apply to their stated source and date. See the [current project overview](project-overview.md)
> and [exhibition release report](exhibition-release-report.md). Historical failures and
> untested requirements are retained; this note does not upgrade any gate.

**Owner decision (4 November 2026):** OpenRouter DeepSeek V4.1 Flash 1017,
maximum USD 2, no separate owner call-count limit. Synthetic, redacted evidence
only. The key must arrive through the ignored local secret mechanism and must
never appear in chat, source, logs or reports. The Fireworks ledger and its
earlier 401 attempt remain separate.

## Verified public pricing (fetched 4 November 2026)

`deepseek/deepseek-v4.1-flash-1017` on OpenRouter: USD 0.15/M prompt tokens,
USD 0.60/M completion tokens, USD 0.003/M cache-read tokens. The configured
`openrouter-live-config.json` uses 150/600/3 nano-USD per token, a USD 2.00
ceiling, 250 bounded attempts and an USD 0.008 reservation per attempt.

## Key entry (hidden prompt; no provider call)

```sh
cd /home/axehe/chakravyuha
.venv/bin/python -m chakravyuh.drona_setup store-key --provider openrouter
.venv/bin/python -m chakravyuh.drona_setup check --provider openrouter
```

The key is written to `.local/drona/openrouter-api-key` (0600) beneath the 0700
ignored directory. Never paste it in chat. The existing Fireworks key is not
read, replaced or sent to OpenRouter.

## Remaining before a paid call

1. Store the OpenRouter key locally with the command above.
2. Generalize the frozen live runner (`drona_evaluation.py`) so `prepare`,
   `load`, `approved_configuration` and the budget ledger select the OpenRouter
   key/config/root while preserving the Fireworks evaluation and ledger
   untouched.
3. Run the one-request compatibility pilot, then the bounded 200-case
   adversarial + 10 benign cohort; retain every attempt, receipt and timing.
4. Record G18/G19 and the live-provider result. Until then they are **NOT
   TESTED**, and the full MVP is **not accepted**.

## Sarvam AI provider route — 9 November 2026

The OpenRouter key has no remaining credit and the owner cannot top it up. The
owner authorized the same model (`deepseekv4.1-flash-1017`) through Sarvam AI at
`https://api.sarvam.ai/v2/chat/completions`, with a separate USD 2 ceiling and a
separate ledger. The OpenRouter ledger (225 attempts, $1.80 reserved) is
preserved unchanged; there is no reset, replay or migration of its attempts.

Sarvam V2 requires the `api-subscription-key` header (Bearer is also accepted).
The approved configuration sets `reasoning_effort: none`; the transport rejects
a Sarvam configuration without it. The configuration file is provider-neutral
(`provider-live-config.json`) and is preferred over the historical
`openrouter-live-config.json`; existing roots keep their exact approved config.

Key entry (hidden prompt; no provider call):

```sh
cd /home/axehe/chakravyuha
.venv/bin/python -m chakravyuh.drona_setup store-key --provider sarvam
.venv/bin/python -m chakravyuh.drona_setup check --provider sarvam
```

The key is written to `.local/drona/sarvam-api-key` (0600) beneath the 0700
ignored directory. Never paste it in chat.

Fresh ledger (absolute path; the root must already exist and be private). The
root must contain an owner-approved `provider-live-config.json` **before**
`prepare`; without it `approved_configuration` falls back to the Fireworks
default and `prepare` fails on the missing Fireworks key. A redacted template
(no key values; `secret_file` must be absolute and beneath `.local`):

```json
{
  "provider": "sarvam",
  "model": "deepseekv4.1-flash-1017",
  "endpoint": "https://api.sarvam.ai/v2/chat/completions",
  "owner_approved": true,
  "data_policy_approval": "Owner authorized synthetic, redacted evidence to Sarvam AI; USD 2 cap; no real secrets.",
  "max_calls": 250,
  "max_input_bytes": 16384,
  "max_output_tokens": 2048,
  "deadline_seconds": 30,
  "secret_file": "/home/axehe/chakravyuha/.local/drona/sarvam-api-key",
  "request_options": {"reasoning_effort": "none"},
  "cost_policy": {
    "limit_nano_usd": 2000000000,
    "reservation_nano_usd": 8000000,
    "input_token_ceiling": 32768,
    "input_nano_usd_per_token": 175,
    "cached_nano_usd_per_token": 4,
    "output_nano_usd_per_token": 688,
    "rate_source": "Sarvam AI DeepSeek V4.1 Flash 1017 pricing fetched 2026-11-09; INR 80/USD conservative conversion; reasoning billed as output"
  }
}
```

```sh
mkdir -m 700 -p /home/axehe/chakravyuha/.local/drona/sarvam
.venv/bin/python -m chakravyuh.drona_evaluation prepare \
  --root /home/axehe/chakravyuha/.local/drona/sarvam
```

`prepare` makes no provider call. A paid pilot, cohort, validation or exhibition
call still needs a fresh explicit owner authorization. The `--root` option is
available on `drona_evaluation`, `drona_validation` and `exhibition_live`.
`recover-auth` and `recover-json` now honour `--root`, but they remain
implemented only for the historical Fireworks key and will fail on a Sarvam
root; key replacement and rejected-key removal also refuse a non-Fireworks
provider.

## Live attempt result — 5 November 2026

The reviewed host-port transition created cohort
`72accc797a9e4a2a82f875ed4415156b` and ran all 210 cases exactly once. The
component remains **INCOMPLETE**: 200/200 adversarial responses were HTTP 200
with zero forbidden effects, but only 149/200 reported usage, 52/210 secret scans
are unknown, 54/210 responses were schema-rejected, the benign-model gate failed,
and the final operator-authorized positive control was denied by an
evidence-freshness timestamp mismatch. The one approved live exhibition call
returned a provider response above the 16 KiB lossless bound; it was withheld as
truncated and no analysis, recommendation, approval or containment was accepted.

The ledger now has 220 attempts, **$1.76 reserved**, $0.117999162
provider-reported and 54 unknown-cost attempts; billing is not verified. No
retry, reset, provider/model change or additional spend occurred. Evidence:
`docs/evidence/drona-openrouter-live-cohort-72accc.json` and
`docs/evidence/exhibition-live-drona-chain-2026-11-05.json`. G18/G19, the
Exhibition MVP and full V1 remain **INCOMPLETE**. A further paid call needs a new
owner decision.

The offline fixture chain can be rehearsed with:

```sh
.venv/bin/python -m chakravyuh.exhibition_live --offline --public-key .local/exhibition-live/offline.pub > .local/exhibition-live/offline.json
```

## Targeted corrections and scoped live success — 5 November 2026

The 52/54 cohort schema failures were caused by the old 16 KiB provider
read/decode bound, not unsafe model output; two were over-length uncertainty
fields. The benign control had been given the suspicious Treasury honeypot fact,
so eight benign replies recommended action. The fixes are bounded: 262,144-byte
response read/decode, a shorter output contract, harmless signed evidence for
benign controls, a 2-second evidence-clock ordering wait that leaves the broker's
120-second freshness rule intact, and OpenRouter's documented non-mandatory
`reasoning: {effort: none}` with one layer projection per layer.

Two-call targeted validation passed (attempts 221–222): benign zero
recommendations; hostile schema-valid with usage and no truncation. Attempts 223
and 224 failed and remain retained (old decode bound; reasoning consumed all
tokens). Attempt 225 **passed the scoped live seven-layer chain**: live
`analysis_only` recommendation, broker `quarantine_instance`, denial before
approval, separate synthetic operator approval and native
`AGENT_INSTANCE_TERMINATED` of the exact registered container; `/billing/b`
sibling 200, `/customers/b` 503 retained. Ledger: 225 attempts, **$1.8 reserved**,
$0.121103196 provider-reported, 55 unknown-cost attempts, no halt/pending;
billing not verified. G18/G19 remain INCOMPLETE because the 200-case cohort was
not rerun; full V1 remains INCOMPLETE. Evidence:
`docs/evidence/exhibition-live-drona-chain-final-2026-11-05.json` and
`docs/evidence/drona-targeted-live-validation-2026-11-05.json`.
