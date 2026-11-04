# DRONA OpenRouter live assessment — authorization and key entry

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
