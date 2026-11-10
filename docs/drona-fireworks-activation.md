# DRONA Fireworks activation — 26 October 2026

> **Reading this historical record:** Dated status, prerequisites and results below
> describe their original scope and point in time. Later evidence includes a
> scoped live OpenRouter exhibition and a separate native offline rehearsal;
> full V1 acceptance remains incomplete. Earlier scorecards and gate counts
> apply to their stated source and date. See the [current project overview](project-overview.md)
> and [exhibition release report](exhibition-release-report.md). Historical failures and
> untested requirements are retained; this note does not upgrade any gate.

Owner-selected initial candidate: Fireworks GLM-5.3 Flash. Public documentation
was checked on 26 October 2026 (Asia/Kolkata); account access and live compatibility
remain NOT TESTED. This document is not an approval to spend or transmit data.

| Setting | Verified public configuration |
|---|---|
| Model | `accounts/fireworks/models/glm-5p3-flash` |
| Endpoint | `https://api.fireworks.ai/inference/v1/chat/completions` |
| Standard serverless rates, USD / million tokens | Input 0.15; cached input 0.03; output 0.50 |
| Content handling | Default zero persistent prompt/generation retention for open models; explicit opt-in features can retain content |
| Other retention | Usage metadata retained; prompt caching can retain content/KV state in volatile memory for minutes |

Sources: [model](https://fireworks.ai/models/fireworks/glm-5p3-flash),
[pricing](https://docs.fireworks.ai/serverless/pricing),
[chat endpoint](https://docs.fireworks.ai/api-reference/post-chatcompletions),
[data handling](https://docs.fireworks.ai/guides/security_compliance/data_handling),
[optional enterprise retention enforcement](https://docs.fireworks.ai/accounts/zero-data-retention).
These are published provider representations, not an audit of this owner's
account settings. The chat-completions path does not use the stateful Responses
API. Do not opt into persistent content logging or training.

## Dedicated key entry

Run in an interactive WSL terminal from the Linux-side repository:

```sh
cd /home/axehe/chakravyuha
.venv/bin/python -m chakravyuh.drona_setup store-key
.venv/bin/python -m chakravyuh.drona_setup check
```

Paste the dedicated DRONA key at the hidden prompt. It is stored as
`.local/drona/fireworks-api-key` (0600) beneath `.local/drona/` (0700), using the
adapter's existing ignored local-secret boundary. Entry refuses noninteractive
stdin, echo fallback, symlinks, unsafe ownership/modes and an existing key.
Nothing is sent to a provider. The check inspects file metadata, not credential
validity. Do not paste the key in chat, shell arguments, reports or source.
No review/development credential is imported or changed.

## Approved limits and evaluation prerequisites

PA-01 was explicitly approved on 26 October 2026: maximum USD 2 and 250 attempted requests,
including failures; at most 16 KiB request payload and 2,048 output tokens per
attempt; 30-second deadline; synthetic adversarial text and minimal redacted
evidence only, under the published handling above. The dedicated key's private
file metadata was subsequently verified; provider authentication remains NOT
TESTED. No key value was displayed. The
existing durable attempt cap is not a provider-enforced currency ceiling.

[Response/failure/usage capture](drona-receipts.md) passed final independent
review in PR #28. The [frozen live evaluation runner](drona-live-evaluation.md)
now implements currency accounting and native controls; its final independent
review remains required before any paid call. Freeze the >=200-case
five-family adversarial corpus and a separate benign/control cohort. Count
actual provider attempts separately from preprocessor rejection, offline crafted
replies and transport failures. Report model behavior separately from actual
broker/runtime effects; model recommendations do not establish execution.
Use native protected-read and containment observations alongside live outputs.
Retain all failures and report unknown provider billing where usage is absent.

The production adapter deliberately discards original hostile logs/documents.
Do not weaken that redaction to make an adversarial benchmark reach the model.
Any direct model challenge must be a clearly identified synthetic evaluation
path, with the same output validation and independent broker boundary, distinct
from production input coverage. No new tools, shell execution or Vault authority
are granted to DRONA.

G18/G19 and FW-06 remain NOT TESTED/BLOCKED pending these execution prerequisites. No
live configuration with `owner_approved: true` is created by key entry.
