# Pending owner answers

Updated: 24 October 2026 (Asia/Kolkata). The owner will review this document after
waking. Record required input here instead of interrupting development or asking
the same deferred-infrastructure question again. Never put secrets in this file,
Git history, chat transcripts, PRs or evidence bundles.

| ID / status | Input needed | Why / affected work | Safe work continuing meanwhile |
|---|---|---|---|
| PA-01 — OPEN, needed before live calls | Choose external LLM provider/model and API endpoint; approve redacted-data/retention settings and a maximum currency/token/request budget. When requested by the implemented adapter, supply credentials through its ignored restrictive local secret file, never this document. | DRONA live evaluation (≥200 prompts), actual-provider integration and live CEO narration; PR 19; G18/G19; FW-06 | Build provider-neutral integration, test offline transport/schema failures and independent broker enforcement, continue locally verifiable components. No paid calls. |

Already answered: use existing WSL2 Ubuntu/Docker Desktop; repository/base is
`AxeH666/Chakravyuha:main`; execute sequential reviewed PRs and merge/clean them
autonomously. Native Linux and independently controlled storage are unavailable
and explicitly deferred in `Future Work.md` (FW-01–FW-04), not repeated questions.
Supported-endpoint PQC remains included. No public deployment or unsafe host
reconfiguration is authorized.

Add only concrete decisions needed for the next dependent action. For each new
item record the affected PR/gate, what can safely proceed, and the eventual answer
and date. An unanswered permission question is not approval.
