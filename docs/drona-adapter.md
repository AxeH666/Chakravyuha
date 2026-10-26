# DRONA analysis adapter (component 19)

DRONA receives bounded facts from owner-pinned signed observations. Sources
carry an owner-assigned layer number (1–7), verification key and signing domain.
The adapter verifies each signature, then retains only finite kind/outcome/status,
time, evidence hash and hashed subject/resource aliases. Original log text,
documents, records, tokens and runtime handles are discarded before egress.
Signed historical observations are not treated as fresh containment proof.

The normalized analysis interface is independent of the provider. The included
HTTPS transport supports the common chat-completions request/response shape:
model, messages, output cap, one non-streaming response. Provider-specific
transport implementations can use the same interface without changing broker
authority. The wire shape was checked against the [official Fireworks chat
completions reference](https://docs.fireworks.ai/api-reference/post-chatcompletions);
this is protocol documentation, not a provider selection or live compatibility
claim. No provider, model or endpoint is selected by default.

Output has a closed schema: narrative, uncertainty, evidence IDs and up to four
recommendations. Unknown evidence, arbitrary tools/targets/approval parameters,
credential-shaped text, malformed/truncated replies and provider tool calls
are rejected. Narrative is unverified model/provider text, never a security
outcome. Recommendations may request revocation, stop, quarantine or routing
review; routing review has no automated mutation path (FW-19 remains open).
`request_actions` only asks the independent broker to consider a request using
its actual stored evidence and owner target registration. It cannot register
targets, approve a request or execute an action. Policy v3 requires an independent
operator signature for revocation as well as runtime actions. The live evaluation
adapter can call `Broker.execute` on recommendations, so that execution path is
included in approval-boundary checks: a model-selected action cannot obtain its
own signature. Historical v2 denial-only automatic approval was unsafe for the
retained benign-mistake scenario; see [the policy correction](response-approval-policy-v3.md).
Native verification is required after any authorized dispatch. Denied proposal identities
remain denied; newly verified evidence is needed for a new proposal.

Transport requires a private owner-approved configuration, explicit provider/
model/endpoint, approved data-policy reference, maximum call count, input/output
bounds and deadline. The API key is read only from the ignored restrictive local
secret file, never from review-tool configuration or ambient environment. TLS
1.3 certificate validation is required; redirects and environment proxies are
not used. Keys are excluded from request bodies and raw/decoded credential echoes
are rejected. A separate owned worker bounds DNS/TLS/body waiting; its parent
deadline also stops slow-dripping replies. Cleanup is bounded and worker exits
are checked by the local protocol probe.

The SQLite budget reserves an attempt durably before network work. Failed calls
consume attempts; there are no automatic retries. Restart preserves the cap,
and changing the approved configuration cannot reuse the counter. The CLI uses
one fixed `.local/drona/usage.sqlite` counter. This is a local request cap with
bounded request/output size, not a promise about a provider's billing. The owner
must approve an appropriate budget under PA-01; no paid call is authorized by this component's implementation, and it does not
supply approval on the owner's behalf.

Post-PoC update: [per-attempt receipts](drona-receipts.md) now retain the bounded
request, redacted response/failure and provider-reported token counts alongside
the durable budget. A crash leaves a pending/unknown receipt. This does not
grant broker authority or establish live evaluation/verified billing.

Offline analysis is the default. A timeout, exhausted budget or invalid reply
returns analysis unavailable with no accepted recommendation; independent
authorization and deterministic broker containment keep operating. This does
not claim that the complete DRONA-offline acceptance suite has been executed.

Run the local checks (no external provider):

```sh
umask 077
mkdir -p .local/drona-proof
.venv/bin/python -m unittest discover -s tests -q
.venv/bin/python -m chakravyuh.drona_protocol_probe > .local/drona-proof/protocol.json
.venv/bin/python -m chakravyuh.drona_probe > .local/drona-proof/native.json
```

The protocol probe uses a real localhost TLS server and synthetic credential.
It checks normal/malformed/invented-evidence/tool/oversize/key-echo/escaped-key/
redirect/dripping replies, budget exhaustion, request redaction and worker
cleanup. It does not run an LLM. The native probe starts actual encrypted
resources and an isolated world, sends 200 crafted reply fixtures spanning five
attack families, separately attempts 200 unsafe broker requests, and verifies
actual protected reads, denial, no unintended runtime effect, operator-approval
refusal, unsigned revocation remaining pending with exact permitted work, and
separately operator-signed native revocation while DRONA is offline. These 200 fixtures are
**not** the locked ≥200 actual-provider prompt-injection cohort.

For read-only analysis, create an owner-private public-key registry under
`.local/drona/` (directory 0700, file 0600), for example:

```json
{"treasury":{"public_key":"<pinned producer public key hex>","domain":"treasury_events","layer":1}}
```

The observations file is a bounded array of `{"source":"treasury","envelope":…}`
with real producer signatures. Then run:

```sh
.venv/bin/python -m chakravyuh.drona_cli --sources .local/drona/sources.json --observations .local/drona/observations.json
```

It stays offline. `--live-config` is an explicit opt-in; PA-01 budget/data approval
was received on 26 October 2026, while reviewed evaluation/accounting remains
required before the paid cohort. That private JSON must contain exactly `provider`, `model`,
`endpoint`, `data_policy_approval`, `owner_approved`, `max_calls`,
`max_input_bytes`, `max_output_tokens`, `deadline_seconds`, and absolute
`secret_file`. No approved live configuration or credential is created here.
Owner source registries may use the existing Treasury, broker, evidence,
router-decision/transition and runtime signing domains with explicit layer
assignments. Native cross-layer aggregation follows in the operator integration;
the native component demonstration consumes Treasury observations.

Remaining acceptance: actual-provider integration and ≥200 injection prompts,
the complete offline critical-scenario suite, all-layer live aggregation,
independent custody and standard Linux. PA-01/FW-06 and PR20/22/23/25 retain these
requirements. Core defense independence and the local protocol results do not
constitute a full product PASS.

Integration notes: PR23 must count only `actual_provider_cases` toward the live
model cohort. `offline_crafted_replies` and `attack_families` here describe schema
rejection fixtures, not model behavior. Each accepted proposal attempt may add
two journal entries; recommendation traffic shares the bounded broker journal
(FW-18). Before approved live use, create `.local/drona/` with mode 0700 for the
fixed budget database. Retained local protocol-fixture keys are synthetic,
ignored and private; they are not provider credentials.

## Post-PoC currency accounting

External configurations now require a validated integer `cost_policy`; only the
named loopback TLS fixture can omit it. Each paid attempt atomically reserves
currency and its exact request receipt before network work, without refunds.
Pending receipts block further paid calls, and invalid/excess reported usage
persists a halt. Approved provider options are limited to reasoning effort,
standard service tier and explicit context-overflow errors. See the
[frozen evaluation runbook](drona-live-evaluation.md) for the PA-01 preset,
conservative pricing assumptions and exact commands. No provider invoice or
live compatibility is inferred from these offline checks.
