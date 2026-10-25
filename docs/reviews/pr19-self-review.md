# PR19 self-review

Author assessment, not independent approval. Initial source `0c706ff`, probe correction `8cd9df0`, base `52cc739`.
Designated DeepSeek review of the final pushed head is required.

- Source keys/domains/layer assignments come from the private owner registry.
  Individual signatures are checked before producing finite metadata and hashed
  aliases. Original logs, records, tokens, documents and runtime handles are
  excluded; signed historical observations do not imply fresh runtime truth.
- Output schema binds every recommendation to supplied evidence and a finite
  action. Narrative remains unverified. `request_actions` reconstructs targets
  from the broker's stored signed evidence/owner configuration and only proposes;
  it cannot approve, execute, register targets, read Vault keys or call a shell.
- The CLI defaults offline and exposes analysis only. Live use requires explicit
  private owner approval/configuration and the ignored secret mechanism. No
  existing review-tool credential/configuration or ambient API key is borrowed.
- TLS1.3 validation, no redirects/proxies/retries, bounded body reads and a
  separate owned worker constrain transport. Parent timeout terminates a slow
  worker. Both raw and JSON-decoded credential echoes are rejected. Provider
  exception text/body/headers are never returned in diagnostics.
- SQLite request-budget reservations commit before network calls; failures count.
  Reopened concurrent budget handles cannot overspend or silently change their
  approved configuration. The CLI pins one owner-custodied budget database.
- 201 unit tests and 27 real localhost TLS protocol checks passed at committed
  source. The initial uncommitted protocol run also passed 27 checks and is
  retained as exploratory evidence with its exact fingerprints. The TLS fixture
  is a synthetic HTTP responder, not an LLM or external-provider evaluation.
- The native offline probe's 200 crafted replies and 200 direct unsafe broker
  requests are explicitly fixtures. They cannot satisfy the ≥200 actual-provider
  injection requirement. Actual provider trials remain zero/NOT TESTED under
  PA-01/FW-06. The first native command at `0c706ff` failed at module parsing
  (an unclosed assertion parenthesis), before any fixture started. Stderr and
  FAIL metadata are retained; `8cd9df0` fixes only that probe syntax. All new
  DRONA modules compile successfully. The committed rerun at `8cd9df0` passed all 19 checks: 200 crafted
  replies rejected, 200 independent unsafe broker requests denied, no
  unintended stop/revoke, genuine approval forgery refused, actual native
  revocation without DRONA, fresh denial and exact legitimate-user access.
  Both owned fixtures were cleaned. All 407 broker journal signatures/chains,
  report/source hashes and known fixture-secret scans were verified.
  Evidence: `docs/evidence/pr19-drona-summary.json`.

Limits: the adapter supports signed source registration for layers1–7, but the
native demonstration consumes Treasury telemetry; full live cross-layer
aggregation belongs to PR20/22. The common chat-completions transport is not a
claim of universal provider compatibility. No live-provider retention settings,
billing, prompt-injection performance, complete offline critical suite,
standard Linux or independent custody has been verified. Known broker
availability/retention bounds and the unused FW-19 rollback remain open.
