# DRONA per-attempt evidence

The existing private SQLite budget now records the exact bounded JSON request
body in the same transaction that consumes an attempt, before starting the
network worker. Headers and the provider key are never stored. The fixed CLI
database remains `.local/drona/usage.sqlite`. Failed requests consume attempts;
there are no automatic retries or counter resets.

Each receipt has a monotonically allocated attempt ID, request body and final
transport result. A crash leaves `pending_unknown`; reopening the database
preserves both that state and the spent attempt. A failure to persist the final
receipt suppresses the returned content. No missing receipt is treated as a
successful call or free attempt. Older budget-only reservations have no receipt;
they remain historical unknown attempts, not fabricated records.

Final results retain UTC start and monotonic start/end clocks, observed worker
start/exit/cleanup, HTTP status when received, and bounded response text. Literal,
mixed JSON-Unicode, nested JSON, standard/URL-safe (including unpadded) base64
and case-insensitive hex echoes of the known provider key
are redacted and cause response rejection. No response headers or exception
messages are logged. Unknown secrets and arbitrary encodings are not claimed
detectable; the production input redactor still discards original logs/records.
Raw response hashes identify what was observed without storing credential text.
Full receipts are private evidence, never a public export or UI response.

Usage is explicitly `PROVIDER_REPORTED`, `UNKNOWN` or `INVALID`. Counts must be
nonnegative integers with consistent totals and a valid cached-input subset.
These are token claims, not a verified invoice. Missing usage on failed or
interrupted calls is unknown, never zero. The merged
[evaluation runner](drona-live-evaluation.md) applies approved rates, conservative
non-refundable integer reservations and stop conditions. This bounds local
accounting under the declared pricing/template assumptions; it is not a verified
invoice or a provider-enforced currency guarantee. Paid execution remains separate.

The transport's `content_returned_for_schema_validation` outcome means only
that a complete non-tool completion reached the existing DRONA parser. That
parser can still reject its schema/evidence; neither outcome authorizes actions.
The independent broker, Vault and runtime boundaries are unchanged.

## Explicit capture bounds

- The existing 16 KiB response acceptance limit is unchanged. One excess byte
  is observed to prove truncation; oversized responses are rejected and marked
  truncated. Only the observed prefix's count/hash is retained; its text is
  withheld because the cut could split a credential echo. These responses are
  not claimed fully captured.
- Invalid UTF-8 is retained as replacement-character text with a losslessness
  flag and original byte count/hash. The model parser still rejects invalid JSON.
- A worker deadline can discard a partial response still inside that worker.
  The final receipt records an uncertain transport outcome; it does not invent
  a response or billing amount. A hard parent crash leaves the reserved row.
- Local owner custody and filesystem integrity remain trusted. SQLite receipts
  are not independently custodied or signed benchmark proof. The evaluation
  runner must bind them into its signed evidence and preserve all denominators.

Offline checks use `.venv/bin/python -m unittest discover -s tests -p 'test_drona*.py' -q`
and `.venv/bin/python -m chakravyuh.drona_protocol_probe`. The latter now checks
durable receipts, malformed-response retention, known-key redaction, explicit
oversize truncation and fixture token counts in addition to all 27 original
protocol assertions. Its token counts are synthetic fixture data, not Fireworks
billing or actual-provider adversarial coverage. The original nine-call cohort
retains its own cap and denominator; a separate one-call local fault fixture
proves a byte-identical valid response is suppressed when final receipt writing
fails, leaving one spent/pending attempt after reopen. Protocol receipt checks
also reopen the database and inspect decoded redacted narrative text.
Native source manifests now include `tests/**/*.py`; test changes are bound to
the recorded revision alongside runtime inputs.
