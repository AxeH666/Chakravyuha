# First pilot authentication recovery — author self-review

At `f3153d456710f772542100db961ce22a30de0f38`, all 348 unit tests and 42
local TLS checks pass. The seven added hermetic tests exercise successful
carry-forward through a synthetic 210-case cohort, unchanged/echoed input refusal,
503/pending and mismatched receipts, native marker refusal, concurrent lease,
plan tamper, crash before activation and deleted/reduced ledger rejection.
They are orchestration regression, not live model or native security evidence.

The actual first HTTP401 pilot remains unchanged, with one attempt and USD0.008
reserved. No live key replacement or recovery activation occurred. Provider
usage and billing remain unknown. Public evidence contains summaries and hashes,
not credentials, credential hashes, raw model text or signing private keys.

Recovery is deliberately scoped to the first finished HTTP401 with verified
worker cleanup, signed pilot/started/ledger correspondence and no native cases.
It uses the same exclusive lease and immutable existing currency configuration.
The owner enters a different key locally without echo; signed fingerprint intent
precedes atomic restrictive replacement. All old signed evidence stays in place.
A new generation is durable before signed activation; loads verify the original
receipt/reservation still exists. No refunds, counter reset or marker deletion.

A crash can leave an inactive partial generation requiring diagnosis. Repeated
activation, second failed pilot and general interrupted-case adoption remain
unsupported and fail closed. Full G18/G19/G20, native Linux, independent custody
and product acceptance remain incomplete. Final independent review is pending.
