# DRONA receipt correction self-review

Author review, 26 October 2026; independent review pending. Tested runtime head:
`129f4bd998046b3d7e15dd73efa914456b292df0`. Following changes are documentation
and redacted validation evidence only.

Problem: the prior transport discarded rejected responses and provider usage,
preventing the required live-evaluation accounting. Correction: reserve an
attempt and bounded body atomically, persist a redacted transport receipt before
returning content, retain pending/unknown after crashes, and label absent or
invalid usage explicitly. No retry, budget reset, tool execution, broker-policy
change or Vault authority is added. Partial worker responses and oversized text
are explicitly unavailable, not fabricated captures.

Reviewed credential boundaries: no authorization headers or exception messages
enter SQLite; known literal/Unicode/encoded key echoes are redacted and rejected;
truncated bodies are withheld to avoid saving a cut-off key. Byte counts/hashes
identify only what was received. Request size and reply acceptance bounds remain
unchanged. Full receipts are restrictive local evidence, not public reports.
This is known-key hygiene, not an arbitrary-secret/encoding detector.

Atomic reserve/reopen and failing receipt insert tests preserve call caps and
unknown state. Final receipt writes are exclusive by attempt/state; a failure
propagates through the existing fail-closed analysis boundary. Provider token
counts are validated but not treated as verified billing. Currency reservations,
the signed corpus/result runner and native actual-model enforcement evaluation
are subsequent work; no paid DRONA request has been made.

Validation: 320 unit tests and 33 real localhost TLS checks pass at `129f4bd`,
with clean runtime/test inputs and every owned worker cleaned. All 27 original
TLS assertions remain, plus six receipt assertions. The previous 319/33 PASS at
`7a91199` remains retained; the final delta adds truncated-text withholding and
its test. Three existing TemporaryDirectory warnings remain. Setup echo/CLI
tests address PR27 N1; metadata-only key diagnostics N2/O1 remain explicit.

Staged known dedicated-key and credential-pattern scans report zero matches;
the scanner reads the private key locally but prints only the match count.
No key value is printed, sent to the reviewer or committed. Locked specs and
historical failures remain untouched. Full G18/G19/product acceptance remains
incomplete; PA-01's explicit approval is recorded as a decision, not an outcome.
