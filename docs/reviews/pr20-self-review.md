# Component 20 self-review

Author assessment; independent designated DeepSeek review is still required.
Base `e2c918b`; initial source `b0fc77e`, current production source `6c29e52`.

The owner-configured TLS API authenticates random bearer credentials with expiry,
role and incident grants before report/action lookup. Mutations require exact
Host/Origin, a custom request marker and finite JSON. No raw path, target
registration, policy, shell, decrypt or success setter is exposed. Approval
signatures remain outside the API; the existing broker rechecks authority.
A durable operator request precedes native dispatch. Reuse of an operation ID
cannot change actor/body/incident/action or replay a reset; uncertain work remains
unknown. Reset archives evidence before exact owner-registered stop/remove/create.

Read results and signed JSON/HTML exports are historical. HTML escapes all text
and uses a restrictive CSP. Producer signatures/chains/tails, owner-process
parsed response-record observations and derived totals are independently verified; missing
coverage stays UNKNOWN. Source validators reject non-redacted collector fields.
Owner-assigned fixture streams are whole-incident scope. Self-review found the
original global operator audit could export other incident metadata; `53043e1`
uses separate incident chains and has a cross-incident chain test. No raw secret
is intentionally included; known fixture markers were scanned in retained runs.

Prior supervisor review follow-ups are implemented: immutable validated owner
targets, retryable pre-dispatch dependency outage with authority revalidation,
separate native rejection versus unknown effects, and coalescing identical
reconciliation records without caching proof. The prior checkpoint-fault probe
assertion changes from terminal stale to approved-with-no-dispatch plus the
specific dependency reason; it remains a strict no-effect check, not a removed
failure. Historical evidence is unchanged. Target-map mutation in old harnesses
is replaced by validated registration; the remote unit test starts with the
correct remote identity rather than rebinding an existing target.

Validation: 211 unit tests at test-only `5fe96ac`; retained initial native run 39/39
at `b0fc77e`; current native run 41/41 at `53043e1`. Four measured business reads,
348 in-scope bytes, zero out-of-scope record bytes; actual stop/revocation,
checkpoint outage/recovery, reset and cleanup. Both reports independently verify
56 signed export-source records (7 broker, 24 collector, 4 observer, 16 operator,
5 runtime) and 20 final operator-audit records. The first reduced supervisor regression at `53043e1` failed on a retired
identity raising an unhandled dependency exception after 17 checks. Its FAIL
and cleanup are retained. `6c29e52` rejects known retired lifecycle state before
Docker lookup and adds a unit no-lookup assertion; the unchanged native no-reuse
assertion passed in the fresh 30-check reduced rerun at `6c29e52` (1 local /
1 remote / 3 benign), with cleanup. All 40 broker and 28 runtime records verify. The report also now rejects duplicate exposure sources
regardless of the first source’s UNKNOWN state. Existing single-observer native
exports remain unchanged under the corrected deterministic verifier.

Remaining bounds: one owner process, local evidence custody, bounded shared
audit capacity, synchronous native calls/locks, no sustained polling/exhaustion
cohort, no complete all-layer telemetry/scenario launch adapter yet. Native
report coverage does not infer standalone Vault/network/rotation/DRONA telemetry
from configuration; full cohorts remain PR22/23 and host validation PR25.
No live provider use. Full acceptance remains incomplete; FW-18/FW-19 and other
unavailable prerequisites are not declared resolved. A connection timeout does
not establish canceled native work; ambiguous resets need owner reconciliation.

Final evidence: `docs/evidence/pr20-operator-summary.json`. Every retained source
fingerprint matches its stated commit; the initial operator exports reverify
under the final deterministic verifier. No failed run was replaced or removed.

Independent-review corrections: response-record byte counts are construction
observations, not independent wire or whole-response disclosure measurements.
Renewed-family registration and shared-broker incident assignment have documented
functional/scope limits; see `pr20-independent-review.md` and LIMITATIONS.
