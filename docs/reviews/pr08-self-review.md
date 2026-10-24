# PR08 self-review

This is the implementer's review, not independent approval. All required component and shared-component tests passed. The submitted PR records
the final staged secret scan. The independent reviewer
must assess the exact pushed head before merge. No product gate is marked passed.

The fresh encrypted deployment prepares real Transit ciphertext before business
PostgreSQL initialization. Native role/schema/capability changes commit in one
transaction. The protected database stores ciphertext, capability hashes and
receipts; private plaintext oracle and recovery custody remain ignored owner-only
fixture state. The ordinary company/baseline component retains its documented
behavior. Restart does not reinitialize records or automatically unseal Vault.

The trusted executor owns live session/OPA checks, two service-scoped issuer
certificates and the resource-controller DB credential. Applications have scoped
ciphertext access and a security-definer effect function with fixed search path,
explicit execution grants, actual session-user checking, expiry after locking,
exact payload binding and native transactional receipts. Direct app mutations and
receipt forgery are denied. Receipt ciphertext digests are verified before the
executor decrypts; arbitrary app fields are never forwarded. The executor is a
trusted enforcement boundary and holds both leaves. Its complete compromise is
not represented as ordinary business-application containment; DRONA has none of
this authority.

Self-review findings fixed:

- Standalone PR07 certificate roles could provide a path around the integrated
  family registry. The encrypted fixture removes those roles/policies during
  fresh provisioning, and its private policy inventory reflects that change.
- The initial issuer could mint grants for both services. Two distinct native
  Vault issuer policies now limit each credential to three service resources.
  Actual cross-service mint attempts fail; request overrides cannot obtain root,
  broader policy, orphan, renewable, unlimited-use or overlong-lived authority.
- A cached issuer token could remain unusable after parent reconciliation. One
  reauthentication attempt follows only a definitive 403. Lost/ambiguous replies
  never trigger automatic grant replay. Parent lineage is durable before minting.
- Vault administrative lookup can briefly return a tainted spent-token record
  while deletion is pending. The initial full run safely withheld confirmation
  but produced intermittent legitimate 503 responses. The verifier now waits up
  to 250 ms for actual invalid/absent proof, with positive lookup-authority controls
  before and after; a tainted record itself never confirms closure. The full
  repeat observed 42 such native responses and no measured request failures.
- Failed cohorts originally removed containers before preserving their final
  diagnostic log. Logs are now privately captured before cleanup even if a cohort
  aborts early. Closed diagnostics exclude exception text, headers, parameters,
  credentials and decrypted bodies.

Native capability locks fence preparation and real DB effects. A forged reply or
an uncommitted transaction cannot establish completion. Revocation waits for the
live family fence and registered operations. Explicit owner reconciliation proves
native DB/Vault fences before closing an entry. Missing or contradictory state
remains unknown. Actual lost-grant-reply recovery revokes the recorded parent and
proves the captured child denied before natural expiry. Other outstanding children
of that parent are also invalidated; that legitimate-work impact is recorded,
followed by fresh authorized recovery rather than silent replay.

The stopped-dependency test records actual gateway 504 and registry 503/unknown
responses. Pending handles survive executor restart, and explicit unseal and
reconciliation precede confirmation. Socket timeouts alone do not bound every
resolution/transport operation. General workload termination, queued authority,
no-capability-row crash recovery and repeated-fault benign availability remain
FW-08/FW-12 obligations for the supervisor and final acceptance suite. This PR
does not claim full G02 or either Agent Decapitation outcome.

Evidence distinguishes client HTTP observations, native DB receipts, Vault audit
pairs and signed control events. Native Vault audit has no HTTP status field;
none is fabricated. The device-enablement self-test and unmatched enablement
response are retained separately. Continuous signed direct-source ingestion is
still FW-10. Local private custody/copies do not satisfy independent storage.

The full frozen-source report, `docs/evidence/pr08-encrypted-resources.json`, passed
76 functional checks, all 12,000 exact measured responses, all 100 tamper denials,
and all 100 post-confirmation revocation denials with simultaneous exact benign
responses. Read/write revocation p95 was 85.877 ms, maximum 128.280 ms. Complete
restart retained data, deletion and revocation, and stayed sealed until explicit
unseal. Verification covered 25,797 signed records, 6,288 native receipts and 38,929
Vault audit pairs; known private values/encodings were absent from logs, audit and
signed events, and protected PostgreSQL files contained no fixture markers while
the baseline scan found all six plaintext markers.

The unchanged 20% latency target remains **FAIL**: 147.914 ms protected versus 9.250 ms
baseline p95, 1498.990% overhead. Raw timings, per-workload results and failed prior
cohorts remain available. No benchmark padding, positive authorization cache,
control removal or scope waiver was used. Full G16 also requires the later final
workload and profiling; this functional component result is not release acceptance.

Final-source regressions passed: 55 unit tests, 23 hostile-container checks,
36 session checks, 28 recorder checks, 41 Vault checks, 44 company checks and
34 authorization checks. Their report source hashes match the final code. These
regression timing runs are not substitutes for the separate 12,000-request
benchmark, which ran without other project probe workloads. Final staged secret
scan and independent-review provenance are recorded in the submitted PR.
