# PR07 self-review

Scope: persistent non-dev Vault/Transit, exact-resource cryptographic authority,
operator-only initialization/unseal custody, revocation and direct boundary proof.
Business encryption, live session-bound Vault credentials, complete containment,
independent backup and full scorecard acceptance remain later components.

Reviewed actual ACL boundaries: service A and B each encrypt/decrypt only their
three assigned keys. Synthetic admin, DRONA and decoy have no cryptographic
capabilities. Application clients cannot export/change/create keys, mutate
policies/auth, mint privileged tokens or disable auditing. Ciphertext corruption
and cross-key substitution fail without plaintext. No application receives root,
unseal, operator or signing keys. TLS 1.3 with client authentication is enforced by
Vault, not inferred from Python client behavior. The bearer-token cross-certificate
probe preserves token scope; it does not claim mTLS erases a stolen token's own
valid scope.

Reviewed persistent custody: three local Shamir shares, threshold two, private
owner files, no auto-unseal on startup. Bootstrap root is actually revoked and
rejected. Vault restarts sealed with persistent Raft/audit data; one share is
insufficient; explicit owner unseal restores authorized ciphertext access. Local
single-owner custody is not independent recovery custody. Native host paging and
off-system storage remain deferred. Container memory.swap.max is actually zero;
that observation does not establish Windows/VM memory protection.

Blocking self-review finding fixed: the proposed entity-update policy's boolean
allowed-parameter rule accepted disabled=false in actual Vault. A separate fresh
fixture reproduced it. Removed the entire update capability. The operator can
only delete the exact login roles and exact actor entities. The test removes the
role first, then the entity, verifies old and untracked tokens fail and separately
executes every recreation/re-enable/policy-widening attempt. No Python validator
stands in for Vault authorization. Full concurrent reauthentication races and
controlled re-enrollment remain integration requirements in FW-08.

Reviewed evidence: the serialized observer requires exactly one actual Vault
request/response audit pair, matching UUID/path/operation and actual HTTP outcome,
then sends a closed projection through a source-bound certificate. Nested logical
errors are recognized; contradictory evidence fails. Public events contain no raw
paths/errors/bodies/headers. Source mismatch and app impersonation are denied.
Vault audit and recorder signatures alone do not prove arbitrary client claims;
the probe's isolated append interval and actual HTTP verification are explicit
assumptions. Continuous concurrent audit ingestion remains FW-10. Sealed/stopped
and audit-device failure are separately labeled operator/transport observations,
never invented Vault audit records.

Reviewed failure handling: actual audit-file reopening failure returns HTTP500
without plaintext while Vault remains running, then recovers after the file is
restored. Sealed Vault returns503; stopped Vault has a recorded transport exception
with null HTTP status and no plaintext fallback. Interrupted initialization does
not overwrite existing state. Readiness waits for PostgreSQL's final process and
owner-only socket and accepts real mutable Vault health states. Bind files,
directories, ownership and socket types/modes are checked before startup.

Validation on the final implementation source: 55 unit tests, 41 actual Vault
checks, 28 actual recorder regression checks passed. The Vault run includes a
30-entry decrypt matrix, 55 escalation probes, 100 ciphertext tamper trials and
100 token-revocation trials, with 536 signed records and zero observed out-of-scope
plaintext bytes. Vault-only revoke plus denied decrypt p95 61.180ms, max68.670ms,
including serialized observer work; full G02 remains NOT TESTED. The unchanged
G16 business overhead remains a recorded failure in FW-09. No benchmark padding,
positive authorization cache or control removal is introduced.

Evidence scans covered actual audit/log/Raft data, fixtures and meaningful
encodings, issued tokens, root/unseal values and private-key content. Raw audit,
private plaintext oracle and custody remain ignored owner-only state. Public
reports include failed startup/timeout/parser/policy experiments with source
attribution. Final staged-content secret scan and separate review are recorded in
the PR; this document is self-review, not independent approval.

Independent reviewer `/root/review_pr02` approved exact head
`7c95484c5aa0a8a3deaa83d4374e6a53b179973b`; PR07 merged as
`51373774d7425ad0b52a6b5fe393b89f4f63dba9`. All 55/41/28 test groups independently
passed. Retained reviewer evidence is `docs/evidence/pr07-independent-*.json`,
including the initial redirect expectation failure and its no-exposure resolution.
The 5,139-value/encoding pre-push secret scan passed across all 26 staged files.
