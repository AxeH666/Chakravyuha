# PR4 — demonstrations, clean-checkout and export independent review

**Reviewer:** separate reviewer agent, same repository account (not human /
separate GitHub identity).
**Reviewed head:** `354a8c177135baef44b2da6c732c37ff0a48d815`
**Source/evidence revision:** `a24d0cd`
**Verdict:** **PASS**, no blocking finding.

The first round blocked on the shared DB healthcheck breaking the standalone
evidence/Vault stacks and changing frozen source inputs, on the second-process
verification covering a pre-verification export, and on a stale full-suite
result. The final head reverts the compose files, primes the database from
non-frozen runner code, writes the export once and verifies those exact bytes
with a hash-bound sidecar, and reports 749 tests OK at the final source.

Primary-executed evidence: five-run cohort PASS
(112.4/118.7/110.9/114.5/118.7 s), external clean-clone PASS (117.5 s), DB
accounts authenticate and wrong passwords are rejected, clean-clone PR3
decapitation/safety case passes, export `36ba8a8c…` verified with sidecar
`faae1db6…`, frozen V1/V2/V3 source-input tests pass.

Low-severity follow-ups: make the prime also wait for the final postgres PID and
`evidence_writer` auth, validate bindings before the prime, have the verifier
recompute the export hash itself, redact local absolute paths from public
evidence, and add unit coverage for the prime/exact-byte sidecar. None is a
blocking defect.

**Full MVP acceptance remains INCOMPLETE:** live DRONA is **NOT TESTED**;
fixture/offline/crafted DRONA is not a live-provider result.
