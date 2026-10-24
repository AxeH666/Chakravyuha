# PR11 author self-review

Base: merged PR10 `52916a39739480c30ab058030f795551f8611f93`. This is author
self-review, not independent approval. Final native
verification passed; the separate reviewer must inspect the pushed exact head.

## Outcome and boundaries

Two finite sandbox slots use actual Docker confinement, private disposable tmpfs,
non-root identity, native seccomp/no-new-privileges and no network or protected
mounts. The signed registry binds exact immutable runtime identity; lifecycle
actions require a current expected generation and verify real start/stop/removal.
Reset retires before replacement. No arbitrary runtime input or model authority
is exposed. Native proof uses real protected company/artifact/Vault fixtures and
real filesystem/key/configuration faults. No security result is mocked.

The worker is a bounded process with fixed diagnostics; coherent synthetic world
services are PR14. Full network enforcement/matrix is PR12; resource saturation
and benign availability are PR13. Runtime exit alone is not Agent Decapitation.

## Findings resolved before push

1. Initial native startup rejected Engine 28's OomKillDisable false→null default
   representation. Retained the failed report and exact cleanup. Normalize only
   that equivalent representation; true still changes the digest and is denied.
   A unit check proves that distinction.
2. Two integration observer errors: wrong business path, then comparison against
   ciphertext storage instead of the private plaintext oracle. Both failed runs
   and cleanup are retained. The corrected observer uses the existing endpoint,
   compares exact authorized records in memory, exposes only hashes and measures
   elapsed time rather than treating returned headers as latency.
3. Strengthened verification of signed authorization/observation correlation IDs
   and typed timestamps. A valid signature is not sufficient for a malformed
   lifecycle record. Added meaningful real-signature negative tests.
4. Added exact-name/owner-verified cleanup for the temporary Vault reachability
   positive control if its Docker client times out.
5. The post-start storage-fault observer now captures actual running PID/state
   before asserting cleanup. Its timing wrapper invokes original functions and
   creates a real directory in place of the checkpoint file; it never replaces
   execution or observation results with fake success values.

## Security review

- Workloads receive no registry, custody, backup, application credential or Docker
  socket mount. Public worker code is read-only; paths, image and arguments are
  fixed by the owner controller. Runtime environment comes from the pinned base.
- Exact descriptor, image/configuration hash, nonce, owner and instance checks
  precede operations. Raw IDs are not accepted as management targets. Unknown or
  stale expected IDs cannot target another generation or an unrelated service.
- The append-only chain validates exact schemas, canonical encodings, real
  Ed25519 signatures, sequence/hash links, immutable descriptors, monotonic slot
  generations, unique container IDs, legal transitions and external checkpoint.
  A retired identity cannot restart or be silently reused. The owner lock makes
  concurrent reset tests produce one replacement.
- Authorization records precede effects. Actual Docker state precedes successful
  completion records. Failed creation removes its exact owned container. Missing
  evidence/signing state never produces a successful lifecycle receipt.
- A crash between journal and checkpoint updates fails closed and may require
  owner/supervisor reconciliation. An incomplete generation stays unverified.
  No automatic history repair or adoption of an arbitrary runtime is implemented.
- Native observations and kernel errors establish specific tested boundaries;
  they do not prove universal escape resistance or attribute every denial to one
  kernel mechanism. Host/daemon/owner custody remains trusted.

## Validation and remaining limits

Final validation passed: **100 unit tests, 38 integrated native checks and 12
native fault checks**. Both native reports match all 67 current source inputs and
report no remaining containers or emergency cleanup. The suites overlapped;
reset took 3100.31 ms, two legitimate calls took 152.13/145.47 ms and post-start
fault cleanup took 2214.60 ms. These are local observations, not passed cohort
or performance gates. Final reports are `docs/evidence/pr11-trap.json`,
`pr11-faults.json` and `pr11-unit.txt`; earlier passing versions remain separately
retained. No source changed after those final runs.

Earlier failures remain retained. No shared existing control source was changed;
the integrated suite exercises genuine company reads, scoped denial and Vault
reachability while the sandbox is operational. No full performance-gate result
is claimed from two workflow observations or a single reset.

Independent storage, continuous evidence ingestion, supervisor reconciliation,
all required 100/500-trial cohorts, native Linux/AppArmor and full product
acceptance remain outstanding as documented. Existing G16 FAIL is unchanged.
No paid API calls, installation, public deployment, global firewall changes or
unrelated-container operations were performed. Locked documents are unchanged.
