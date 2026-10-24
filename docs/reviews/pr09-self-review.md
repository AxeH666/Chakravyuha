# PR09 self-review

Implementer self-review is complete for the local component, subject to final
staged-tree secret/hygiene verification before push. This is not independent
approval. A separate reviewer must inspect the exact pushed SHA and rerun native
checks before any merge. Full G11 and independent storage remain NOT TESTED.

The component uses pinned Restic and native Vault Raft recovery; it does not
implement cryptography or encode a security result in a UI. Backup mounts and
credentials are unavailable to applications. PostgreSQL backup access reads only
ciphertext; Vault backup access permits snapshot read but no Transit decrypt,
policy mutation, key export or restoration. A signed allowlist and independent
local verification-key pin guard payload interpretation after native Restic
integrity checks. No arbitrary restore SQL, executable or shell instruction is
read from the backup.

Capture verifies owned stopped applications, refuses pending operations, and
holds actual table locks while dumping ciphertext and the subsequent key state.
It retains an explicit maintenance marker on uncertainty. Resume is an owner
operation and never claims revocation or termination. Recovery creates fresh
transport/DB/session authentication, restores Vault while applications are absent,
fences restored native tokens and old auth enrollment, and removes its temporary
root-generation setting before application startup. Root authority is revoked.
Unknown auth mounts or weakened restored key properties cause refusal.

Findings fixed during implementation:

- The initial file guard rejected a searchable `.local` inventory parent. It now
  permits that non-writable parent while requiring private actual state/custody
  paths, ownership and no symlinks; no secret directory became public.
- Native Vault root-generation output was unpadded base64. The failed recovery
  was retained; a native diagnostic established response lengths and successful
  strict padded decoding, then revoked its root. Failed recovery now removes its
  temporary owned deployment rather than leaving the listener running.
- A first formal test expected session denial403, while the implemented session
  API correctly returns401 for invalid cookies/bootstrap credentials. A real
  positive/negative diagnostic confirmed source200, target bearer403, session401,
  old DB password rejection and old client TLS failure. The observer now records
  each outcome before asserting the boundary.
- Explicit `down` removed container IDs recorded by maintenance. Resume previously
  refused those missing objects. It now uses successful exact-ID daemon inventory
  to establish absence, still checks ownership of surviving objects, and fails on
  an unavailable daemon. A required lifecycle probe checks zero rows persist.

Additional self-review changes: restored startup is published only after the
signed audit and recovery receipt are durable. A real audit-path storage fault
must leave no startup marker and no running recovery deployment. Restored seed
replacement and new backup/custody records synchronize files and parent directories.
Old-password denial now requires the native authentication error with successful
fresh-password checks on both sides; old-client-certificate rejection requires
the observed TLS unknown-CA alert and a successful fresh enrollment. Generic
connection failure is not counted as rejection.

Additional recovery checks now make the original application directory unavailable
and reconstruct recovery from separately held repository/custody metadata. The
owner lock resides in custody, so original and reconstructed contexts serialize
the same operations. Docker Desktop host-port publication is checked by a temporary
owned container after an observed WSL/Desktop availability disagreement; the
failed run is retained and no permanent reservation or containment claim is made.

Current evidence: 63 unit tests and the complete 63-check native backup suite
passed. Three exact plaintext/ciphertext restores recovered 6/6/5 records after
normal capture, key rotation, and destructive source loss. Recovery took
29.59/30.59/33.05 seconds. The suite rejected pre-expiry native tokens, old session,
bootstrap, DB and TLS identities; detected actual encrypted-pack corruption;
refused missing/wrong unseal material; and prevented application startup after
actual audit-storage failure. It also proved pending-operation refusal,
reconciliation before resume, zero-row persistence and stopped-Vault failure.
All six owned deployments were removed. Fifty-seven source-input hashes match
the unchanged candidate. Evidence: `docs/evidence/pr09-backup.json`.

Shared regression results: all 76 resource checks passed with ten measured
requests per workload/variant and five actual in-flight revocations (maximum
92.905 ms); all 23 hostile-response checks passed. The exploratory latency target
still FAILED at protected/baseline p95 127.829/10.935 ms (1068.952% overhead).
This smaller regression cohort does not replace PR08's full measurements or pass
G16. Earlier interrupted backup runs remain in evidence and are not pooled into
the successful cohort. No source changes occurred during the successful native
backup and regression runs. Separate review is still required.

Remaining boundaries are explicit. Local storage/key custody does not establish
independent administration, deletion resistance or off-system rollback protection
(FW-02–04). Actual decoy-container testing follows PR11/12; artifact recovery is
PR10; continuous evidence/response integration is PR17. Native Linux remains PR25.
The regenerated unprotected baseline is not a matched recovery benchmark. PR22/23
must construct the paired scenario. Prior G16 latency failure remains unresolved;
this PR adds no passing performance or full-product acceptance claim.
