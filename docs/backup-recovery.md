# Encrypted backup and isolated recovery

PR09 is independently reviewed and merged. Both original blockers—failed-resume
cleanup and unsigned audit-envelope fields—were fixed and independently retested.
The reviewer passed 67 unit, 69 native and 16 additional adversarial schema cases,
including three exact restores. See the approval record below. No full G11,
independent-storage, native-Linux or product acceptance is claimed. The measured
latency target remains failed. PR10 artifact integration is independently reviewed and merged.

The owner CLI uses Restic 0.19.1 pinned by image digest, in a non-root container
with no network, dropped capabilities, a read-only root filesystem and bounded
resources. The task alone receives its repository and password mounts. Application
containers receive neither. Native backup credentials are separate: a PostgreSQL
role reads only ciphertext records; a Vault certificate role reads Raft snapshots
but cannot decrypt, export Transit keys, restore snapshots or change policy.

Repository data is encrypted and authenticated by Restic. A separately held
Ed25519 key signs an exact allowlist of payload file sizes and hashes. Recovery
uses a verification key outside the repository and runs `restic check --read-data`
and restore verification before interpreting the payload. The payload contains
ciphertext records, a native Vault snapshot, a bounded format/configuration
manifest and its signature. It excludes application/DB passwords, CA private keys,
bootstrap credentials, session tables, outstanding capability grants, provider
keys and unseal shares. Vault snapshots themselves contain encrypted key and
authentication state; they are not assumed to be free of authentication material.
Artifact payload recovery is added by PR10 and remains untested here.

Custody paths under ignored `.local/recovery-custody/` are private and separate
from `.local/backup-repositories/`. Both are on this machine under the local owner.
This is separation from application containers, **not independently administered
storage or protection from host-owner compromise**. FW-03/04 remain open. Unseal
shares are held locally together for development; this does not establish
independent multi-person custody. Runtime services cannot read these paths.

Capture stops and verifies the exact owned gateway/executor/business containers,
refuses unresolved registered operations, and holds native DB table locks while
reading ciphertext and taking the subsequent key snapshot. A maintenance marker
remains until explicit resume. Capture is a deliberate maintenance operation with
real downtime, not a zero-downtime backup claim. A failed snapshot leaves that
state visible rather than silently restarting uncertain work. Source evidence and
session stores are not rolled back during recovery.
Resume now durably records `source_resume_authorized` before application startup,
and records `source_resumed` with the same correlation only after startup succeeds.
Any subsequent failure stops the owned deployment and preserves maintenance state;
a failed Docker cleanup remains an explicit error, not proof of a stop. After such
cleanup, explicitly start/unseal Vault before retrying resume. Exact audit-envelope
and value schemas reject unsigned extra metadata as well as invalid signatures.

Recovery creates a new project, CA, DB credentials, session registry and bootstrap
credentials. Only Vault starts initially. A native forced Raft restore loads key
state using separately held unseal material. In this isolated fresh mTLS domain,
a temporary root-generation ceremony resets restored authentication: the old cert
auth mount is removed, remaining token accessors are revoked, the token store is
checked, and fresh narrowly scoped roles are enrolled. The temporary root is
revoked. The special recovery endpoint configuration is removed and Vault is
restarted and explicitly unsealed before application startup can proceed. The signed audit and recovery receipt
are synchronized before the final startup marker is published. A real audit
storage fault must therefore leave the restored application unstartable.
A failed recovery stops the temporary deployment; if Docker cleanup fails, the
operation remains failed and must be inspected. An HTTP restore acknowledgement
alone is never considered completed recovery.

Deleted records remain absent. An owner-only `restored-subset` seed-format marker
permits that dataset shape; it is not proof of recovery. Actual native ciphertext
comparison, scoped API reads, signatures and old-credential probes supply proof.
A source credential still valid at snapshot time must also fail after restoration,
not merely one that naturally expired. Restore tests include bearer tokens,
cookies, bootstrap credentials, DB passwords and old service certificates.

Backup/resume/auth-reset observations form a separate signed local hash chain,
with closed fields and no secret text. This records owner-operated recovery,
not a claim that the restored app has already passed its data tests. The returned
receipt binds snapshot, backup ID and destination instance. An independently held
checkpoint/storage copy is still needed against whole-history rollback; local
signature verification cannot establish that missing external failure boundary.
Continuous response-pipeline integration remains later work in FW-10/PR17.
Recovery needs the repository and separate custody, not the original application
directory. The CLI reconstructs a private staging context from custody's signed-
payload source binding and shares the same custody lock with capture/resume.
The destructive trial removes the original runtime and makes its entire state
directory unavailable while recovering. This is a local source-loss test, not
proof that this machine or its disk can be lost safely.
Actual decoy-container backup-path denial is repeated with PR11/12; the present
suite exercises real application containers and the native decoy credential.
The intentionally unprotected baseline harness is freshly generated, not restored
from protected backups. Do not use that regenerated baseline for matched recovery
performance claims; PR22/23 must construct the appropriate paired scenario.

## Local commands

Use the existing frozen Python environment and Docker Desktop. Do not point any
command at unrelated infrastructure. Each bootstrap requires a new project name.

```sh
.venv/bin/python -m chakravyuh.backup_lab bootstrap --project chakravyuh-backup-demo
.venv/bin/python -m chakravyuh.backup_lab prepare --project chakravyuh-backup-demo
.venv/bin/python -m chakravyuh.backup_lab up --project chakravyuh-backup-demo
.venv/bin/python -m chakravyuh.backup_lab capture --project chakravyuh-backup-demo
.venv/bin/python -m chakravyuh.backup_lab resume --project chakravyuh-backup-demo
```

Capture prints the exact 64-hex snapshot ID, not a key. Use that ID explicitly:

```sh
.venv/bin/python -m chakravyuh.backup_lab recover --project chakravyuh-backup-demo --snapshot SNAPSHOT_ID --destination-project chakravyuh-backup-restored
.venv/bin/python -m chakravyuh.backup_lab up --project chakravyuh-backup-restored
.venv/bin/python -m chakravyuh.backup_lab down --project chakravyuh-backup-restored
.venv/bin/python -m chakravyuh.backup_lab down --project chakravyuh-backup-demo
```

`SNAPSHOT_ID` is a placeholder, not a runnable test value. Recovery refuses a
nonempty destination. `down` removes only owned containers/networks and retains
private persistent state and custody. Reusing a stopped Vault requires explicit
unseal via the existing `chakravyuh.vault_lab unseal --project ...` command.
Never publish custody files, raw API tokens, unseal shares or private fixture
oracles. Tests use real synthetic destructive changes in their own new projects:

```sh
.venv/bin/python -m chakravyuh.backup_probe
.venv/bin/python -m unittest discover -s tests -v
```

## Retained observations and limits

`docs/evidence/pr09-initial-backup.json` records the initial 63-check native suite on
unchanged candidate source: exact ciphertext and authorized plaintext recovery of
6/6/5 records, with the deleted record still absent. Capture took 7.68–7.72 seconds;
recovery took 29.59/30.59/33.05 seconds before explicit application startup.
The third trial stopped the source deployment and made its entire directory
unavailable. All old credential classes were rejected, including native Vault
tokens before their original expiry. Wrong Shamir shares produced native 400 and
sealed health503. Actual audit-storage failure prevented both the startup marker
and later application start. The suite verified 68 signed control records and
the separate local backup audit, detected corruption, and removed all six owned
deployments. Independent review is still required. This is local component
evidence, not full G11, artifact recovery, independent storage or native Linux PASS.
`pr09-desktop-port-observations.json` retains actual temporary host bindings for
the latest fixed candidate’s six deployments; it makes no network-containment claim.

Independent review at `d8bacd9` reproduced a failed resume leaving four applications
live and accepting a fresh authorized request while the maintenance marker remained.
It also reproduced acceptance of an unsigned extra field in the final audit envelope.
These are blocking defects, not infrastructure deferrals. Initial reviewer reports
are retained as `pr09-independent-initial-backup.json`,
`pr09-independent-resume-audit-failure.json`, `pr09-independent-audit-envelope.json`
and `pr09-independent-vault-audit-scan.json`. The last report found no raw token
patterns or sensitive fields across 32 root-generation audit events. The original
63-check suite did not cover these two additional cases; its PASS did not override
the findings. The focused fix regression `pr09-resume-fix-regression.json` passed six checks:
real storage faults reached the pre-start authorization and post-start completion
audits respectively, both left zero owned containers and retained maintenance,
neither recorded completion, and both recovered after storage repair. The expanded 69-check suite also passed on unchanged fix source; separate
exact-head re-review subsequently approved the fixes (record below).

The shared encrypted-resource regression passed all 76 checks with 10 measured
requests per workload/variant and five in-flight revocation trials (maximum
92.905 ms). Its small exploratory latency cohort still FAILED: protected/baseline
p95 127.829/10.935 ms, 1068.952% overhead. This does not replace PR08's larger
cohort or pass G16. All 23 hostile-response regression checks also passed. See
`pr09-resource-regression.json`, `pr09-hostile-regression.json` and `pr09-unit.txt`.

`pr09-private-parent-failure.json` records initial refusal of the searchable
`.local` inventory parent. The actual state/custody directories remain private;
the parent must be owned, non-symlinked and not group/world writable.
`pr09-root-encoding-failure.json` records a native restoration failure before app
startup. A separate native diagnostic observed an unpadded 38-character standard
base64 root response for a 28-byte token. Strict decoding with padding succeeded,
and that diagnostic root was revoked. `pr09-recovery-exploratory.json` records the
subsequent successful exact customer recovery and old-token 403. It is exploratory,
not the final frozen-source three-restore suite.

`pr09-first-recovery-auth-failure.json` retains a first formal run that failed an
incorrect expected status after exact plaintext/ciphertext recovery. The native
diagnostic `pr09-old-auth-diagnostic.json` confirmed actual denial: business403,
session cookie/bootstrap401, old DB password rejected, and old client certificate
TLS failure. A separate lifecycle defect discovered during that diagnosis was
fixed: maintenance resume now independently checks whether the exact old container
IDs were removed by `down`, rather than requiring those objects still to exist.
The expanded suite exercises that path and checks zero rows are not reseeded.
`pr09-update-observer-failure.json` retains a test helper serialization error before
the rotated-key write. `pr09-readonly-corruption-fixture-failure.json` retains three
exact restores followed by refusal to mutate a read-only pack in the disposable
corruption copy. The original repository was untouched; the fault injector now
changes only its own copy. Neither interrupted run is labeled a full-suite PASS.
`pr09-wrong-key-stage-failure.json` records another interrupted run: all three
restores succeeded, but Docker Desktop refused a host port before the wrong-key
recovery reached Vault. WSL socket availability did not establish availability on
Desktop's host. Bootstrap now observes actual host-port publication in a temporary
owned container, records the bindings privately and removes that container. This
is neither a permanent reservation nor containment evidence; a later bind race
still fails visibly. FW-05 records this environment finding.

Restic password changes do not revoke a copied repository master key. Recovery
from master-key compromise requires a new repository key and newly protected
copies; already exposed copies cannot be made secret retroactively. Encryption
also cannot prevent a storage administrator deleting all copies. The separately
controlled destination, its deletion resistance, key custody and independent
restore verification remain deferred requirements, not implemented security states.

Official references: [Restic repository/security design](https://restic.readthedocs.io/en/stable/100_references.html),
[full-data integrity checks](https://restic.readthedocs.io/en/stable/045_working_with_repos.html),
[restore verification](https://restic.readthedocs.io/en/stable/050_restore.html),
[Vault native snapshot API](https://developer.hashicorp.com/vault/api-docs/system/storage/raft),
[root-generation ceremony](https://developer.hashicorp.com/vault/api-docs/system/generate-root),
[recovery-only endpoint configuration](https://developer.hashicorp.com/vault/docs/configuration).

## Fix validation

The current `docs/evidence/pr09-backup.json` records all 69 native checks passing,
including both real resume audit-storage faults. Three exact restores recovered
6/6/5 records; capture took 7.50–7.86 seconds and recovery took
32.44/32.06/29.16 seconds. Both failed resumes left zero owned containers and
maintenance state, and reached the intended authorization/completion audit rather
than an unrelated startup error. Repaired resumes produced linked signed events.
The suite verified 72 control records, matched all 57 source-input hashes and
removed all six deployments. Unit tests (67) and the separate six-check focused
fault regression passed. Independent exact-head re-review remains required.

The resource/hostile regression reports are from the initial `d8bacd9` candidate;
their shared resource implementation has not changed in these backup-only fixes.
They are retained as that cohort's evidence, not relabeled as newly executed tests.

## Independent approval and merge

PR09 merged as `829ee3b36654d72732ce0ce9388d921a8cc4ab44` after separate
AI approval of exact head `0334ddee498f07cd87bae388cf3113a0073fad10`.
[Review](https://github.com/AxeH666/Chakravyuha/pull/9#issuecomment-6378314270).
Independent 67 unit, 69 native and 16 additional adversarial schema checks passed.
Three exact restores took 33.84/30.61/29.07 s; 71 signed control records verified.
All six deployments were removed; feature branches were deleted and references
pruned. Reports are `docs/evidence/pr09-independent-fixed-*.json`.
Earlier run measurements above remain historical evidence. Both original
blockers are closed. Full G11, independent storage/custody and native Linux remain
NOT TESTED; G16 remains failed. PR10 artifact integration is independently reviewed and merged.

PR10 introduces an explicit artifact-aware v2 payload. The v1 format retains its
historical `PR10-not-implemented` configuration literal for compatibility with
existing signed backups; this is a legacy format marker, not the current overall
implementation status. Use the artifact bootstrap path for artifact-aware backup.
The default legacy fixture remains available for its regression suite and cannot
claim full artifact recovery or complete PoC acceptance.
