# Paperless document-scoped policy enforcement

## Historical owner-direct qualification

The original Package 7 component starts from the retained D6 Paperless-ngx v3.5.1
baseline and qualifies one application-level authorization boundary with
native readback. It reuses the existing D6 deployment, token login, workflow
and read oracle without changing the shared adapter, helper, verifier or
production core.

## Mapped interfaces and scoped authority

| Boundary | Native interface | Result |
| --- | --- | --- |
| Identity and credential | `POST /api/token/` native username/password token login | A synthetic non-superuser user obtains its own token; the admin route is refused. |
| Document grants | `PATCH /api/documents/{id}/` with `set_permissions.view.users` | The owner grants one target and one sibling document to the synthetic user. |
| Permitted read | `GET /api/documents/{id}/` and `download/?original=true` | The synthetic user reads exact metadata and the original PDF for both documents. |
| Bounded violation | `PATCH` document title and `set_permissions` without an object grant | Both attempts are refused; no title or permission change is accepted. |
| Administrative effect | Owner removes the target view grant with `set_permissions` | Native state change; the owner readback still returns the exact target. |
| Post-effect denial | Synthetic-user target metadata and download | Target read and download are denied with no document bytes. |
| Unaffected sibling | Synthetic-user sibling metadata and download | The sibling still returns the exact metadata and original digest. |
| Cleanup | `DELETE /api/users/{id}/`, `DELETE /api/documents/{id}/` | User and both documents deleted with native `204`; the D6 seed and bindings are unchanged. |

The clean run at source `bee7e0f` recorded 17 native operations, all
assertions passing, and deleted the synthetic user and both documents. The D6
fixed seed document, its original digest, and the exact D6 native bindings
remained unchanged. No shared adapter, harness or production-core source
changed.

## Reproduction

Use the retained D6 fixture with its private owner profile and account. The
qualifier creates only new synthetic users/documents and removes them at the
end; it does not deploy or reconfigure Paperless.

```bash
PYTHONPATH=. .venv/bin/python tools/qualify_paperless_policy.py \
  /home/axehe/chakravyuh-labs/paperless-d6-6f21a7f
```

Public evidence excludes tokens, passwords, native document IDs and the
deployment identity; the private attempt ledger retains the raw receipts.

## Reusable components and connector boundary

- Unchanged: `tools/paperless_pilot.py` (native login, workflow, deployment and
  read oracle), `tools/application_profiles.py`, `chakravyuh/attempts.py` and
  `chakravyuh/evidence.py`.
- New application-specific connector: `tools/qualify_paperless_policy.py`,
  which maps Paperless users, document `set_permissions` and native readback.
  There is no Paperless branch in the production core.

## Remaining gaps

- Paperless REST API token revocation was not found as a supported scoped
  writer. The synthetic token remained valid until the user was deleted, so
  native credential revocation is **NOT TESTED**; the tested effect is document
  permission removal.
- No trusted ingress witness, signed policy chain or independent verifier was
  added for this path, and the effect was performed by the owner/admin API
  path, not a separate bounded operator connector.
- Group permissions, change grants, bulk endpoints, search leakage, workflow
  paths, Vault protection, decoy, backup/restore, rotation and standard Linux
  remain **NOT TESTED**.
- Performance optimization is deferred until before production deployment.
  The retained Package 3 Twenty synchronous p95 failure (53.35%, 55.78%,
  56.99% against the binding 20% budget) and every locked threshold remain
  unchanged; no performance gate is claimed as passed.

## Broker-authorized document restriction and recovery

Run this demonstration against an owner-controlled, synthetic D6 Paperless
fixture. The command checks the existing service bindings, creates two synthetic
documents and three scoped users, then starts two isolated roles attached to
the pinned Paperless webserver's network namespace. It uses the same pinned
evidence helper image as the other adapter demonstrations.

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_paperless_broker.py \
  /absolute/owner/paperless-d6-fixture
```

The fixture owner provisions the synthetic documents and accounts. The writer's
native account owns only the target document and has view and change permission.
Every host request first compares the exact inspected Paperless loopback
publication with the configured owner origin.
The independent verifier receives two read-only accounts. The broker receives
signed observations and operator approvals without application credentials for
execution or readback. The owner fixture process provisions those credentials
and both test actions use a dedicated lab operator signing key. The native login
rate limit remains enabled and the setup records and honors a returned 429.

The signed grants pin the origin, complete baseline ACL, exact subject and
document, separate signer keys and both process clock challenges. The writer
rechecks authority after connecting and changes the target ACL's direct view
user list only. It compares the complete ACL before and after each write,
including the other user and group grants. The stock ACL API is a replacement
operation, so this demo runs on an exclusive synthetic object. Concurrent
out-of-band ACL writers on a shared document are outside this qualification.
[Pinned Paperless REST permission contract](https://github.com/paperless-ngx/paperless-ngx/blob/35b0439195bbdb87a6d519152e6782abe0720c3b/docs/api.md#permissions)

For each action, the independent verifier reads target metadata and the exact
original file, checks the sibling with both read-only identities, and checks
that the unaffected reader retains the exact target. The restriction drops
the completed writer reply on purpose. The broker reconciles the original
durable receipt and the separate signed verifier observation. Recovery requires
a new owner grant and operator signature linked to that verified restriction.
The native writer remains a document owner under Paperless's API, so the
allowed ACL action is enforced by its isolated connector and signed protocol.
The native writer and verifier share the webserver network namespace and have
no Docker socket or fixture-owner secret mount.

The harness retires its own users, group and roles. It verifies exact original
hashes before moving only its synthetic documents to the trash, checks their
IDs there, then removes and rechecks only those IDs. The original fixture
bindings and seed document are checked again. [Pinned Paperless trash behavior](https://github.com/paperless-ngx/paperless-ngx/blob/35b0439195bbdb87a6d519152e6782abe0720c3b/docs/usage.md#document-trash)

An ambiguous creation or unresolved ingestion task remains in the private
attempt inventory. The runner withholds a successful cleanup result until all
created identities are accounted for.

Use the printed attempt ID to verify the retained signed outcome after cleanup.
This command verifies the owner pin, exact archive digest, linked approvals,
independent observations and signed broker journal without calling Paperless.

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_paperless_broker.py --verify <attempt-id>
```

This qualifies the direct document view grant and the tested metadata and
original-download routes. Native credential revocation, inherited effective
group access, alternate download and search paths, external audit custody,
standard Linux and performance remain outside the measured claim.

The clean run `52eb9c76444740d191e37b29160b7bc9` used source `c9d521b`. The
subject's target metadata and download returned 404 and 403 with zero protected
bytes after restriction. Both returned 200 after restoration, including the
exact original 837 bytes. The independent reader and both sibling read pairs
stayed exact. The run verified two writer claims, the original ACL and cleanup
in 24.343 seconds on the already running D6 fixture. All 35 focused tests and
an offline re-verification passed. [Recorded outcomes and earlier failures](../evidence/paperless-broker-qualification.json)
