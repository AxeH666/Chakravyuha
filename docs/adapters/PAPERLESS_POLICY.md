# Paperless document-scoped policy enforcement

This Package 7 component starts from the retained D6 Paperless-ngx v3.5.1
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