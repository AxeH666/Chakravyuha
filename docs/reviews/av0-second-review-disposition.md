# V0 second independent review — author disposition

**Reviewed head:** `890923e067332c3bb0d261f0570bba3a0affc453`
**Corrected code head:** `f5e682ba13d9fdfeb3118c08295fc5fc55ab1eca`
**Reviewer:** separate `chakravyuh-reviewer` session; verdict REQUEST-CHANGES
**Date:** 29 October 2026

The reviewer confirmed the no-attack scope, AV-C1 direction, AV-C2 pin gate and
unchanged R7 statuses, but found validator false-READY paths and inaccurate
retained evidence. This disposition records the corrections. A fresh review of
the final pushed head is still required; this document is not a re-review.

## Blocking findings

| ID | Finding | Disposition |
|---|---|---|
| B-1 | `_assertion` did not reject `baseline.*` metrics; positive controls were not required to be present/true in the validator | `_assertion` rejects baseline metrics; `validate_case` requires a `positive_control.reachable` assertion with `eq true`. Negative mutation tests added. |
| B-2 | Stop conditions and production blockers were only checked as non-empty lists | Added required-fragment checks for the 17 stop conditions and 14 production blockers, with negative tests replacing them with `["none"]`. |
| B-3 | Prior disposition claimed 26/556 and a tests-evidence preflight/secret-scan object that did not exist | Corrected counts to 45/575; the preflight object is retained separately; added `docs/evidence/adversarial-validation-v0-secret-scan.json` and corrected the record. |

## Non-blocking findings

| ID | Finding | Disposition |
|---|---|---|
| N-1 | Default preflight returned READY on a dirty tracked tree | `require_clean` defaults to true; `--allow-dirty` reports `source_clean: false`. Dirty/git-unavailable regression tests added. |
| N-2 | Compose checker gaps: host-mount blacklist, `container:` network mode, guard namespace, baseline DB | Added host-sensitive path/prefix rejection, `container:` rejection, exact `service:escape-*` requirement for business apps, and baseline DB isolation checks. Negative tests added. |
| N-3 | NOT_APPROVED pins did not require empty dependencies/plugins | Dependencies must be empty; Caldera plugins must be empty. Negative test added. |
| N-4 | Docs overclaimed paired A trials, cgroup/seccomp evidence and cleanup scope | Corrected to F-only paired trials; preflight now retains cgroup v2/seccomp detail; cleanup wording is limited to owned containers/networks (state dirs retained). |
| N-5 | Evidence was at ancestor code heads | Regenerated preflight, reachability, tests and secret-scan evidence at `f5e682b`; later commits are documentation/evidence only. |
| N-6 | Failure handling/path-symlink hardening | Wrapped source/plan path errors as `ContractError`; plan resolution must remain inside the source root. |
| N-7 | Benign `gate_claim` not validated | Requires `NOT G12`; negative test added. |

## Retained limitations

No attack, vulnerable fixture, tool install or gate claim was added. Atomic Red
Team and Caldera remain `NOT_APPROVED`; V7/V8 require exact pins and owner
approval. R7 failures, standard Linux, independent custody and live DRONA
statuses are unchanged. The preflight is configuration/reachability evidence,
not runtime enforcement. State directories under `.local/` are retained; only
owned containers/networks are removed.

**Author verdict:** ready for a fresh independent review of the final pushed head.
