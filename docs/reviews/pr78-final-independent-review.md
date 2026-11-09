# PR #78 — Sarvam provider route: independent review record

**PR:** #78, "Add Sarvam provider route with native auth and provider-neutral root"
**Base:** `main` (`5e5ad52`)
**Branch:** `feat/drona-sarvam-provider`
**Merged:** `1ef61e83a45169df922233ec6119560d33147a6f`
**Reviewer:** separate `chakravyuh-reviewer` subagent (not a human; no shell
execution, so test results are author-run).

## Review history

| Head | Verdict | Notes |
| --- | --- | --- |
| `1534b02` | **BLOCK** | B1: the removed `provider != 'openrouter'` gate had no regression test. No code-level key leak, privilege escalation or budget bypass found. |
| `c720380` | **PASS WITH FINDINGS (non-blocking)** | B1 closed by `test_non_openrouter_provider_is_bound_by_the_signed_plan`. Remaining findings: weak swap assertion, conflicting Sarvam reasoning options, recovery still Fireworks-only, missing root-check tests, docs/PA gaps. |
| `c195c97` | **PASS WITH FINDINGS (non-blocking), merge-ready** | Cheap findings addressed: exact rejection-reason assertion, conflicting `reasoning` rejected, `remove-rejected-key` guard tested, redacted config template, provider-neutral docstrings, PA-19, Future Work wording. |

## Final reviewed commit

`c195c97571933950c2b6f5f61c806f787973bb41` — remote head matched the reviewed
commit before merge.

## Blocking findings

None at the final head.

## Non-blocking residuals (deferred, recorded in `Future Work.md`)

1. The signed exhibition/validation ledger anchor binds attempts/reserved only,
   not the selected `--root` or configuration hash.
2. No two-root integration test proving independent ledger selection and
   root/ledger mismatch rejection.
3. No provider/endpoint/secret-file cross-validation; a misconfigured private
   config could send the wrong key to the wrong endpoint. Resolve or explicitly
   accept before the first paid Sarvam call.
4. Non-Fireworks key replacement/removal remains unimplemented; the CLI refuses
   a non-Fireworks provider rather than targeting the wrong key.

## Author-run verification

```
.venv/bin/python -m unittest tests.test_drona_cohort tests.test_drona_startup \
  tests.test_backup_store tests.test_drona_evaluation tests.test_drona_corpus \
  tests.test_credential_capacity tests.test_exhibition_live \
  tests.test_drona_receipts tests.test_drona_validation tests.test_drona_cost \
  tests.test_response_broker tests.test_response_verification
```

→ **127 tests OK** at `c195c97`. The local Sarvam and OpenRouter configs were
re-validated against the stricter `configuration()` rules (provider/options
metadata only; no secret contents printed).

## Scope and verdicts

No key was stored and no provider call was made. The OpenRouter ledger (225
attempts, $1.80 reserved) is unchanged. The scoped Exhibition MVP PASS remains
for the OpenRouter run only; the Sarvam route is **NOT TESTED** live. G18/G19
and full V1 remain **INCOMPLETE**.
