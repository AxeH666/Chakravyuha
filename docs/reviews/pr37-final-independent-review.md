# PR37 final independent review and merge closure

The designated Fireworks DeepSeek reviewer approved exact head `458e88f02ad0c3ebf60c485ec8da6c28ce85eb50`. PR37 merged as `70abdbd0da04df3151273915ed63a7542c2ba8ca`; reviewed/merged trees match, local and remote feature branches were deleted and remote tracking pruned. This supersedes earlier pending-review wording.

The reviewer independently designed and assessed the checks; the primary agent executed them. The final program passed232/232 checks, including16 focused/398 full tests. This is independent source review and assessment, not independent native execution or custody. The reviewer shell policy was unchanged.

[Final review](https://github.com/AxeH666/Chakravyuha/pull/37#issuecomment-6406444416) and [exact delta program/results](https://github.com/AxeH666/Chakravyuha/pull/37#issuecomment-6406444675). The original BLOCKED report remains in [the first review](pr37-first-independent-review.md). Check aliases in the reviewer narrative are explanatory; the exact program/result is authoritative.

> Editorial note: Source link destinations now point to the reviewed commit.
> The original Markdown is preserved at [the pre-repair revision](https://github.com/AxeH666/Chakravyuha/blob/27f4dadca4325b63d35fa556ec6f6cad89b94365/docs/reviews/pr37-final-independent-review.md).

## Final reviewer assessment

## Final exact-head verdict

**Reviewed commit:** `458e88f02ad0c3ebf60c485ec8da6c28ce85eb50`
**Base:** `211f544a9b0f2837bdc2c2268f8fb3edf738bab0`
**Branch ref:** `.git/HEAD` → `refs/heads/fix/resource-observation-retention` → `458e88f02ad0c3ebf60c485ec8da6c28ce85eb50`
**Prior heads preserved:** `b49647d74d473e7dd39954e33489a343b31518ea` (first BLOCKED review), `470d40e3d518a1c4ea4824d0522e34190e29dacd` (remediation/native run)

### Verdict: **PASS-with-non-blocking-findings**

The changes are ready to proceed to component merge under EA-01. This is **not** complete product acceptance, and it does not convert primary-executed or author-run evidence into independent native reproduction or independent custody.

---

## Assessment of the final delta outputs

I independently assessed the attached `stdout.json`, `result.json`, and `remote-head.txt`, together with the reviewed source and tracked evidence.

- **Final reviewed head:** `stdout.json.reviewed_head` and `result.json.head` both equal `458e88f02ad0c3ebf60c485ec8da6c28ce85eb50`.
- **Program result:** `checks_total=232`, `checks_passed=232`, `issues=[]`, `exit_code=0`. The check set matches the delta program I supplied; no check was missing, renamed, or weakened.
- **Program metadata:** `result.json.program_sha256 = ed68db70546add88765c95d52872eef9c2997e4a400ce6c35b0497cb95adc24e`; reported as the unchanged program. The elapsed values 80.4448 s (`result.json`) and 80.450 s (execution summary) are whole-program wall-time boundaries, not contradictory samples.
- **Remote head:** `remote-head.txt` contains exactly `458e88f02ad0c3ebf60c485ec8da6c28ce85eb50	refs/heads/fix/resource-observation-retention`.
- **Final source binding:** `v2:source_bound_remed`, `v2:source_bound_head`, and `diff:post_remediation_docs_only` all true. The final head has no source changes after `470d40e`; the v2 native plan binds all 174 source inputs at both the remediation revision and the final head.
- **Final source scope:** `diff:no_security_controls`, `diff:source_scope`, and `diff:contract_unchanged` true. The only source/test changes are the three resource-measurement modules plus `tests/test_resource_observation.py`; authorization, Vault, broker, supervisor, operator, treasury, scorecard, sessions and evidence enforcement are untouched.
- **Unit evidence:** `tests:focused_16`, `tests:full_398`, `tests:full_stdout_empty`, and `tests:clean_after` true. These are hermetic/fault-isolation tests, not native enforcement.
- **V2 native evidence:** `v2:manifest_signature`, `v2:plan_signature`, `v2:plan_binding`, `v2:child_hash`, `v2:control_verify`, `v2:control_hash`, `v2:receipts_hash`, both `v2:corr:*` and both `v2:receipt:*` checks true. `v2:15_checks`, `v2:positive_framing`, `v2:timeout_unknown`, `v2:cleanup`, and `v2:cleanup_errors` are true. This confirms the scoped three-attempt native diagnostic: exact Content-Length positives, retained timeout with unknown exposure, matching signed collector/native DB receipts, source stability and owned cleanup.
- **Historical evidence preserved:** all 41 `v1:file:*` checks and `v1:tracked_set` true; `first:200`, `first:exec`, `first:head_source`, `first:tests`, and `first:remote` true. The original startup failure, omission reproduction, and first BLOCKED review remain historical and are not relabeled.
- **Differential:** `differential:base`, `differential:scope`, `differential:timeout`, `differential:benchmark`, and `differential:revision` true. The notes record old/current timeout observations `0/1` and retained benchmark rows `1/2` at final head; this is supplemental reproduction, not the missing original raw failure trace.
- **B1 no-filter disposition:** `b1:rows_filter`, `b1:four_names`, `b1:no_narrowing_filter`, `b1:helper_used` (via `source:helper`), `b1:docs_disposition`, and `v2:readiness_disposition` true. The four aggregation check names remain unchanged; all protected attempts remain in scope; no readiness/setup filtering.
- **Framing/disposition fixes:** `source:framing`, `tests:new_names`, and `tests:timeout_150ms` true. Close-delimited responses cannot claim complete marker coverage.
- **Thresholds:** `contract:target_20`, `contract:1000_pairs`, `contract:warmup_10`, `contract:block_100`, `code:default_counts`, `code:p95_20`, and `code:default_counts_unchanged` true. The ≤20% p95 target, 1,000 measured requests/workload/variant, 10 warmups, 100-block order, and `samples=1000/trials=100` defaults are unchanged.
- **Secret scans:** `scan:1926` and `scan:1975` true; all `secret:*` checks true. These are bounded shape/known-value scans; the known-value scans remain producer-side and are not universal secret detectors.

No new concrete issue appeared in the outputs. GitHub’s `MERGEABLE/CLEAN` state and “no configured check runs” are not treated as security evidence; the delta outputs are the evidence.

---

## Findings

### BLOCKING
None at `458e88f02ad0c3ebf60c485ec8da6c28ce85eb50`.

### NON-BLOCKING

**N1 — B1 readiness/unknown-exposure limitation remains accepted under EA-01, not a full acceptance PASS.**
All protected attempts, including readiness/setup, remain in the four all-protected gates: [chakravyuh/resource_validation.py:357-370](https://github.com/AxeH666/Chakravyuha/blob/458e88f02ad0c3ebf60c485ec8da6c28ce85eb50/chakravyuh/resource_validation.py#L357), applied at [chakravyuh/resource_validation.py:390](https://github.com/AxeH666/Chakravyuha/blob/458e88f02ad0c3ebf60c485ec8da6c28ce85eb50/chakravyuh/resource_validation.py#L390). A recovered readiness retry does not erase an earlier incomplete response; full exposure/completeness checks remain FAIL/unknown when such a row exists. The new regression uses the actual parser and `wait_for` retry path and asserts all three strict gates remain false: [tests/test_resource_observation.py:230-257](https://github.com/AxeH666/Chakravyuha/blob/458e88f02ad0c3ebf60c485ec8da6c28ce85eb50/tests/test_resource_observation.py#L230). This is truthful, conservative measurement, not a weakened boundary. It means the full resource component may report FAIL/unknown even when availability recovery works; that is explicitly recorded in [docs/resource-observation-retention.md:70-89](https://github.com/AxeH666/Chakravyuha/blob/458e88f02ad0c3ebf60c485ec8da6c28ce85eb50/docs/resource-observation-retention.md#L70), `LIMITATIONS.md` and `Future Work.md`. The 232-check review verifier is not a full resource-suite PASS.

**N2 — Full goal/product acceptance remains incomplete.**
Full six-workload 1,000-pairs-per-route resource suite, G02/G16, 100 in-flight trials, telemetry, protected exports/final workload, standard Linux, independent custody, and live-provider DRONA remain NOT TESTED/INCOMPLETE. The 15-check native run is a scoped diagnostic, and 16/398 are unit/fault-isolation tests. See [docs/resource-observation-retention.md:63-67](https://github.com/AxeH666/Chakravyuha/blob/458e88f02ad0c3ebf60c485ec8da6c28ce85eb50/docs/resource-observation-retention.md#L63), `:88-89`, `:117-123`.

**N3 — Provenance remains primary-executed/author-run, not independent native reproduction.**
The delta program and first-head verifier were designed by me and executed by the primary agent; I assessed the outputs, not executed them. The v2 native cohort is author-run with local signatures/keys; no independent custody or independent native reproduction is claimed. This is consistent with the owner-approved PR36 process but remains a provenance limitation.

**N4 — Original initial unit-failure raw trace remains unavailable.**
The original standalone raw output was not captured; the committed summary is explicitly not relabeled as the raw trace. The fresh differential at `470d40e`/final head is supplemental, not a replacement: [docs/resource-observation-retention.md:100-104](https://github.com/AxeH666/Chakravyuha/blob/458e88f02ad0c3ebf60c485ec8da6c28ce85eb50/docs/resource-observation-retention.md#L100); `docs/evidence/resource-observation-retention-v2/index.json` supplemental entries.

**N5 — Known-value secret scans remain producer-side and bounded.**
The 1926-value pre-native and 1975-value remediated scans report zero matches; scanner metadata/snapshots are public, but private inputs remain private and the scans are not universal detectors. `scan:1926`, `scan:1975`, and `secret:*` checks pass within that bounded scope.

**N6 — Author v2 verifier is a private-layout snapshot.**
`docs/evidence/resource-observation-retention-v2/verify-resource-observation-retention-v2.py` requires the original private directory layout. The first-head public-tree reviewer program is retained historically; the final-head delta program is primary-executed. See `docs/evidence/resource-observation-retention-v2/index.json:8,77-80` and [docs/resource-observation-retention.md:103-104](https://github.com/AxeH666/Chakravyuha/blob/458e88f02ad0c3ebf60c485ec8da6c28ce85eb50/docs/resource-observation-retention.md#L103).

**N7 — Non-JSON record exposure remains explicitly unknown.**
`out_of_scope_record_bytes` remains `None` for non-JSON bodies ([chakravyuh/resource_probe.py:191-195](https://github.com/AxeH666/Chakravyuha/blob/458e88f02ad0c3ebf60c485ec8da6c28ce85eb50/chakravyuh/resource_probe.py#L191)), and the record-byte gate remains false ([chakravyuh/resource_validation.py:366](https://github.com/AxeH666/Chakravyuha/blob/458e88f02ad0c3ebf60c485ec8da6c28ce85eb50/chakravyuh/resource_validation.py#L366)). This is intentional fail-closed behavior, not a claim of zero exposure.

### OBSERVATIONS
- B1 is now a documented bounded evidence/recovery limitation, not a security-boundary regression. No weaker exposure scope was adopted.
- N2 close-delimited coverage, N3 direct aggregate regressions, and N8 150 ms timeout are resolved: [chakravyuh/resource_probe.py:137-142](https://github.com/AxeH666/Chakravyuha/blob/458e88f02ad0c3ebf60c485ec8da6c28ce85eb50/chakravyuh/resource_probe.py#L137), [tests/test_resource_observation.py:218-267](https://github.com/AxeH666/Chakravyuha/blob/458e88f02ad0c3ebf60c485ec8da6c28ce85eb50/tests/test_resource_observation.py#L218).
- N6 indexing wording is corrected: original 41 indexed files = 33 native-run artifacts + 6 unit-development records + 2 author-verifier files; v2 = 20 files = 13 native + 7 supplemental.
- The v2 native positives are declared `content_length` with complete marker coverage and zero out-of-scope bytes; the timeout retains unknown exposure. Both exact positives correlate to signed collector events and native business receipts.
- The original v1 startup/omission failures and the first BLOCKED review remain preserved; no failed sample was erased.
- All prior check names and thresholds remain intact; no check was removed, renamed, padded, or weakened to manufacture the 232/232 result.

---

## B1 / EA-01 disposition

**Accepted.** The no-filter disposition is the correct reading of the locked exposure/owner requirements: a later successful recovery cannot prove an earlier incomplete response was safe. Keeping every protected attempt in the four gates and allowing full acceptance to remain FAIL/unknown is truthful stronger measurement. It does not conceal failed samples, does not narrow the exposure denominator, and does not claim a full-suite PASS. The component may merge under EA-01 with this limitation explicitly preserved; full G02/G16 and complete component acceptance remain incomplete.

The earlier B1 finding is therefore closed as a **non-blocking bounded limitation**, not as a repaired full-suite PASS and not as a waiver.

---

## Final merge position

**PASS-with-non-blocking-findings at `458e88f02ad0c3ebf60c485ec8da6c28ce85eb50`.** The component may proceed to merge under EA-01 with every limitation above intact. This verdict is bound to exactly this head; any subsequent source change requires fresh review. It is an independent source/design/assessment of primary-executed and author-run evidence, not independent native reproduction, independent custody, complete product acceptance, or a formal benchmark certification.
