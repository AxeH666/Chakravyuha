Independent final-head review by OpenCode `chakravyuh-reviewer`, Fireworks DeepSeek V4.1 Flash 1017. Reviewed commit `657e7265d8d6400a8e42392237fe543ee6f06922`; source frozen throughout. The shared GitHub account posts this record and is not a separate human reviewer.

# Independent final-head review — PR34

**Exact reviewed commit:** `657e7265d8d6400a8e42392237fe543ee6f06922`
**Base:** `e822ce80705e1b777d7ebeb04c23d06d12ebf1de`
**Branch/HEAD:** `fix/pressure-failure-evidence` = `657e7265d8d6400a8e42392237fe543ee6f06922`; working tree clean.
**Verdict:** **PASS-with-non-blocking-findings** — no blocking defect found; component-ready at this head. Full v1.0 acceptance is **not** approved.

## What I verified independently

- `git rev-parse HEAD` matches the required head; base and ancestry are correct. The functional diff is only the two report-list attachment moves in `chakravyuh/pressure_probe.py`; the test is additive.
- `py_compile` passed for the changed source/test/harness.
- Focused pressure tests: `6/6 OK`; full hermetic suite: `361/361 OK` in 71.899 s.
- Old-source discrimination: the new test run against base `e822ce8` fails exactly `4/4` subtests at the `assertIn(field, probe.report)` assertion; the same test passes at head. The regression is genuine.
- Strict JSON parse with duplicate-key detection: no duplicate keys. All four `source_inputs` maps are complete and exact for their declared revisions:
  - `normal_pressure_recovery`, `failed_diagnostic_preparation`, `failure_retention_before`: **169/169** at `e822ce8`.
  - `failure_retention_after`: **170/170** at `ba136c2` and also **170/170** at head. No missing/extra/mismatched entries.
- Check inventory is not weakened: **88/88** names, order and values are identical to `docs/evidence/pr13-pressure-self.json`; the two legitimate-success checks and thresholds are byte-identical in the base-to-head diff; `tests/` is additive only (`+49/−0`).
- Normal cohort arithmetic: **88/88** checks true; **1,000** actions with statuses **39×200 / 472×403 / 489×429**; **43/43** exact benign reads; **30/30** and **30/30** cgroup-pressure reads; **30** rapid admin calls; **180** revoked retries denied; **20** fresh-family reads exact; restore statuses **403/200**; exit-137 receipts are the two intentional OOM probes; cleanup observations are empty.
- Fault cohorts: before `19/19` calls each stage, one `JSONDecodeError` each, `reported_rows: null`, `all_rows_retained: false`; after `20/20` each, one `JSONDecodeError` each, and `reported_rows` exactly equals `actual_calls` minus `fault_injected` with **0 mismatches**. Original availability assertions remain false in both after cases.
- Archived harness `docs/evidence/pressure-failure-native-harness.py` has SHA-256 `ad85442e…`; this matches the `launcher_sha256` field for `failure_retention_before` and `failure_retention_after`.
- The changed Vault provenance sentence is factually supported: `58cde5f..46ab0ee` changes only docs for `transport_budget.py`/`test_vault_transport.py`; both change at `4d31a99`, and the later cleanup qualification covers them.
- Secret scan of the full diff found no real credentials, private keys, bearer tokens, API keys, or base64 secret blobs. The only 128-hex value is the public Ed25519 checkpoint signature in the evidence bundle.

Native Docker/WSL2 execution, pause/resume observations, cleanup, image receipts, and local signatures are **author-reported**. I did not run Docker, network, provider, credential, or private-evidence checks; those native results are not independently rerun.

## Findings

### BLOCKING
**None.**

### NON-BLOCKING

1. **`harness_sha256` / `launcher_sha256` provenance ambiguity.**
   `docs/evidence/pressure-failure-evidence-qualification.json:187-188`, `:34152-34153`, `:34364-34365`, `:34973-34974`; `docs/evidence/pressure-failure-native-harness.py:26`.
   The archived harness hash `ad85442e…` matches the `launcher_sha256` fields for the before/after fault runs, but **not** the `harness_sha256` fields (`12648d86…`, `72c7b105…`, `ed488fc3…`), which refer to an uncommitted outer driver. The normal-run and failed-preparation launchers are not archived. This is a reproducibility/naming gap, not a false claim: the archived instrumentation is bound by `launcher_sha256`, and the corrected source map matches head. Rename the fields or archive the outer driver.

2. **Fault-cohort `local_signature_verified: true` is author-local/self-asserted.**
   `docs/evidence/pressure-failure-evidence-qualification.json:34484`, `:35093`, `:34175`; limitation at `:35680`. The public artifact contains a checkpoint signature/public key for the normal run (`:33672-33686`), but no signature bytes/public key for the fault/preparation cohorts. “Verified” cannot be independently checked and should be read as author-local. This is already acknowledged as “not independently controlled custody.”

3. **Unit logs are private `.local/` paths.**
   `docs/evidence/pressure-failure-evidence-qualification.json:35649-35669`. Only hashes/byte counts are public; the four test logs are not in the commit. I independently ran the full 361-test suite and reproduced the old-source 4/4 failures, so the substantive claims are supported; the private logs are supplementary provenance.

4. **`failed_diagnostic_preparation` has no public error/traceback/checks block.**
   `docs/evidence/pressure-failure-evidence-qualification.json:34144-34180`; `docs/pressure-failure-evidence.md:49-54`. It records `result: FAIL`, `exit_code: 1`, `classification`, `cause`, and `launched_fault_cases: 0`, but the actual private traceback is not published and the schema differs from the other sections. The failure is retained and not used as a pass; this is a completeness/format gap.

### OBSERVATION

5. **Stale historical “pending” text remains but is explicitly superseded.**
   `Future Work.md:665` still says “final review pending”; `LIMITATIONS.md:886,895,915` still say “independent review pending” / “final-head review required before merge.” The new closure blocks (`Future Work.md:675-683`, `LIMITATIONS.md:918-921`) explicitly state that earlier pending-review blocks are historical. No functional impact; a future docs cleanup could make those lines past tense.

6. **Archived harness does not enforce its private output-directory boundary.**
   `docs/evidence/pressure-failure-native-harness.py:12-13,21,103,118` sets `umask(0o077)` but does not verify that `sys.argv[1]` is under `.local`, mode 0700, or ignored. `docs/pressure-failure-evidence.md:84-89` instructs the operator to do so. Files are created 0600; this is owner-diagnostic hardening, not a production boundary.

7. **Native results remain author-reported.**
   `docs/pressure-failure-evidence.md:94-99`. The normal 88/88 checks, 19/20 fault cohorts, pause/resume, cleanup, image receipts and local signatures were not independently rerun. Public arithmetic and source binding are verified; Docker/WSL2 execution is not. Full G14/G16/G17/G20, standard-Linux validation and independent custody remain incomplete; G16 remains **FAIL**, and the historical G14 1-of-41 failure is preserved.

8. **Normal cohort differs from the historical PR13 cohort while thresholds are unchanged.**
   The fresh normal artifact records `30/30` resource-benign, `30/30` compromised-workload-benign, `43/43` benign, and status mix `39/472/489` (`docs/evidence/pressure-failure-evidence-qualification.json:22514`, `:22696`, `:22878`); historical `docs/evidence/pr13-pressure-self.json` has different cohort sizes/statuses. The docs label this a fresh diagnostic, not a replay; no threshold was weakened.

## Merge statement

**Ready to merge at `657e7265d8d6400a8e42392237fe543ee6f06922`** for this scoped evidence-retention component. There are no blocking findings. Non-blocking findings 1–4 are provenance/documentation follow-ups; findings 5–8 are observations/caveats. If any tracked file is changed before merge—including adding a PR34 review record—the new pushed head must receive final-head confirmation under `AGENTS.md`.

This does **not** approve full CHAKRAVYUH acceptance: G16 remains FAIL, the historical G14 failure remains, native Docker/WSL2 execution is author-reported, and standard-Linux/independent-custody gates remain NOT TESTED.

## Author disposition

Accepted for this focused component under EA-01. No blocking findings or further source changes. Findings1–4 remain explicit provenance follow-ups: `harness_sha256` binds the private outer driver, `launcher_sha256` binds archived before/after instrumentation; local signatures were verified by the author, not independently reproduced from the public artifact; private unit logs are supplementary, with the reviewer independently rerunning361 tests and the old-source regression; the startup preparation traceback remains private and its cause/result are retained publicly. No failed samples, denominators or thresholds changed.

Observation6 is owner-diagnostic hardening: the archived exact instrumentation relies on the documented restrictive ignored output directory; it is not a production entrypoint. Future reusable launchers must validate that boundary. Historical pending wording is superseded by closure blocks. PR34 final review/merge closure will be carried into the next sequential documentation update, so this approved head stays frozen.

**Review-process correction:** the helper disclosed an early recursive grep and hash-only access to ignored `.local/` unit-log entries despite the explicit no-private-evidence instruction. Therefore the lead report’s blanket statement of no private-evidence checks is too broad for the whole review team. The helper states no private content is reproduced or relied on; its findings are supported by tracked source, public artifact arithmetic and freshly executed tests. The complete parent/helper exports were scanned against781 known dedicated DRONA/owned-fixture values (literal/base64/URL variants), with zero matches. This is a bounded known-secret scan, not proof against every possible secret. No Docker/provider usage was performed by the reviewer beyond its authorized review-model service. Future requests must restrict recursive searches to tracked paths and must not follow private provenance links. This disclosure does not change the independently verified code/test verdict.

Full product acceptance remains incomplete. G16 FAIL, historical G14 failure, native-Linux/independent-custody gaps and blocked live DRONA evaluation remain. No new DRONA calls were made.
