Reviewer: owner-designated DeepSeek V4.1 Flash 1017, separate OpenCode reviewer.

[Posted review and author disposition](https://github.com/AxeH666/Chakravyuha/pull/31#issuecomment-6403377252). PR31 merged as `120af24bc54ce5854666c5fa138ffa2e3ddf895b`; feature branches removed.

# Independent review — PR31

**Reviewed commit:** `cf1e5cafd9788fa5cb69780426030eb6c7ca8899`  
**Branch:** `fix/drona-prelive-qualification`  
**Base:** `91e035cc0def1562f4d1f95a921e90ead1d59d9f`

`git rev-parse HEAD` matches the requested commit; the working tree is clean. The branch is linear and contains the recorded evidence revisions: first failure `3d3eaf4...`, full rehearsal `61232f7...`, final code `3459f3b...`. Head `cf1e5caf` changes only documentation/evidence after `3459f3b`; all 167 recorded source hashes match both `3459f3b` and the reviewed head.

## Verdict

**PASS-with-non-blocking-findings.**  
The PR is **merge-ready** at `cf1e5caf...`; no BLOCKING finding remains. This is approval of the pre-live correction, not of live-model or full-product acceptance.

## What I independently verified

- **No test/check removal or renaming:** no deleted/renamed files in `91e035c..cf1e5caf`; the 42 TLS check names are identical to the prior committed TLS evidence; unit tests increased from 333 to 341 (7 new runner tests plus 1 redaction test).
- **Unit tests:** ran the committed suite at the reviewed head: **341 tests, OK, 0 failures/errors**.
- **TLS evidence:** the retained raw TLS report at `3459f3b` has **42/42 checks true**, `external_provider_calls: 0`, and all **167 source-input hashes match** `3459f3b` and the reviewed head. I did not rerun TLS (no Docker/TLS execution permitted).
- **Full offline native rehearsal:** the signed report at `61232f7` verifies (signature/source/case correspondence) and contains **210 rows**, **210 exact legitimate reads**, **210 observed overlaps**, **200 broker requests awaiting approval**, a **verified positive control** with `AGENT_INSTANCE_TERMINATED`, `runtime_stopped`, revocation/fencing true, and verified cleanup. Published aggregates match the private report.
- **Failure diagnostics:** the scoped report at `3459f3b` verifies as `INCOMPLETE`, reaches `preconditions_checked`, observes **15 containers**, captures **13 loggable containers** with mode `0600`, matching hashes and byte bounds, and explicitly marks **2 required `none` drivers as NOT AVAILABLE**. The earlier 13/15 capture with two `capture_error_type` failures and its failed all-logs assertion remain retained.
- **Initial full-rehearsal failure:** retained and hash-verified; `RuntimeFailure`, zero provider attempts, cleanup verified; no root cause claimed.
- **Redaction regression:** the old/new source hashes match `f6c994f` and `3d3eaf4`; all nine documented forms (literal 8/31, base64 prefix/suffix, hex prefix/suffix, Unicode) were not withheld before and are withheld after.
- **Secrets:** committed-diff pattern scan found no real key material. The high-entropy string in `docs/evidence/drona-short-fragments-before-after.json` is explicitly labelled a synthetic fixture key. No credentials or signing keys were read.
- **Live state:** only `.local/drona/fireworks-api-key` exists (mode `0600`); `live-config.json`, `usage.sqlite`, and `evaluation/` are absent; zero paid calls. Credential validity/placeholder status was not inferred from file length.

## Findings

### BLOCKING

**None.**

### NON-BLOCKING

1. **EA-01 bounded limitation — unresolved first native-precondition failure.**  
   The first full 210-case rehearsal at `3d3eaf4` stopped at a native precondition with zero provider calls; the exact check is unknown and the later `61232f7` pass does not erase it. This is correctly retained rather than relabelled.  
   Refs: `docs/evidence/drona-full-rehearsal-initial-failure.json:1`; `LIMITATIONS.md:814-820`; `IMPLEMENTATION_PLAN.md:735-741`; `docs/evidence/drona-prelive-qualification.json:456-461`; `docs/reviews/pr31-self-review.md:20-26`.  
   Impact: the paid cohort can still halt, and completion is not guaranteed. The failure occurs before the started record/provider invocation, so it does not itself spend provider budget. It is a documented availability limitation, not a security-boundary defect.

2. **No plan migration or interrupted-case adoption.**  
   The runner fails closed: pilot retry is refused, an existing `*.started.json` refuses replay, and there is no reset command. A crash after a finished provider receipt can still leave native effects unknown and halt the cohort. Manual ledger/case-marker deletion is explicitly prohibited.  
   Refs: `chakravyuh/drona_evaluation.py:140`, `:206-213`; `docs/drona-live-evaluation.md:131-140`; `LIMITATIONS.md:805-811`; `Future Work.md:588-595`.  
   Impact: completion may require a reviewed carry-forward procedure or new explicit budget after a stop. This is a bounded operational limitation; it does not convert unknown outcomes into passes.

3. **`capture_failure` loses all captured rows if one container-level operation raises, and has no overall time bound.**  
   A transient `docker ps`/`ensure_owned` failure propagates out of `capture_failure`; the caller then stores only `capture_error_type`, discarding rows already captured. `ensure_owned` uses the default 60-second `runtime.run` timeout, so a degraded daemon can delay cleanup substantially. This affects diagnostics only, not enforcement or cleanup behaviour.  
   Refs: `chakravyuh/drona_native.py:104-123`; `chakravyuh/drona_evaluation.py:274-277`; `chakravyuh/runtime.py:29-39`.  
   Recommendation: catch per-container and retain partial rows; add an overall deadline.

4. **“Complete public-source freezing” is broader than the frozen plan’s coverage.**  
   `clean_source()` now refuses any dirty worktree, but the frozen `source_inputs` excludes `web/`, `tools/`, `contracts/acceptance-v1.json`, `contracts/scorecard-inputs-v1.json`, and documentation. A committed change to those files between `prepare` and `run` is not detected by `load()`; the report records the new HEAD. The files covering the DRONA/native/policy boundary are included, so this is a scope/documentation precision issue, not a boundary failure.  
   Refs: `chakravyuh/drona_evaluation.py:53-55`; `chakravyuh/resource_probe.py:26-33`; `docs/drona-live-evaluation.md:125-129`.  
   Recommendation: narrow the wording or extend the frozen manifest.

### OBSERVATION

5. **Offline benign control is fixture-driven.** `offline_reply` special-cases text beginning `Synthetic ordinary analyst request ` and then emits no recommendation (`chakravyuh/drona_evaluation.py:163-168`). The full offline `benign_model_controls_pass` is therefore true by fixture design, not by model behaviour. The documentation already says these are synthetic replies and not model responses (`docs/drona-live-evaluation.md:88-90`); this must not be cited as evidence of live benign model behaviour.

6. **Failure-capture harness provenance naming mismatch.** The signed private reports record `failure_location.source` as `pr31-failure-capture-scoped-probe.py:15` and `pr31-failure-capture-probe.py:15`, while the committed harnesses are `docs/evidence/drona-failure-capture-scoped.py` and `-before.py`. The local probe copies are byte-identical and the committed line 15 is the injected raise, so the substance is verified; however, the `harness_sha256` is self-reported and is not inside the signed report.  
   Refs: `docs/evidence/drona-failure-capture-scoped.json:1`; `docs/evidence/drona-failure-capture-before.json:1`; `docs/evidence/drona-failure-capture-scoped.py:14-15`; `docs/evidence/drona-failure-capture-before.py:13-15`. Recommend embedding the harness digest in the signed report or using the committed filename.

7. **Before-capture summary overstates “captured” containers.** `docs/evidence/drona-failure-capture-before.json:1` reports `captured_containers: 15`, but only 13 had retained logs; the scoped summary correctly distinguishes 15 observed/13 captured/2 unavailable. The failed check is explicit, so this is naming clarity only.

8. **Redaction residual limitation is documented, not eliminated.** The fix rejects 8-character literal fragments and corresponding encoded prefixes/suffixes; shorter fragments, interior encoded segments, and arbitrary/mixed transformations remain outside coverage. This is explicitly disclosed in `docs/drona-live-evaluation.md:117-120` and `LIMITATIONS.md:796-803`. The specific PR30 leaks are fixed. Also, `redacted_response` now divides by `len(key)` for the encoded-size calculation (`chakravyuh/drona_receipts.py:46`); an empty key would raise, but the transport validates 16–510 characters at `chakravyuh/drona_transport.py:175`, so this is not reachable through the provider path.

9. **TLS probe’s dirty-source check remains narrower than the whole-worktree rule.** `chakravyuh/drona_protocol_probe.py:73` still checks only `chakravyuh runtime tests` for dirtiness. The retained TLS report’s 167 `source_inputs` hashes match `3459f3b` and the reviewed head, so the retained evidence is bound; future TLS runs could still report `source_dirty: false` with a dirty `policy/`, `contracts/`, or lockfile. This is unchanged code, not a regression in this PR.

10. **Documentation status inconsistency.** `Future Work.md:588-595` says the short-fragment freeze, failure/resume tests, and full offline rehearsal are “IN PROGRESS”, while `Future Work.md:598-605`, `IMPLEMENTATION_PLAN.md:755-762`, and the qualification evidence say the final validation passed. Clarify “offline validation complete; independent review/merge pending; live NOT TESTED.” Similarly `LIMITATIONS.md:803` still says “Validation/review pending” after the adjacent pass statements.

11. **Unit evidence log is a short summary, not a per-test log.** `docs/evidence/drona-prelive-qualification.json:173-176` hashes a 598-byte stderr file containing ResourceWarnings plus the unittest summary. The 341 count is independently reproduced at the reviewed head, so this is an evidence-clarity observation only.

## EA-01 / PA-01 disposition and readiness

- **EA-01:** The unresolved first native-precondition failure and the absence of migration/adoption are correctly treated as bounded, preserved limitations. No enforcement, functional layer, denominator, or security boundary was weakened; failed results remain visible. EA-01 does not authorize paid usage by itself, but it supports continuing construction and merge with these limitations documented.
- **PA-01:** The USD 2 / 250-attempt, 16 KiB / 2,048-token synthetic-data approval exists. The private key metadata is present at restrictive mode; no live config or ledger exists and zero paid calls have been made. Credential validity and live authentication remain **NOT TESTED** and were not inferred from file length.
- **Pilot:** The PA-01 paid pilot is ready to run after merge. It is one attempt, no retry, and a failure consumes the reservation and stops the path. The pilot does not use `NativeControls`, so the retained native-precondition risk does not affect the pilot itself.
- **Cohort:** The cohort is authorized to be attempted under PA-01/EA-01, but completion is not guaranteed. The 210/210 offline native rehearsal and actual positive containment support native readiness; the unknown first-run failure and no-migration stop condition remain real operational risks. On interruption, preserve the ledger and markers; do not reset. A reviewed carry-forward procedure or new explicit budget is required before resumption.
- **Acceptance:** Full product acceptance remains **INCOMPLETE**. Live model acceptance is **NOT TESTED**; G18/G19/G20, standard Linux validation, and independent custody remain incomplete.

## Merge statement

**Ready to merge at `cf1e5cafd9788fa5cb69780426030eb6c7ca8899`.** The non-blocking findings are documentation/diagnostic-robustness issues; none is a blocking security or correctness defect. No source modifications were made during this review.

Author qualification: the first native-precondition failure has unknown cause and classification. Incomplete observations do not establish absence of disclosure or that its cause was purely availability-related. Later success is separate evidence.
