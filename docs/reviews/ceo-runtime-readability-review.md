# CEO corrective PR independent review

Designated DeepSeek V4.1 Flash 1017 via the owner-approved Fireworks/OpenCode route. Independent agent review through the shared owner account; no separate human GitHub identity is claimed. Review 1 covers `4739ae8b8b5636fe0e43a69ad3e908e7dcb15904`. The following documentation-only response requires exact-final-head confirmation before merge. The authoritative final review and merge record will be on [GitHub PR #26](https://github.com/AxeH666/Chakravyuha/pull/26), without changing the approved source afterward.

## Response

NB1/NB2 are accepted bounded build reproducibility/permission limitations for this local demonstration, recorded in LIMITATIONS and Future Work. This PR does not claim clean-clone image reproducibility. NB3 and observations 2/3 are addressed by explicit unit/operation/byte counts, artifact hashes and a retained helper-failure entry. Observation 1 is addressed by future-tense final-review wording. No runtime or test change follows tested `8d9cb28`.

## Retained review 1

## Verdict

**PASS-with-non-blocking-findings**

**Reviewed exact head:** `4739ae8b8b5636fe0e43a69ad3e908e7dcb15904` — verified `git rev-parse HEAD`, branch `fix/runtime-source-readability`, and local `origin/fix/runtime-source-readability` all equal this hash; working tree clean; base `0ef92f7257417f63c9c3f5f454b0a21779923e63` is current `main`/`origin/main` (0 behind, 2 ahead). Only committed content reviewed. No Docker, native suites, network, paid services, or file modifications were used.

### What the diff actually is
- `8d9cb28` is the only functional commit and touches one file: `runtime/Evidence.Dockerfile` (+4 lines, `chmod 0755` dirs / `0644` files under `/opt/chakra`, before `USER 1000:1000`).
- `4739ae8` (head) is docs/evidence only (`git diff --name-status 8d9cb28..4739ae8` = `Future Work.md`, `IMPLEMENTATION_PLAN.md`, `LIMITATIONS.md`, `docs/README.md`, `docs/ceo-validation-2026-10-25.md`, two evidence JSONs). The tested runtime revision claim is therefore accurate.
- No test, probe, threshold, timeout, scenario-input, spec, or acceptance file is modified anywhere in the PR.

### Verified positives
- **No checks removed/renamed/weakened.** Prior PR26 evidence has exactly 49 named dashboard checks and 24 named PQC checks (`docs/evidence/pr26-corrected-dashboard.json.gz`, `pr26-corrected-pqc.json.gz`), matching the corrected counts 49/24; business has exactly 44 named checks in prior evidence (`docs/evidence/pr08-business.json`), matching the correction. Because no check code changed, the aggregate-only corrective evidence cannot hide a rename.
- **Evidence integrity spot-checks pass.** `original_dockerfile_sha256` in `docs/evidence/ceo-runtime-readability.json:607` equals `sha256(git show 0ef92f7:runtime/Evidence.Dockerfile)` exactly. `target_sha256` (line 676) equals the committed `chakravyuh/demo.py` hash in `docs/evidence/pr26-demo-pack/walkthrough.json`, so the chmod changed modes, not content. Both image rows remain `readonly_rootfs:true`, `network:none`, `write_denied:true`, uid 1000, root-owned 0644 target.
- **Numbers reconcile.** Probe counts sum to 662 (14 PASS + business FAIL 0); 15 probes/36 scenarios match; 24 merge commits + 1 fast-forward = the claimed 25 merged PRs; the historical scorecard really is 17 gates `NOT TESTED` with G14 and G16 `FAIL` and G15 `PASS` only for its declared cohort (`docs/evidence/pr23-scorecard-final.json`). The duplicated image block in `docs/evidence/ceo-image-permissions.json` is byte-identical in content to the embedded block.
- **Security boundary not weakened.** The chmod touches only immutable public framework source; runtime secrets are created `0600` at runtime outside `/opt/chakra` (e.g. `chakravyuh/demo_pack.py`, `runtime/data_executor.py`), root ownership and non-writability are retained, and no code or test anywhere depends on framework source being non-readable.
- **No secrets in the diff** (scan for key/token/private-key markers returned only the Dockerfile comment about "non-secret framework source"; evidence contains hashes, IDs, and local paths only).
- **Failures retained, no overclaim:** initial business `FAIL` (0 checks), `demo-1` `FAIL_OR_UNKNOWN` with empty stderr hash, unknown Compose-startup cause, and the helper unavailable-image failure are all kept; `product_acceptance: INCOMPLETE`, `full_benchmark_ready: false`, `off_system_protection: NOT TESTED`, `result_basis: child report`.

### Findings

**NON-BLOCKING 1 — Corrected image still bakes untracked host bytecode.**
`runtime/Evidence.Dockerfile:6,10-11`; `.dockerignore:1-3`. The evidence proves the image contains 184 files while the repository contributes only 94 (86 tracked `chakravyuh/*.py` + 8 copied `runtime/*.py`); the remaining 90 are host `chakravyuh/__pycache__/*.pyc`. The ignore rules only match top-level names, so nested `__pycache__` is included. The correction now makes those 90 files readable (0644), i.e. usable bytecode caches, while the committed source fingerprint set (125 files) does not cover them. A clean clone builds 94 files, not 184, so the image is not reproducible from committed source. This predates the PR, but this PR's evidence exposes it and the fix preserves it. Recommend `**/__pycache__` in `.dockerignore` and/or pruning `__pycache__` before the chmod, then a focused rebuild check.

**NON-BLOCKING 2 — Same failure class remains in sibling UID-1000 images.**
`runtime/PQC.Dockerfile:6-7` copies `chakravyuh/pqc_endpoint.py` then switches to `USER 1000:1000` without normalization; `runtime/Dockerfile:4-5` does the same for `transport.py`/`probe.py`. Today those host files are `0644`, so the retained evidence is valid, but a 0600 checkout mode (exactly the diagnosed cause) would break the PQC image or runtime image the same way. The fix is image-local rather than systemic. Consider the same normalization or a build-time assertion that copied sources are non-owner-only.

**NON-BLOCKING 3 — Two quoted numbers are not in the public corrective evidence.**
`docs/ceo-validation-2026-10-25.md:25-26` cites “309 unit tests” and “112 committed operations”. The corrective evidence records the unit step only as `exit_code: 0` (`docs/evidence/ceo-runtime-readability.json:559-562`) and has no `committed_operations` scalar (only `collector_verification.records: 647`). Both figures are plausible (309 matches prior `docs/evidence/pr26-unit.txt`; tests are unchanged here; `committed_operations` is a normal business-report field), but they cannot be reproduced from the committed summary. Add those two scalars to the redacted summary or cite the retained raw artifact.

**OBSERVATION 1 — Premature present-tense review/merge claim.**
`docs/ceo-validation-2026-10-25.md:58-60` and `IMPLEMENTATION_PLAN.md:677-679` state the exact-head DeepSeek review/merge *is* “recorded on the corrective GitHub PR and in the private closure record”. At commit `4739ae8` no review of this head can yet exist. The same documents correctly say they “record executed checks, not advance approval”, so this is wording only — but the merge record must be added after this review, and this document must never be cited as proof that a review occurred.

**OBSERVATION 2 — “165 in-scope plaintext bytes” attribution is ambiguous.**
`docs/ceo-validation-2026-10-25.md:48`. The figure matches `docs/evidence/pr08-independent-resource.json` (`in_scope_plaintext_bytes: 165`), not the new CEO collection, whose committed evidence records no byte ledger. Cite the source run.

**OBSERVATION 3 — Helper unavailable-image failure is prose-only.**
`docs/ceo-validation-2026-10-25.md:31-32` references the failed helper run; the committed evidence only carries `comparison_scope` (`docs/evidence/ceo-runtime-readability.json:606`) and no explicit failed-attempt entry. Private retention is permitted, but the public record cannot show that run.

### EA-01 continuation assessment (explicit)
Continuation is properly exercised, not abused:
- A focused diagnosis was attempted and did produce a reproducible result (EACCES for UID 1000 on a 0600 root-owned source; independently corroborated by the before/after image rows).
- The still-unexplained part is explicitly bounded and not conflated with the fixed part: `LIMITATIONS.md:690-711` separates the corrected readability defect from the unknown Compose startup failure and the unattributed original business error.
- Follow-up and prerequisites are recorded: `Future Work.md:518` (FW-18/FW-20, `DEFERRED`, diagnostics + final-source matched cohorts, native Linux and independent custody still `NOT TESTED`).
- Failed samples are preserved alongside corrected proof (`docs/evidence/ceo-runtime-readability.json:16-122,123-176,271-323`), and the aggregate remains `FAIL_OR_UNKNOWN`.
- The component remains usable for subsequent work: corrected image reads succeed, writes denied, 44/44 business checks, two 49/24 walkthroughs with verified cleanup — while `product_acceptance` stays `INCOMPLETE`, G14/G16 failures and 17 `NOT TESTED` gates unchanged.

No blocking defect in the reviewed scope. My verdict is a review of the committed diff and evidence, not a re-execution of the Docker/native runs.
