## Independent review — Component 25 (PR25), `feat/25-linux-validation-profile`

**Reviewed commit (full):** `a800fd92702cd650a1a5104c5a70f35aa67cf7f5`
**Base:** `bb49aaf6e094f04e9fbd9d0d318ef23c821ce682` (main)
**Verdict: PASS with non-blocking findings — explicit APPROVE MERGE** (bounded component continuation under EA-01; full v1.0 acceptance remains INCOMPLETE)

### 1. Head, base, freeze verification
| Check | Result |
|---|---|
| `HEAD` | `a800fd92702cd650a1a5104c5a70f35aa67cf7f5` |
| `origin/feat/25-linux-validation-profile` (local remote-tracking) | same SHA |
| `origin/main` / `main` | `bb49aaf6e094f04e9fbd9d0d318ef23c821ce682` |
| Working tree | clean before and after my runs; `git diff --check` clean; no deleted paths |
| Commits | exactly two (`29a49b8`, `a800fd9`), no merges, base is ancestor |
| `29a49b8..a800fd9` delta | 7 files, +205/−1, **docs/evidence/reviews/plan only** → source frozen after measurement |
| PR delta `bb49aaf..a800fd9` | 16 files, +530/−3; no existing defense/authorization/Vault/TLS/scorecard file modified |

No fetch/`ls-remote` was run (no-network instruction); merge must re-confirm the remote head.

### 2. Source fingerprints (independently recomputed)
- `chakravyuh/linux_profile.py` = `c8f04d54…38e4a`, `chakravyuh/scenario_runner.py` = `d5c34ff8…b5905`, `tests/test_linux_profile.py` = `2835c1b4…885bc` — all identical to `pr25-verification.json` `inputs`.
- `inputs` map: **119/119 shared hashes match HEAD**; evidence-only keys are 28 `tests/*` + `pyproject.toml`; current-only keys are 5 (see NB-3).
- All 4 `artifact_sha256` anchors verified against the committed evidence files.
- `linux_profile plan` reproduces `docs/evidence/pr25-profile-plan.json` **byte-identically** at HEAD.

### 3. What I executed (read-only)
- Full unit suite at HEAD, twice: **Ran 298 tests, OK** (22.194 s / 22.355 s) with exactly the three documented `TemporaryDirectory` ResourceWarnings — matches `pr25-unit.txt` (298 / 22.369 s). 293 prior + 5 new is arithmetically correct.
- Direct exercises of the pure selection logic (see matrix below) and of `tooling()` (lock sha `bffa05b7…` and 4 package versions match the committed preflight).
- **Not executed** (per instruction/availability): Docker, `preflight`/`run`, any native probe or container, provider calls, network. Consequently the committed refusal evidence remains an owner-recorded local observation bound by fingerprints, not a re-run.

### 4. Behaviour checks
| Area | Result |
|---|---|
| Refusal/eligibility | `assess` requires exact `Linux`, `endpoint_kind == 'unix'`, `cgroup_version == '2'`, seccomp in options, `source_dirty is False`, `tooling_pinned is True`, `suite_active is False`, equal host/daemon kernels, and WSL/Desktop substrings absent. I confirmed 8 adversarial mutations (truthy `0`, string `'true'`/`'false'`, int `2`, scheme-prefixed endpoint, trailing-space kernel, `Ubuntu WSL`) are all refused; `assess({})` refused. Ready facts still report `platform_qualification: NOT TESTED`, `product_acceptance: INCOMPLETE`. |
| Environment/context/tooling | `runtime.preflight()` failure is caught and produces missing-fact reasons (fail-closed). Host LSM is read-only and ambiguously labeled `UNKNOWN`, with no inferred enforcement. Context handling prefers `DOCKER_CONTEXT`, then `DOCKER_HOST`, then `docker context inspect` (NB-8). `tooling()` is a partial lock comparison (NB-5). |
| Fixed profile counts | 19 probes, no reduced cohort: `resource --samples 1 --trials 100`, `supervisor` at defaults 100/100/500, `benign` 500 sessions, `rotation` internal 1000/20, `drona` 200 offline cases. No CLI path supplies modules, targets or arguments. |
| Public HTTP exclusion | Operator API validates only `scenario_runner.plan(body['scenario'])` and calls `runner.start`; `plan('standard-linux-v1')` and `plan('all')` raise/reach only GROUPS. `pqc`, `rotation`, `session`, `trap_fault`, `world`, `world_fault` remain unreachable over HTTP. `start_platform` is invoked only by the owner CLI. |
| Runner locking/cleanup | Reuses the global `flock(LOCK_EX|LOCK_NB)` lease + `native-suite-active.json` marker + in-process thread guard; a blocked preflight raises before `_start`, so no lease, marker or fixture is created. Cleanup proof comes from newly created owned manifests only; unverified cleanup sets `unknown` and breaks the sequence, leaving the marker in place (fail-closed). |
| Fail-closed | No repository-wide dirty/suite-active/unreconciled state can reach dispatch; a mid-run failure cannot emit PASS (`probe_outcome` requires all probes, `source_inputs_unchanged`, exit 0, `native_result == PASS`). |
| Truthful NOT TESTED | `docs/linux-validation.md`, README, `LIMITATIONS.md`, `Future Work.md` and the plan row consistently state NOT TESTED / no portability claim / no pooling with WSL timings; the run exit code is always 1 even on a clean collection. |

### 5. Blocking findings
**None.** No enforcement/authorization weakening, no arbitrary module/argument/target/shell injection, no host or global-firewall mutation, no daemon restart, no secret exposure, no denominator reduction, no false acceptance or portability claim.

### 6. Non-blocking findings
| # | Finding |
|---|---|
| NB-1 | **Standard-Linux discrimination is name-string based.** Eligibility rests on `host_system`, kernel/daemon kernel equality, and `microsoft`/`wsl`/`docker desktop` substrings. A custom-named WSL kernel or an SSH/socket-forwarded engine whose kernel string matches could pass. Mitigated by recording all facts in the signed manifest and the mandatory discrepancy review, but a second independent signal (e.g. WSL-interop file, `systemd-detect-virt`, daemon `Name`) would make the gate robust. |
| NB-2 | **Eligibility does not pin the reviewed source.** `source_revision` only has to be a non-empty string; there is no expected-commit/`source_inputs` digest, and `source_inputs_unchanged` is run-internal only. `READY_TO_MEASURE` therefore identifies an environment, not *which* tree. A frozen expected `inputs()` digest would prevent a later platform PASS attaching to an unreviewed clean commit. |
| NB-3 | **`pr25-verification.json.inputs` is not `resource_probe.inputs()`.** It omits `policy/api.rego`, `policy/authorization.rego`, `policy/authorization_test.rego`, `contracts/business-baseline-v1.json`, `tests/fixtures/resource_rogue.py`, and adds 28 `tests/*` + `pyproject.toml`. No value is false (all 119 shared hashes match HEAD, and this PR changes no policy), but a policy edit would not invalidate this map. State the scope in-file or use `inputs()` ∪ tests ∪ pyproject. |
| NB-4 | **"Verify producer signatures with the existing component verifiers" overstates tooling.** There is no standalone verifier for a runner/platform manifest: `Runner.export` requires the private runner directory/key, and the envelope carries no public key. Reword, or emit the public key plus explicit verification steps with a platform run. |
| NB-5 | **`tooling()` is a partial lock check.** Only `cryptography`, `psycopg`, `psycopg-binary`, `psycopg-pool` are compared against `uv.lock` (7 other pinned packages — `cffi`, `greenlet`, `playwright`, `pyee`, `pycparser`, `typing-extensions`, `tzdata` — are unchecked), and the check only requires `.venv/bin/python` to exist, not that the running interpreter/`requires-python` matches. |
| NB-6 | **Exit code 2 is overloaded.** It covers preflight BLOCKED, argparse usage errors, and runner-state refusals (`another native suite owns the lease`, `unreconciled prior native suite`, `runner history capacity`). A stale `.local` marker therefore reads as "host ineligible". A distinct code or explicit `reason_class` would preserve diagnostic truth. |
| NB-7 | **Unguarded git failures and a key on refusal.** `git rev-parse`/`git status` run outside the guarded block, so a missing git checkout raises a traceback (exit 1), not the documented exit 2 — still fail-closed, no dispatch. Also a blocked `run` constructs `Runner` first, creating `.local/linux-validation/` and `runner.key` before refusing (no fixtures, but private key material does appear on a refusal). |
| NB-8 | **`DOCKER_CONTEXT` is preferred over `DOCKER_HOST`**, whereas the Docker CLI gives `DOCKER_HOST` precedence; with both set to different engines the recorded `endpoint_kind` may not describe the daemon actually queried. Mitigated by the kernel-equality check and recorded facts. |
| NB-9 | **The fixed count is not regression-pinned.** `test_profile_keeps_complete_counts_and_finite_modules` compares `len(plan probes)` to `len(set(PROBES))` from the same tuple (tautological), so deleting a probe still passes; there is also no test that `_start` actually embeds `platform_profile` (only the dispatch arguments), and no explicit assertion of the supervisor 100/500 defaults. |
| NB-10 | **Two existing probes are silently outside the profile.** 19 of the 21 `PROBES` keys are used; `prerequisites` and `business` are excluded without a stated rationale. The coverage list is honest, but a reader may assume the Linux collection revalidates prerequisites. |
| NB-11 | **EA-01 record wording.** The `LIMITATIONS.md` component-25 entry omits the exact source revision, the evidence path(s) and the affected gate IDs that the EA-01 recording rule asks for (all present in `IMPLEMENTATION_PLAN.md`, `docs/linux-validation.md`, `pr25-verification.json`). Cosmetic: a platform manifest still carries `scenario_acceptance` text about per-scenario baseline. |
| NB-12 | **Evidence self-containedness/process.** `pr25-verification.json.source_revision` is `29a49b8` while it is committed at `a800fd9`; that is accurate only because I verified the intervening diff is docs-only — say so in the file. Also `docs/reviews/pr24-final-head-review.md` lands inside PR25 (pattern already noted in PR24), and the PR25 plan row still reads "independent review pending"; it must be updated (doc-only) at/after merge with this reviewed SHA and verdict. |

### 7. EA-01 disposition
Standard Linux and independent custody remain explicitly unavailable; I did not require new permission or block on them. Under EA-01 the component remains usable: it adds a guarded, non-arbitrary, fail-closed collection path and truthful refusal evidence for a **currently unavailable** environment, while every mandatory platform/custody/PID-1/socket/scorecard requirement stays tracked as DEFERRED/NOT TESTED in `docs/linux-validation.md`, `LIMITATIONS.md` and FW-01/05/13/20. The refusal proof is correctly not presented as portability proof, and no dependent component is being asked to rely on an unexecuted Linux result.

### 8. Merge decision
**APPROVE MERGE** for exactly `a800fd92702cd650a1a5104c5a70f35aa67cf7f5`, conditional on `origin/feat/25-linux-validation-profile` still equalling this SHA at merge time (I verified the local remote-tracking ref only). Merge to `bb49aaf6e094f04e9fbd9d0d318ef23c821ce682`, then delete the remote and local feature branch and prune. Any later source change voids this verdict; a docs-only review/status commit should be re-confirmed against this verdict.

**Full v1.0 acceptance remains INCOMPLETE**: no standard-Linux execution, no independent custody, no dedicated-daemon restart, no PID-1 or socket-destruction revalidation, no platform scorecard, and live-provider work still blocked by PA-01.

Author disposition of NB-8: not accepted as a defect. Official Docker CLI documentation states DOCKER_CONTEXT overrides DOCKER_HOST, matching this code: https://docs.docker.com/reference/cli/docker/ . Original reviewer finding retained above; no source change.
