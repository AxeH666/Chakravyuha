## Exact reviewed revision and method

**Reviewed commit:** `73af3efb68c691944c174f0f20d48b004850ccd3`  
**Base:** `0452be4e3453d125c0e6f14e5ca292ccdf51b8d3`  
**Branch:** `fix/desktop-port-helper-headroom`

Git metadata checked directly:

- worktree `.git` → `gitdir: /home/axehe/chakravyuha/.git/worktrees/chakravyuha-pr42`
- `HEAD` → `ref: refs/heads/fix/desktop-port-helper-headroom`
- `refs/heads/fix/desktop-port-helper-headroom` → `73af3ef…`
- `refs/remotes/origin/fix/desktop-port-helper-headroom` → `73af3ef…`
- `refs/heads/main` and `refs/remotes/origin/main` → `0452be4…`
- reflog: `0452be4 → ca6db40 → e3d26dd → 93a3eac → 73af3ef`

I read the supplied `.local/pr42-head-proof.json`, `.local/pr42-reviewed.diff`, the changed source, surrounding code, locked documents, evidence and test logs. I used only `read`/`grep`/`glob`; I did not execute tests, recompute hashes, verify signatures cryptographically, contact GitHub, or delegate. The actual remote was not contacted; the local remote-tracking ref and supplied proof both state `73af3ef`.

## Verdict

**APPROVE MERGE at `73af3efb68c691944c174f0f20d48b004850ccd3`.**

No blocking security or correctness defect was found in the changed code. This is approval of a bounded local startup-availability correction, **not** full CHAKRAVYUH acceptance.

## Blocking findings

**None.**

## Non-blocking findings

### N1 — Final head is documentation-only relative to the tested revision, but the binding is supplied rather than reviewer-recomputed

The unit/native evidence is at `e3d26ddc62ab1b978205760da5e0ffd9fb384ecb`; the final head adds `93a3eac` and `73af3ef`. The only executable changes in the cumulative PR diff are:

- `chakravyuh/backup_lab.py:82-89` — `--memory 32m`/`--memory-swap 32m` → `64m`/`64m`
- `chakravyuh/trap_probe.py:104-116` — `--memory 32m`/`--memory-swap 32m` → `64m`/`64m`

No other package, test, policy or contract source is changed. The final worktree shows exactly those two 64 MiB changes. However, I could not independently prove byte-identity of the final head’s source to `e3d26dd`; the bridge is the supplied assertion in `.local/pr42-head-proof.json:68-69` (`executable_test_contract_changes_since_unit: []`) plus the cumulative diff. **Severity: Low (verification completeness); non-blocking.** If exact closure is required, run the program in “Exact optional verification” below and compare the hashes. The primary must still confirm the actual remote head before merging.

### N2 — Status documentation is stale or duplicated at the reviewed head

- `IMPLEMENTATION_PLAN.md:1123` says the live 210-case cohort “is running”; the request and `pending_answers.md:1-10` record it as completed/incomplete.
- `IMPLEMENTATION_PLAN.md:1132-1133` says the component “remains LOCAL, NOT PUSHED OR INDEPENDENTLY REVIEWED”; at the reviewed head it is pushed and under independent review. This is a pre-push snapshot, but it is factually stale at the final head.
- `docs/README.md:112` and `docs/README.md:114-116` contain two index entries for the same new document.

**Severity: Low (documentation accuracy); non-blocking.** Update these after merge, as the PR41 review also recommended for its stale status lines.

### N3 — Historical 32 MiB references are not cross-linked to the new correction

`docs/pressure-shield.md:120-122` and `docs/reviews/pr13-self-review.md:67,82` still describe the port probe as successfully running at 32 MiB. That was a historical PR13 observation; the current code is 64 MiB and the new evidence records three 32 MiB failures at `0f98b2c`. The new document explains the sensitivity and does not claim 32 MiB is universally broken. **Severity: Low (documentation consistency); non-blocking.** Adding a one-line “superseded by `desktop-port-helper-headroom.md`” note would prevent confusion.

### N4 — Live DRONA status is a summary, not independently published evidence in this PR

`docs/desktop-port-helper-headroom.md:64-73` and `pending_answers.md:1-10` report the new JSON pilot and the incomplete 210-record cohort, but the detailed live report/evidence is not in this PR. The request explicitly says the detailed report is forthcoming and this must not be treated as G18/G19 pass. **Severity: Informational; non-blocking for this component.** The document correctly keeps G18/G19 and product acceptance incomplete.

## Security and correctness assessment

The change is narrowly scoped to two **trusted, temporary, non-privileged helpers**:

- `chakravyuh/backup_lab.py:82-89` — short-lived host-port publication checker.
- `chakravyuh/trap_probe.py:104-116` — trusted Vault-network reachability positive control.

Both retain the existing hardening: `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, non-root user, pids/CPU limits and fixed images. `--memory 64m --memory-swap 64m` means **no swap**, not a swap increase. No attacker-facing sandbox, application, authorization, revocation, secret, Vault or network-enforcement limit is changed. The trap sandbox remains verified at 128 MiB, zero swap, 32 pids and 0.5 CPU (`docs/evidence/desktop-port-helper-headroom/trap-correction/native-observations.json:33-36`), and the Vault reachability control is positive while the sandbox is `ENETUNREACH` (`:241-252`).

Failure handling remains fail-closed: `choose_desktop_ports` still retries and then raises `actual host port publication unavailable` (`chakravyuh/backup_lab.py:119-131`), and a failed positive control still fails the trap suite rather than being treated as proof of denial. Cleanup is verified for the native runs.

No privilege escalation, authorization bypass, revocation race, exposed secret, or new denial-of-service path is introduced. No locked document is edited, and no full gate PASS is claimed. I found no credential literal, private key, API key or bearer token in the changed public content; the evidence contains hashes, public keys, container/image IDs, local paths and synthetic observations.

## Evidence assessed

Author-produced evidence is internally consistent and supports the correction:

- Nine interleaved trials at `0f98b2c`: 32 MiB 0/3 starts; 64 MiB 3/3; 128 MiB 3/3; exact cleanup and actual memory/pids/CPU readback (`trial-1.json` … `trial-9.json`, `report.json`, `verification.json`).
- Actual `backup_lab.bootstrap` 3/3 at `ca6db40`, artifact modes false/true/false, first-attempt startup, native running state, 64 MiB readback and cleanup (`normal-bootstrap/report.json`, `verification.json:1`).
- Artifact 81 checks, pressure 88 checks, trap 17 checks then failed positive control at `ca6db40`; first collection exit 1 retained (`first-regressions/verification-reproducible.json:1`).
- Corrected trap suite 38/38 at `e3d26dd`, including positive Vault connect and sandbox denial (`trap-correction/verification-reproducible.json:1`).
- Full hermetic regression: 436 tests, `OK`, at `e3d26dd`; no native overlap by timestamps (`unit-validation.json:2-20`, `pr42-full.stderr:447-449`).
- Original 32 MiB failures and the separate trap positive-control init-OOM failure remain retained; artifact/pressure are not relabeled as `e3d26dd` runs.

These are **author-executed** results. I did not rerun them and did not independently verify the Ed25519 signatures or artifact hashes. The evidence is explicitly local-key signed with no independent custody. The original `ab8ec0f` three-probe failure receipts are summarized rather than published in full; raw native output is stated to remain private.

## Bounded disposition

The 64 MiB setting is the smallest successful **tested** local setting after a focused diagnosis. The remaining gaps are:

- unique physical OOM cause not established;
- no standard-Linux qualification;
- no broad reliability claim;
- no independent evidence custody;
- no formal benchmark or complete acceptance PASS.

These are **availability/environment and evidence-custody limitations, not security or correctness blockers**. The change does not bypass enforcement, remove a functional layer, relax authorization, expose protected data, or manufacture a pass. Under EA-01, the bounded local correction is usable for continued component work, with the full v1.0 scorecard remaining incomplete.

## Exact optional verification for the primary

To close the N1 provenance gap, the primary can run:

```sh
cd /home/axehe/chakravyuha-pr42
git rev-parse HEAD
git rev-parse refs/remotes/origin/fix/desktop-port-helper-headroom
git status --porcelain
git diff --stat e3d26ddc62ab1b978205760da5e0ffd9fb384ecb..73af3efb68c691944c174f0f20d48b004850ccd3
git diff --name-status e3d26dd..73af3ef
git diff --exit-code e3d26dd..73af3ef -- chakravyuh tests contracts policy
sha256sum chakravyuh/backup_lab.py chakravyuh/trap_probe.py
git show e3d26dd:chakravyuh/backup_lab.py | sha256sum
git show e3d26dd:chakravyuh/trap_probe.py | sha256sum
```

Expected from `docs/evidence/desktop-port-helper-headroom/tested-source-files.json`:

- `chakravyuh/backup_lab.py` at `e3d26dd`: `b6f08c7e853a60c1f653c58e76a0efd04fc6b661ae6f273fc34a45c2574bf008`
- `chakravyuh/trap_probe.py` at `e3d26dd`: `0519aacb0c2a3c20fb75983a7cdeac5c7d7ea59df927880193d352f6d95c896e`

If the final head hashes match and the `chakravyuh/tests/contracts/policy` diff is empty, the final head is documented as behaviorally identical to the tested revision. I did not execute this.

## Merge position

**APPROVE MERGE at `73af3efb68c691944c174f0f20d48b004850ccd3`**, with the non-blocking documentation/provenance findings above and the explicit EA-01 limitation disposition. The primary must still verify the actual remote head at merge time and must not represent this review as full CHAKRAVYUH acceptance. Full G14/G16/G18/G19/G20, standard-Linux validation, independent custody and complete acceptance remain incomplete.


---

Primary review-provenance audit: all 62 actual assistant messages used the designated Fireworks DeepSeek model; 122 tools were read/grep/glob only, no delegation. Session `ses_e894ac067ffeXkmpbVfTGShi53`; export SHA-256 `0b1e58abba0e571ae838c4960d4d63a9eec543199e0c35b057541d4186b5791b`. The reviewer is a separate model process; this GitHub account is only the publishing account.

Primary also executed all optional N1 commands after review: all exit0; final source/test/contract/policy diff from tested e3d26dd is empty, both source SHA-256 values match those specified, clean tree, actual live remote equals reviewed73af3ef. This is primary-executed verification, not reviewer-executed tests. N2/N3 documentation followups will be carried into the next sequential component without rewriting historical test outcomes; N4 detailed live report remains an explicit deliverable.
