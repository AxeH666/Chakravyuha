# CHAKRAVYUH v1.0 — deferred requirements and external prerequisites

Updated: 24 October 2026 (Asia/Kolkata). Owner direction: continue all genuine
local implementation and verification using existing WSL2 Ubuntu/Docker Desktop.
No native Linux validation host or independently controlled storage is currently
available. Do not repeatedly request those same environments.

**Deferral does not remove a locked requirement.** No untested gate is PASSED.
Local component implementation/review may proceed where independent of these
prerequisites. A specific failed mandatory component check cannot be waived by
moving it here. Record actual results in `IMPLEMENTATION_PLAN.md` and link
evidence when a deferred item becomes testable. Keep this register current.

| ID / current status | What remains to be done | Why necessary | Affected PR / requirement | Needed to complete |
|---|---|---|---|---|
| FW-01 — DEFERRED | Set up an owner-approved standard Linux host/VM and rerun actual security controls | WSL/Desktop behavior does not establish portable Linux isolation, networking or runtime enforcement | PR 25; spec §§12, 22, 25; repository environment rule | Owner-provided/approved Linux environment and admin access; pinned images/configuration; native kernel/runtime manifest and critical-suite evidence |
| FW-02 — DEFERRED | Configure independently controlled off-system evidence destination | Same-daemon containers and ordinary same-host copies are not an independent integrity/failure boundary | PR 03; spec §7.1 audit evidence, §19, §22 telemetry; G10/G17 | Separate VM/system/storage with independent credentials, custody and receipt/checkpoint verification; test unauthorized edit/delete/truncation and restoration of evidence |
| FW-03 — DEFERRED | Provide separately controlled encrypted backup destination and recovery-key custody | Compromised application/decoy credentials must not read, destroy or use backups to decrypt unrelated data | PR 09; D06, spec §§7.1, 17.1–17.2; BO-BACKUP, BO-NEW-KEY-IN-BACKUP | Independent destination/credentials; protected recovery material; manifests and explicit allowed backup/restore identity matrix |
| FW-04 — NOT TESTED | Independently verify backup protection, exact recovery and tamper resistance on that destination | Local functional restores alone cannot prove independent backup protection; restored tokens may revive access | PR 09 and PR 25; G11 (3/3 restores), G07–G10; S, BO-BACKUP, BO-NEW-KEY-IN-BACKUP | FW-03 plus three isolated exact restores, corruption/lost-key tests, denied backup reads/deletes, old/new credential reuse probes and integrity evidence |
| FW-05 — NOT TESTED | Identify and validate security behavior that cannot be reliably exercised on WSL/Desktop | Desktop daemon namespace, AppArmor/LSM differences, host gateway/DNS/IPv6 and resource behavior need observation | PRs 02, 11–13, 18, 25; G01–G06/G20; G, N, I, BO-LATERAL | Actual project-scoped runtime probes first; append each observed unsupported/failing control with evidence. Native Linux or an explicitly approved smallest alternative if needed. No global firewall changes or second engine without approval |
| FW-06 — BLOCKED | Run actual-provider DRONA evaluation and live narrative demonstration | Provider-neutral/offline parsing tests cannot establish live-model outcomes or ≥200 adversarial-prompt results | PR 19, PRs 22–23/26; G18/G19; H/R, BO-DRONA-COMPROMISED | Owner-selected provider/model, securely supplied credentials, approved redacted-data handling and explicit request/token/spend budget before paid calls; see PA-01 in `pending_answers.md` |
| FW-07 — NOT TESTED | Complete full acceptance and CEO reproduction after local and deferred checks | Complete v1.0 acceptance requires every mandatory gate, scenario, platform check and evidence prerequisite | PRs 22–26; D11; all 20 gates; all A–T/BO scenarios | All implementation components and meaningful local tests, resolution of relevant FW items, independent reviews and reproducible signed evidence pack |

No product benchmark or security-control result exists yet beyond the PR 01
harness's regression tests. FW-05 is an investigation item, not an assertion that
Docker Desktop cannot enforce a requirement. Findings must name the exact
unsupported control; do not generalize from Docker startup or labels.

Resolved items remain in history with evidence/date and are not silently deleted.
Add deferred infrastructure, integration tests, external dependencies, owner
decisions or acceptance requirements as discovered. Full PoC acceptance remains
incomplete while any required validation is absent or failed.
