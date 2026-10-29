# Adversarial validation V0 — self-review

**Base:** `704cc9f` (`main` after PR63)
**Code head:** `434a648db7934c994959e655b255a4bdd6eaf1a1`
**Evidence:** generated after the code head; the evidence artifact records its own source revision.
**Review artifacts:** this record and the retained preflight/reachability outputs;
commits after the code head are documentation/evidence only. The final reviewed
SHA is supplied to the independent reviewer.
**Reviewer:** author self-review (not independent review)
**Date:** 29 October 2026

## Scope

This component freezes the owner-approved V0 contract and adds a preflight. It
does not add a product route, vulnerable fixture, attacker driver, tool pin,
container run or attack. No seven-layer/Vault/authorization/evidence behavior was
changed.

Files:

- `contracts/adversarial-validation-v1.json` — cases, protected/baseline
  criteria, cohorts, evidence fields, tool-pin gate, stop conditions and
  production blockers.
- `chakravyuh/adversarial_validation.py` — validator, compose-isolation checks
  and preflight CLI.
- `tests/test_adversarial_validation.py` — 49 hermetic tests.
- `docs/adversarial-validation-plan.md` — approved plan, header and AV-C1/AV-C2
  record.
- `docs/adversarial-validation-v0.md` — inventory, baseline differences,
  preflight evidence and V1 handoff.
- Documentation ledger updates in `IMPLEMENTATION_PLAN.md`, `docs/README.md` and
  `pending_answers.md`.

## Owner clarifications

- **AV-C1:** every F/A case has a non-empty `protected_assertions` list and a
  separate `baseline_observations` list containing `baseline.actual_outcome`.
  Baseline expectations are restricted to `record`, `equivalent_to_protected`
  and `record_or_not_comparable`; equality/denial/zero expectations are
  rejected. The global `baseline.security_denial_required` must be false.
- **AV-C2:** Atomic Red Team and Caldera are `NOT_APPROVED`,
  `install_or_run_authorized: false`, with no commit/release/definitions/images.
  An approved pin requires an owner, date and non-empty exact pin. No tool was
  installed or run.

## Checks performed

- 49 focused unit tests passed (contract, baseline separation, tool-pin gate,
  compose-isolation negatives and V0 preflight).
- Full unit suite: 579 tests passed.
- `python -m chakravyuh.adversarial_validation contract` passed.
- `preflight --native --require-clean` at `434a648` returned `READY` with Docker
  engine 28.4.0, cgroup/seccomp preflight, clean tracked source and the resolved
  protected/baseline/escape/vault compose configuration.
- Preflight reports `attack_executed: false`, `product_acceptance: NOT TESTED`
  and `untracked_count: 1` (the owner's untracked `priorities.md`, outside this
  component).
- `preflight --reachability --require-clean` at `434a648` started the existing
  owned business fixture and an ephemeral owned sink network; protected and
  baseline legitimate HTTP 200, direct-app 403, `protected-db` network `none`,
  read-only/non-root/`cap_drop: ALL`, no Docker-socket mount and a lab-only entry
  HTTP 200 were observed, with exact owned cleanup verified. No exploit, attacker
  command or product change was executed.
- `git diff --check` passed; staged secret scan found no known credential
  patterns.

## Self-review findings corrected before commit

1. `_safe_source` originally checked a relative symlink in the process cwd rather
   than the candidate under `source_root`; corrected.
2. Compose checks could treat a null `cap_drop`/`cap_add`/`security_opt`/`ports`
   list as a type error; corrected with explicit empty-list handling.
3. An approved tool pin could have passed without an exact commit/release or
   definitions/images; corrected and tested.
4. The performance cohort did not require the declared 10 rps validation rate;
   corrected and tested so it cannot silently become the failed 50 rps G14
   profile.
5. Source-clean semantics now distinguish tracked source changes from untracked
   user files; the preflight reports the untracked count and `source_state`
   rather than hiding it.
6. Compose port checks now reject absent host IPs and non-dict port forms, not
   only explicit `0.0.0.0`.
7. Zero-security metrics are restricted to `eq 0`; a loosened `lte 5` assertion
   is rejected.
8. Every F/A case now carries an explicit `positive_control.reachable`
   assertion; F3/F4/F10/A5 were missing one.
9. The validator now rejects `baseline.*` metrics in protected assertions and
   requires the positive control to be present and true.
10. Mandatory stop conditions and production blockers now require their locked
    fragments, not merely a non-empty list.
11. Compose checks now reject host-sensitive mount prefixes, `container:`
    network modes, missing guard namespaces and baseline-DB isolation gaps.
12. Default preflight now rejects a dirty tracked tree; `--allow-dirty` is
    explicit and retains `source_clean: false`.
13. NOT_APPROVED tool pins require empty dependencies/plugins.
14. Benign `gate_claim` is enforced as `NOT G12`; source/plan path failures are
    sanitized and plan resolution must stay inside the source root.

## Retained limitations

- No vulnerable fixture or attack exists yet; V1 must prove real app-identity
  execution in both variants.
- Native preflight validates configuration, not runtime enforcement. No
  cross-scope byte, Vault, persistence, false-positive or latency result is
  claimed.
- Atomic/Caldera remain unapproved until V7/V8.
- R7 gates, standard Linux, independent custody and live DRONA remain unchanged.
- The baseline is an ablation; its outcomes are recorded, not forced to match
  protected denials.

## Verdict

Self-review complete. Ready for independent review of the exact final pushed
head. This is not a security acceptance, gate pass or product PASS.
