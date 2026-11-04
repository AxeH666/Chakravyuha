# PR1 — target containment self-review

**Author:** implementation agent (DeepSeek V4.1 Flash 1017). This is a
**self-review, not the required independent review.**
**Branch:** `exhibition/pr1-target-containment`
**Base:** `ceb68c0` (`main`)
**Evidence source revision:** `e6cd3ea` (clean source; the later commit only
adds this record and the published evidence file)
**Date:** 4 November 2026

## Scope checked

- PR1 is the hard feasibility checkpoint defined in
  `docs/exhibition-mvp-plan.md`: prove the controlled compromised application,
  the guarded environment and the exact supervisor containment target are the
  same workload.
- The investigation is recorded: the registered Trap Chamber supervisor accepts
  only a `controlled-agent` descriptor whose `trap_lab.confinement` requires
  `--network none`, the worker image and the closed worker command. A guarded
  workload must keep `network_mode: service:escape-a`, so the descriptor cannot
  be reused without weakening the confinement. A narrow adapter was added
  instead of relaxing that check.
- No change to `chakravyuh/supervisor.py`, `chakravyuh/response_broker.py`,
  `chakravyuh/escape_lab.py`, `chakravyuh/escape_registry.py`,
  `chakravyuh/trap_lab.py` or `runtime/network_guard.py`.

## Security review points

- **No caller-selected identity.** `register()` is trusted operator code; it
  derives the record from a live guard/workload observation. The supervisor
  adapter revalidates project, instance, compose service, exact container ID,
  image and runtime digest, guard container ID and digest, shared namespace and
  restart policy on every call. Unknown families, unknown actions, mismatched
  instances, decoys, siblings and control-plane containers are refused.
- **No weakened guard.** The record is accepted only when the workload is
  running under the Escape Barrier guard with `CapDrop=ALL`, no added
  capabilities, the project UID/GID, and the exact guard-owned namespace. The
  pre-existing `escape_lab.require(..., workloads=True)` checks still apply.
- **Effect.** `execute()` reuses the signed quarantine transaction (deny rules
  installed first) and then stops only the exact pre-bound container. If the
  kernel destroys sockets without stopping the process, the adapter stops the
  recorded container itself and refuses to claim success unless the native
  state is `exited`/PID 0.
- **Verification.** `verify()` returns `runtime_stopped` only for the exact
  registered container in `exited`/PID 0 state; `guard_quarantined` additionally
  requires the signed escape-registry `verified` quarantine record and a fresh
  nft readback digest match. A restarted or replaced container cannot pass.
- **Broker contract unchanged.** The adapter implements the existing
  `validate`/`execute`/`verify` interface; approval, epoch, evidence freshness,
  family revocation and authority checks are unchanged.
- **No secret exposure.** The probe never prints tokens, private notes or key
  material; it checks its own report against the bootstrap tokens before
  completion. The retained failures under ignored `.local/` are private.

## Tests and evidence

- Focused: `tests/test_guarded_target.py` (9 tests) pins record validation,
  live-identity refusal, exact dispatch arguments, the kernel-teardown stop
  branch, and verification requirements.
- Full suite: **738 tests, OK** (`.local/exhibition-pr1/unit-final.log`).
- Native checkpoint: `docs/evidence/exhibition-pr1-target-containment.json`,
  produced at `e6cd3ea`, all 14 checks true, `source_dirty: false`, owned
  cleanup empty. SHA-256 is recorded in `IMPLEMENTATION_PLAN.md`.
- Retained failures: one wrapper `AttributeError` reading a denied proposal's
  null result and one transient "company deployment did not become ready"
  startup failure. Both drove fixes in the probe; neither was a containment
  success.

## Not proven / limits

- One checkpoint trial only; five consecutive demonstrations are PR4.
- The adapter is not yet wired into the exhibition server or dashboard (PR2).
- `trigger_to_verified_ms` includes the Treasury view and authority checks, so
  it is not a locked G-target measurement.
- No live DRONA call, no standard-Linux validation and no independent custody.
- Exhibition acceptance remains INCOMPLETE and the V1 scorecard is unchanged.

## Verdict

Self-review: ready for independent review. No blocking defect found in the
changed files. The independent reviewer must confirm the exact pushed head,
re-run the focused tests, and check the evidence hash against the committed
file.
