# Pressure Shield paired native proof — self-review

**Author:** implementation agent (self-review; not independent review).
**Date:** 21 November 2026. **Branch:** `feature/pressure-shield-paired-native`.
**Base:** `main` at `60ed4a6`.
**Source head reviewed:** `fa7166d` (commits `86da935`, `fa7166d`). The documentation/evidence commit is
packaging-only. Independent review is recorded separately.

## Scope

Post-Package-6 remediation component 5: Pressure Shield paired native proof.
Coverage: REL-02, L3-01 through L3-04.

## Change summary

- `chakravyuh/pressure_probe.py`: `--continuity`/`--continuity-only` runs the
  ordinary-workflow sampler in the same native trial as the sacrificial and
  compromised-business cgroup pressure cases. It samples at 1 request/s with
  one request in flight, 30 s lead/tail, retains every slot, and requires
  accounting, actual execution overlap, zero unexpected failures and p95
  within the proposed envelope.
- `tests/test_pressure_failure_evidence.py`: continuity checks reject missing
  slots, failures, missing overlap and p95 outside the envelope.
- The existing native checks still cover CPU throttling, PIDs denial, tmpfs
  ENOSPC, cgroup OOM kill, memory/swap/CPU/PIDs settings, database isolation,
  recovery and fresh restore.

## Verification performed

- Full suite at `fa7166d`: **1,060 tests, 0 failures**; focused pressure and
  sampling tests **20** OK.
- Native `pressure_probe --continuity-only` at `fa7166d`: PASS, **28/28**
  checks; measured lead/tail and a cleanup gate are included.
  - Sacrificial pressure: workflow pressure-resource-customer-b, 67/67
    attempted, 0 missed/failed, p95 86.88 ms, 7 execution overlaps, 30 s
    lead/tail.
  - Compromised business: workflow pressure-compromised-billing-a, 68/68,
    0 missed/failed, p95 77.50 ms, 8 execution overlaps, 30 s lead/tail.
  - Native CPU/PIDs/tmpfs/OOM effects all true; protected database no sibling
    OOM; same business container recovers with the exact record; fresh restore
    preserves pressure/network and exact record; restored old token denied
    while source token valid.
  - Both fixture projects report zero container/network remainders; a cleanup
  failure forces FAIL.
- The limit actors are recorded separately from the sampled workflows.

## Failed attempts retained

- No native paired trial failed in this component. The one retained trial is
  the PASS. Earlier pressure/probe failures remain in their owning historical
  records. No failed sample is filtered.

## Risks and limitations accepted

- One trial on one WSL2/Docker Desktop host and one fixture set; not the
  owner-frozen acceptance cohort.
- The sampler uses the proposed 1 request/s, 30 s lead/tail, >=60 attempts and
  p95 <=1 s, but this is not a G14/G16 or frozen-capacity claim. The sampler
  summary is retained in the finally path if a native check raises.
- The sacrificial case samples user-b/customer_b while the trap decoy is
  limited; the compromised case samples service-b/billing_a while business-a
  is limited. The actor separation is explicit.
- Runtime DRONA remained offline. Standard-Linux, independent custody, frozen
  acceptance, recording and release remain separate and incomplete.

## Self-review checks

- No secret, credential or private evidence path added to tracked material.
- No enforcement, authorization, TLS, admission, budget or deadline rule was
  weakened; the sampler is measurement only.
- Every scheduled slot and the limit-actor separation are recorded.
- Native cleanup verified zero owned resources; unrelated Docker workloads
  were not touched.
