# Layer card facts and clause matrix — self-review

**Author:** implementation agent (self-review; not independent review).
**Date:** 22 November 2026. **Branch:** `feature/complete-layer-proof-cards`.
**Base:** `main` at `8166280`.
**Source head reviewed:** `3e5f80a` (commits `e39ff0a`, `df95d60`, `3e5f80a`). The documentation/evidence commit is
packaging-only. Independent review is recorded separately.

## Scope

Post-Package-6 remediation component 6: complete layer proofs and card facts.
Coverage: PROOF-01–07, UI-RES-05, VAULT-01, REMOTE-01. This is a partial
increment; it does not close the unclaimed clauses.

## Change summary

- `web/app.js`: each L1–L7 proof card renders the required L*-04-style field
  checklist (session/data/event; workload/destination/guard; resource/effect/
  actor/recovery/continuity; descriptor/confinement/lifecycle; eligibility/
  route/world; scope/lifecycle/generation; provenance/event/time/mode/
  integrity). Missing values show `Unknown / not supplied`; they are not
  estimated. The pinned proof record is unchanged.
- `chakravyuh/radar_probe.py`: asserts the L1 and L4 required-field checklists,
  the L4 observed-absence wording, the L5 clause status, the L7 unknown
  verification reference and the unknown label in the served viewer.
- `docs/evidence/layer-clause-matrix.md`: maps all 30 clauses to case/producer
  and status; explicitly keeps L2-02, L4-02 and L5-03 not claimed and 19
  clauses partial.
- Component 5's paired pressure trial supplies L3-03 verified and L3-02
  partial evidence separately.

## Verification performed

- Full suite at `3e5f80a`: **1,060 tests, zero failures**.
- Served policy `review_only`: PASS, 45 browser / 41 native / 9 events,
  Chromium 156.0.8078.4, clean source, zero owned resources.
- Served model `containment`: PASS, 42 browser / 36 native / 8 events, same
  browser, clean source, zero owned resources.
- The first policy probe failed the known transient 503 (native checkpoint
  false); the failed report is retained; the retry passed.
- The new card checks pass for L1, L4, L5 and L7, including the L4
  observed-absence wording and the L7 unknown verification reference.

## Failed attempts retained

1. The first policy browser probe at `e39ff0a` hit one transient 503 in the ordinary
   workflow and failed `native_checkpoint_all_checks_pass`. Retained; the retry
   passed. It is not counted as clean.
2. A later policy probe at `3e5f80a` also hit one transient 503; it is
   retained and the retry passed.
3. No other failed component-6 attempt in this series.

## Risks and limitations accepted

- The pinned seven-layer proof record is historical and was not rerun on this
  source. The matrix uses its recorded observations plus component 5.
- L2-02, L4-02 and L5-03 remain not claimed. A written scope decision or new
  native proof is required.
- Nineteen clauses remain partial. Card fields and separate tests are visible,
  but the full clause is not in the named case.
- The proof index remains unsigned selection metadata. VAULT-01/REMOTE-01
  remain the existing separate cases; the v1.2 reusable-leaf disclosure is
  retained.
- G14/G16, standard-Linux, independent custody, frozen acceptance, recording
  and release remain separate and incomplete.

## Self-review checks

- No secret, credential or private evidence path added to tracked material.
- Missing fields display unknown; no fabricated values or silent pass.
- The historical pinned proof record and release manifest are unchanged.
- The viewer stays read-only; untrusted text remains escaped.
- Native cleanup verified zero owned resources; unrelated Docker workloads
  were not touched.
