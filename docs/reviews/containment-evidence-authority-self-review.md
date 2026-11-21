# Containment evidence and authority — self-review

**Author:** implementation agent (self-review; not independent review).
**Date:** 21 November 2026. **Branch:** `feature/containment-evidence-authority`.
**Base:** `main` at `6e11c20` (PR #107 merged).
**Source head reviewed:** `390410c` (commits `f180c9f`, `7eb46e8`, `065636f`,
`390410c`). The later documentation/evidence commit is packaging-only.
Independent review of the final pushed head is recorded separately.

## Scope

Post-Package-6 remediation component 1: containment evidence and authority.
Coverage: AUD-06, SEC-RES-01 through SEC-RES-05, PR99 R1/R2, and the
current-fixture parts of AUD-08/AUD-15. The component does not claim full V1
acceptance or a frozen demonstration cohort.

## Change summary

- `chakravyuh/threat_radar.py`
  - Re-evaluates the deterministic contain-first predicate from the signed
    Treasury and foothold envelopes and the exact registered target. The
    decision's policy id/version/action/reason/checks/digests must equal the
    fresh evaluation; an extra, missing or non-literal check cannot pass. The
    signed trigger is additionally rejected when it is stale or future-dated
    relative to the observation clock.
  - Binds the selected request, containment target, action, dispatch
    generation, terminal result and ordered broker authority history. The
    first entry must be `requested`; exactly one operator approval must precede
    the first `executing`; additional approval entries are limited to the
    broker's pre-dispatch dependency state; `denied`/`stale` histories and
    ambiguous duplicate terminal states are rejected; later unrelated journal
    events remain valid.
  - Adds a broker-signed journal count/head checkpoint, verifies it against the
    captured chain and retains it in the signed verification facts and viewer
    supporting evidence.
  - Corroborates the claimed terminal checks against captured native facts:
    exact stopped container, zero PID, guard quarantine, registry revocation,
    handle fencing, protected follow-up 403/no record, foothold denial,
    application no longer serving, preserved guard/sibling guards, refused
    substitute targets, pre-approval refusal, and sibling continuity.
  - Keeps analysis attempt, completion, status, mode and live receipt
    verification distinct. Offline mode requires zero provider calls and the
    pinned fixture provider; model mode requires a recommendation that matches
    the selected broker intent; policy mode requires analysis after
    containment.
  - Computes the per-trial signed-order verdict against the already-signed
    prior events **inside `RadarJournal.observe`** and stores a demotion with
    bounded reasons in the signed verification facts. Policy analysis must
    follow the terminal reconciliation; model advice must precede the broker
    proposal. `report()` and the served export therefore cannot disagree with
    the viewer.
  - Validates malformed capture rows, short observation lists and journal
    entries before projection; malformed input projects `unknown` instead of
    raising or becoming success.
- `chakravyuh/response_broker.py`
  - `journal_checkpoint()` signs the current count, head, policy and timestamp.
  - The broker's `scope` stamp now takes precedence over verifier-supplied
    scope text in the verified detail.
- `chakravyuh/exhibition_thirdparty.py`
  - Emits the exact target registration (family, principal, epoch, instance),
    analysis attempt/completion and provider call count, and the broker-signed
    journal checkpoint.
  - Emits model advice before creating the broker proposal. The native model
    run exposed that the previous order could not prove advice precedence.
  - Tightens the offline/ live analysis checks and requires completed analysis
    for the policy-mode post-containment check.

## Verification performed

- `tests.test_threat_radar`: 42 tests, including trigger re-evaluation,
  ordered history, duplicate/fake approvals and terminal states, native
  corroboration, analysis distinctions, malformed input, checkpoint binding,
  model/policy ordering, signed-export demotion and viewer override.
- `tests.test_response_broker`: 10 tests, including broker checkpoint and
  verifier-scope precedence.
- Six focused modules: **103 tests, all OK**.
- Full suite at `390410c`: **1,048 tests, zero failures**.
- Native policy `review_only` at `390410c`: PASS, 34/34 literal-true checks,
  81/81 sampled slots with zero missed/failed, p95 78.51 ms, 16 execution
  overlaps, 30 s lead/tail, boot 90.9 s, cleanup 7.9 s, zero owned resources.
  The signed viewer stream shows all nine stages, verification `verified`,
  trigger mode `policy`, analysis status `analysis_only`, 12 journal entries,
  one operator approval, one terminal verified entry and a verified broker
  checkpoint. No unverified or ordering reasons.
- Native model `containment` at `390410c`: PASS, 29/29 literal-true checks,
  81/81 sampled slots with zero missed/failed, p95 71.51 ms, 17 execution
  overlaps, 30 s lead/tail, boot 92.9 s, cleanup 8.3 s, zero owned resources.
  The signed stream shows `analysis` before `awaiting_approval`/`approved`,
  verification `verified`, trigger mode `model`, selected action
  `stop_instance`, one operator approval, one terminal verified entry and a
  verified checkpoint. No unverified or ordering reasons.
- Both native reports record source revision `390410c`, `source_dirty: false`,
  and empty cleanup inventories.
- A synthetic verification-first capture at `390410c` signs
  `state=unknown`; `report()` and `view()` both show unknown with the bounded
  reason `analysis event is missing from the signed capture`. This directly
  closes the independent reviewer's B1 finding for new captures.

## Independent review finding and fix

Independent review of `d5bb70d` returned **BLOCKED** on B1: the policy/model
ordering verdict was computed only in `view()`, while `report()` retained the
observer-signed `state=verified`. `390410c` moves the verdict into
`RadarJournal.observe` before signing and adds the signed-export regression.
The retained pre-fix `model-observer-4` capture at `7eb46e8` still contains
its original signed `verified` bytes by design; the viewer labels it unknown.
New captures cannot reproduce that split.

## Failed attempts retained

All private reports are under ignored restricted local storage; hashes are in
the redacted evidence record `docs/evidence/containment-evidence-authority.json`.

1. Policy native attempt 1 failed the runner's offline-fixture check because
   the new check read `provider_record` from the Drona output instead of the
   returned provider record. Corrected before commit; report retained.
2. Policy native run at `7eb46e8` hit one transient 503 in the ordinary
   sibling workflow (slot 32 of 87; one failed request). The projection
   correctly produced `unknown`, not verified. The failure is retained and
   is the known REL-01/REL-04 availability class.
3. Model native runs 1–3 failed at fixture startup before any trial:
   world-ingress `EBADF`, then nine internal setup failures spanning
   guard-not-ready, runtime command timeout, Docker exit 1 and remote
   disconnect. Zero owned resources remained. The successful model run after
   the source-order correction passed on its first setup attempt.
4. A model native run at `7eb46e8` before the emission-order fix passed all
   runner checks but the new signed-order check projected `unknown` because
   the analysis event followed the broker proposal. The runner was corrected
   and both paths were rerun.
5. A model native run at `390410c` retained one transient 503 (slot 39 of 80).
   The signed verification was `unknown`, not verified. A retry passed with
   zero failed slots; both attempts are retained.

## Risks and limitations accepted

- The broker checkpoint binds the captured chain to the broker's signed
  count/head at capture time. A stale-but-consistent prefix capture and replay
  are still detected only through the signed capture and the viewer freshness
  state; no independent live broker-tail query is claimed.
- The journal-tail residual and duplicate-authority residual are materially
  closed for the current fixture, but a future adapter or journal format change
  requires the same contract review. AUD-07's broader quarantine claim remains
  open.
- Live provider analysis remains NOT TESTED; runtime DRONA stayed offline with
  zero provider calls. The live-mode branches are covered by focused unit
  doubles only.
- One host and one fixture set were used. Standard-Linux qualification,
  independent evidence custody, frozen acceptance, recording and public release
  remain separate owner gates.
- The model native path required retries for host startup instability and one
  transient 503; the successful run is real, but these are retained as
  environment/availability limitations.
- A doubles-based full-run test for the runner's emission order is still absent;
  the signed-observer regression, focused tests and native model run cover the
  behavior. This remains a test-hardening item, not a success path.

## Self-review checks

- No secret, token, credential or private evidence path was added to tracked
  source, tests, docs or evidence.
- No authorization, approval, revocation, isolation, signature-domain or
  budget rule was weakened.
- No signed historical artifact was rewritten; legacy captures keep their
  recorded display treatment.
- Partial native facts remain visible with `unverified_reasons`; only the
  integrated claim becomes unknown.
- Owned cleanup was verified after every native run; unrelated Docker
  workloads were not touched.
