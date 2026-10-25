## Final pushed-head delta review — Component 18 / GitHub PR17

**Exact final head:** `48dae12eaaf12c83ee42e93cf73f402a4a87482a`
Verified: local `HEAD` = `48dae12e…`; branch `feat/18-runtime-supervisor`; `origin/feat/18-runtime-supervisor` = `48dae12e…`; working tree clean; prior reviewed head `f613108a…` is the direct parent chain (one commit in range).

### Verdict: **APPROVE MERGE** at `48dae12eaaf12c83ee42e93cf73f402a4a87482a` (component-level approval under EA-01; full v1.0 acceptance remains INCOMPLETE)

---

## Delta scope verified

`git diff f613108..48dae12 -- chakravyuh runtime tests policy contracts uv.lock pyproject.toml` = **0 bytes**. Exactly **7 files**: 5 documentation edits, 1 new review record, 1 new unit-retention metadata file. Locked spec/lock-log/amendment/`AGENTS.md`: **untouched**. All 7 pre-existing evidence archives (`.gz` + summary) are byte-identical to the approved head and still hash-match their recorded `sha256`/`raw_sha256`. **My prior source, native-outcome and unit assessment carries forward unchanged** — confirmed, not assumed: I re-ran the hermetic suite at this head (`Ran 194 tests … OK`, 10.5 s; source identical to `271cc66`, which was identical to `f613108`).

## Author corrections — both verified independently

| Correction | Independent check | Result |
|---|---|---|
| Tentative `awaiting 55?` → **103** | Recomputed all journal states from the retained `pr18-full.json.gz` | `requested 703 / denied 500 / awaiting_approval **103** / approved 203 / executing 202 / executed 202 / verified 203 / stale 1`, total 2117 — **the correction is right; the `55?` was my transcription error, and the raw text was preserved rather than silently rewritten** |
| Legacy `product_acceptance: NOT TESTED` vs supervisor `INCOMPLETE` | Read every report | exploratory/full/dispatch-fault/final-scope = `INCOMPLETE`; treasury/broker/session regressions = `NOT TESTED`; both non-passing, and the record correctly says neither is a PASS |

## Findings disposition at this head

| Item | Disposition | Assessment |
|---|---|---|
| NB-1 dependency outage → terminal `stale`, wrong reason | **Retained, not fixed** — `LIMITATIONS.md:327-338`, `Future Work.md:356-362` (FW-18, DEFERRED; PR20) | Correct under EA-01: fails closed, no effect, no false completion. Explicitly stated as a bound, not a resolution |
| NB-2 N1 partially resolved; `dispatched: true` = attempt only; rejection vs unknown conflated | **Retained** — same records; `docs/runtime-supervisor.md:79-84` | Accurate wording; no overclaim of a reason taxonomy |
| NB-3 `stale` missing from state enumeration | **Corrected** — `docs/response-broker.md:18-19` now lists `… approved, stale, executing, executed and verified` | Fixed exactly as requested |
| Obs. 1 repeated `reconcile()` journal growth | **Retained** — `docs/runtime-supervisor.md:85-86`, FW-18 polling/retention item | Concrete follow-up, no cohort claimed |
| Obs. 2 mixed family revoke without outcome label | **Documented** — `docs/runtime-supervisor.md:87-89` | Accurate and appropriately bounded |
| Obs. 3 post-restart re-verification | **Documented** — `docs/runtime-supervisor.md:90-93`: proves currently stopped with blocked access, no second stop executed, no authorization signed for owner repair, historical receipt unchanged | Exactly the distinction I asked for; no new containment claim |
| Obs. 7 component-18 = GitHub PR17 | **Recorded** — `IMPLEMENTATION_PLAN.md:45` (PR #17, PASS with non-blocking findings at `f613108`, final-head review pending) + `docs/evidence/pr18-unit-verification.json` | Link/attribution now present; merged SHA is correctly still open |

**Review record integrity:** `docs/reviews/pr18-independent-review.md:1-89` reproduces my verdict verbatim (verdict line, 3 non-blocking findings, 7 observations, PR17 table, EA-01 section, exact reviewed commit) with severity and wording unsoftened; author text is confined to a separately headed `## Author dispositions` at `:91-120`. Reviewer is named by model ID + "separate OpenCode session" — no false separate GitHub identity.

---

## Remaining bounds, explicitly assessed under EA-01

Still open and **not** claimed as resolved: FW-18 (dependency-outage reason taxonomy, rejected-vs-unknown dispatch distinction, sustained `reconcile()` journal consumption/retention), PR17 N1 partial, O5 mutable target registration and O6 lock-held dependency calls (PR20), incomplete benign admin/Treasury-reader mix and false-decapitation gates (PR22/23), all-instruction crash windows, finite journals, independent custody, standard Linux, live DRONA, and the earlier matched-baseline latency FAIL. Every report keeps `product_acceptance: INCOMPLETE`/`NOT TESTED` and `native_linux`/`independent_custody: NOT TESTED`; no check, denominator, threshold or evidence artifact was changed. Under EA-01 the component's working core is usable for dependent work, and the retained items are availability/reporting quality — not enforcement weakening, not false success.

## Non-blocking / observations

1. **OBSERVATION** — `docs/evidence/pr18-unit-verification.json:3` records `source_revision: "271cc66"` while the reviewed head is `48dae12`; equivalence holds by proof (no source/test delta since `271cc66`), but the file would read better with that explicit equivalence noted. Its `independent_reproduction.head: f613108…` is accurate.
2. **OBSERVATION** — the same file's `raw_log`/`raw_log_sha256` point at `.local/pr18-supervisor/unit-final-head.log`; `.gitignore:26` keeps it private (correct repo practice), so the hash is externally unverifiable by design. The 194-test claim is independently reproducible and I reproduced it at this head.
3. **OBSERVATION (post-merge record, as for PR17 D1/D2)** — after merge, update `IMPLEMENTATION_PLAN.md:45` with the merged SHA, verdict and branch/ref cleanup; nothing in this delta is a source change requiring re-review.

---

**Exact reviewed commit: `48dae12eaaf12c83ee42e93cf73f402a4a87482a`.** Documentation-and-retention-only delta; faithful reviewer record, accurate corrections, all findings either fixed (NB-3) or explicitly recorded with owners and DEFERRED status (NB-1/NB-2/journal/polling), no weakening, no relabelled evidence, no false acceptance claim. **APPROVE MERGE.**
