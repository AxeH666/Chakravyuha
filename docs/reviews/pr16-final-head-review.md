## Final pushed-head delta review — component 16

**Verified head:** `d51d4f2d9ded96ec061cc48942190fcb030c1072`
`git rev-parse HEAD` == local `origin/feat/16-poisoned-treasury`; working tree clean. Base `e7a525cd47595f48cde49e14c1483ace1a08a675`. Range now: `842e04e` (code) → `0f1abb5` (prior evidence head) → `d51d4f2` (docs/evidence).

**Delta scope checked:** `git diff --name-only 0f1abb5..d51d4f2` touches only `Future Work.md`, `IMPLEMENTATION_PLAN.md`, `LIMITATIONS.md`, `docs/poisoned-treasury.md`, `docs/reviews/pr16-independent-review.md`, `docs/reviews/pr16-self-review.md`, and the new `docs/evidence/pr16-exploratory-history.json`.
`git diff 0f1abb5..d51d4f2 -- chakravyuh runtime tests policy contracts uv.lock pyproject.toml` is **empty**. No code or test change; prior evidence (`pr16-treasury.json`, router regression/startup reports, PR15 report) is unchanged. **Earlier source assessment carries forward unchanged**: source at `d51d4f2` is identical to the approved `0f1abb5`/`842e04e` code, so the prior PASS-with-non-blocking-findings applies.

---

## Verdict: **APPROVE MERGE** for component 16 at `d51d4f2d9ded96ec061cc48942190fcb030c1072` under EA-01, with bounded known limitations. **No blocking findings.** This is component-level approval, not full v1.0 acceptance.

---

## Delta findings

**D1 — NON-BLOCKING (record completion).** `IMPLEMENTATION_PLAN.md:43` still says “documentation-only follow-up review pending”, and `docs/poisoned-treasury.md:65-68` says the follow-up is “recorded separately.” At this head the delta review is that follow-up; the post-review record update must name `d51d4f2…` and this merge approval. No source change required.

**D2 — OBSERVATION (exploratory evidence custody).** `docs/evidence/pr16-exploratory-history.json:59-62,160-161,222-225,323-324` records raw reports only by private path/hash and describes the runs as “uncommitted implementation; source file hashes are authoritative.” The public summary is internally consistent but not independently verifiable without the private raw files (bounded FW-02 custody). It is honest and does not claim commit reproducibility.

**D3 — OBSERVATION (review-record separation).** `docs/reviews/pr16-independent-review.md:109-119` appends “Author dispositions after this review” to my preserved raw review. The raw text is unaltered and the addition is explicitly labelled author-authored; future readers must keep that distinction.

**D4 — OBSERVATION (summary-level run delta).** The run-2 `source_changes` text (“Added HTTP/database failure handling…”) is a summary; the exact delta is represented by recorded source hashes (`treasury.py` differs run-1→run-2, is identical run-2→final; `treasury_probe.py` differs across all three; `router_lab.py` identical). Consistent with the final 46-check report and the added `matched_baseline…` case.

**D5 — OBSERVATION (carried forward).** Prior observation O5 is unchanged: `docs/evidence/pr16-router-regression.json` is a component PASS carrying one retained concurrent transport error and the known-insufficient single-rollback checks. It remains a bounded EA-01 observation, not a rollback-invariant PASS and not a merge blocker.

---

## Prior findings — resolution in this delta

- **N8 resolved:** `docs/poisoned-treasury.md:60-61` now describes “raw observation/cohort arrays (22 HTTP observations and six concurrent pairs in the final run)”; the committed report indeed has 22 observations and a 6-pair cohort. The “denominators” overclaim is corrected.
- **O1 resolved:** `docs/poisoned-treasury.md:17-19` correctly separates envelope-level lineage from the real-test item’s authorization correlation/operation ID and the synthetic item’s token ID/world version.
- **N6 resolved:** `docs/poisoned-treasury.md` now states `out_of_scope_bytes: 0` is a construction assertion, not an independent measurement, and points to the native marker/schema/receipt evidence.
- **N9 resolved:** `docs/reviews/pr16-self-review.md:32-33` now says the `.openforge/` ignore was an uncommitted working-tree change included by this PR, matching the base/diff.
- **N10 resolved — and my earlier inference corrected:** `docs/reviews/pr16-self-review.md:23-25` and `docs/evidence/pr16-exploratory-history.json` show run-1 **43/43 PASS** and run-2 **45/45 PASS**, not failed 46-check attempts; cases were added between runs. I verified both check sets are all-true, both cleanup blocks are empty, and the run deltas are the concurrent/stopped-world cases and the later matched-baseline case. The dynamic-name shifts are the known N7 issue, not removed checks. I withdraw the earlier “failed exploratory runs” reading.
- **N1/N2/N3/O4 assigned to PR17** before broker reliance: `Future Work.md:322-328` requires `HTTPException` → explicit unknown/503, consistent bearer-whitespace normalisation, incident timestamps/epoch context, and focused failure tests.
- **N4/N5 recorded in LIMITATIONS/FW-18:** `LIMITATIONS.md:251-263` explicitly records honeytoken-driven 8192-event exhaustion and the in-fence/global-lock audit append; `Future Work.md:324-326` assigns per-token log-exhaustion protection and measured revoke latency to deferred FW-18.
- **N7 assigned to PR22/23:** `Future Work.md:326-328` requires stable named cases and explicit cohort counts, without changing or suppressing assertions.
- O2/O3/O5/O6/O7/O8 remain observations; none is a merge blocker.

**Check integrity and secrets:** the delta changes no check, threshold, assertion, or evidence report; the final Treasury report remains 46/46 and the router 42/42, unchanged. A delta scan found no credentials, tokens, private-note markers, PEM material, or password literals; the only “bearer” match is documentation text about normalising bearer whitespace.

---

## Bounded known limitations carried into the merge

- **FW-19 operator rollback ABA/ancestry deferred**: operator-only; component 16 never uses rollback; PR16/17/18 must not automate rollback before the unique-CAS/ancestry fix and healthy-world repeated-rollback tests.
- **FW-18 availability**: 8192-event honeytoken log exhaustion, in-fence/global-rotation-lock audit append, no per-token admission budget, revoke latency unmeasured; the six-pair Treasury cohort does **not** close FW-18/G14/G15.
- **Router regression**: retained Compose startup FAIL with unknown cause; 42 named checks with **1 retained concurrent reader transport error** (14 successful reads); raw stdout private; the 42 checks do not prove every attempt succeeded.
- **Full acceptance remains incomplete**: native Linux **NOT TESTED**, product acceptance **NOT TESTED**, 500 benign sessions/blind distinguishability/deception effectiveness, PR13’s retained legitimate 503 and G16 latency failure, FW-02 independent evidence custody, and the full v1.0 scorecard all remain open.

**Final head: `d51d4f2d9ded96ec061cc48942190fcb030c1072` — component 16 merge approved under EA-01 with the bounded limitations above; no blocking defects; prior source assessment carried forward unchanged.**
