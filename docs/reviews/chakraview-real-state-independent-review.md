# ChakraView real state — independent review

**Reviewer:** separate reviewer agent (not the author), `chakravyuh-reviewer`,
running the owner-designated OpenRouter model
`openrouter/deepseek/deepseek-v4.1-flash-1017`. Read-only tools; shell, edit,
delegation and network probing denied. The shared owner GitHub account is not
claimed as a separate human reviewer identity.

**Date:** 20 November 2026. **PR:** #105. **Branch:** `feature/chakraview-real-state`.
**Reviewed head:** `32e334234c1c9c0800c1d2994897ebb4c931d7e2`.
**Evidence source:** policy at `a9d4191` (32 browser checks, 40 native, nine
events); model at `0f2ab8a` (26 browser checks, 35 native, eight events).
**Base:** `main` at `af23547` (PR #104 merged).

## Verdict

**PASS** at `32e3342`, after three review rounds. Earlier rounds at `efccde5`
and `33b3839` returned BLOCKED; their records are retained in the review
session. This document records the final verdict and its conditions.

## Round 1 — `efccde5` — BLOCKED

Findings: the proof cards omitted required UI-02 fields and asserted
"Verified" independently of the unsigned record; a missing layer case
disappeared instead of showing UNKNOWN; unknown policy provenance fell back to
DRONA; partial verification hid recorded facts and reasons; the recovery and
stale claims exceeded the browser evidence; records contradicted the final
counts and revisions; the remote card omitted observed facts.

## Round 2 — `33b3839` — BLOCKED

The presentation corrections were not asserted by the browser probe; the
retained-failure count was stale; the L1 card still forward-referenced the
L*-04 facts to package 4; R3/R4/AUD-16 dispositions were missing.

## Round 3 — `32e3342` — PASS

The fixes: proof cards show producer, workload, observed values, packaging time
and an explicit unsigned-index note; the title derives from the aggregate; a
missing record or case shows UNKNOWN; unknown policy provenance stays unknown;
partial verification keeps the recorded stop/continuity facts and shows
`unverified_reasons`; a stale live view labels the recorded outcome as
historical; the remote card shows its observed before/after/process values. The
browser probe asserts the card provenance, aggregate title and remote facts, and
the final policy run passes 32 checks. The records name `a9d4191`/32 policy and
`0f2ab8a`/26 model, list fifteen retained failed attempts, and disclose the
L*-04 display gap, the untested live-fresh recovery and the transient Envoy 503.

## Conditions accepted

- The proof record is an unsigned operator-selected index; the cards say so and
  carry no evidence ID or pin.
- The served partial/failed and unknown-provenance browser assertions are NOT
  TESTED and tracked in `Future Work.md` (AUD-16, review round 4).
- The model browser path was not rerun at the final source.
- The model run predates the strengthened assertions; the policy run covers the
  final UI source.
- G14 and G16 remain failed; the single failing test is AUD-09
  `plan_sha256`, owner-dispositioned to package 5; standard Linux and
  independent custody remain NOT TESTED.

## Non-blocking notes

The stale-after-verified view keeps historical indicators and labels the
outcome; it does not erase the recorded fact. A forward-dated signed event would
read as fresh, but signing authority is local. These are recorded as
limitations, not merge blockers.
