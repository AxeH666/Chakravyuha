# Layer card facts and clause matrix — independent review

**Reviewer:** `chakravyuh-reviewer` agent sessions (not a human and not a
separate GitHub identity). **Date:** 22 November 2026. **PR:** #113.
**Base:** `main` at `8166280`. **Reviewed source:** `3e5f80a`.
**Final reviewed head:** `1a48014ccc04cab139de0c41fa86d52d28ca9b8e`.

## Verdict

**PASS** at `1a48014`, after two BLOCKED rounds. The bounded partial increment
is accepted: **8 verified / 19 partial / 3 not claimed**. Merge does not close
the 19 partial or 3 not-claimed clauses, and does not claim G14/G16,
independent custody, standard-Linux, the frozen cohort, recording or release.

## Rounds

1. `cc3f97d` — BLOCKED: L5-01 was promoted while the matrix said partial;
   L4 reproduced the corrected "denied egress" reading; L7 fabricated a
   verification reference from packaging status; UI-RES-05 wording overclaimed
   the checklist; matrix counts and partial references were inconsistent.
2. `817d88c` — BLOCKED: records still advertised 12 verified/15 partial in the
   index, Future Work and evidence limits; the evidence JSON stated two
   partial counts and two probe sources; the self-review model count was stale.
3. `1a48014` — PASS: L3-02 was correctly moved to **partial** because the
   paired pressure trial is one unfrozen trial and the clause requires an
   approved frozen envelope. Totals reconciled to 8 verified / 19 partial / 3
   not claimed. Card clause-status lines, L4 absence wording, L7 unknown
   verification reference, retained failed probes and pinned-record hash were
   checked. Pinned proof record remains `4e8c6110…`.

## Non-blocking residuals

- No automated test parses the matrix/JSON/card map and asserts the 8/19/3
  counts; only L5/L7 served strings are asserted.
- Some prose still says "Component 5 supplies L3-02/L3-03" without restating
  that L3-02 is partial.
- The self-review cites the tested source rather than the final docs head.
- The proof index remains unsigned selection metadata.

## Merge boundary

Merged only at `1a48014`. The owner-approved progress rule permits the
bounded partial increment; the component-6 "complete layer proofs" done
condition is **not** met. L2-02, L4-02 and L5-03 remain not claimed; 19 clauses
remain partial; UI-RES-05 remains partial.
