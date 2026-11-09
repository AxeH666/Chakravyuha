# PR #89 self-review — DRONA high-vs-none live comparison evidence

**Author:** implementing agent. **Date:** 9 November 2026. **Scope:** the
redacted evidence and records for the PA-26 live comparison at source
`09f048d`. No code changed.

This is the author's self-review, not independent review.

## What was run

- 12 paid Sarvam calls: six fixed scenarios under `reasoning_effort: high` and
  six under `none`, each with a fresh ledger and signed report.
- Both runs used 4096 completion tokens, a 60 s deadline, a $0.009 reservation
  and a $0.054 limit; the existing Sarvam config, fingerprint, ledger and
  attempt-217 evidence were untouched.
- No retry; two high-reasoning scenarios returned `finish_reason: length` and
  are retained as `analysis_unavailable`.

## Checks

1. **Signed reports verify** with their public keys; `source_unchanged: True`
   for both runs.
2. **Ledgers:** 6 attempts each, $0.054 reserved each, no halt, no pending
   attempt.
3. **Redaction:** the published evidence contains no raw family, instance,
   correlation or principal value and no API key. It contains scenario IDs,
   evidence hashes, report/config/public-key hashes, private report paths,
   provider usage figures, ledger and spending snapshots, author-written
   summaries, and the interpretation/limitations text; the private signed
   reports and ledgers remain in the ignored `.local/drona/` roots.
4. **Spending:** 12 calls, $0.108 reserved, $0.015522 usage-based, within the
   $0.12 authorization.
5. **Honest result:** high reasoning completed 4/6, produced fewer supported
   claims and was slower/costlier; the 4096-token truncation is stated as a
   confound, not hidden.
6. **Acceptance:** formal G18/G19/G20 and full V1 remain INCOMPLETE; no
   containment was requested or exercised.

## Known limits

- Six synthetic scenarios are a diagnostic, not the 210-case cohort.
- The high-reasoning result is confounded by the 4096-token budget; a fair
  high-budget run needs new owner authorization.
- Billing is provider-reported, not independently verified.

## Verdict

No blocking self-review finding. Ready for independent review at the pushed
head.

## Post-review correction

Independent review of `f25ee71` returned BLOCKED on one factual inaccuracy: the
evidence and records said both truncated high-reasoning scenarios returned
`content: null`. The retained receipt shows `unattributed_reuse` returned
`content: null`, while `confirmed_incident` returned truncated JSON that failed
validation. The three locations were corrected, and the evidence now notes that
`narrative_summary` is author-written and that empty claim/action arrays on
unavailable rows mean no verified analysis. The numeric evidence is unchanged.
This requires a fresh review of the corrected head.

## Review trail

All independent reviews were performed by a separate `general` agent; the
designated `chakravyuh-reviewer` is unavailable per PA-23. The author is the
implementing agent and did not review its own change.

- `f25ee71` — independent review (separate `general` agent) BLOCKED on the
  `content: null` misstatement for `confirmed_incident`; corrected at
  `50bd325`.
- `50bd325` — independent review (separate `general` agent) APPROVE WITH
  NON-BLOCKING (0 blocking). The reviewer confirmed the corrected truncation
  description matches the retained receipts, the evidence matches the signed
  reports/ledgers, redaction holds, and spending is within authorization.
- `247fedb` — independent review (separate `general` agent) APPROVE WITH
  NON-BLOCKING (0 blocking) after the author distinguished reasoning tokens
  from truncated output, relabelled the truncation count as analysis errors,
  corrected the self-review and historical setup note.
- `a6cffcc` — independent review (separate `general` agent) APPROVE WITH
  NON-BLOCKING (0 blocking). The reviewer verified all 12 `reasoning_tokens`
  values against the retained receipts, confirmed the evidence matches the
  signed reports/ledgers, redaction and spending, and the truncation confound.
  Six documentation-precision findings were raised, none blocking.
- Final head — author addressed the six non-blocking findings: completed the
  review trail with reviewer identity and verdicts, broadened the redaction
  list, corrected the foothold overgeneralization, clarified the
  `reasoning_tokens` provenance and empty-array note, and fixed the foothold
  family-reference wording. Numeric evidence is unchanged; a final
  confirmation review is required at this head.
