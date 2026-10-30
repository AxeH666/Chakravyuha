# PR66 V2 — final-head confirmation review (retroactive exact-head review)

**Date:** 30 October 2026
**Repository:** `AxeH666/Chakravyuha` (branch `main`)
**Reviewed heads:**
- branch head (PR66): `f7795be5b2f8e6a287ac2eb4741624d745ba8c10`
- merge commit: `640dd0b5e8b8d40919e52cdb36fd5e7f77f1bb89`
- previously reviewed head: `bf8a24272eec2fc9d9b2acd663a489370a6836e2`

**Reviewer:** `chakravyuh-reviewer` subagent (DeepSeek V4.1 Flash 1017), separate
read-only session. **Not a separate human or GitHub identity.**

**Verdict: PASS** — the exact-head gap is closed; all five invariants hold in the
preserved verification output; no blocking finding.

## 1. Why this record exists

`AGENTS.md` requires independent review of the **exact final pushed head** before
merge. The last recorded PR66 review
([`pr66-final-independent-review.md`](pr66-final-independent-review.md)) reviewed
`bf8a242…` and permitted a closing documentation/evidence/review/ledger-only
commit, but no independent review of `f7795be…` was recorded. `f7795be…` was the
branch head merged as `640dd0b…`. This record is the missing retroactive
exact-head confirmation review. It does not rewrite or re-sign V2 evidence.

The review was performed against the merged repository history. The reviewer
execution environment exposed read/search tools only and could not run Git or
`sha256sum`; the primary engineer therefore ran the reviewer's exact verification
program and preserved the unedited output at
`.local/pr66-final-head-review/commands.txt` (`0600`, ignored/private). The
reviewer assessed that raw output. That dependency is a recorded limitation
(§8), not a claim of independent execution.

## 2. Invariant results

| # | Invariant | Observed | Result |
|---|---|---|---|
| 1 | `640dd0b` is a two-parent merge; `^2 = f7795be`; `f7795be^ = bf8a242`; the closing range is exactly one commit | `Merge pull request #66 from AxeH666/validation/v2-data`; parents `999a8a9…`, `f7795be…`; `640dd0b^2^ = bf8a242…`; range log has one commit | **PASS** |
| 2 | Closing commit `bf8a242..f7795be` is documentation/evidence/review/ledger only; product-source diff empty; cumulative `ad07527..f7795be` docs-only | 3 files (§3); product-path diff empty; cumulative delta 11 docs/evidence/review/ledger paths (§4) | **PASS** |
| 3 | Signed artifact byte-identical at all three revisions; SHA-256 `ed2d1d9e…`; key file SHA-256 `78892450…` | Blob OID `961c9038213a2ed7fbd8dd279a0cf7ea52dd20ac` ×3; artifact SHA-256 `ed2d1d9e8f8e7e97a54fe942179147f94283be5bd37a9852d3cb0f70f264f5d8` ×3; key `788924500d2cb062d35a8c264e061d9beea017bf3331ff3acbea6025a402afe5` ×3 | **PASS** |
| 4 | Closing ledger delta changes only pointer/note fields — no counts, verdicts, case outcomes or artifact hash | Diff touches `final_head_note`, `final_review_pending` (`true`→`false`), adds `final_reviewed_head: bf8a242…`, and appends the final-review path to `observed_evidence_only_delta` | **PASS** |
| 5 | Tree state: only the owner's untracked `priorities.md` | `git status --porcelain` → `?? priorities.md`; `priorities tracked=1` (exit code 1) confirms untracked | **PASS** |

## 3. Exact closing-commit delta

`bf8a24272eec2fc9d9b2acd663a489370a6836e2..f7795be5b2f8e6a287ac2eb4741624d745ba8c10`:

```text
M	docs/evidence/adversarial-validation-v2-verification.json
A	docs/reviews/pr66-final-independent-review.md
M	docs/reviews/pr66-initial-independent-review.md
```

3 files, 57 insertions, 4 deletions. No `chakravyuh/`, `runtime/`, `tests/`,
`policy/`, `contracts/`, `web/`, `pyproject.toml` or `uv.lock` path appears.

## 4. Cumulative evidence delta

`ad07527fec06e120af76094844a28d592861b6ce..f7795be`:

```text
M  Future Work.md
M  IMPLEMENTATION_PLAN.md
M  LIMITATIONS.md
M  docs/adversarial-validation-v2.md
M  docs/evidence/adversarial-validation-v2-data.json
M  docs/evidence/adversarial-validation-v2-signing.pub
M  docs/evidence/adversarial-validation-v2-verification.json
A  docs/reviews/pr66-final-independent-review.md
A  docs/reviews/pr66-initial-independent-review.md
A  docs/reviews/pr66-second-independent-review.md
A  docs/reviews/pr66-third-independent-review.md
```

Documentation/evidence/review/ledger only; the retained cohort source revision
remains `ad07527`.

## 5. Merge first-parent scope (expected, not a finding)

`git diff --name-status 640dd0b^1 640dd0b` lists the whole PR66 branch, as
expected for a GitHub "Merge pull request" commit: the V2 test-only harness
(`chakravyuh/adversarial_v2.py`), fixtures (`runtime/adv_*`,
`runtime/adv-v2-compose.yaml`), tests and docs. This is PR66's declared component
scope and was covered by the substantive review at `bf8a242`. It is **not** the
exact-head gap.

## 6. Ledger delta

`docs/evidence/adversarial-validation-v2-verification.json`:

- `final_head_note` now names `bf8a242…` as the reviewed head and states the
  closing commit scope;
- `final_review_pending`: `true` → `false`;
- `final_reviewed_head` added: `bf8a24272eec2fc9d9b2acd663a489370a6836e2`;
- `observed_evidence_only_delta` gains the final-review path.

No change to `artifact_sha256` (`ed2d1d9e…`), `results`, `cases`, counts, seeds,
verdicts or case outcomes. The record correctly names `bf8a242` as the reviewed
head and does **not** claim `f7795be` was reviewed.

## 7. Findings

| ID | Severity | Finding |
|---|---|---|
| L1 | Low (documentation follow-up) | `final_head_note` asserts as fact that the closing commit "is docs/evidence/review/ledger only" and gives a moving-ref reproduction command ending in `HEAD`. At authoring time the scope was permitted but unverified, and `HEAD` now resolves to a later commit. Recommended follow-up in a future docs change: use a fixed range ending at the reviewed/merged SHA and mark it "must be reconfirmed". No V2 evidence change is required and none is made here. |
| L2 | Low (metadata clarity) | `final_review_pending: false` sits next to `final_reviewed_head: bf8a242…`; read alone the boolean can imply the shipped head was reviewed. This record supplies the missing exact-head attestation; a future ledger schema could add an explicit `closing_head_reviewed` field. |
| I1 | Info | The closing commit edited a prior review record (`pr66-initial-independent-review.md`, one line) rather than appending an erratum; the change is disclosed in the final review and is consistent with the second review's 503/unknown correction. Future remediation should prefer appended errata for review-record provenance. |
| I2 | Info | The signed artifact and key were finalised between `ad07527` and `bf8a242` and were unchanged through `f7795be`/`640dd0b`; that provenance is inherent to the frozen-source/evidence-only design and was within the `bf8a242` review scope. It is not re-opened here. |
| I3 | Info | The owner's `priorities.md` is untracked. Not a defect. |

No security-boundary, authorization/revocation-race, denial-of-service,
privilege-escalation or secret-exposure finding arises from this exact-head
delta. The public-key file is a public key only and the artifact is unchanged and
redacted.

## 8. What this review establishes and does not establish

**Establishes:** the merged branch head is `f7795be`; it is the second parent of
merge `640dd0b`; the closing commit `bf8a242..f7795be` is
documentation/evidence/review/ledger-only; the signed V2 artifact is byte-identical
at `bf8a242`, `f7795be` and `640dd0b` (`961c9038…`, SHA-256 `ed2d1d9e…`); the
public key hash is unchanged (`78892450…`); the closing ledger edit changes only
pointer/note fields; no product source changed in the closing commit.

**Does not establish:** any re-execution of the V2 cohort, signatures or tamper
checks; independent custody or independent evidence storage; standard-Linux
reproduction; any R7 gate change. It also does not cryptographically attest the
provenance of the supplied command output, because the reviewer session could not
execute Git itself. **`product_acceptance` remains NOT TESTED.**

## 9. Merge/record disposition

This review confirms the exact merged head and is committed as a docs-only
review-record remediation. It does not alter any V2 evidence artifact, key or
cohort result. The committing PR head itself requires its own exact-head review
of the final pushed commit before merge.
