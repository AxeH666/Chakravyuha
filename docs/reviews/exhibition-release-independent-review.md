# Independent review — Exhibition MVP closure

Date: 2026-11-10 UTC
Reviewer: separate Codex AI reviewer agent `/root/release_review`, independent of the author agent; same repository/GitHub account, not a separate human or GitHub reviewer identity.
PR: #93
Reviewed exact pushed commit: `078a920a6d9ae525e84a2c691ec6c7338404167f`
Base: `9668bb8f47b424e4f95db7c87cf1ce90643630d4` (main)
Verdict: **PASS for bounded Exhibition MVP closure, with disclosed limitations.**

## Scope and method

Read repository AGENTS.md, relevant locked product/decision sections, complete base-to-head diff, replay and tests, all new/changed release records, referenced historical evidence classifications, signature verifiers, and retained private validation records. Confirmed local HEAD and remote closure ref are the exact reviewed SHA. No tracked source was edited; source remained frozen. No builds, native suites, Docker mutations, paid calls, provider/model changes or publication were performed.

The sole runtime addition is historical read-only replay; the only existing test change creates a restrictive ignored parent needed for portable setup. No defensive enforcement, broker policy, provider settings, locked gate or historical signed artifact changed. Reusing native validation is justified by direct equality of all 49 recorded native source-input hashes to this reviewed source, rather than merely relying on a commit message.

## Findings

No blocking security, correctness, scope or release-claim defect found.

One minor documentation snapshot observation: the committed author validation summary contains the earlier hygiene count of 1370 files / 100960004 bytes. The final added self-review record makes the exact reviewed surface 1371 files / 100964141 bytes. The author’s final scan and this reviewer’s independent scan both include the final file and find zero matches. This is an earlier bounded scan snapshot, not an uncovered credential or blocker; exact-head refresh is retained below and may be quoted in the PR review without changing approved source.

The replay does not contact a provider, start a process/container, or submit historical actions for execution. It calls existing verifiers with expected historical run identities and keys obtained from the reviewed checkout. Native layer/cohort signatures and dashboard pack/embedded receipt verification are separate from the explicitly UNSIGNED_REDACTED_SUMMARY live-provider record. Trust wording correctly avoids independent-custody or fresh-enforcement claims. A committed key is trusted through the reviewed source, not a self-authenticating public audit.

Documentation distinguishes historical OpenRouter live inference, fresh offline fixture/native controls, and recorded replay. Current rehearsal and historical live outcome are scoped to the exact stopped owned container and successful billing sibling. The customer sibling 503 is disclosed. Remote neutralization is access loss with a surviving remote process, and is separately demonstrated in older native/offline proof. Automated approval is accurately called a separate synthetic key; it is not portrayed as human approval. Sarvam does not inherit OpenRouter containment success. Original attempt-216 and attribution regression are explicitly bounded: structured equal-field claims and policy checks do not establish general narrative truth.

Five PNGs were independently visually inspected. No provider credential, private token or personal record was visible. Their historical deterministic family-revocation approval label predates current v3; walkthrough and release report explicitly disclose this and current operator approval requirements. UI UNKNOWN states and historical observations remain visible. Existing screenshots are not current-policy acceptance proof.

No-license-grant wording follows the recorded owner choice; no project license or upstream grant was invented. Every listed Python version/license expression matches installed locked distribution metadata. Runtime upstream attribution is explicitly source-only, with future binary/image notice review separate. This is attribution verification, not a legal certification or authorization to publish.

## Independent checks and corroboration

- Focused hermetic command from release report: **76/76 PASS**, no skips, including retained private attempt-216/217 replays. Log: `.local/exhibition-release/independent-tests.log`.
- Overlapping boundary command from release report: **42/42 PASS**. Counts are not pooled. Log: `.local/exhibition-release/independent-boundary-tests.log`.
- `git diff --check main...HEAD`: clean. Tracked worktree remains clean.
- Verified native private envelope signature for run `a6cfbb616911484e80f6a5910dfb41b9`, source `2bb19aa5e1e45d5d60ea777c1f3daaa1540bf54c`: PASS, OFFLINE_FIXTURE, all 23 checks true. Original SHA256 equals published `0d840069caa27356b427f603f37be1e2824f5721f617e888129adb126fc15f09`. SHA256 of decoded public key matches the published key hash. Every public containment field matches the private signed original; summary omits private details appropriately. Empty setup-errors summary corresponds to no setup-error field in the successful original.
- All 49 recorded native source inputs match reviewed files exactly; aggregate canonical hash equals published `c32a59ff41a67b9eacc399abc2321b8aa701909b43d4bdb24a0d5493e6cef09c`.
- Focused, boundary and corrected clean-clone retained log hashes match the published summary. Clean-clone log supports 11 runnable PASS / 2 private-history skips, frozen offline dependency install and replay; source revision is correctly stated as `87295e5`, not falsely this later documentation head. The first clean-clone setup failure is retained and disclosed. This reviewer did not rerun the clean clone or native demonstration.
- Independently ran the retained bounded hygiene scanner on final source: 1371 tracked files / 100964141 bytes; three configured provider credentials / nine known forms; zero matches in current source or reachable history patches; 108 historical workstation-path files. Output: `.local/exhibition-release/independent-hygiene.json`. Values were never printed. Historical patterns and known-value scans are bounded, not proof of no arbitrary secret. No raw private report or credential has been introduced by the diff.
- Five historical screenshots visually corroborate explicit unknown/acceptance-incomplete states and pre-v3 approval labels, consistent with release disclosures.

## Limitation disposition and merge recommendation

The progress rule permits this closure despite the retained 435.729% latency overhead FAIL, incomplete G17/G18/G19/G20/full V1, missing standard Linux qualification, independent custody/storage and backup qualification, limited L3 memory slice, missing dashboard streams and non-publicly-replayable private live transcript. These are material disclosed limitations, not weakened requirements. Release docs preserve failed attempts, denominators and distinctions between implemented defenses, component demonstrations and full locked acceptance. They do not authorize publishing, deployment or further inference.

**Recommend merge of PR #93 only if its remote head still equals the reviewed SHA above and routine merge-readiness checks remain satisfied.** No source corrections are required by this review. Approval applies only to this exact commit and bounded Exhibition MVP source/evidence candidate; full V1 acceptance remains INCOMPLETE and publication remains separately unauthorized.
