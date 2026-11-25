# CHAKRAVYUH Exhibition MVP Release Report

> Historical release record from 10 November 2026. For the later owner-approved
> PA-29 presentation and the retained availability failure, use the
> [current overview](project-overview.md) and [startup instructions](../README.md#start-here).
> This report retains the evidence and verdict for its original release.

**Outcome: READY WITH DISCLOSED LIMITATIONS for the Exhibition MVP.**
Date: 10 November 2026 (Asia/Kolkata). Full production V1 acceptance remains
**INCOMPLETE**. Publication is not authorized and the repository remains private.
Merge readiness additionally requires the frozen-head independent review recorded
on [PR #93](https://github.com/AxeH666/Chakravyuha/pull/93); a technical validation pass alone is not permission to merge.

## What the MVP does and proves

Seven implemented defensive functions exercise real authorization, isolated
synthetic deception, resource cancellation, network restrictions and monitored
honeytokens in owned Linux containers. Signed evidence is analyzed by DRONA,
whose proposed actions must pass an independent broker and separate approval.
Native verification distinguishes a stopped controlled instance from a remote
process that merely lost protected access. An unaffected sibling is tested.

The release adds presentation/reproduction documentation and a small verifier-based
recorded replay; no new defensive feature, paid call, model change or production
qualification was introduced. [The evidence map](exhibition-walkthrough.md#evidence-and-claim-map)
links each claim to its record and classification.

- **Historical live OpenRouter, attempt 225:** routing review and
  `quarantine_instance` recommended; execution refused before separate synthetic
  operator approval; exact guarded workload stopped and `/billing/b` stayed 200.
  Public evidence is a redacted unsigned summary of the retained private signed
  original, whose hash is published. No new live call was made.
- **Fresh native/offline rehearsal:** all seven layer effects/denials, controlled
  foothold identity, bounded evidence, deterministic attribution, broker/approval,
  exact same-workload stop, revoked access and sibling continuity passed. The
  model response was explicitly **OFFLINE_FIXTURE**, not live inference.
- **Recorded replay:** verifies existing signed seven-layer report, signed cohort
  export and recorded dashboard pack (including embedded producer receipts).
  Works without private state, Docker or network after dependency installation.
- **Wrong-revocation regression:** original private Sarvam attempt-216 replay
  passed: unattributed reuse cannot support `revoke_family`; the merged attribution
  guard rejects it. Portable synthetic regressions also pass. Relationship checks
  cover explicit equal-field claims, not arbitrary narrative truth. DRONA can err.
- **Sarvam:** later attribution improved; its exhibitions have not reproduced
  the OpenRouter containment outcome. Sarvam containment remains unverified.

## Launch and demonstrate

From a clean committed checkout, for the reliable recorded fallback:

```sh
uv sync --frozen
.venv/bin/python -m chakravyuh.exhibition_replay
```

Expected: exit 0, `RECORDED_EVIDENCE_REPLAY`, verified signed historical artifacts,
`fresh_inference: false`, no native execution and zero provider calls.

For real native controls with the synthetic offline model response:

```sh
umask 077
mkdir -p .local/exhibition-release
.venv/bin/python -m chakravyuh.exhibition_live --offline \
  --public-key .local/exhibition-release/native.pub \
  > .local/exhibition-release/native.json
```

Expected: exit 0, signed report with `component_result: PASS`,
`live_drona: OFFLINE_FIXTURE`, `live_provider_calls: 0`, seven layers PASS,
all checks true and empty exact-owned cleanup entries. Use new output names on
subsequent runs to preserve every attempt. No provider variables or credentials
are required. Native cold builds need upstream image access; use the replay when
Docker, network or a provider is unavailable. No replay executes old actions.

[The walkthrough](exhibition-walkthrough.md) gives initial setup, the presentation
sequence, a second-process signature verifier, expected native observations,
cleanup and the optional interactive owner-approval dashboard. The supported
measured environment is WSL2 Ubuntu on Windows 11 with Docker Desktop Linux
containers; standard Linux qualification is NOT TESTED.

## Validation and retained failures

Fresh native run `a6cfbb616911484e80f6a5910dfb41b9` at
`2bb19aa5e1e45d5d60ea777c1f3daaa1540bf54c` passed **23/23 checks**. Signature
verified in a second process. No setup retries/errors occurred. Action
`stop_instance` reached `AGENT_INSTANCE_TERMINATED`, exact same workload,
container stopped, protected request 403, `/billing/b` immediately before/after
and fresh-session 200. `/customers/b`, served by the stopped service, returned
503 and is not counted as unaffected. Exact instance-label and project-label
container/network queries independently found no remaining owned resources.
No unrelated workload was stopped or reconfigured.

[Redacted validation record](evidence/exhibition-release-validation-2026-11-10.json)
contains all checks, native original/key hashes and cleanup results. Raw reports
remain ignored/restrictive local evidence; the redacted summary is not a public
signed native envelope. Defense source inputs remain unchanged by later closure
documentation and the test setup correction.

Focused suites:

```sh
.venv/bin/python -m unittest tests.test_exhibition_replay tests.test_drona_reasoning tests.test_exhibition tests.test_exhibition_live tests.test_exhibition_drona tests.test_exhibition_demo tests.test_response_broker tests.test_guarded_target -v
.venv/bin/python -m unittest tests.test_drona tests.test_response_broker tests.test_supervisor tests.test_treasury tests.test_demo tests.test_exhibition_replay -v
```

Results: **76/76 PASS** (including original private attempt-216/217 and historical
provider replays), and **42/42 PASS**, respectively. Suites overlap and counts
are not pooled. Replay tests prohibit subprocess/network access and reject
tampered signed evidence. Boundary tests cover approval refusal, broker policy,
registered target scope and native stopped-state requirements.

A separate clean clone installed the frozen environment using `uv sync --frozen
--offline` from the existing package cache and replayed without private state.
Its first 13-test portable run retained one error: a broker test assumed ignored
`.local/` existed (two expected private-history skips). The test now creates its
own restrictive parent. The corrected run passed 11 runnable tests with two expected private-history
skips (13 total), and the clone stayed clean; results are in the validation record; private historical tests remain explicitly skipped there.
No failed run was relabeled or deleted.

## Remaining limitations

- **435.729% p95 business-latency overhead:** 35.779 ms protected versus 6.679 ms
  baseline, equal-weight six-workload business measurement, 1,000 samples per
  workload/variant on WSL2/Docker Desktop. Performance target FAIL; optimization
  unfinished. This is a component measurement, not full G16 qualification.
- Docker recovered after the approved restart; the later business probe passed
  44/44 checks. The first post-restart startup failed before observations for
  an unknown reason. This rehearsal does not explain or erase that failure.
- Layer 3 here exercises container memory cancellation, not full Pressure Shield
  acceptance. Missing dashboard streams remain UNKNOWN.
- Automated approval uses a separate synthetic operator key, not a human. The
  interactive owner approval command is separate. Historical screenshots predate
  v3 and do not define current revocation approval policy.
- Signatures verify integrity relative to committed keys; independent key custody,
  external storage/backup qualification and whole-tail rollback protection remain
  separate. The public live-provider summary cannot independently reproduce its
  private transcript; its actual recommendations and limitations are disclosed.
- Standard Linux, complete G17/G18/G19/G20 and full quantitative acceptance remain
  incomplete. Remote access neutralization does not terminate a remote process.

These are disclosed Exhibition MVP limits, not a new development programme.
Locked requirements, thresholds, failed samples and scorecard are unchanged.
[Known limitations](../LIMITATIONS.md) and [deferred requirements](../Future%20Work.md)
retain production follow-up and prerequisites.

## Public-release hygiene and terms

Current tracked files and reachable Git history patches were checked for the
three configured private provider credentials and nine known literal/encoded
forms: **zero matches**. High-signal provider-key and private-key-block patterns
also returned zero matches in tracked files/history patches. No tracked `.key`,
`.pem`, `.env` or database files were found. Five committed screenshots were
visually checked: no credentials or personal records visible. Scanned email
strings are synthetic example-domain test addresses. No raw private provider
report, authentication trace or `.local` directory is added to this candidate.
Final scan counts/hashes are in the validation record. These bounded scans do
not prove the absence of arbitrary unknown secrets or encodings.

108 pre-existing files reference non-secret workstation paths (82 evidence /
provenance records, 26 documentation/source references). They identify historical
local output locations, not credentials or private infrastructure endpoints.
Signed historical payloads are preserved rather than rewritten. New release
materials use repository-relative paths; no sensitive internal target/path was
identified. This is a classified disclosure, not a claim all historical local
path strings were removed. Git author/account identity remains normal repository
provenance; no history rewrite was performed.

Per explicit owner choice, **no project license grant** is provided; no legal
terms were added or silently changed. [Third-party notices](../THIRD_PARTY_NOTICES.md)
record locked Python distribution license metadata and runtime component
attribution. This candidate distributes source and public evidence, not upstream
binary images or provider models. A binary/image redistribution is outside scope.

## Candidate, review and publication boundary

Suggested tag: **`v0.1.0-exhibition-rc1`**. No tag, release, deployment, visibility
change or upload is performed. The release candidate is the clean merged main
commit of [PR #93](https://github.com/AxeH666/Chakravyuha/pull/93); its exact SHA and frozen-head
independent review are recorded on that PR and in the delivery message. Locate
it after merge using `git log -1 --format=%H main`. This avoids embedding an
impossible self-referential commit hash in this report.

Independent review must assess the final pushed head, recorded limitations and
hygiene before merge. Review comments are a separate AI reviewer using the same
repository account, not a separate human/GitHub identity. The source stays frozen
through review. After merge, remove the merged feature branch and confirm clean
local/remote main. Public publishing remains the owner's separate decision.

Substantive independent review: **PASS** at
`078a920a6d9ae525e84a2c691ec6c7338404167f`, separate Codex reviewer agent,
no blocking findings. [Review record](reviews/exhibition-release-independent-review.md).
Final-head confirmation of this documentation-only provenance update and exact
merge candidate SHA are retained on PR #93 before merge. The reviewer independently
repeated 76 focused and 42 overlapping boundary tests and verified all 49 native
input hashes. The final 1,371-file hygiene scan found zero matches; the earlier
1,370-file committed scan snapshot is preserved as such.
