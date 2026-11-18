# Contain-first decision in ChakraView — final independent review

> This is the final-head re-review after the
> [initial independent review at `78aad9e`](contain-first-radar-initial-independent-review.md),
> which was **BLOCKED** on B1 (missing review record) and B2 (the summary panel
> asserted unrecorded facts). The initial record is retained unchanged.

**Reviewer:** separate reviewer agent (not the author), running the PA-09 designated
OpenRouter model `openrouter/deepseek/deepseek-v4.1-flash-1017` (DeepSeek V4.1 Flash
1017). Read-only review tools; shell, edit, delegation and network probing denied.
The shared owner GitHub account is not claimed as a separate human reviewer identity.

**Date:** 18 November 2026. **PR:** #99. **Branch:** `feature/contain-first-radar`.
**Reviewed head:** `cccc56be9740889f140272ce2a0e0540a57221a5`.
**Source/evidence head:** `c7228154caffdf6ac656465bf50786a7d540a095` (fix);
`cccc56b` is the docs/evidence commit. **Base:** `main` at
`80597e4405cf78f809630eb5bb131d3b7e7562ab` (PR #98 merge).

## Head and independence checks

- `.git/HEAD` → `refs/heads/feature/contain-first-radar`;
  `refs/heads/feature/contain-first-radar` = `cccc56b…` (matches the reviewed head).
- `refs/remotes/origin/feature/contain-first-radar` = `cccc56b…`;
  `refs/heads/main` and `refs/remotes/origin/main` = `80597e44…` (matches the base).
- `git ls-remote` was not executable in this reviewer session; the primary engineer
  confirmed the remote head. The local remote-tracking ref, written by the push, also
  equals `cccc56b`.
- The reviewed source is the reflog sequence `78aad9e → 772ed73 → 87e4ee3 → c722815`
  (source fix) `→ cccc56b` (docs/evidence). The primary engineer must confirm
  `git diff --name-status c722815..cccc56b` contains only docs/evidence paths.
- This is independent review, not the author's self-review. The self-review and the
  rebuilt evidence summary were read but not accepted at face value.

## Scope

Re-review of the delta from `78aad9e`: `web/app.js` (gated summary rows),
`chakravyuh/threat_radar.py` (policy projection bindings, neutral unknown title),
`chakravyuh/radar_probe.py` (fresh-view check), `tests/test_threat_radar.py`,
`chakravyuh/exhibition_thirdparty.py` (emit context), the rebuilt
`docs/evidence/contain-first-radar-summary.json`, the new probe/recording artifacts,
and the updated docs/plan/limitations/future-work entries. The base broker policy,
approval rules, evidence domains, `contain_first.py`, native verification and the
default model path were re-checked for drift.

No shell, git, pytest or replay command was executed by this reviewer. I inspected the
head worktree, Git metadata, the retained `.local` captures/results/QA/screenshots and
the committed docs/JSON/PNG artifacts. The primary-executed programs are in the
appendix; their outputs were assessed against the code and artifacts.

## What was verified

### B2 — fail-closed summary panel (fixed)

`web/app.js:174-193` now resolves the latest event per stage, accepts only
`observed`/`approved`/`verified` outcomes (`:175`), and gates every summary row:

- `Decision source` requires an accepted `policy_trigger` or `analysis` event;
  otherwise `Not recorded` (`:184`).
- `Attack setup` requires a recorded foothold event; otherwise `Not recorded` (`:185`).
- `DRONA analysis` requires an `analysis` event; an `unknown` analysis event shows
  `Unverified; text withheld`; otherwise it uses `view.analysis_mode`, with
  `Not recorded` as the fallback (`:187`).
- `DRONA recommendation` requires an accepted analysis event (`:188`).
- `Approval` requires the `approved` event outcome (`:190`).
- `Targeted workload`, `Unrelated workload` and `Verified outcome` require the
  `verification` event outcome to be exactly `verified` (`:191-193`).

The new browser check `radar_probe.py:63-68` reads the summary `<dd>` values on the
fresh page and fails if any contains `Deterministic policy`, `DRONA recommendation`,
`Offline fixture`, `Stopped · pid` or `AGENT_INSTANCE_TERMINATED`; it also requires
`Not recorded` and `Not verified` to be present. It was true in both retained probes.
The fresh view now shows `Not recorded`/`Not verified`; the partial-after-foothold and
failed-after-unknown-verification paths are correct by the same code gates (no policy
or analysis or verification event → not accepted). The reviewed all-pass capture is
unaffected and still displays its recorded facts.

### N1/N2 — projection bindings and neutral title (materially improved)

`threat_radar.py:67-90` now requires:

- `policy_version == contain_first.TRIGGER['version']` (`:83`);
- `foothold_evidence_sha256 == row['foothold_evidence_sha256']` (`:88`);
- a non-empty decision `checks` map with every value `is True` (`:80,89`);
- the existing policy ID, action, family, instance and Treasury-digest equality.

The policy facts now include `checks` (`:76`), and `view()` gives an `unknown`
`policy_trigger` the neutral title `Deterministic trigger not accepted · evidence
mismatch` (`:214-215`). `tests/test_threat_radar.py:91-127` covers tampered policy
version, foothold digest (both directions), failing/empty checks, and the neutral
title. The Treasury digest binding remains the independently computed
`broker.ingest(envelope)` value passed by the emitter.

### Evidence and claim accuracy

- Policy probe at `c722815`: `.local/radar-browser-c3c1249f2860/result.json` — 21/21
  browser checks (including `fresh_view_does_not_assert_unrecorded_facts`), 9 events,
  capture tail `1928dd1a1a9d8ea311dff8e3d6187a05a11205354d1df011440374a84eb6fd46`,
  35 native checks, source `c722815`. The capture checkpoint
  (`.local/radar-606f6d2550de/capture/checkpoint.json`) has the same count/head and
  incident `16b8f085…`.
- Model probe at `c722815`: `.local/radar-browser-72d9d485a96b/result.json` — 19/19
  browser checks, 8 events, capture tail `3908398b…`, 30 native checks, source
  `c722815`. The default model mode is unchanged.
- Literal checks in the new policy capture confirmed the policy ID
  `f032cfa4…`, the 25 all-true policy checks, the foothold digest, the pre-approval
  denial (`executed:false`, `awaiting_approval`), the synthetic approval, the offline
  review-only recommendation, the exact `stopped` state (`running:false`, `pid:0`,
  `status:exited`), the sibling HTTP 200/running container, the
  `AGENT_INSTANCE_TERMINATED` outcome and the source revision `c722815`.
- The rebuilt summary (`docs/evidence/contain-first-radar-summary.json`) includes
  `model_mode_regression` (`:82-110`), an explicit `provenance` note (`:210-214`) that
  `source_dirty`, `trigger_to_verified_ms` and the native check list come from the raw
  report rather than the signed capture, the new recording (`:215-243`), and the
  policy checks (`:161-188`). The numbers match the probe/recording artifacts and the
  docs (`15,847.243 ms` probe, `34,397.333 ms` recording, 21/21, 19/19, 35/30,
  195.166 s, SHA-256 `868cab…`).
- Recording QA `.local/contain-first-recording/qa/verification.json`: 20/20 checks,
  exact nine-event order, `verification_state: verified` (`:90`), 35/35 native, exact
  stop, sibling 200/running, offline mode, zero live calls, cleanup zero, verdict PASS.
  The recording capture checkpoint is `5fa7ed7d…` (count 9, incident `c92507d0…`),
  matching the QA. The video itself is presentation evidence and was not independently
  decoded by this reviewer.
- The rebuilt summary's redaction claim holds for the published fields: policy check
  names/booleans, commit IDs and SHA-256 aliases only; no tokens, container/family/
  operation IDs, nonces or evidence IDs appear. The private paths contain no secrets.
- The retained failed recording attempt (`prepare2.log`, `record2.log`,
  `session-1f17d791`) failed `all_source_inputs_unchanged` at the paused preparation
  and is correctly not presented as evidence.

### Security boundary — unchanged

- No change to `policy/`, `contracts/`, `chakravyuh/response_broker.py`,
  `chakravyuh/contain_first.py` or `chakravyuh/evidence.py` is claimed or visible; the
  change is a read-only projection, a display panel, probe checks and tests.
- No AI agent, no paid model call: policy and model probes report
  `live_provider_calls: 0`; the analysis is the labelled offline fixture.
- Default `--trigger model` remains the default in
  `exhibition_thirdparty.py:884-890`, `radar_demo.py:50-53` and
  `radar_probe.py:149`; model-mode 19/19/30/30 was re-run at `c722815`.
- Replay still refuses `--trigger`/`--analysis-fixture`
  (`radar_demo.py:59-61`), and refuses replay with a live root.
- The dashboard account remains `viewer` (`radar_demo.py:23-25`);
  `operator_api.py:228` refuses `approve`/`execute` to non-operators, and
  `tests/test_threat_radar.py:156-158` asserts `/execute` is refused.
- The broker still validates the stored evidence and registered instance; the
  trigger still only proposes; the operator signature is still required.

## Findings

### Blocking findings

**None.** B1's initial record is committed, and the final record (this file) is the
required publication artifact. B2 is fixed in the panel and covered by the retained
fresh-view browser check. No blocking security-boundary or correctness defect was
found.

### Non-blocking findings (retained, do not block this component)

| ID | Finding | Disposition |
|----|---------|-------------|
| R1 | The `foothold_evidence_sha256` projection check (`threat_radar.py:88`) compares the decision's digest with `row['foothold_evidence_sha256']`, but the only producer (`exhibition_thirdparty.py:590-591`) passes the decision's own value. It rejects a mismatched caller (tested at `tests/test_threat_radar.py:106,114-115`) but does not independently bind the decision to the signed foothold envelope. | Pass `contain_first.digest(foothold_envelope)` (or the analysis-stage envelope digest) in the emit row and compare that, or state in the plan/self-review that the check is internal consistency. |
| R2 | The policy projection accepts any non-empty all-true `checks` map (`threat_radar.py:80,89`); the test's decision uses only two checks (`tests/test_threat_radar.py:97`). A truncated map from a future caller would pass. | Require the exact check set/count, or document that the decision object is trusted beyond the equality checks. |
| R3 | `web/app.js:184` falls back to `accepted(analysisEvent) ? 'DRONA recommendation'` when a `policy_trigger` event exists but is `unknown`. In a policy run with an inconsistent policy row and an accepted analysis event, the panel would attribute the decision to DRONA. Unreachable through the current producer (an inconsistent row is a future/buggy caller). | Use an explicit trigger/mode signal rather than the presence of an analysis event; or label the fallback as unknown. |
| R4 | The new negative check exercises only the fresh (no-event) view (`radar_probe.py:63-68`); the partial-after-foothold and failed-after-unknown-verification paths are correct by code inspection but not exercised by a retained browser/unit test. | Add a partial/failed probe case or a view-level assertion if feasible. |
| R5 | The private `verify_video.py` still hardcodes `signed_capture_verified: True` (`:73,155`), and its raw-report lookup is `D/'prepare.log'` (`:136`), which currently holds an older `a7fb3dd` report; the final recording's raw report is `prepare3.log` (source `c722815`). The QA's capture-derived checks and `verification_state` are correct; the `report_*` fields cannot be re-derived from the retained paths. | Parameterise the log per session or record the exact raw-report path in the summary. |
| R6 | `Future Work.md`'s "Contain-first ChakraView" section (`:2191-2219`) does not carry the prior review's N3/N5/N6/N8/N9 with status/prerequisite; they remain in the initial review record only. This does not affect the source, but the repository rule asks for deferred items in `Future Work.md`. | Add the five entries, or explicitly record that the initial review table is the deferred register. |
| R7 | The recording overlay (`browser.py:49,84`) still asserts "DECISION: DETERMINISTIC POLICY … APPROVAL: SIMULATED" at the baseline frame before those events exist, and the baseline frame contains a Chrome "Save password?" dialog. The video is presentation-only; the signed capture is the security evidence. | Label the caption as the run mode/plan or update it as events arrive; re-shoot only if a clean presentation is required. |
| R8 | The model-mode capture `.local/radar-878141b93fa1` is discoverable from the probe result but not listed in `private_artifacts`; only the browser result directory is listed. | Add the capture/checkpoint paths for symmetry. |
| R9 | "No signed source schema changed" remains scoped to the Treasury/broker/foothold domains; the radar's own signed event vocabulary gains a stage, and a verifier pinned to the previous `STAGES` predicate would reject a new capture's report. The change is additive. | Document the compatibility or version the radar source predicate. |
| R10 | The `policy_trigger` facts now include `checks` (`threat_radar.py:76`), but `docs/chakraview-threat-radar.md:211-215` describes only the policy fields; the new fact is visible in the JSON detail and summary but not in the doc list. | Minor documentation completeness. |

## Disposition of documented bounded limitations

The documented limits are accurate and not used to excuse a failed gate: declared
controlled foothold, synthetic local operator key, runner-relayed Treasury request,
labelled offline `review_only` fixture with zero provider calls, non-reversible
exact-workload stop, live+policy deferred (`Future Work.md:2195-2200`), standard
Linux/custody NOT TESTED, and full V1 INCOMPLETE. The retained failed recording
attempt is explicitly excluded from evidence. None of the non-blocking residuals
above affects the broker/approval/evidence-domain/native-verification boundary.

## Verdict

**PASS** at `cccc56be9740889f140272ce2a0e0540a57221a5` for the source/evidence at
`c7228154caffdf6ac656465bf50786a7d540a095`. No blocking defect remains.

Publication/merge conditions (mechanics, not defects):

1. Commit this record verbatim; the link at `docs/README.md:170` then resolves. The
   commit must be docs-only; any source change after `c722815` invalidates the
   evidence (`web/app.js` is in `exhibition_thirdparty.SOURCE`) and requires a fresh
   native/browser run and re-review.
2. Confirm `git diff --name-status c722815..cccc56b` is docs/evidence only, and
   `git diff --name-status 80597e4..cccc56b` matches the PR file list; confirm
   `git diff 80597e4..cccc56b -- policy contracts chakravyuh/response_broker.py
   chakravyuh/contain_first.py chakravyuh/evidence.py` is empty.
3. Confirm `git ls-remote origin refs/heads/feature/contain-first-radar` is
   `cccc56b` (the primary engineer confirmed; the reviewer's local tracking ref matches).
4. Primary-executed tests: focused 46/46; related 65/65; full suite 942 with only the
   pre-existing `tests/test_adversarial_v1.py:465-471` plan-binding failure, which is
   unrelated and recorded in `Future Work.md:1979-1989`.

## Appendix — primary-executed verification (reported)

```sh
cd /home/axehe/chakravyuha
git rev-parse HEAD
git ls-remote origin refs/heads/feature/contain-first-radar refs/heads/main
git diff --name-status 80597e4..cccc56b
git diff --name-status c722815..cccc56b
git diff 80597e4..cccc56b -- policy contracts chakravyuh/response_broker.py \
  chakravyuh/contain_first.py chakravyuh/evidence.py

.venv/bin/python -m unittest tests.test_threat_radar tests.test_exhibition_thirdparty tests.test_contain_first
.venv/bin/python -m unittest tests.test_dashboard tests.test_exhibition tests.test_exhibition_demo \
  tests.test_exhibition_drona tests.test_exhibition_live tests.test_exhibition_replay \
  tests.test_response_broker tests.test_drona
.venv/bin/python -m unittest tests.test_adversarial_v1.AdversarialV1Tests.test_committed_artifact_binds_contract_and_plan
.venv/bin/python -m unittest discover -s tests -t .
```

Replay evidence retained by the primary engineer: policy probe 21/21 and 9 events
(tail `1928dd1a…`), model probe 19/19 and 8 events (tail `3908398b…`), recording 20/20
(tail `5fa7ed7d…`, video SHA-256 `868cab…`). This reviewer did not execute the replay;
the probe's `ui_markers_equal_verified_event_digests` and
`native_checkpoint_all_checks_pass` checks and the matching capture checkpoints are the
substitute evidence, and they are consistent with the code and summary.
