# Contain-first decision in ChakraView — initial independent review

> This is the initial independent review at `78aad9e`. It was **BLOCKED** on B1
> (missing review record) and B2 (the summary panel asserted unrecorded facts).
> The final-head review after the corrections is
> [contain-first-radar-independent-review.md](contain-first-radar-independent-review.md).

**Reviewer:** separate reviewer agent (not the author), running the PA-09 designated
OpenRouter model `openrouter/deepseek/deepseek-v4.1-flash-1017` (DeepSeek V4.1 Flash
1017). Read-only review tools; shell, edit, delegation and network probing denied.
The shared owner GitHub account is not claimed as a separate human reviewer identity.

**Date:** 18 November 2026. **PR:** #99. **Branch:** `feature/contain-first-radar`.
**Reviewed head:** `78aad9e96ef3778662531dff9a7865e8f3af1ab6`.
**Base:** `main` at `80597e4405cf78f809630eb5bb131d3b7e7562ab` (PR #98 merge).

## Head and independence checks

- `.git/HEAD` → `refs/heads/feature/contain-first-radar`;
  `.git/refs/heads/feature/contain-first-radar` = `78aad9e9…` (matches the reviewed head).
- `.git/refs/remotes/origin/feature/contain-first-radar` = `78aad9e9…`;
  `refs/heads/main` and `refs/remotes/origin/main` = `80597e44…` (matches the stated base).
  `.git/packed-refs` is stale (`main` at `5e5ad52`); the loose refs are authoritative.
- `git ls-remote` was **not** executed (shell/network denied). The remote-tracking ref was
  written by the push and matches the head; this must be confirmed live before merge.
- This is independent review, not the author's self-review. The author's
  `docs/reviews/contain-first-radar-self-review.md` and evidence summary were read but not
  accepted at face value.

## Scope and method

Reviewed at `78aad9e`: `chakravyuh/threat_radar.py` (new `policy_trigger` stage/projection,
sibling container facts), `chakravyuh/exhibition_thirdparty.py` (policy-mode emit),
`chakravyuh/radar_demo.py` (`--trigger`/`--analysis-fixture`, replay refusal),
`chakravyuh/radar_probe.py` (policy-mode checks), `web/app.js` (radar panel), `tests/test_threat_radar.py`,
and the docs/evidence listed in the PR brief.

No shell, git, pytest or replay command was executed in this session. I inspected the head
worktree, Git metadata, the retained `.local` captures/QA/screenshots, and the committed
docs/JSON/PNG artifacts. The mechanical programs the reviewer would have run are in the
appendix; they must be executed by the primary engineer and returned for confirmation.

## Verdict

**BLOCKED at `78aad9e96ef3778662531dff9a7865e8f3af1ab6`. Do not merge.**

No blocking defect was found in the broker policy, approval requirement, evidence domains,
signed source envelopes or native-verification path. The blockers are one missing review
artifact/broken-link gate (B1) and one claim-integrity defect in the new radar summary (B2).
B2 is latent on failed/partial captures and does not falsify the reviewed all-pass run, but
it defeats the documented fail-closed presentation guarantee.

## Blocking findings

### B1 — The independent-review record is missing and two committed links are broken

`docs/README.md:170` and `docs/chakraview-threat-radar.md:251` link to
`docs/reviews/contain-first-radar-independent-review.md`, and `IMPLEMENTATION_PLAN.md:2848`
cites it, but the file does not exist at the reviewed head (`docs/reviews/` contains only
`contain-first-radar-self-review.md`). This is a broken documentation link and a missing
merge gate. The reviewer's edit tools are denied, so this record must be committed verbatim
by the primary engineer. If B2 changes source, this record must be updated and the final
head re-reviewed; approval of `78aad9e` is not approval of a later head.

### B2 — The radar summary panel asserts facts that were never recorded, or that the projection recorded as `unknown`

`web/app.js:175-190` derives every summary row from `event.facts` without checking that the
event exists or that its recorded `state`/`outcome` is the accepting value:

- `web/app.js:181`: `policy ? 'Deterministic policy · ' + … : 'DRONA recommendation'`.
  A fresh launch, a partial capture, or a failed run with no policy event displays
  "DRONA recommendation" even though no DRONA decision/recommendation was recorded.
- `web/app.js:184`: `analysis?.analysis.mode==='LIVE_PROVIDER' ? … : 'Offline fixture (no model call)'`.
  With no `analysis` event at all (every launch before the first analysis; any failure before
  `analysis`), the panel asserts an offline fixture analysis that never ran.
- `web/app.js:188,190`: `stopped.running===false ? 'Stopped · pid …'` and
  `verification?.outcome || 'Not verified'`. The code takes `.facts` from
  `threat_radar.py:119-132` even when the projection has set the event `state='unknown'`, so a
  failed verification still shows "Stopped · pid 0 · exited" and
  "Verified outcome: AGENT_INSTANCE_TERMINATED".
- `web/app.js:181` does the same for a `policy_trigger` event that
  `threat_radar.py:79-85` recorded as `unknown`: the summary still says
  "Deterministic policy · contain-first-verified-native-compromise", and the event title
  `threat_radar.py:27` still says "Deterministic trigger qualified · exact workload".

This contradicts `docs/chakraview-threat-radar.md:80-82` (missing/modified data removes
claims) and `:215-228` ("Verified outcome … only when the native stop and broker verification
checks pass"). It is not covered by any documented limitation. The negative path is untested:
`radar_probe.py:62` only checks that no marker is drawn at start-up, and
`tests/test_threat_radar.py:91-113` exercises `projection`, never the panel.

Required correction: gate each row on event existence and on `outcome` (`observed`/`verified`
as appropriate), show "Not recorded"/"Not verified" otherwise, and make the unknown
`policy_trigger` title neutral. Add a probe/browser check for a fresh or partial view (no
"Deterministic policy"/"DRONA recommendation"/"Offline fixture"/"Controlled declared foothold"
before the corresponding event is recorded). Because `web/app.js` is in
`exhibition_thirdparty.SOURCE` (`exhibition_thirdparty.py:73-74`), a source fix requires a
fresh native/browser run at the fixed head and a refreshed evidence summary.

## Non-blocking findings

| ID | Finding | Disposition |
|----|---------|-------------|
| N1 | `foothold_evidence_sha256` is carried in the policy facts and the emit row (`exhibition_thirdparty.py:585-591`) but never bound: `threat_radar.py:72-84` compares only `treasury_evidence_id` to `row['treasury_evidence_id']` and ignores `row['foothold_evidence_sha256']`. A wrong foothold digest is recorded `observed`. `tests/test_threat_radar.py:91-108` includes the field but has no tamper case. | Bind it to an independently computed foothold digest, or drop the unused row value and state the limit. |
| N2 | The projection ignores the decision's own `checks` and `policy_version`; a `qualifies: True` with failing recorded checks would still display `observed`. Unreachable through `contain_first.evaluate` today, but the projection is the defense-in-depth layer. | Require `all(checks.values())` and the version match, or document that the decision is trusted verbatim. |
| N3 | The signed `policy_trigger` is the runner/observer asserting the decision, not a separately signed policy artifact; the capture cannot distinguish a genuine `contain_first.evaluate` call from a fabricated decision by the same observer. | Consistent with PR #98 N2/N10; keep deferred and state it. |
| N4 | Private `.local/contain-first-recording/verify_video.py:73` hardcodes `signed_capture_verified=True`, and its `target_stopped`/`verified_outcome` predicates (`:162-169`) do not require the `verification` event state to be `verified`. The retained 20/20 includes a constant and would pass for a capture whose verification projection is `unknown`. The recording capture's state is `verified` (`qa/verification.json:143`), so this run's claim holds, but the verifier is fail-open. | Assert the state and recompute the head; do not label it. |
| N5 | No hermetic test covers the new emitter block (order/row shape) or the replay-flag refusal; only the native/browser probe does. PR #98 N9 already records the missing runner policy-branch test. | Add a focused test if feasible. |
| N6 | `radar_demo --trigger policy --live-root …` is accepted (`radar_demo.py:45,79-80`), so "This mode makes no provider call" (`docs/chakraview-threat-radar.md:198-200`) is true only for the documented command. The live+policy combination is deferred in `Future Work.md:2195-2200` but not stated at the flag. | State it, or require `--analysis-fixture review_only` with `--trigger policy`. |
| N7 | The model-mode regression (18/18 browser, 30/30 native at `a7fb3dd`) is retained at `.local/radar-browser-9d52c52666c7/result.json` and `.local/radar-6bef9aad8ece`, but is absent from the summary's `private_artifacts`. | Add it for provenance. |
| N8 | The recording overlay (`.local/contain-first-recording/browser.py:49,84`) asserts "DECISION: DETERMINISTIC POLICY … APPROVAL: SIMULATED" from the baseline frame before either event exists. The video is presentation-only, but a clipped video would assert an unrecorded decision. | Label it as run mode/plan, or update it as events arrive. |
| N9 | "No … signed source schema changed" is accurate for the Treasury/broker/foothold domains, but the radar's own signed event vocabulary gains a stage; a verifier pinned to the previous `STAGES` predicate would reject a new capture's report. Additive only. | Document the compatibility or version the radar source predicate. |
| N10 | `docs/README.md:62` still names Fireworks per PA-04; PA-09 changed the route to OpenRouter. Pre-existing, but this PR edits the same file. | Correct when convenient. |
| N11 | Count inconsistencies: `docs/chakraview-threat-radar.md:70` says "eight measured boundaries" while the policy path records nine; `docs/README.md:168` says "one native policy-triggered run" while two are retained (probe incident `b54755c5…`, recording incident `7ec9ad0e…`). | Correct both counts. |
| N12 | `source_dirty:false` and `trigger_to_verified_ms` appear in the committed summary but are not in the signed capture (the finished projection omits both; `trigger_to_verified_ms` is excluded by the verification whitelist). They exist only in the private raw reports, which the summary does not cite. | State the provenance or add them to the signed facts. |
| N13 | `docs/chakraview-threat-radar.md:221` says the panel shows "the pre-approval refusal and its recorded state"; the panel (`web/app.js:186`) shows the stage title and "blocked", not the broker's `state_after_unsanctioned_execute` (`awaiting_approval`), which is only in the JSON detail. | Minor wording. |

## Requirement-by-requirement result

1. **Security boundary — PASS with N9.** No broker policy, approval requirement, evidence
   domain, signed Treasury/broker/foothold envelope or native-verification change. No AI
   agent, no paid model call, no new execution path. The radar account is `viewer`
   (`radar_demo.py:23-25`); `operator_api.py:228` refuses `approve`/`execute` to non-operators,
   and `tests/test_threat_radar.py:142-144` asserts `/execute` is refused. `--trigger model`
   remains the default in `exhibition_thirdparty.py:884-890`, `radar_demo.py:50-53` and
   `radar_probe.py:143`; the model-mode probe at `a7fb3dd` retained 18/18 browser and 30/30
   native checks. Replay rejects `--trigger`/`--analysis-fixture` (`radar_demo.py:60-61`).
2. **Fail-closed projection — PASS at the event layer, with N1/N2 and B2 at the UI layer.**
   Tampered policy ID, action, `qualifies`, family, instance or Treasury digest returns
   `unknown` (`threat_radar.py:79-85`; `tests/test_threat_radar.py:102-108`). Verification
   requires success, all checks true, `broker_state=='verified'`,
   `outcome=='AGENT_INSTANCE_TERMINATED'`, `runtime_stopped`, `guard_quarantined`,
   `stopped.running is False` and `pid==0` (`threat_radar.py:119-132`; test `:82-89`).
   `AGENT_INSTANCE_TERMINATED` therefore cannot appear in a signed `verified` event without
   the native stop and broker verification. The foothold digest is unbound (N1) and the UI
   bypasses the verdict (B2).
3. **Claim accuracy — PARTIAL.** The reviewed all-pass capture's displayed facts match the
   code and summary (see "Evidence checked"). The summary's own verdict is correctly scoped
   to the component and explicitly denies production automatic containment, human approval,
   a detected exploit, a live model call and V1 acceptance (`summary:51-61,180-183`). B2 and
   N11/N12 limit the general claim; they do not make the reviewed run false.
4. **Tests — NOT RUN by this reviewer (tool boundary).** Static denominators are consistent:
   focused `13 + 21 + 12 = 46`; related `test_dashboard 3 + test_exhibition 7 +
   test_exhibition_demo 2 + test_exhibition_drona 1 + test_exhibition_live 35 +
   test_exhibition_replay 2 + test_response_broker 8 + test_drona 7 = 65`; the new
   `test_policy_trigger…` makes 942 from the 941 recorded for PR #98. The pre-existing failure
   `tests/test_adversarial_v1.py:465-471` hashes `contracts/adversarial-validation-v1.json`
   and `docs/adversarial-validation-plan.md`, neither touched by this PR; it is documented in
   `Future Work.md:1979-1989` and is unrelated. The new UI path has no negative test (B2).
5. **Hygiene — PASS except B1.** No secrets found in the new code, docs or summary; `.local/`
   is ignored (`.gitignore:26`); the redaction claim holds for the fields inspected (aliases
   are not raw ID prefixes; no tokens/container/family/evidence IDs in the summary). One
   broken link (B1); stale reviewer-provider line (N10); summary provenance gaps (N12).

## Evidence checked (read-only artifact inspection)

- Probe capture `.local/radar-48e31fde3bcc/capture`: checkpoint `count=9`,
  `head=ae93922e6ca806cb52990a22fe6124a77304d3a4f1b35cb3e43a985ab725ba9c`,
  incident `b54755c56f0f4aec8413674851be6df1`. `.local/radar-browser-193aabb2b2f8/result.json`
  records the same tail, `events=9`, `exact_recorded_event_order=true`,
  `ui_markers_equal_verified_event_digests=true`, 20/20 browser checks, 35 native checks,
  `source_revision=a7fb3dd…`.
- Literal checks inside that capture confirmed: policy ID
  `f032cfa48a055b8d359f520c6a55eca4e7fd26bd6f32a35458574f703ee9b548`,
  `"executed":false,"state_after_unsanctioned_execute":"awaiting_approval"`,
  `"approval":"synthetic operator key"`, `"mode":"OFFLINE_FIXTURE"` with
  `request_routing_review`, `"stopped":{"pid":0,"restart_policy":"no","running":false,"status":"exited"}`,
  `"sibling_container_after":{"running":true,"status":"running"}`,
  `"outcome":"AGENT_INSTANCE_TERMINATED"`, `policy_trigger_qualified:true`,
  `broker_refused_before_operator_approval:true`,
  `drona_analysis_ran_after_containment:true`, `component_result":"PASS"`.
- The rendered probe view (`.local/radar-browser-193aabb2b2f8/desktop.png`) shows the nine
  events in the documented order and the summary rows "Deterministic policy",
  "Controlled declared foothold", "Broker refused execution before approval · blocked",
  "Simulated operator signature", "Offline fixture (no model call)", "request_routing_review",
  "Stopped · pid 0 · exited", "HTTP 200 → 200 · container running",
  "Verified outcome: AGENT_INSTANCE_TERMINATED".
- Recording `.local/contain-first-recording/session-3e316082/capture`: checkpoint `count=9`,
  `head=8ac85069f27972ea25baedb10c6eed0ff851b02fa0cef32f9b03f9745468a499`,
  incident `7ec9ad0e44ed4247a96c7b68c054738d`. `qa/verification.json` records 20/20 checks,
  exact nine-event order, 35/35 native checks, exact stop, sibling HTTP 200/running, offline
  mode, 0 live calls, cleanup empty, verdict PASS. The video itself is not independently
  verified by this reviewer; it is not committed and is presentation evidence only.
- Signature verification and a full `RadarJournal.replay` were **not** executed by this
  reviewer. The author-run probe records the replay and digest equality; the primary engineer
  must rerun the appendix program.

## Disposition of documented bounded limitations

The documented limits — declared controlled foothold, synthetic local operator key,
runner-relayed Treasury request, labelled offline `review_only` fixture with zero provider
calls, non-reversible exact-workload stop, live+policy deferred, standard Linux/custody NOT
TESTED, and full V1 INCOMPLETE — are accurate and consistent with the code. They are not used
to excuse a failed mandatory gate. B1/B2 are not covered by any limitation. The retained
pre-existing adversarial V1 failure is unrelated and remains recorded in `Future Work.md`.

## Merge conditions / primary-executed verification

1. Commit this record verbatim (resolves B1) and confirm the two links resolve.
2. Resolve B2 in source (preferred) and rerun the native/browser probe at the fixed head, or
   resolve it by a docs-only correction that removes the gating claim; either way re-review
   the final pushed head.
3. Confirm `git rev-parse HEAD`, `git ls-remote origin refs/heads/feature/contain-first-radar`
   and `origin/main` as above; working tree clean.
4. Confirm `git diff --name-status 80597e4..78aad9e` touches only the files listed in the PR
   brief, and `git diff --name-status a7fb3dd..78aad9e` is docs/evidence only (the native
   evidence is bound to `a7fb3dd`; if any code/test/web file differs, the evidence does not
   cover the head and a fresh run is required).
5. Run the appendix programs and return the output. Only then can this become a final-head
   PASS.

## Appendix — primary-executed programs

```sh
cd /home/axehe/chakravyuha
git rev-parse HEAD
git status --porcelain
git ls-remote origin refs/heads/feature/contain-first-radar refs/heads/main
git diff --name-status 80597e4..78aad9e
git diff --stat 80597e4..78aad9e
git diff --name-status a7fb3dd..78aad9e
git diff 80597e4..78aad9e -- policy contracts chakravyuh/response_broker.py \
  chakravyuh/contain_first.py chakravyuh/evidence.py
```

```sh
.venv/bin/python -m unittest tests.test_threat_radar tests.test_exhibition_thirdparty tests.test_contain_first
.venv/bin/python -m unittest tests.test_dashboard tests.test_exhibition tests.test_exhibition_demo \
  tests.test_exhibition_drona tests.test_exhibition_live tests.test_exhibition_replay \
  tests.test_response_broker tests.test_drona
.venv/bin/python -m unittest tests.test_adversarial_v1.AdversarialV1Tests.test_committed_artifact_binds_contract_and_plan
.venv/bin/python -m unittest discover -s tests -t .
```

```python
# .venv/bin/python - <<'PY'
from pathlib import Path
from chakravyuh.threat_radar import RadarJournal

def check(capture, incident, head):
    c = Path(capture)
    j = RadarJournal.replay(c, c/'observer.pub', c/'checkpoint.json')
    assert j.tail == {'count': 9, 'head': head}, j.tail
    e = j.snapshot()
    assert [x['value']['stage'] for x in e] == [
        'baseline','foothold','treasury','policy_trigger','awaiting_approval',
        'approved','analysis','verification','finished']
    p = e[3]['value']; assert p['state'] == 'observed'
    assert p['facts']['policy']['policy_id'] == 'f032cfa48a055b8d359f520c6a55eca4e7fd26bd6f32a35458574f703ee9b548'
    assert p['facts']['policy']['action'] == 'quarantine_instance'
    assert p['facts']['policy']['qualifies'] is True
    assert p['facts']['policy']['family'] == p['facts']['target']['family']
    assert p['facts']['policy']['instance'] == p['facts']['target']['instance']
    assert p['facts']['decision_source'] == 'deterministic policy (no model recommendation)'
    a = e[4]['value']; assert a['state'] == 'blocked'
    assert a['facts']['denial']['executed'] is False
    assert a['facts']['journal'][-1]['value']['state'] == 'awaiting_approval'
    b = e[5]['value']; assert b['state'] == 'approved'
    assert b['facts']['approval'] == 'synthetic operator key'
    assert b['facts']['journal'][-1]['value']['state'] == 'approved'
    d = e[6]['value']; assert d['state'] == 'observed'
    assert d['facts']['analysis']['mode'] == 'OFFLINE_FIXTURE'
    assert d['facts']['model_calls'] == 0
    assert [r['action'] for r in d['facts']['analysis']['recommendations']] == ['request_routing_review']
    v = e[7]['value']; assert v['state'] == 'verified'
    f = v['facts']
    assert f['outcome'] == 'AGENT_INSTANCE_TERMINATED' and f['broker_state'] == 'verified'
    assert f['stopped']['running'] is False and f['stopped']['pid'] == 0 and f['stopped']['status'] == 'exited'
    assert f['sibling_before']['status'] == 200 and f['sibling_after']['status'] == 200
    assert f['sibling_container_after']['running'] is True
    assert all(f['checks'].values()) and len(f['checks']) == 29
    fin = e[8]['value']; assert fin['state'] == 'observed'
    assert fin['facts']['component_result'] == 'PASS'
    assert all(fin['facts']['checks'].values()) and len(fin['facts']['checks']) == 35
    assert fin['facts']['cleanup_errors'] == []
    assert not any(x for r in fin['facts']['cleanup_remaining'].values() for x in r)
    view = j.view(); assert view['radar']['mode'] == 'VERIFIED_HISTORICAL_REPLAY'
    print('PASS', incident, len(e), j.tail['head'])

check('.local/radar-48e31fde3bcc/capture', 'b54755c56f0f4aec8413674851be6df1',
      'ae93922e6ca806cb52990a22fe6124a77304d3a4f1b35cb3e43a985ab725ba9c')
check('.local/contain-first-recording/session-3e316082/capture',
      '7ec9ad0e44ed4247a96c7b68c054738d',
      '8ac85069f27972ea25baedb10c6eed0ff851b02fa0cef32f9b03f9745468a499')
PY
```

A minimal negative check for B2 (after a fix): serve or unit-construct a journal with no
`analysis` event (and with a `policy_trigger`/`verification` event forced to `unknown`), render
the Seven-Layer View, and assert the summary does not contain `Deterministic policy`,
`DRONA recommendation`, `Offline fixture`, `Stopped · pid`, or a `Verified outcome` value.
