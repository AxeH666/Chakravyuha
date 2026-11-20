# Test execution record — CHAKRAVYUH system audit

Audit date: 18 November 2026 (Asia/Kolkata). Source frozen at **7a88668a90e377e160bfc3e6736260959be44bfe**, main, AxeH666/Chakravyuha. This record lists what actually ran during the audit, what was replayed from retained evidence, and what was **not** run. It is not a new acceptance cohort and does not upgrade any historical result.

Raw private logs and captures are under the ignored, restrictive `.local/system-audit-2026-11-18/` directory (0700 directory, 0600 files). Only redacted summaries and hashes are published here. No credential, token, private key, raw capture or private report is reproduced.

## Environment observed

| Item | Observed value | Meaning |
|---|---|---|
| Host | WSL2 kernel `6.6.87.2-microsoft-standard-WSL2` | Windows 11 host with WSL2 Ubuntu; not a standard-Linux validation host. |
| Python | 3.12.3 (`.venv/bin/python`) | Repository virtual environment. |
| Docker | Engine 28.4.0, `linux`, cgroup v2 | Availability metadata only; not full image/build health. |
| cryptography | 50.0.2, OpenSSL 4.0.3 backend | Installed-version observation, not a dependency vulnerability assessment. |
| psycopg / psycopg-pool | 3.3.6 / 3.3.3 | Installed-version observation. |
| Playwright | 1.64.1 | Installed-version observation; no browser run in this audit. |

At the observation, no owner-labelled CHAKRAVYUH containers were listed. Two pre-existing `lp02expl` networks (`a227d0516e90`, `ced207915dfa`) remained. They were **not audit-owned**, were left untouched, and are neither a cleanup PASS nor a cleanup failure for this audit. No daemon restart, image pull/build or Docker mutation was performed.

## 1. Full unit/fault-isolation suite

Exact command:

~~~bash
.venv/bin/python -m unittest discover -s tests -v
~~~

Saved output: `.local/system-audit-2026-11-18/unittest.stdout` and `unittest.stderr`.

Result:

- **942 tests in 224.313 s; 941 passed, 1 failed, 0 errors, 0 skips; exit 1.**
- The suite includes hermetic/local TLS and cryptographic fixtures. It is not a new native acceptance cohort.
- A few tests print synthetic `package PASS for the declared synthetic scope; full locked v1.0 acceptance INCOMPLETE` messages. Those are test output, not product acceptance.
- The suite contains conditional skip guards for private artifacts (`tests/test_adversarial_v1.py:422`, `test_adversarial_v2.py:352`, `test_drona_reasoning.py:210/240/276/284`, `test_drona_reasoning_eval.py:398`, `test_exhibition_live.py:333`, `test_g17_evidence.py:226`). The saved run reported **0 skips**, so those private artifacts were present in this environment; the guards were not individually enumerated. The same 942-total/one-failure result is independently corroborated in `docs/reviews/contain-first-radar-initial-independent-review.md`.

Sole failure:

~~~
FAIL: test_committed_artifact_binds_contract_and_plan
(test_adversarial_v1.CommittedEvidenceTests.test_committed_artifact_binds_contract_and_plan)
tests/test_adversarial_v1.py:470
AssertionError: '0cb334655b399fd4d3c35223f8d76c433aec73f37922c7a342a3aef1f05c6f4a'
             != '79c0aa3208244e8c146428cc0c09e16c70255f5cf6b612b787688bab3efcec3f'
: plan_sha256
~~~

The failure was diagnosed, not fixed. See §3.

## 2. Historical exhibition replay

Exact command:

~~~bash
.venv/bin/python -m chakravyuh.exhibition_replay
~~~

Saved output: `.local/system-audit-2026-11-18/exhibition-replay.json`. **Exit 0.**

Observed (redacted):

- `mode: RECORDED_EVIDENCE_REPLAY`; `fresh_inference: false`; `provider_calls: 0`; `native_execution: false`.
- Signed native layers verified (`run_id ebb426ff…`), layers 7–1, component result PASS.
- Signed native cohort verified (`cohort_id 806708fa…`, 5 runs, clean checkout, PASS).
- Signed recorded walkthrough integrity VERIFIED (`run_id 59700da1…`), walkthrough PASS, PQC PASS, `product_acceptance: INCOMPLETE`, `release_ready: false`.
- Historical OpenRouter summary is explicitly `UNSIGNED_REDACTED_SUMMARY`; it is not fresh inference and not independent custody.

This verifies preserved historical bytes under committed pins. It does not re-execute Docker, a provider or an action.

## 3. plan_sha256 failure investigation

Read-only verification of the signed adversarial-V1 artifact and Git plan blobs. Saved output: `.local/system-audit-2026-11-18/plan-binding.json`.

| Binding | Observed SHA256 |
|---|---|
| Artifact `docs/evidence/adversarial-validation-v1-foothold.json` | `f9099c0058b8eff2584638079d74d9867f413240336ef424a275200a011dbae5` |
| Signature against committed `adversarial-validation-v1-signing.pub` | **VERIFIED** |
| Recorded source revision | `ca78c0ce4cc2e57b2caf0e72c4aa29335a062814` |
| Recorded plan SHA256 | `79c0aa3208244e8c146428cc0c09e16c70255f5cf6b612b787688bab3efcec3f` |
| Plan blob at recorded revision | `79c0aa3208244e8c146428cc0c09e16c70255f5cf6b612b787688bab3efcec3f` |
| Current plan SHA256 | `0cb334655b399fd4d3c35223f8d76c433aec73f37922c7a342a3aef1f05c6f4a` |
| Plan at commit `533c5cb` | `0cb334655b399fd4d3c35223f8d76c433aec73f37922c7a342a3aef1f05c6f4a` |
| Recorded contract SHA256 | `4dc3bf7c89134a6636a052af2299eb3cef235d2f298ff2afdb4d75efa30dbb7e` |
| Current contract SHA256 | `4dc3bf7c89134a6636a052af2299eb3cef235d2f298ff2afdb4d75efa30dbb7e` |

Commit `533c5cb6ccc2a88d71fd4c6dc593e7d87a947856` added eight lines to `docs/adversarial-validation-plan.md` on 10 November. The artifact still binds its **original** plan exactly; the test compares that historical digest to the later-extended current file. This is a real test-contract regression, **not** evidence of artifact tampering. No test, plan or artifact was repaired. See AUD-09.

## 4. Radar journal replay (policy, model and recording captures)

Read-only `RadarJournal.replay/snapshot/view` over three local captures. Saved output: `.local/system-audit-2026-11-18/radar-replay.json` and `recording-replay.json`.

| Capture | Events | Run state | Display mode | Tamper rejected | Wrong key rejected | Capture SHA256 |
|---|---|---|---|---|---|---|
| Policy `.local/radar-606f6d2550de/capture` | 9 | finished | VERIFIED_HISTORICAL_REPLAY | yes | yes | `1065f2e3…` |
| Model `.local/radar-878141b93fa1/capture` | 8 | finished | VERIFIED_HISTORICAL_REPLAY | yes | yes | `8138dcf9…` |
| Recording `.local/contain-first-recording/session-d15924aa/capture` | 9 | finished | Not recorded | NOT RUN | NOT RUN | `f039f621…` |

Original local key/checkpoint chains verify in all three captures. The recording
replay reported native verification state `verified`. The saved replay does
not report a display mode for that capture. A modified last event and a wrong
key were rejected in the policy and model captures. These were historical replays.

## 5. Recording and video bytes

The recording `2026-11-18 18-06-01.mkv` exists at the owner's host video path (redacted here as `<host-video-path>/2026-11-18 18-06-01.mkv`) and its SHA256 was re-verified during this audit:

`868cabbdf71bb23d930817f785ae3d40457fcfb7aef4d468e704adb20042993e`

This matches the committed summary `docs/evidence/contain-first-radar-summary.json`. The committed summary reports `full_video_decode: PASS`, 20/20 verification checks, 1920×1080, 30 fps, 195.166 s. **A fresh full decode or visual overlay review was NOT RUN in this audit.** The historical decode PASS is retained, not re-established.

## 6. Independent reviewer hermetic probes

Reviewer identity: separate Codex reviewer agent (workspace path redacted as `<reviewer-workspace>`), independent of the author; same available Codex session model; no separate human or GitHub identity is claimed. Exact source `7a88668` throughout. No production edits, native tests, network/provider calls or child agents. The reviewer inspected actual source, the draft SYSTEM_AUDIT/RISK_REGISTER and primary logs/hashes. Full traceability/readiness/final documentation review was **not completed** at handoff.

The reviewer executed two approved hermetic probes with temporary local test helpers (cleaned; no files retained). Commands were `.venv/bin/python` with the following code, which is **not production code**:

~~~python
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh.evidence import canonical
from chakravyuh.response_broker import DOMAIN, POLICY_ID
from chakravyuh.threat_radar import projection
from tests.test_response_broker import BrokerPolicyTests
key = Ed25519PrivateKey.generate()
value = {'sequence':1,'previous':'0'*64,'request_id':'a'*64,
         'state':'awaiting_approval','policy':POLICY_ID,'recorded_ns':1,
         'detail':{'authority':'deterministic-policy'}}
journal = [{'value':value,'signature':key.sign(DOMAIN+canonical(value)).hex()}]
row = {'journal':journal,'public_key':key.public_key().public_bytes_raw().hex(),
       'success':True,'checks':{'all_good':True},
       'result':{'runtime_stopped':True,'guard_quarantined':True},
       'broker_state':'verified','outcome':'AGENT_INSTANCE_TERMINATED',
       'stopped':{'running':False,'pid':0,'status':'exited','restart_policy':'no'},
       'sibling_before':{'status':200},'sibling_after':{'status':200},
       'sibling_container_after':{'running':True,'status':'running'},
       'compromised_family_after':{'status':401},
       'authority_after_stop':{'registry_revoked':True}}
state, facts = projection('verification',row)
print(json.dumps({'probe':'radar_projection_contradictory_journal',
                  'journal_final_state':journal[-1]['value']['state'],
                  'runner_claimed_state':row['broker_state'],'projection_state':state}))
case = BrokerPolicyTests(); case.setUp()
try:
    class SupervisorDouble:
        def validate(self,payload): pass
        def execute(self,payload): pass
        def verify(self,payload):
            return {'runtime_stopped':True,'guard_quarantined':False}
    case.broker.runtime_supervisor = SupervisorDouble()
    request = case.broker.propose(case.proposal(action='quarantine_instance'))
    case.approve(request)
    result = case.broker.execute(request['request_id'])
    print(json.dumps({'probe':'broker_quarantine_receipt_not_required',
                      'state':result['state'],'outcome':result['result']['outcome'],
                      'guard_quarantined':result['result']['guard_quarantined'],
                      'registry_calls':case.registry.calls,
                      'evidence_type':'fault-isolation double; no native execution'}))
finally:
    case.doCleanups()
~~~

Exact reviewer stdout:

~~~json
{"probe":"radar_projection_contradictory_journal","journal_final_state":"awaiting_approval","runner_claimed_state":"verified","projection_state":"verified"}
{"probe":"broker_quarantine_receipt_not_required","state":"verified","outcome":"AGENT_INSTANCE_TERMINATED","guard_quarantined":false,"registry_calls":1,"evidence_type":"fault-isolation double; no native execution"}
~~~

Interpretation:

- **RP-1** is a Medium integrity gap in source-to-display binding: a valid signed broker journal ending `awaiting_approval` can be projected as `verified` from a contradictory runner success row. It is not a forged-signature or remote-exploit proof. See AUD-06.
- **RP-2** is a Medium generic quarantine assurance gap: the generic broker can verify local termination for `quarantine_instance` with `guard_quarantined: false`. It does not prove the stopped-process outcome is false; the current third-party aggregate separately checks quarantine. See AUD-07.
- Fault-isolation doubles are **not** promoted to native acceptance.

## 7. Timing caveat — 15.847 s interval

The retained PR99 probe records `trigger_to_verified_ms: 15847.243` (`docs/evidence/contain-first-radar-summary.json`). The counter starts in `exhibition_thirdparty.py:430` **before** the Treasury request and includes signature, emission, policy, broker, approval and reconciliation. It is not just evaluate time. A single 15.847 s sample would numerically exceed the 15 s maximum if used as a G01 interval, but one sample cannot establish the locked 100-run gate verdict. It is **not** a latency PASS and must not be silently omitted. The recording run's `34397.333 ms` includes intentional presentation dwell and is not a benchmark.

## 8. NOT RUN in this audit

The following were deliberately not executed. Absence of execution is not evidence of success or failure.

- No rerun of the unchanged full 942-test suite (the saved run is the record).
- No new native Docker fixture, scenario cohort, containment trial, escape trial, pressure cohort or supervisor cohort.
- No browser/Playwright run, screenshot capture or UI regression.
- No fresh full video decode or visual overlay review.
- No live DRONA/provider/model call or paid usage in the original Codex audit
  execution. The later OpenCode final review used OpenRouter inference, as
  disclosed in the [review provenance correction](INDEPENDENT_REVIEW.md#fresh-final-challenge);
  the original statement did not account for that separate review session. No
  paid calls were made for the present documentation PR.
- No external attack, vulnerability scan, CVE scan or penetration test.
- No standard-Linux validation host or VM run.
- No independent evidence/backup destination, off-system anchor or custody test.
- No Docker daemon restart, image pull/build, prune or mutation.
- No PR98/PR99 remote discussion fetch (GitHub connector returned HTTP 404); remote-only discussion coverage remains UNKNOWN.
- No branch, commit, PR, merge or production/policy/crypto/authorization edit.
- No repair of the failing test, plan, artifact or any historical evidence.

## 9. Evidence handling

- Raw logs, captures, private reports and keys remain in ignored `.local/` storage with restrictive permissions.
- Published audit documents contain only redacted facts, public hashes and committed-key verification results.
- No secret, token, private key or credential is reproduced in `docs/audits/`.
- Historical failures and failed samples are retained; none was filtered, relabeled or deleted.
- The full locked v1.0 acceptance remains **INCOMPLETE** regardless of any component result in this record.
