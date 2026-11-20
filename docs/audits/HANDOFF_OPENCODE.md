# OpenCode handoff — finish the comprehensive system audit

> Historical handoff from 18 November 2026. PR #100 merged the completed
> audit on 20 November. For the final deliverables, test results, reviewer
> provenance, and open findings, use the [documentation map](../README.md).
> The performance bullet below carries a correction from the final audit.

18 November 2026. User stopped this Codex session to continue in OpenCode because of credits. **Do not restart implementation. Finish the audit and documentation only.**

## Exact saved state

- Repository /home/axehe/chakravyuha; origin AxeH666/Chakravyuha; branch main; HEAD **7a88668a90e377e160bfc3e6736260959be44bfe**. Remote main matched when checked during audit.
- PR98 merge80597e4405cf78f809630eb5bb131d3b7e7562ab and PR99 merge7a88668 are present.
- Initial checkout clean. At handoff, git status shows **only untracked docs/audits/**. No tracked production/test/policy/security changes, branch, commit, PR or merge was made.
- No audit Python/test/ffmpeg process remained in the final process check. Full test subprocess completed with exit1. No new native fixtures were started.
- Existing saved drafts: CHAKRAVYUH_SYSTEM_AUDIT.md (substantial draft), RISK_REGISTER.md (17 findings and PR98/99 residual tables), SECURITY_REQUIREMENTS_TRACEABILITY.md (**incomplete**, stops immediately after the Locked decisions D01–D15 heading).
- Missing: RELEASE_READINESS.md, INDEPENDENT_REVIEW.md, TEST_EXECUTION.md; supporting evidence/source-inventory.json is referenced by the draft but **not generated yet**. Do not leave these broken links.
- Drafts are not final approval; some assertions/references still require checking. No files outside docs/audits should need changing to finish this request.

## User's task and constraints

Comprehensively audit actual architecture, all seven layers, DRONA/providers/prompt-injection boundary, crypto/key/evidence lifecycle, deterministic and model decision paths, broker/approval/target binding, detection versus controlled simulation, native containment/recovery, ChakraView/operator safety, reliability/tests/cleanup/portability, plan_sha256 failure and unresolved PR98/99 findings including R1–R10. Distinguish Verified PASS, Verified FAIL, NOT TESTED, NOT IMPLEMENTED and UNKNOWN, with exact scope and source.

Required outputs under docs/audits: CHAKRAVYUH_SYSTEM_AUDIT.md; SECURITY_REQUIREMENTS_TRACEABILITY.md; RISK_REGISTER.md; RELEASE_READINESS.md; independent reviewer report. TEST_EXECUTION.md and a source inventory are supporting audit documents already referenced by drafts.

**Audit/documentation only. No new features, architecture redesign, final requirements documents, production code, policy/crypto/authorization edits, automatic test fixes, installations, paid provider/model calls, external attacks or disruptive infrastructure actions. Do not automatically merge any audit PR.** No PR exists currently and creating one is not necessary just to deliver local audit documents. Preserve every failure and historical artifact. Never claim unexecuted tests passed.

Read AGENTS.md. Locked specification/decision register and amendments v1.1/v1.2 were read in Codex. Reuse findings but check exact references. The v1.2 reusable crypto bearer exception is owner accepted (PA-10) with adoption items3/6 still incomplete, and original-v1 G08 remains FAIL.

The user explicitly approved **one separate read-only audit reviewer** after clarifying the original “No new AI agents” restriction. No product agents may be added. A Codex reviewer has already done independent source review and two hermetic probes; its substantive results are preserved below. Do not start paid OpenRouter review calls against old budgets merely to satisfy this handoff. If a fresh independent final review is unavailable within allowed tools/budget, clearly mark final review pending rather than inventing approval.

## Executed tests and evidence already saved

Private raw logs are under **.local/system-audit-2026-11-18/** (0700 directory; files0600).

1. Exact command: .venv/bin/python -m unittest discover -s tests -v
   - stdout: unittest.stdout; stderr: unittest.stderr.
   - **942 tests in224.313s; 941 passed,1 failed,0 errors,0 skips; exit1**.
   - Sole failure: test_adversarial_v1.CommittedEvidenceTests.test_committed_artifact_binds_contract_and_plan, tests/test_adversarial_v1.py:470, plan_sha256.
   - No need to rerun the unchanged full suite. It includes hermetic/local TLS and cryptographic tests, not a new native acceptance cohort. Tests print a few synthetic package-PASS messages; those are not product acceptance.
2. .venv/bin/python -m chakravyuh.exhibition_replay -> exhibition-replay.json, **exit0**. Verifies historical signed exhibition layers/cohort/walkthrough, no Docker/provider/action execution. Live OpenRouter summary is explicitly unsigned/redacted.
3. Direct verify and Git blob hash investigation -> plan-binding.json, **passed** historical signature/original-plan binding; current-plan equality **failed as expected**. Details below.
4. RadarJournal.replay/snapshot/view on policy capture .local/radar-606f6d2550de/capture and model capture .local/radar-878141b93fa1/capture -> radar-replay.json.
   - Policy9events/model8events; both finished; VERIFIED_HISTORICAL_REPLAY.
   - Original local key/checkpoint chains verify; modified last event and wrong key rejected in both captures. No native or browser execution.
5. Recording capture .local/contain-first-recording/session-d15924aa/capture -> recording-replay.json:9events, finished, verification state verified, chain/checkpoint verifies.
6. /mnt/c/Users/axehe/Videos/2026-11-18 18-06-01.mkv exists and its SHA256 matches committed summary: **868cabbdf71bb23d930817f785ae3d40457fcfb7aef4d468e704adb20042993e**. Fresh full decode or visual review **NOT RUN**. Historical summary reports decode PASS; label it retained.
7. Read-only environment observations: WSL2 kernel6.6.87.2-microsoft-standard-WSL2; Python3.12.3; Docker28.4.0 linux/cgroup2; cryptography50.0.2 with OpenSSL4.0.3; psycopg3.3.6; psycopg-pool3.3.3; Playwright1.64.1.
   - No owner-labelled containers listed at observation. Two existing lp02expl networks remained (a227d0516e90 and ced207915dfa). **Left untouched; not audit-owned and not a new cleanup PASS/failure.** No daemon restart, pull/build or Docker mutation.
8. GitHub connector fetch_pr_comments for PR98/99 returned404. Committed review records/Future Work were inspected; remote-only discussion coverage UNKNOWN. No outbound messages or PR comments were sent.

## plan_sha256 diagnosis — preserve artifact

- Artifact docs/evidence/adversarial-validation-v1-foothold.json SHA256 **f9099c0058b8eff2584638079d74d9867f413240336ef424a275200a011dbae5**; signature verifies with committed adversarial-validation-v1-signing.pub.
- Recorded source **ca78c0ce4cc2e57b2caf0e72c4aa29335a062814**.
- Recorded plan SHA256 and Git plan blob at that revision both **79c0aa3208244e8c146428cc0c09e16c70255f5cf6b612b787688bab3efcec3f**.
- Current plan and plan at commit533c5cb both **0cb334655b399fd4d3c35223f8d76c433aec73f37922c7a342a3aef1f05c6f4a**.
- Commit533c5cb6ccc2a88d71fd4c6dc593e7d87a947856 added8lines to docs/adversarial-validation-plan.md on10November.
- Contract recorded/current both **4dc3bf7c89134a6636a052af2299eb3cef235d2f298ff2afdb4d75efa30dbb7e**.
- Conclusion: historical artifact binds original plan; test compares it to a later-extended plan. Real regression/test-contract failure, **not evidence of artifact tampering**. Audit does not fix it. Recommend later reviewed test-only binding decision preserving signed bytes and retained failure.

## Important source findings already traced

- DRONA only proposes through drona.request_actions -> Broker.propose. No direct execution/approval/policy-write/master-key authority found in inspected paths. No exhaustive exploit-absence claim.
- Broker v3 automatic list empty. Stored evidence/intent signature/digest/family/principal/epoch/live registry/approval expiry checked at use/dispatch. Approval signs exactly request_id,policy,expires_ns; no named human field. Runner creates synthetic operator key and auto-signs.
- Contain-First fixed quarantine_instance proposal, same target, signed Treasury+foothold/freshness/correlation. Trusted caller target shape is not itself proof of registry enrollment. Foothold is declared Docker exec; Treasury connection is runner-relayed, not application-originated.
- Both registered guarded workload actions stop exact container. General reversible network-only isolation/recovery NOT IMPLEMENTED there. Escape Barrier lower-level active/quarantine modes do not equal an integrated reversible broker recovery workflow.
- Existing third-party runner adds guard_quarantined/native stop/follow-up/sibling checks beyond generic broker. Current capture consistency reverified; no fresh native enforcement.
- Historical full scorecard has four retained FAIL gates G08/G12/G14/G16; G01/G09/G10/G11/G17/G18/G19/G20 remain not fully qualified. Eight historical PASS gates have local/source/component limits. Later G17 component4/4 and live cohorts do not close all-test/current-head acceptance.
- Corrected against the final audit. The business component measured p95 **35.779 ms protected / 6.679 ms baseline** (**435.729% overhead**). The separate LP07 resource cohort measured **48.956658 ms / 6.347474 ms** (about **671% overhead**). Both fail the unchanged 20% target. [G16 traceability](SECURITY_REQUIREMENTS_TRACEABILITY.md#scorecard-gates-g01g20).
- Retained PR99 probe trigger_to_verified_ms **15847.243**; recording34397.333ms includes intentional presentation dwell. Counter starts exhibition_thirdparty.py:430 before Treasury request and includes signature/emission/policy/broker/approval/reconcile; not just evaluate time. Single15.847s sample exceeds15s numerically if used as G01 interval but cannot establish complete100-run gate verdict. **Do not call it a latency PASS or silently omit it.**
- Missing general detector/unfamiliar-attack evidence, independent evidence/backup custody, production signer/identity lifecycle, standard-Linux portability and v1.2 restore/measurement adoption proof.

## Independent reviewer work completed

Reviewer identity: separate Codex reviewer agent **/root/audit_reviewer**, independent of author; same available Codex session model, no separate human/GitHub identity claimed. Exact source7a88668 throughout. No production edits, native tests, network/provider calls or child agents. Reviewed actual source, draft SYSTEM_AUDIT/RISK_REGISTER and primary logs/hashes; full traceability/readiness/final documentation review **not completed** at handoff.

Reviewer independently executed two approved hermetic probes using temporary local test helpers (cleaned). No files retained for probes, so record execution provenance explicitly. Commands were .venv/bin/python with the following code (not production code):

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

RP-1 = Medium integrity gap in source-to-display binding, not forged-signature or remote-exploit proof. RP-2 = Medium generic quarantine assurance gap, not proof stopped-process outcome is false; current third-party aggregate separately checks quarantine. Do not promote fault doubles to native acceptance.

Reviewer challenges already incorporated into drafts:

- Private video verifier's constant signed_capture_verified=True is **not by itself a signature bypass**: current helper calls real RadarJournal.replay before assignment. It now accepts optional argv[2] raw-log path, but default prepare.log still holds a7fb3dd report; prepare3.log holds c722815. Tool/invocation provenance remains uncommitted, so R5 is partly qualified, not blanket closed.
- Canonical uses ensure_ascii=True then ASCII encoding: envelope size/depth concern is supported, an asserted UnicodeError exploit is not established.
- Stable-demo HOLD is audit recommendation pending correction or explicit bounded disposition, **not automatic reversal of older scoped component/release PASS**.
- Copied-leaf replay is owner-accepted high production residual; historical equivalent-leaf replay is not literal theft from a running operation. Exact latter path NOT TESTED.
- Primary full942-test suite/logs/hash checks were inspected by reviewer, **not independently rerun**.
- Reviewer's anticipated verdict was “READY AS AN AUDIT BASELINE WITH OPEN FINDINGS,” conditional on completion/corrections, **not yet a final all-deliverable verdict** and never release approval.

## Remaining work — finish efficiently

1. Recheck Git/status; preserve untracked drafts and private raw logs. Do not rerun unchanged full suites or native/paid tests.
2. Complete traceability using existing contracts: D01–D15, AR01–AR12, all36 A–T/BO scenario IDs and actual scenario_runner.GROUPS mappings, all20 gate thresholds/status/evidence, extras/depth/adverse cases and17 evidence fields. Existing critical-contract table is already drafted. Preserve historical versus current-head distinctions.
3. Generate referenced source inventory as documentation under docs/audits/evidence/source-inventory.json, using tracked source hashes/AST symbols/line numbers and discovered test modules; label inventory-only, not exhaustive reviewed coverage. Or remove reference if choosing a smaller accurate deliverable. No production tooling changes.
4. Write TEST_EXECUTION.md from saved evidence, include exact commands/results, sole failure/hashes, reviewer probe code/results,15.847s interval caveat, and all NOT RUN items. Publish only redacted evidence. Raw private captures/credentials stay ignored.
5. Write RELEASE_READINESS.md: honest current local demo claims, stable demo blockers vs conditional disclosures, production blockers, known failures, unknowns and priorities. Use risk IDs. No final requirements or redesign. Preserve original gates and v1.2 exception.
6. Write INDEPENDENT_REVIEW.md with attributed completed review/probes, disagreements, exact source, limitations and final review status. Obtain allowed independent final challenge if available, otherwise clearly state partial/pending; no fabricated endorsement or paid calls.
7. Check draft assertions and exact file/function refs. Corrections already made: real verifier=response_lab.RevocationVerifier (no response_verification.py); real guarded adapter=GuardedWorkloadSupervisor; router.commit_transition/rollback (no Router.rotate); treasury.verify_view is standalone. Ensure no similar shorthand error remains.
8. Ensure R1–R10, PR98 N1–N12 and relevant PR99 initial residuals are reconciled; risk register already has detailed tables and unchanged Future Work pointers. Do not edit/erase historical reviews or silently close findings.
9. Verify Markdown/local links, source/evidence references and no unintended tracked mutations/secrets. Keep docs status explicit and no auto-merge. Final user report should cover working/missing/ranked risks/demo versus production blockers, exact executed tests, independent verdict/limitations and recommendation for requirements-document phase.

Official primary references checked for context (not deployment proof): cryptography.io Ed25519 signing documentation, HashiCorp Vault Transit documentation, Docker Engine security documentation. No vulnerability scan or external security attestation was performed.
