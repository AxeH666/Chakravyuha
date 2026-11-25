# Twenty application qualification

D5 qualifies reusable authorized containment against the independently deployed
D1 Twenty CRM v2.63.0 system. It does not detect an intrusion, revoke database
credentials or establish the locked product acceptance scorecard. Application
source and the D2–D4 production implementation remain unchanged.

## Frozen MVP protocol

Run `PYTHONPATH=. .venv/bin/python tools/qualify_application_adapter.py
--deployment /absolute/owner/deployment --output /fresh/private/result.json`
from the repository root. The deployment contains the private D1 inputs described
in [the baseline runbook](TWENTY_D1.md). Do not run this against production.
The owner must authorize stopping and recreating the disposable server. The
qualification tool creates only its labelled helper, client and control fixtures;
application recovery uses the owner's existing Compose recipe.

The qualification takes five normal synthetic company create/read/update/readback
workflows, each with an unauthenticated denial, before and after attachment and
following each recovery. Register all four services, the network and both named
volumes. Exercise wrong target, sibling/storage, foreign system, unsupported
action, changed identity/revision, missing/wrong/expired approval and read-role
mutation refusals before stopping the server.

Perform three native stop/recovery trials with synthetic independent operator
signatures. The second deliberately loses the completed helper reply and must
reconcile without retrying the stop. A separately owned stock Juice Shop read
control runs at 1 Hz during each stop; native exit/PID, exact binding and
unchanged siblings are required by the existing independent verifier. The first
trial places an owned HTTP 200 replacement on the actual published application
endpoint: verification must become unknown, then recover from the same receipt
after removal. Owner recovery retires authority first, recreates only the server
under a new native identity, checks the same seeded record and all sibling
identities, then reenrolls. If an application session expires during recovery,
record the 401 and normal login explicitly. Never retry measured requests.

After recovery, run three matched baseline/attached performance pairs, ordering
B/P, P/B, B/P. Each arm uses 20 warm-up and 120 measured exact-company reads at
1 Hz, a 2 s deadline, the same independent control load and native resource
instrumentation. The attached arm polls all seven assets every 5 s and runs signed evidence ingestion
and an idle broker; its helper has stop disabled and no active suspension grant.
Require unchanged native/configuration bindings, complete accounting, correct
warm-ups, available counters and successful observer samples. Each pair requires
at least 99% correct application reads over all 120 slots, 120/120 correct control
reads and at most 20% p95 application overhead. Retain errors, missed/late slots
and warm-ups separately. This fixed offered load does not measure capacity.

CPU, sampled memory, throughput, onboarding, dispatch and verification/recovery
timing are characterization without additional owner-approved thresholds.
Resource counters cover Docker VM cgroups; owner-side instrument CPU is reported
separately. The deployer qualification process holds the synthetic operator and
verifier signers; distinct keys and transport roles are enforced, but this is not
an independent operating-system trust domain or a person-signed approval trial.

The three native application trials are a proportionate MVP application exercise
on top of the D2–D4 focused tests and native fault/privacy qualification. The
original proposed ten repetitions and repeated full A–F matrix on each app,
person-signed approval latency and standard-Linux portability remain NOT TESTED.
These are planning cohorts, not replacements for any locked v1.0 quantitative
requirement. Two-app reuse must be reported at this scoped level; full planned
qualification and full product acceptance remain incomplete.

## Retained preparation attempts

All raw evidence remains in restrictive ignored `.local/adapter-d5/` storage.

- Initial read returned 401 after session expiry; normal login restored the exact
  seeded company. The independent deployment remained healthy.
- `smoke01.json`: five ordinary workflows and all seven observation bindings
  passed; no owned fixture residue.
- `diagnostic01.json`: failed before a stop because host publication on an
  internal Docker Desktop bridge was refused. A separately retained diagnostic
  observed the control's HTTP 200 inside its container and 12/12 refused host
  connections. Only the owned control/replacement bridges use normal bridge
  publication on loopback now. The helper bridge remains internal. No daemon or
  host firewall changes were made; control egress is not an isolation claim.
- `diagnostic02.json`, attempt `6a03b000760b47bea5ce468231500085`: one actual
  Twenty stop verified, all refusal checks passed and actual published-endpoint
  replacement invalidated the proof. Recovery failed its company read with the
  old session; a subsequent normal login returned 200 with the exact record.
  This attempt remains FAIL. Disposable fixtures and authority were retired.
  The correction starts qualification with a fresh session and records normal
  login on a recovery 401. No production core or Twenty source changed.

The subsequent frozen cohort is recorded below; these preparation failures retain their original verdicts.

## Frozen cohort result

Clean source `629ea2e4cc49146d8914a4dab90048d46d53915a`, attempt
`fb1b6d2875674beaa5ba06ba36af7704`, passed. All sixteen production/toolchain
hashes and five harness hashes matched at completion. Production code and Twenty
source have no D5 changes. The full regression passed **1,165/1,165** in
257.417 s; the focused owner-input tests passed **5/5**.

All **25/25** company workflows passed, including 25 native unauthenticated
read denials. All **17/17** refusal/control assertions passed. All seven assets
matched in each of the three registrations used for stopping. Three actual
server instances were stopped, independently verified and owner-recreated;
sibling IDs/start times stayed unchanged and the seeded company remained correct.
The second lost the completed reply and reconciled from the receipt without
another transport dispatch. Cumulative transport attempts were exactly 1, 2, 3;
this counter is not an independent Engine API call count. The actual published
endpoint replacement returned HTTP 200, invalidated the current proof, and was
removed before the same receipt could verify again.

| Trial | Dispatch elapsed ms | Independent verification elapsed ms | Owner recovery s | Correct control reads during dispatch/verification |
|---|---:|---:|---:|---:|
| 1 | 2,479.922 | 23,639.230 | 77.757 | 27/27 |
| 2, lost reply | 3,240.529 | 22,458.609 | 83.357 | 26/26 |
| 3 | 2,281.987 | 24,312.597 | 83.454 | 27/27 |

These three response measurements are characterization, with isolated client
process overhead included. They are not a ten-trial latency acceptance cohort
or a measure of human decision time. The control sampler covers dispatch and
verification; it does not run through the separately recorded owner recovery.

| Pair/order | Baseline p95 ms | Attached p95 ms | Observed p95 difference | Correct application reads B / P |
|---|---:|---:|---:|---:|
| 1, B/P | 61.770 | 57.529 | −6.87% | 120/120 · 120/120 |
| 2, P/B | 65.820 | 60.874 | −7.51% | 120/120 · 120/120 |
| 3, B/P | 63.850 | 61.394 | −3.85% | 120/120 · 120/120 |

Every pair met the frozen read and latency limits. Both arms total **360/360**
correct measured reads plus **60/60** correct warm-ups; the independent control
has the same complete counts. No measured failed, missed or late application
slot occurred. Each arm delivered the offered 1 successful read/s. All **87/87**
attached observer polls succeeded, without missing a slot, and all **5,475**
native resource records were available. These differences do not establish a
speedup or maximum capacity. No stop occurs inside these steady-load blocks.

Across attached arms, the five helper/client cgroups used a summed mean
**0.156–0.158 CPU cores** and **71.3–72.5 MiB** as the sum of their individual
sampled memory maxima. The peaks need not coincide. Owner instrument CPU was
5.49–5.82 CPU-seconds per attached arm, including warm-up, and is reported
separately from cgroups. Exact app bindings are signed; per-helper/client
counter IDs were not serialized, so those resource figures remain owner-collected
characterization. They cannot establish an independent helper identity proof.

The public-key-only CLI verified the downloaded native report after helper
shutdown. It correctly classified it as historical: runtime OBSERVED, all
unseen source categories and exposure UNKNOWN. Cleanup retired every action
window and registration and removed all helper/client/control/replacement
containers and networks. Twenty's external owner retains its four services and
two volumes for the independent application; it has no remaining action grant.

[Public summary, all measured samples, signed incident export and attempt index](../evidence/adapter-d5-twenty-qualification.json)

The summary is owner-generated and binds restrictive raw evidence by SHA-256;
the embedded incident export retains the original role signatures. Independent
custody, standard Linux, larger application cohorts and person-signed approval
remain open. This scoped PASS neither replaces the historical performance
failures nor qualifies the seven defensive layers on Twenty. Final pushed-head
review, merge status and branch cleanup are recorded on [PR #131](https://github.com/AxeH666/Chakravyuha/pull/131).
