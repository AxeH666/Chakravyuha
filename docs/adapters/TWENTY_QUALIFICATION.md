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

The final cohort and reviewed result will be recorded here after execution.
