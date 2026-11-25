# Paperless reuse qualification

D6 independently deploys stock Paperless-ngx v3.5.1, establishes its unattached
baseline, then reuses the exact D5 production adapter/helper/verifier and generic
qualification harness. It tests runtime integration, authorized containment and
fixed-load overhead. Genuine intrusion detection and full locked acceptance
remain outside this exercise.

D5 merged in [PR #131](https://github.com/AxeH666/Chakravyuha/pull/131) as
`26e16b3`, following independent PASS from `/root/d5_review` at pushed head
`f1db053`. The reviewer passed 51 focused tests, recomputed the six measured
arms and verified the signed export, hashes and cleanup. Both feature branch
copies were deleted and tracking refs pruned before D6. Its nonblocking partial
instrumentation checkpoint follow-up remains DEFERRED in `Future Work.md`.

## Independent deployment

The official annotated `v3.5.1` tag resolves to
`35b0439195bbdb87a6d519152e6782abe0720c3b`. Copy its PostgreSQL Compose,
`docker-compose.env` and `.env` verbatim into a fresh external owner directory.
The deployment tool uses a separate override: pin all three linux/amd64 images,
label the full project, publish only `127.0.0.1:23020:8000`, use named volumes
for data/media/DB/Valkey/consume/export, disable restart and preserve a declared
30 s application stop grace. Limits are 2 CPU/2 GiB webserver, 1 CPU/512 MiB
PostgreSQL and 0.5 CPU/128 MiB Valkey, with 256 PIDs each. Fix one task worker
and one processing thread. These are disposable lab configuration choices,
identical in both measurement arms; app confinement and blocked egress are not
claims of enrollment. Stock application source is unchanged.

Generate private database/app/admin secrets locally; use native superuser
bootstrap and `/api/token/` login. Keep all private files mode 0600 in an owner
0700 directory. Activate no external mail, storage or LLM provider. Deploy via:

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_paperless_adapter.py deploy \
  --deployment /absolute/fresh/paperless-d6-unique \
  --pins /absolute/private/pins.json --output /fresh/private/deployment-result.json
```

`pins.json` has exactly `paperless`, `postgres`, `valkey`, each with `reference`
(`repository@sha256:platform_digest`), `platform` (`linux/amd64`) and retained
`index_sha256`. Resolve official image references before this command, pull the
exact manifests with the existing engine and retain the index bodies. This is
an owner operation; the runtime adapter never deploys or recovers an app.

[Official pinned Compose](https://github.com/paperless-ngx/paperless-ngx/blob/35b0439195bbdb87a6d519152e6782abe0720c3b/docker/compose/docker-compose.postgres.yml) ·
[Native configuration](https://github.com/paperless-ngx/paperless-ngx/blob/35b0439195bbdb87a6d519152e6782abe0720c3b/docs/configuration.md) ·
[REST API](https://github.com/paperless-ngx/paperless-ngx/blob/35b0439195bbdb87a6d519152e6782abe0720c3b/docs/api.md)

## Frozen MVP protocol

Generate small unique text PDFs using the standard library. Upload through the
native multipart endpoint, record the returned task ID and observe actual task
completion under API v10. Require one resulting document, correct title and
extracted marker, successful full-text search, original PDF SHA-256 equality,
metadata update/readback and native unauthenticated denial. Normalize extraction
whitespace only when comparing the synthetic text marker; document identity/title
and original PDF byte digest remain exact. Pending task/search
polls are retained; an acknowledged queue item alone cannot pass. No processing
result is mocked and no failed upload is resubmitted. OCR uses stock `auto`
mode on text-bearing input, not image OCR accuracy qualification.

The deployer seeds one document. Then run:

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_paperless_adapter.py qualify \
  --deployment /absolute/owner/paperless-d6-unique \
  --output /fresh/private/reuse-result.json
```

First complete five normal workflows and three unattached baseline blocks,
each with 20 warm-up and 120 exact-document metadata reads at 1 Hz, 2 s deadline,
and the same owned independent Juice Shop read control. No helper or adapter
registration exists during calibration. Require all 360 measured reads, all
warm-ups, unchanged native bindings and available counters. Failures remain in
their original attempt; they are not replaced by later successful samples.

Only then invoke unchanged D5 `qualify()` for three native stop/recovery trials,
17 refusal/control assertions, lost completed reply and actual published-endpoint
replacement. Register webserver, DB, broker, their network and six named volumes.
Only webserver can stop under its exact signed window.
The independent stop probe pins the original PDF download URL and exact bytes;
steady-load measurements use the document metadata read. Owner recovery retires
authority, recreates only webserver, checks unchanged siblings and seeded
metadata/original digest, then runs five fresh normal workflows. The shared
harness's historical assertion name `ordinary_company_still_correct` invokes
the provided application's `read()` oracle; on D6 it verifies a document.
There is no CRM branch in the production adapter.

Run unchanged D5 `performance()` after recovery: three pairs B/P, P/B, B/P,
20 warm-ups and 120 measured reads per arm/pair. The attached arm polls all
registered assets every 5 s, writes signed evidence and runs an idle broker with
stop disabled and no window. Require at least 99% correct reads per 120 slots,
120/120 correct control reads and at most 20% p95 overhead per pair, successful
warm-ups/observer slots, complete accounting/counters and unchanged application
native/configuration bindings. Record every sample. Response and resource
numbers remain characterization without additional owner-approved limits.

The driver asserts all sixteen production/toolchain hashes and five generic
harness hashes equal D5 before beginning and at completion; it separately binds
the two Paperless recipe/driver hashes. No D5 shared module, application source
or production core changes are planned. All native fixtures/grants must retire
and clean up, with both independently deployed applications explicitly retained
by their owner. Verify the incident export with only public trust/tails after
shutdown, and independently review the final pushed head before merging.

Three native application trials are proportionate MVP qualification over the
D2–D4 foundation fault/privacy tests. Larger proposed application cohorts,
person-signed approval, separate signer OS domains, standard Linux, independent
custody and genuine security-event response remain open as in D5. In-memory
partial series may be lost on an instrumentation exception (the retained D5 P3
follow-up); D6 makes no deliberate instrumentation-fault qualification claim.

Deployment, baseline, reuse and final review results will be recorded below.

## Retained deployment preparation

Initial source `6f21a7f` started the independent application in 54.635 s. Its
first real ingestion task completed, but the workflow attempt remained FAIL:
Paperless inserted whitespace inside the generated marker and the original
oracle required a contiguous substring. The following final recorder write
also failed because its attempt ledger was outside the repository's required
private evidence root. Both errors and the native partial workflow are retained;
this is not a passing deployment qualification attempt.

The owner recipe now records attempts in repository-private `.local/adapter-d6/`
and compares extracted text after whitespace normalization, while keeping exact
ID/title and original-file digest checks. A new workflow on the same running
stock application passed as reconciliation attempt
`7ce5ba87c7914e59a7dee052557c81f7` at `458df4d`. The first upload was not
resubmitted. No app source/configuration or runtime core changed and no restart
was needed. Ten focused tests pass, including actual durable retention of an
incomplete workflow prefix. The initial test path-root error is retained as well.

The first full qualification attempt `65804d672b83436b97b2e7d2cbb5ef65`
at `f6ff12d` stopped before calibration: four of five normal workflows passed,
then an OCR-substituted `O` failed the exact expected `0`. All five native task
histories and the incomplete prefix remain retained. No adapter or control was
created and zero baseline slots were collected.

Focused native diagnosis read the exact original with the image's `pdftotext`
and the pinned upstream parser. The old fixture extracted **49 characters**,
which is below the release's `>50` born-digital threshold; effective OCR mode
was `auto`. The deployment recipe's old `skip` input was unsupported by this
release and had fallen back to that default. The corrected five-line synthetic
invoice extracts **205 characters**, is classified born-digital by the actual
stock parser and preserves the exact marker. The oracle still rejects character
substitutions; this changes the input fixture, not acceptance assertions. The
owner override is corrected to supported `auto` before any baseline, recreating
only webserver and retaining DB/broker/data. Both measurement arms use that
same corrected configuration.

[Pinned text-classification source](https://github.com/paperless-ngx/paperless-ngx/blob/35b0439195bbdb87a6d519152e6782abe0720c3b/src/paperless/parsers/utils.py) ·
[OCR configuration](https://github.com/paperless-ngx/paperless-ngx/blob/35b0439195bbdb87a6d519152e6782abe0720c3b/docs/configuration.md#PAPERLESS_OCR_MODE)

The first pre-baseline maintenance helper invocation failed before a native
command because it attempted to use an uninitialized adapter lifecycle lock.
It remains FAIL (`bcb2830bad05401e9301a37737ac6564`); no adapter existed and no
application instance changed. The normal deployment-owner Compose operation
then recreated only webserver successfully in 45.271 s
(`82082ff5b32d4141b9e9a5eaff195965`), preserving sibling identities and the seed.
A fresh 205-character invoice workflow passed in 2.896 s
(`8177cae579684c219c13473e3f9948ea`); this new document is the fixed seed for the
corrected calibration/qualification. Earlier documents and failed attempts are
retained. Full regression previously passed 1,170/1,170 in 259.375 s; all
production/shared harness hashes remain unchanged. Ten focused tests and the
stock parser/native workflow passed after the fixture correction.

## Corrected frozen result

Clean source `1b4d3aa9925147bbf57e9a97bf41d334d4fb5b8a`, attempt
`37720c34b9144373a9d74851f1020f1e`, passed. All sixteen production/toolchain
hashes and five shared harness hashes equal D5, both before and after the run.
The two Paperless recipe/driver hashes also stayed unchanged. No application
source, production core, adapter, helper, verifier or shared harness change was
needed for the second app.

All **30/30** normal workflows passed: five before calibration, five before
attachment, five attached and five after each of three recoveries. Every
workflow verified actual task completion, text, search, original digest, metadata
update/readback and native unauthenticated denial. All **17/17** refusal/control
assertions passed. Ten enrolled assets matched their exact native bindings.

| Unattached block | Correct document/control reads | Document p95 ms |
|---|---:|---:|
| 1 | 120/120 · 120/120 | 82.187 |
| 2 | 120/120 · 120/120 | 81.487 |
| 3 | 120/120 · 120/120 | 83.720 |

All **360/360** calibration reads and **60/60** warm-ups passed with unchanged
app identities before any adapter registration existed. The same complete
counts apply to the independent read control.

| Native trial | Dispatch elapsed ms | Verification elapsed ms | Owner recovery s | Correct control reads during dispatch/verification |
|---|---:|---:|---:|---:|
| 1 | 9,515.145 | 18,706.877 | 32.068 | 29/29 |
| 2, lost completed reply | 9,045.113 | 18,491.088 | 32.371 | 28/28 |
| 3 | 8,901.746 | 18,812.217 | 31.885 | 28/28 |

All three actual webserver instances stopped and verified as
`WORKLOAD_INSTANCE_STOPPED`. Owner recovery created a new native ID, preserved
DB/broker IDs/start times and the seed's metadata/original digest, and passed
fresh workflows. The first real published-endpoint HTTP 200 replacement made
the current proof unknown; removal allowed the same receipt to verify again.
The second trial discarded the completed reply and reconciled without a new
transport dispatch. Cumulative transport attempts were exactly 1, 2, 3; that
counter is not an independent total of Engine API calls. The control sampler
covers dispatch/verification; owner recovery is timed separately. These three
response timings include isolated client overhead and are characterization,
not a ten-trial or person-signed approval latency cohort.

| Pair/order | Baseline p95 ms | Attached p95 ms | Observed p95 overhead | Correct document reads B / P |
|---|---:|---:|---:|---:|
| 1, B/P | 81.121 | 86.563 | 6.71% | 120/120 · 120/120 |
| 2, P/B | 80.881 | 89.037 | 10.08% | 120/120 · 120/120 |
| 3, B/P | 80.917 | 86.815 | 7.29% | 120/120 · 120/120 |

Both arms total **360/360** correct measured reads and **60/60** correct warm-ups,
with matching complete control counts and no failed, missed or late document
slot. Every pair met the frozen 99%/20% limits and complete-accounting checks.
All **87/87** attached observer polls succeeded. All **6,198** native counter
records across calibration and paired arms were available. The offered load
was one successful read/s; capacity and higher-load behavior are not measured.
No stop occurred inside these steady-load blocks.

The five helper/client cgroups used summed mean **0.167–0.171 CPU cores** and
**69.2–74.1 MiB** as the sum of individual sampled memory maxima, which need not
coincide. Owner instrument CPU was 1.62–1.72 CPU-seconds per attached arm,
including warm-up, reported separately. Per-helper/client IDs were not
serialized, so these resource figures remain owner characterization rather
than independent identity/resource proof. Exact application bindings are signed.
Additional resource, throughput and response thresholds remain unapproved.

The public-key-only CLI verified the downloaded native incident as historical:
runtime OBSERVED; unseen sources and exposure UNKNOWN. Every window and
registration retired, every disposable helper/client/control/replacement
container/network cleaned up, and no residue remained. The owner retains
Paperless at `http://127.0.0.1:23020` and Twenty at `http://127.0.0.1:23000`
with their named data volumes for review and the next independent-application
security-event objective. Neither has a remaining qualification action grant.

[Public samples, native signatures, resource summaries and complete preparation index](../evidence/adapter-d6-paperless-reuse.json)

## Two-application reuse and effort

| Measured scope | Twenty CRM | Paperless-ngx |
|---|---|---|
| Independent stock release | v2.63.0 | v3.5.1 |
| Registered assets | 4 services, 1 network, 2 volumes | 3 services, 1 network, 6 volumes |
| Native authorized stop/recovery | 3/3 server trials | 3/3 webserver trials |
| Matched measured reads per arm | 360/360 | 360/360 |
| Pairwise p95 differences | −6.87%, −7.51%, −3.85% | 6.71%, 10.08%, 7.29% |
| Helper enrollment/bootstrap and first snapshot, after owner inventory | 6.588 s | 6.888 s |
| Full owner qualification wall elapsed, excluding deployment/development | 1,337.363 s | 1,711.318 s, including independent calibration |
| Local override/port/private-env input files | 3 | 3 |
| Override lines normalized to indent-2 JSON; port/env lines | 127; 4/14 | 110; 4/3 |
| Stock app source changes | 0 | 0 |
| Production changes for application qualification | 0 in D5 | 0 in D6; same D5 runtime and shared harness |

Configuration counts exclude verbatim upstream recipes and generated account,
profile, PKI/registry/evidence files. Env counts include keys only; values stay
private. They characterize these recipes, not comparative integration difficulty.
Helper bootstrap timings exclude deployment, discovery, business setup and human
effort; they are not whole-application onboarding claims. Hands-on development
and total end-to-end deployment time were **not measured** and stay UNKNOWN.

Operational steps are resolve/pin stock images, prepare an owned private recipe,
start/bootstrap the app, verify/calibrate business workflows, run owner
qualification, then verify proof and cleanup. The deployment owner supplies the
inventory and authorizes maintenance. Operator approvals are separate-key test
signatures; no person-signed reaction time is claimed. D1 retained startup and
workspace preparation failures. D6 additionally required the documented private
ledger correction, realistic born-digital fixture and supported configuration
input. Those app/test preparation costs remain visible.

D5 introduced the common owner harness. D6 added only `paperless_pilot.py` and
`qualify_paperless_adapter.py` plus focused tests/docs. Application-specific
login, business oracle, deployment and recovery recipes remain outside the
adapter. The shared harness's old company-named assertion is a report label
calling the supplied read oracle; it is not a production CRM dependency.
The exact production/shared hashes are published side by side in both artifacts.

| Capability on these owned deployments | Qualified scope |
|---|---|
| Inventory and signed observation | Exact workloads, network membership and named-volume metadata on Engine 28.4/API1.51 |
| Authorization and effect | Opt-in owner window, independent signer roles, exact native stop and three-sample native/application verification |
| Recovery and evidence | Owner-only recreation/data readback, retired grants, scoped cleanup and historical public-key-only report verification |
| Application intrusion/session/Vault/deception/network-budget defenses | Additional integration required; enrollment does not add the seven layers or revoke native app credentials |
| Kubernetes, multi-agent AI, network, CCTV | Retained interface/roadmap direction; no new family implementation or qualification |

This establishes the **scoped two-app Docker reuse MVP**, subject to final-head
review recorded on [PR #132](https://github.com/AxeH666/Chakravyuha/pull/132). The original larger A–F application cohorts,
person-signed approval, separate signer OS domains, standard Linux, independent
custody and additional metric thresholds remain open. Full planned qualification
and locked product acceptance are incomplete. The next functional objective is
a genuine attributed security event and verified authorized response on an
independent app; this suspension exercise does not establish intrusion detection.

A later owner readiness check returned 200 with the expected data on both apps.
Twenty's old session first returned 401; normal native login restored access to
the same company. That request/login is recorded separately in the public
summary, outside either frozen performance series. No measured request was
retried or replaced.
