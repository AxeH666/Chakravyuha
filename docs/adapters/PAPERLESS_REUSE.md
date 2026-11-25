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
