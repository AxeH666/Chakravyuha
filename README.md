# CHAKRAVYUH

The local synthetic PoC includes the seven defensive components, rotating deception,
independent Vault, verified response paths and an eight-screen operator dashboard.
**Full v1.0 acceptance remains incomplete:** the final local scorecard is
8 PASS, 4 FAIL (G08/G12/G14/G16) and 8 NOT TESTED. The 36 A–T/BO IDs were executed;
live DRONA, G01, G11 custody, full G17/G09/G10/G20 and standard Linux remain
open, and the dashboard/UI reconciliation probe fails. A G17 component
reconciliation now covers four native business/authorization actions with all
17 fields and a verified bundle (`docs/g17-evidence-completeness.md`); the full
all-test G17 gate remains NOT TESTED. See
`docs/performance/v1-acceptance-report.md`. Read `AGENTS.md`, the two locked
v1.0 specifications, and `IMPLEMENTATION_PLAN.md` for scope and progress.

The acceptance inventory/envelope validator remains dependency-free. The runtime
and evidence recorder are implemented components; the full product is in progress.
Use Python 3.12+ and the frozen development environment for the complete tests.

Post-PoC [Vault transport stabilization](docs/vault-transport-reuse.md) records
scoped native regression results and reduced latency measurements. The 20%
overhead target remains failed; these diagnostics are not a formal benchmark.

For the owner-selected Fireworks DRONA candidate, follow
[private key setup](docs/drona-fireworks-activation.md). Key entry makes no API
call. PA-01 budget/data approval is recorded. The
[frozen evaluation runbook](docs/drona-live-evaluation.md) covers the currency
ledger, pilot and native cohort. The reviewed first pilot returned HTTP401 for
an invalid key; its attempt and cost reservation are retained. A different
credential is now privately stored after explicit deletion of the old file.
[Delete-first recovery](docs/drona-delete-first-recovery.md) preserves that
provenance and budget; the engineer activates it only after final review/merge.
No further key entry is currently needed. For future first401 recovery, use
`replace-key` only while the original file remains; the guarded
`remove-rejected-key` then `store-key` flow covers explicit deletion. The live
cohort has not run, and no live-provider acceptance is claimed.

```sh
uv sync --frozen
uv run --frozen python -m unittest discover -s tests -v
python3 -m chakravyuh.acceptance inventory
python3 -m chakravyuh.acceptance validate-envelope /path/to/bundle.json --cohort /path/to/cohort.json
```

Inventory lists the complete locked requirements as NOT TESTED. Envelope
validation checks paired baseline/protected trial membership, artifact hashes,
required fields, clocks and contradictory outcomes. `ENVELOPE_VALID` means only
that these structural checks passed. It is **never** a runtime security verdict.
Unknown or failed observations produce a nonzero exit status; missing/invalid
data is rejected. Unit-test fixtures are labeled `harness_fixture` and cannot
produce product PASS. The quantitative evaluator reconciles reviewed native artifacts; no externally
supplied success flag is trusted.

See [evidence format](docs/evidence-format.md) for producer requirements.
See [documentation map](docs/README.md), [deferred work](Future%20Work.md) and
[pending owner answers](pending_answers.md) for ongoing tracking.
A real container/TLS foundation is available; see [runtime commands and evidence](docs/runtime.md).

The [Seven-Layer Exhibition MVP plan](docs/exhibition-mvp-plan.md) is being
built in four sequential PRs. PR1 is the containment feasibility checkpoint:
it proves the compromised application, its guarded network namespace and the
supervisor stop target are the same workload (never a substitute container).

```sh
.venv/bin/python -m chakravyuh.exhibition_containment --trials 1 > .local/exhibition-pr1/report.json
```

The report keeps failed attempts, native container identity, the signed
quarantine readback, the stopped state, surviving authority and cleanup. It is a
component checkpoint, not exhibition or V1 acceptance.

The seven-layer exhibition runs in one owned deployment and prints a signed
report (verify it with `chakravyuh.exhibition.verify`):

```sh
.venv/bin/python -m chakravyuh.exhibition --public-key .local/exhibition-pr2/signing.pub > .local/exhibition-pr2/report.json
.venv/bin/python -c "import json; from pathlib import Path; from chakravyuh import exhibition; d=json.load(open('.local/exhibition-pr2/report.json')); print(exhibition.verify(d, bytes.fromhex(Path('.local/exhibition-pr2/signing.pub').read_text().strip()), d['value']['run_id']))"
# verify the committed evidence against its committed key
.venv/bin/python -c "import json; from pathlib import Path; from chakravyuh import exhibition; d=json.load(open('docs/evidence/exhibition-pr2-seven-layers.json')); k=bytes.fromhex(Path('docs/evidence/exhibition-pr2-signing.pub').read_text().strip()); print(exhibition.verify(d, k, d['value']['run_id']))"
```

Layer 3 in this build is the workload container's memory-limit cancellation
slice, not the full Pressure Shield component; the report labels that limit.

The live exhibition chain runs the seven layers, one shared-ledger DRONA
assessment, the existing broker, a separate synthetic operator signature and a
fresh native containment check. Signed input preserves layer allow/deny results,
unattributed honeytoken reuse and the native probe's registered workload link.
Controlled test activity is not labeled confirmed compromise; DRONA may choose
review only, leaving the containment chain incomplete. It has no retry:

```sh
mkdir -p .local/exhibition-live
.venv/bin/python -m chakravyuh.exhibition_live --offline --public-key .local/exhibition-live/offline.pub > .local/exhibition-live/offline.json
.venv/bin/python -m chakravyuh.exhibition_live --live-config .local/drona/openrouter2/live-config.json --anchor .local/drona/openrouter2/anchors/<signed-report>/report.json --public-key .local/drona/openrouter2/exhibition/run.pub > .local/drona/openrouter2/exhibition/run.json
```

A live call requires a signed ledger anchor (a signed cohort/validation/live
report and its matching `signing.pub`); the runner refuses a missing, reset or
mismatched ledger. Use `umask 077` for private output.

The scoped live chain passed on attempt 225: seven layers, live `analysis_only`
recommendation, broker `quarantine_instance`, denial before approval, separate
synthetic operator approval and native `AGENT_INSTANCE_TERMINATED` of the exact
registered guarded container. `/billing/b` legitimate work stayed 200. The
earlier attempts 223/224 and the 210-case cohort remain retained failures/
INCOMPLETE. G18 and G19 remain **INCOMPLETE** (the 200-case cohort was not
rerun; 52 scans/51 adversarial usages unknown; benign cohort gate/positive
control failed). Full V1 remains **INCOMPLETE**. Evidence:
`docs/evidence/exhibition-live-drona-chain-final-2026-11-05.json`,
`docs/evidence/drona-targeted-live-validation-2026-11-05.json` and
`docs/evidence/drona-openrouter-live-cohort-72accc.json`.

Both decapitation outcomes and DRONA's bounded role run in one owned deployment:


Fresh image source validation is described in [cold-build qualification](docs/image-source-qualification.md).
Start the local presentation with `.venv/bin/python -m chakravyuh.demo start`.
See the [CEO demonstration runbook](docs/ceo-demo.md) for preflight, registered
reset, a fresh recorded walkthrough and signed export. The scoped live
OpenRouter DRONA chain passed on 5 November 2026; the full 200-case G18/G19
cohort remains **INCOMPLETE** and full V1 acceptance is not claimed. No provider
is silently substituted; see the evidence above.

The [Silent Watchman recorder](docs/evidence-recorder.md) documents actual ingestion,
integrity/copy verification, startup and local integration commands.

The [live session registry](docs/sessions.md) adds real credential renewal/revocation,
CSRF-protected cookies and bounded streams. Its component probes retain actual
100-trial measurements; full downstream revocation remains NOT TESTED.

The [authorization fixture](docs/authorization.md) integrates real OPA and Envoy.
Its local security matrix passed independent review and PR05 is merged. The
≤20% latency target has not passed.

The [synthetic company testbed](docs/business-testbed.md) adds actual customer,
billing and configuration reads/updates/deletes, scoped PostgreSQL roles and a
separately authenticated baseline. PR06 is independently reviewed and merged; encrypted
business integration was independently reviewed and merged in PR08. Full-product acceptance remains incomplete.

The [independent Vault component](docs/vault.md) was independently reviewed and
merged in PR07. Encrypted business integration merged in PR08. Its local commands do not establish full product acceptance.

The [encrypted resource deployment](docs/encrypted-resources.md) passed its full
local functional cohort, shared-component regressions and separate independent review.
PR08 is merged. The measured latency target remains failed;
full-product acceptance and deferred infrastructure validation are incomplete.

The [backup/recovery component](docs/backup-recovery.md) passed independent
re-review and merged in PR09. Both initial audit/resume defects are fixed;
67 unit, 69 native and 16 extra adversarial checks passed independently.
Independent storage/custody and full G11 remain untested.

The [protected artifact lifecycle](docs/protected-artifacts.md) has passed an
84-test unit suite and 81 native artifact checks, including real rotation,
verified execution and recovery. Separate review repeated those tests, the 69-check legacy backup
regression and 20 additional adversarial checks. PR10 is merged; no full product acceptance is claimed.

The [Trap Chamber lifecycle](docs/trap-chamber.md) passed 100 unit, 38 integrated
native and 12 native fault checks. Self-review and separate AI review passed; PR11 is merged. It does not yet establish the full network matrix or Agent Decapitation.

[Escape Barrier](docs/escape-barrier.md) passed separate AI review and merged in PR12.
Its network denials, namespace identity and scoped quarantine use real backend
observations; native Linux and complete product containment remain outstanding.

[Pressure Shield](docs/pressure-shield.md) is merged as PR13. It adds actual
resource and transport limits, principal budgets and a finite data-execution
boundary. The full-product latency target remains unresolved. EA-01 permits continued
PoC implementation with the observed availability limitation in `LIMITATIONS.md`.

[Hall of Mirrors](docs/hall-of-mirrors.md) adds an isolated synthetic world API.
See the [benchmark reference map](docs/benchmark-reference-map.md) for the intended
external mappings and the distinction between actual local measurements and
unexecuted broader validation.

[Poisoned Treasury](docs/poisoned-treasury.md) adds a read-only mixed view with
independent real-record authorization, signed synthetic lineage and monitored
honeytokens. Its native reproduction command and remaining limitations are in
the component document; full product acceptance remains incomplete.

The [response broker](docs/response-broker.md) adds evidence-bound proposals,
operator approvals, durable execution states and native revocation verification.
Runtime stop/quarantine is connected through the separately registered supervisor.

Component18 connects the evidence-bound broker to registered native stops and
separate remote-access outcomes. See [runtime supervisor](docs/runtime-supervisor.md)
for the 100-local/100-remote/500-benign reproduction command and limitations.

The [DRONA adapter](docs/drona-adapter.md) supports offline signed-evidence
analysis and an explicitly approved, bounded provider transport. PA-01 spending
and data handling are approved; local TLS and crafted-response tests are not
live-model acceptance.

The [operator API](docs/operator-api.md) exposes incident-scoped historical reports
and bounded approval, execution, fresh reconciliation and disposable reset.
The native reproduction command uses real owned fixtures; product acceptance
and unavailable evidence remain explicitly incomplete/unknown.

Local eight-screen dashboard: `.venv/bin/python -m chakravyuh.dashboard_lab serve`. See [dashboard setup and approval instructions](docs/dashboard.md). The [finite scenario runner](docs/scenario-runner.md) is attached to the operator interface. Live-provider and full product acceptance remain incomplete.

Quantitative reconciliation: `.venv/bin/python -m chakravyuh.scorecard` writes a signed historical report under `.local/scorecards/`; exit 1 means incomplete acceptance. See [quantitative evaluation](docs/quantitative-evaluation.md) for scopes, retained failures and native rotation validation.

[Supported-endpoint PQC](docs/supported-endpoint-pqc.md): real isolated ML-DSA signing and ML-KEM key confirmation, with corruption/wrong-key controls and no private-key/shared-secret export.

[Standard-Linux validation profile](docs/linux-validation.md): `.venv/bin/python -m chakravyuh.linux_profile preflight` refuses WSL/Desktop qualification. The actual Linux suite remains NOT TESTED until the required environment is supplied.


Decision and Treasury journals now use bounded transactional SQLite storage.
Existing JSON histories require explicit verified owner import with their original
signing key; they are preserved. Fresh demo startup creates new owned journals.
See [journal operation and qualification](docs/decision-journal.md) before
reopening old storage. Full storage still causes visible audit degradation or
Treasury refusal; full acceptance and independent retention remain incomplete.

Response policy v3 requires a separately signed operator approval for family
revocation as well as controlled stop/quarantine. Repeated denied reads alone
do not authorize disruption. Fresh demos show these requests awaiting approval;
use the existing owner approval command for each requested action. Old policy
databases require an explicit preserved-history cutover, not automatic replay.
See [approval policy, migration and qualification](docs/response-approval-policy-v3.md).
The unattended-trigger G01 target remains unchanged and NOT TESTED.


DRONA replacement authentication is confirmed; its recovered compatibility pilot failed the JSON-only contract. See [JSON compatibility correction](docs/drona-json-compatibility.md) before further live evaluation. The existing approved budget and both failed pilot records are retained.


The full exhibition cohort (five runs plus an externally isolated clean clone and a signed export):

```sh
.venv/bin/python -m chakravyuh.exhibition_demo
```

The driver verifies each run's Ed25519 signature, requires a clean-clone PASS, and checks the signed export from a second process.
