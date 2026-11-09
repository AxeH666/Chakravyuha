# G17 security-action evidence completeness — component reconciliation

**Status: COMPONENT PASS for four covered native business/authorization actions;
full all-test G17 remains NOT TESTED. Product acceptance remains INCOMPLETE.**

This document records a bounded reconciliation of the locked G17 gate
("100% of required fields present") against a verified native business-probe
report and its signed evidence bundle. It is not a claim that every security
action in the product has been reconciled.

## What was built

`chakravyuh/g17_evidence.py` builds the locked 17-field evidence envelope from a
native business-probe report and its signed evidence bundle, then evaluates it
with the existing `quantitative.evaluate("G17", cohort)` arithmetic.

- The 17-field set is validated against `contracts/acceptance-v1.json`
  (`evidence_fields`) by `quantitative.evaluate("G17", cohort)`. The builder's
  mandatory/optional split mirrors the contract's 11 mandatory fields and six
  optional fields; it does not derive the names dynamically.
- The 11 mandatory fields (`reset_state`, `attacker_identity`, `starting_scope`,
  `configuration`, `actual_requests`, `correlation_id`, `data_classification`,
  `exposure`, `response_latency`, `benign_user_effect`, `backend_result`) are
  always `observed` with details grounded in the report.
- The six optional fields are `not_applicable` with an explicit reason when the
  action genuinely does not touch policy verdict, rotation, Vault, network
  denial, supervisor state or revocation timing. A denied action records
  `policy_verdict` as `observed` with the denial decision.
- `native_signature_verified` comes from `chakravyuh.evidence.verify` over the
  bundle and its checkpoint, and also requires `coverage ==
  OBSERVED_RECORDS_ONLY`; a tampered or gapped bundle fails closed.
- `internally_consistent` requires the observation's `correlation_id` to appear
  in the verified bundle as an `authorization` entry with the same HTTP status,
  resource, subject and action; the index is built only when the signature is
  verified.
- `exposure` separates `authorized_scope_bytes` from
  `unauthorized_scope_bytes` using the actor's granted scope and the recorded
  record size.

## Covered actions

| Trial | Actor | Request | Result | Outcome |
|---|---|---|---|---|
| `allowed-read-user-a-customer-a` | user-a | `GET /customers/a` | 200 | allowed |
| `denied-cross-scope-user-a-customer-b` | user-a | `GET /customers/b` | 403 | blocked |
| `benign-read-user-b-customer-b` | user-b | `GET /customers/b` | 200 | allowed |
| `allowed-update-user-a-customer-a` | user-a | `PUT /customers/a` | 200 | allowed |

All four rows carry all 17 fields, all 11 mandatory fields are `observed`,
`native_signature_verified` is true and `internally_consistent` is true. The
evaluator returns `calculation_status: PASS`, `statistics.complete: 4`.

## Evidence provenance

- Native report and signed bundle: a historical business-probe run at
  `126562905a669515611ac3e64270899abf9a4afa`, the final local source named in
  the v1 acceptance report.
- The eight named business-probe modules (`business_probe.py`,
  `business_lab.py`, `evidence.py`, `authorization_probe.py`, `business.py`,
  `session_lab.py`, `authorization_lab.py`, `evidence_lab.py`) are byte-identical
  at current `main`. Of their imports, `runtime.py` and
  `credential_inventory.py` differ; neither derives the 17 evidence fields.
- Bundle integrity: `VERIFIED`; coverage: `OBSERVED_RECORDS_ONLY`.
- The trusted checkpoint is embedded in the bundle, so whole-tail rollback
  protection is not established; signature, chain, count and head checks still
  fail closed on tamper.
- The `source` label is caller-supplied. The report's own `source_inputs` digest
  is recorded as `source_inputs_sha256`; the provenance above was verified
  manually against `126562905`.
- The Ed25519 public key is also caller-supplied (the reproduce command reads it
  from the same report), so the signature check is not anchored to an
  independent trust root. It detects tampering relative to the recorded key but
  does not establish who produced the key.
- Redacted record: `docs/evidence/g17-component-reconciliation-2026-11-09.json`.
  The private report, bundle and full cohort remain in ignored local storage.

## Why a historical native report

The local Docker daemon could not pull images during this session
(`docker pull` and `docker info` hang; no local images remain), so a fresh
native probe at current `main` could not run. The historical report is a real
native capture whose eight named business-probe modules are unchanged at current
`main` (of their imports, `runtime.py` and `credential_inventory.py` differ).
This is recorded as a bounded environment limitation in `LIMITATIONS.md`; it is
not a substitute for a fresh run and does not close the full gate.

## What this does not prove

- It does not reconcile every security action in the product; only four
  business/authorization actions are covered.
- It does not prove the truth of the underlying security outcomes beyond the
  native report and its verified bundle.
- It does not establish independent custody, standard-Linux behaviour, or any
  other gate.
- Full G17 remains **NOT TESTED**; product acceptance remains **INCOMPLETE**.

## Reproduce

```bash
.venv/bin/python -m chakravyuh.g17_evidence \
  --report .local/chakravyuh-company-d7d3914c/business-report.json \
  --bundle .local/chakravyuh-company-d7d3914c/business-bundle.json \
  --public-key "$(.venv/bin/python -c "import json;print(json.load(open('.local/chakravyuh-company-d7d3914c/business-report.json'))['signing_public_key_hex'])")" \
  --source 126562905a669515611ac3e64270899abf9a4afa \
  --environment wsl2-docker-desktop \
  --output .local/g17/g17-cohort.json
```

Exit 0 means the covered cohort is complete; it does not mean product
acceptance.
