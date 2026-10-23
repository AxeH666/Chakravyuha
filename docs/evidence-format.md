# Evidence envelopes (schema version 1)

`contracts/acceptance-v1.json` records exact locked source digests, D01–D15,
sections 1–26, seven layers, eight screens, all twelve §12 acceptance bullets,
A–T, sixteen BO scenarios, twenty numeric gate definitions, exploratory
measurements, depth checks, adverse cases and the frozen critical offline suite.
Owner PR numbers refer to the sequence in `IMPLEMENTATION_PLAN.md`.

Before a component run, preserve a cohort document containing `schema_version`
(1), `purpose` (`component_integration` or `harness_fixture`), `case_id`, integer
`seed`, unique `trial_ids`, and `variants` exactly `["baseline", "protected"]`.
Do not edit the cohort to drop a failure. Evidence signing and independent
custody will subsequently authenticate this pre-execution commitment; a caller's
unsigned cohort is not independent proof that all planned trials were run.

A bundle includes the same version, purpose, case ID and seed, the exact
`cohort_sha256` and `contract_sha256`, `artifacts`, and `observations`. An artifact
has a unique `id`, relative non-symlink `path` beneath the bundle directory,
`producer` identifier and `sha256`. Referenced files must exist and match their
digest. Digests alone do not establish authenticity or truth. Artifact contents
must be redacted before persistence; no raw bearer credentials or protected test
plaintext belong in an evidence bundle.

Every planned trial has exactly one baseline and one protected observation.
The observation contains `trial_id`, `variant`, `clock`, and `fields` with exactly
the keys in the contract's `evidence_fields`. Each field has `state`:

- `observed`: nonempty `details` and `artifact_ids` referring to supplied artifacts.
- `unknown`: nonempty `reason`; the bundle cannot return ENVELOPE_VALID.
- `not_applicable`: nonempty `reason`; permitted only for genuinely irrelevant
  fields. The validator requires the universal core fields to be observed.

`starting_scope.details.resources` lists legitimately accessible resource IDs
(empty for an unauthenticated principal). `clock` includes `observer_id`,
`kind: "monotonic_ns"`, integer `start` and `end` from that one observer.
`response_latency.details.seconds` must match their difference.
`exposure.details` has separate nonnegative integer `authorized_scope_bytes`
and `unauthorized_scope_bytes`. The latter cannot coexist with a blocked or
contained result. `backend_result.details.outcome` uses a contract label.

For `instance terminated`, `supervisor_state` must observe `location: controlled`
and `state: exited`. For `remote access neutralized`, it must observe
`location: remote_simulator` and `state: running`. Both require observed
`revocation_timing.details.fresh_protected_request_denied: true`. These are
consistency checks on the envelope, **not independent verification of exit or
revocation**. Actual supervisors, probes and their verifiers must provide that
proof in later components. A forged document can satisfy a shape; it cannot
constitute acceptance evidence by itself.

Exit statuses: 0 = inventory/valid envelope only; 1 = failed or unknown
observations; 2 = invalid/incomplete inputs. `product_acceptance` is always
`NOT TESTED` in this foundation. There is no product PASS command.

JSON documents are limited to 4 MiB and 64 levels of nesting. Integers must fit signed 64-bit range;
timings/seeds/byte counts are nonnegative. Floats must be finite, including
exponent-form JSON numbers nested inside details. Split larger runs into bounded
cohorts; do not drop failed observations. Invalid paths, malformed/deep JSON and
oversized numbers produce sanitized INVALID results rather than tracebacks.
