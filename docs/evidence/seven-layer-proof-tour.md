# Seven-layer proof tour — requirement-to-evidence map

**Status:** package 3 of the demonstration release. The map is the required
pre-change inventory: each case names its requirement IDs, the existing producer,
the executable case, the planned evidence ID and what is verified, partial or
missing. The proof record is produced by `chakravyuh.proof_tour.pack` and
`source_summary` from the existing producers; the packager never executes a
scenario.

**Source:** `chakravyuh/proof_tour.py` (registry and packager),
`chakravyuh/exhibition.py` (layers 1–7), `chakravyuh/vault_probe.py`,
`chakravyuh/exhibition_drona.py`. **Evidence ID prefix:** each case ID.

## Native result at `ec66951`

The three producers were run separately on the owned fixtures. The exhibition
reported PASS with all seven layers `effect` and `denial` true, legitimate
continuity true, source clean and zero remaining fixtures (89.5 s). The Vault
probe reported PASS with 41/41 checks. The remote exhibition reported PASS with
7/7 checks, `INTRUSION_NEUTRALIZED` while the remote PID stayed alive, and a
separate `AGENT_INSTANCE_TERMINATED` case. The packager verified all nine cases
with no missing or mismatched fields. Raw report hashes and per-case provenance
are in [the proof record](seven-layer-proof-tour.json); the raw reports remain
private.

The record is an unsigned redacted index, not an independently verifiable
artifact. The signed source evidence and private raw reports remain the trust
anchor.

## Cases

| Case ID | Requirement | Producer | Executable case | Workload | Scoped status |
|---|---|---|---|---|---|
| `L1-TREASURY-001` | L1-01, L1-02, L1-03 | `exhibition.layer1_treasury` | `python -m chakravyuh.exhibition` | `seven-layer-exhibition` | Verified: synthetic decoy token denied, real token read 200, `honeytoken_reuse` event. L1-04 facts are not in this record; tracked in Future Work. |
| `L2-ESCAPE-001` | L2-01 | `exhibition.layer2_escape` | `python -m chakravyuh.exhibition` | `seven-layer-exhibition` | Verified for allowed DNS, legitimate 200, forbidden denied and native reject counters. No workload-stop claim; substitute-identity refusal is a registry test. |
| `L3-PRESSURE-001` | L3-01, L3-03 | `exhibition.layer3_pressure` | `python -m chakravyuh.exhibition` | `seven-layer-exhibition` | Verified for the 128 MiB container-memory slice, OOM kill and post-recovery 200. `full_layer: false` is preserved; L3-02 continuity is package 2. |
| `L4-TRAP-001` | L4-01 | `exhibition.layer4_trap` | `python -m chakravyuh.exhibition` | `seven-layer-exhibition` | Verified for descriptor/profile, absent protected paths and exact removal. Egress is observed as **absence** because the fixture uses an isolated network namespace with no external connectivity (`network_mode: none`); denial-vs-absence (L4-02) is not claimed. |
| `L5-MIRRORS-001` | L5-01 | `exhibition.layer5_mirrors` | `python -m chakravyuh.exhibition` | `seven-layer-exhibition` | Verified for synthetic decoy 200 and denied real path (403/404). The ineligible-route case (L5-02) is a router test, not this layer case. |
| `L6-GATES-001` | L6-03 | `exhibition.layer6_gates` | `python -m chakravyuh.exhibition` | `seven-layer-exhibition` | Verified for allowed 200, revoked 403, renewed 200 and zero open operations. Expired/wrong-scope/old-session denials are not asserted by a dedicated test and are not claimed. |
| `L7-WATCHMAN-001` | L7-01 | `exhibition.layer7_watchman` | `python -m chakravyuh.exhibition` | `seven-layer-exhibition` | Verified for both allowed and denied native audit rows and the correlation. Wrong-pin/replay/absent cases are recorder tests; explicit time inconsistency is not asserted. |
| `VAULT-001` | VAULT-01 | `vault_probe.integration` | `python -m chakravyuh.vault_probe` | `independent-vault` | Verified for the 30-entry decrypt matrix, certificate-alone denial, revoked-token denial, zero out-of-scope plaintext and source stability. |
| `REMOTE-001` | REMOTE-01 | `exhibition_drona.run` | `python -m chakravyuh.exhibition_drona` | `exhibition-drona` | Verified for before 200, after 403, same PID alive, no record returned, `INTRUSION_NEUTRALIZED`, and a separate `AGENT_INSTANCE_TERMINATED` case. |

Each case claims only the sub-requirement its observation fully supports;
`not_claimed` lists the rest. The record deliberately underclaims L2-02,
L4-03, L5-03 and the L6-01/L6-02 denial clauses because the layer case does not
observe a before/after allowed pair, neighbor non-disturbance, route expiry, or
expired/wrong-scope/old-session denial. Those remain covered elsewhere or
missing as listed below; the case IDs are not used to imply otherwise.

Where a claimed ID contains several clauses, the `requirement_note` names the
clauses the case does not observe: L3-03 per-request preservation, L4-01
application transaction, L5-01 cross-request coherence, and the L3-04/L4-04/
L5-04 display facts are not in this record; tracked in Future Work.

The packager marks a case `verified` only when its source report passes its own
verdict gate, every expected field is present and equal, and no source row is
duplicated. A missing field is `partial` (or `unknown` when the whole source is
absent); a present but different value, a failed source gate or a duplicate row
is `failed`.

## Partial proof and missing checks

These are outside the scoped case claim. They are listed rather than silently
folded into a layer success.

| Requirement | Status | Where it lives / what remains |
|---|---|---|
| L2-03 substitute identity | Partial | `tests/test_escape_registry.py::test_workload_stop_requires_exact_signed_authorization` covers the signed stop authorization; the layer case does not observe a substitute identity, and the workload stop is deliberately not claimed. |
| L2-02 allowed before and after | Partial | The layer case has one allowed observation after the forbidden probe, not a measured before/after pair; the baseline call is a separate observation. |
| L3-03 per-request preservation, L4-01 application transaction, L5-01 cross-request coherence | Partial | The case notes disclaim these clauses; the observed fields cover the configured limit, the start/stop lifecycle and one decoy response. |
| L3-02 legitimate continuity under pressure | Partial | Package 2's sampler covers the ordinary workflow; this case is the container memory-limit slice only. |
| L4-02 denial versus absence | **Missing** | The fixture uses an isolated network namespace with `network_mode: none`, so the probe observes unreachability, not a policy denial. The protected paths are absent, not denied. A matched denial control would be required to claim the distinction. |
| L4-03 stale identity without disturbing a neighbor | Partial | `tests/test_trap_registry.py::test_no_restart_of_retired_identity`, `test_live_instance_cannot_be_replaced` and `test_container_id_cannot_be_reused` cover stale/foreign identity refusal. A named neighboring-workload non-disturbance assertion is not present. |
| L5-02 ineligible route | Partial | `tests/test_router.py` covers routing and eligibility; the layer case is the eligible decoy path. |
| L5-03 expired or broken route | Verified elsewhere | `tests/test_router.py::test_expired_route_denies_instead_of_real_fallback`, `test_stale_pointer_behind_a_newer_transition_is_detected`, `test_tail_truncation_is_detected_by_the_checkpoint` and `test_rollback_returns_to_prior_active_route_and_is_cas_guarded` cover expiry, stale and rollback behavior; not in the layer case. |
| L6-01/L6-02 expired, wrong-scope, old-session denials | **Missing** | The case covers revoked-family denial and fresh-family renewal. No dedicated test asserts expired or wrong-scope credential denial, and the requirements document reuses L6-01/L6-02 for both the success and denial clauses. |
| L7-02/L7-03 wrong pin, replay, absent, time inconsistency | Partial | `tests/test_evidence.py` covers wrong pinned key, modified records, rollback, reordered chain and missing anchor; `tests/test_exhibition_replay.py` covers tampered replay. Explicit time inconsistency is not asserted. |
| L1-04/L4-04/L5-04/L6-04/L7-04 display facts | Partial | The producer-side facts exist in the reports; the ChakraView cards show producer, workload, observed fields and packaging time, but the proof record does not carry aliases, world versions or event IDs; remaining work. |
| Independent Vault reusable leaf | Disclosed | A reachable stolen internal leaf can repeat the exact native action within the at-most-30-second window until expiry or verified revocation. This is accepted exposure, not a case failure. |

## Producing the proof record

The three producers are run separately and operator-side. The packager consumes
their reports:

```python
from chakravyuh.proof_tour import pack, source_summary

# exhibition_envelope is the signed {"value": ..., "signature": ...} object.
exhibition = exhibition_envelope['value']
sources = {'exhibition': exhibition, 'vault': vault_report, 'drona': drona_report}
hashes = {'exhibition': sha256(exhibition_file), 'vault': sha256(vault_file),
          'drona': sha256(drona_file)}
record = pack(sources, source_revision=exhibition['source_revision'],
              captured_ns=captured_ns, run_id=exhibition['run_id'])
record['sources'] = source_summary(sources, hashes)
```

`raw_report_sha256` is the SHA-256 of the exact bytes of the producer's retained
output file. `pack` supplies the cases, aggregate and limits; `source_summary`
supplies the source block. The committed record is produced by that snippet and
no hand-added limits.

The record contains, per case, the case ID, requirement IDs, not-claimed IDs,
producer, workload, expected and observed values, missing/mismatched fields,
source-gate failures, scope, provenance (source revision, capture time, run ID)
and status. The aggregate is separate from the guarded incident capture and from
the two standalone checks.

## Limits

- The packager does not execute, approve or repair; a missing observation stays
  unknown.
- The layer cases use the owned synthetic exhibition fixture; they do not prove
  arbitrary application behavior.
- The Vault case binds the authorized/denied pair to the same native service but
  does not prove independent custody.
- The remote case is an owned simulation; `INTRUSION_NEUTRALIZED` means protected
  access was lost, not that the remote process was killed.
- G14 and G16 remain failed and are reported separately.
