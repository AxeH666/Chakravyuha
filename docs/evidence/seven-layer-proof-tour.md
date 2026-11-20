# Seven-layer proof tour — requirement-to-evidence map

**Status:** package 3 of the demonstration release. The map is the required
pre-change inventory: each case names its requirement IDs, the existing producer,
the executable case, the planned evidence ID and what is verified, partial or
missing. The proof record is produced by `chakravyuh.proof_tour.pack` from the
existing producers; the packager never executes a scenario.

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


## Cases

| Case ID | Requirement | Producer | Executable case | Workload | Scoped status |
|---|---|---|---|---|---|
| `L1-TREASURY-001` | L1, ACC-01 | `exhibition.layer1_treasury` | `python -m chakravyuh.exhibition` | `seven-layer-exhibition` | Verified: synthetic decoy token denied, real token read 200, `honeytoken_reuse` event. |
| `L2-ESCAPE-001` | L2, ACC-01 | `exhibition.layer2_escape` | `python -m chakravyuh.exhibition` | `seven-layer-exhibition` | Verified for allowed DNS, legitimate 200, forbidden denied and native reject counters. No workload-stop claim. |
| `L3-PRESSURE-001` | L3, L3-01, ACC-02 | `exhibition.layer3_pressure` | `python -m chakravyuh.exhibition` | `seven-layer-exhibition` | Verified for the 128 MiB container-memory slice, OOM kill and post-recovery 200. `full_layer: false` is preserved. |
| `L4-TRAP-001` | L4, ACC-01 | `exhibition.layer4_trap` | `python -m chakravyuh.exhibition` | `seven-layer-exhibition` | Verified for descriptor/profile, denied egress, absent protected paths and exact removal. |
| `L5-MIRRORS-001` | L5, ACC-01 | `exhibition.layer5_mirrors` | `python -m chakravyuh.exhibition` | `seven-layer-exhibition` | Verified for synthetic decoy 200 and denied real path (403/404). |
| `L6-GATES-001` | L6, ACC-01 | `exhibition.layer6_gates` | `python -m chakravyuh.exhibition` | `seven-layer-exhibition` | Verified for allowed 200, revoked 403, renewed 200 and zero open operations. |
| `L7-WATCHMAN-001` | L7, ACC-01 | `exhibition.layer7_watchman` | `python -m chakravyuh.exhibition` | `seven-layer-exhibition` | Verified for both allowed and denied native audit rows and the correlation. |
| `VAULT-001` | VAULT-01, ACC-02 | `vault_probe.integration` | `python -m chakravyuh.vault_probe` | `independent-vault` | Verified for the 30-entry decrypt matrix, certificate-alone denial, revoked-token denial, zero out-of-scope plaintext and source stability. |
| `REMOTE-001` | REMOTE-01, ACC-02 | `exhibition_drona.run` | `python -m chakravyuh.exhibition_drona` | `exhibition-drona` | Verified for before 200, after 403, same PID alive, no record returned, `INTRUSION_NEUTRALIZED`, and a separate `AGENT_INSTANCE_TERMINATED` case. |

The packager marks a case `verified` only when every expected field is present
and equal; a missing field is `partial` (or `unknown` when the whole source is
absent) and a present but different value is `failed`.

## Partial proof and missing checks

These are outside the scoped case claim. They are listed rather than silently
folded into a layer success.

| Area | Status | Where it lives / what remains |
|---|---|---|
| L2 bounded substitute-identity refusal | Partial | `tests/test_escape_registry.py::test_workload_stop_requires_exact_signed_authorization` covers the signed stop authorization; the layer case does not observe a substitute identity, and the workload stop is deliberately not claimed here. |
| L3 full Pressure Shield | Partial | The case is the container memory-limit slice only (`full_layer: false`). Legitimate continuity is package 2's sampler; application-level throttling and the full layer remain outside this case. |
| L4 stale identity without disturbing a neighbor | Partial | `tests/test_trap_registry.py::test_no_restart_of_retired_identity`, `test_live_instance_cannot_be_replaced` and `test_container_id_cannot_be_reused` cover stale/foreign identity refusal. A named neighboring-workload non-disturbance assertion is not present. |
| L5 expired or broken route | Partial | `tests/test_router.py::test_stale_pointer_behind_a_newer_transition_is_detected`, `test_tail_truncation_is_detected_by_the_checkpoint` and `test_rollback_returns_to_prior_active_route_and_is_cas_guarded` cover stale/broken/rollback behavior. Explicit route expiry is not asserted. |
| L6 expired, wrong-scope, old-session denials | Partial | The case covers revoked-family denial and fresh-family renewal. Expired, wrong-scope and old-session denials are asserted in the session/authorization suites where present; sibling continuity is package 2. |
| L7 wrong pin, invalid link, replay, time inconsistency, absent data | Partial | `tests/test_evidence.py` covers wrong pinned key, modified records, rollback, reordered chain and missing anchor; `tests/test_exhibition_replay.py` covers tampered replay. Explicit time-inconsistency is not asserted. |
| Independent Vault reusable leaf | Disclosed | A reachable stolen internal leaf can repeat the exact native action within the at-most-30-second window until expiry or verified revocation. This is accepted exposure, not a case failure. |

## Producing the proof record

The three producers are run separately and operator-side. The packager consumes
their reports:

```python
from chakravyuh.proof_tour import pack
record = pack({'exhibition': exhibition_report, 'vault': vault_report,
               'drona': drona_report},
              source_revision=revision, captured_ns=captured_ns, run_id=run_id)
```

The record contains, per case, the case ID, requirement IDs, producer, workload,
expected and observed values, missing/mismatched fields, scope, provenance
(source revision, capture time, run ID) and status. The aggregate is separate
from the guarded incident capture and from the two standalone checks.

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
