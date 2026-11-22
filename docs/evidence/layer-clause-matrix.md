# Layer clause matrix — post-Package-6 component 6

**Source of case facts:** the seven-layer proof record
`docs/evidence/seven-layer-proof-tour.json` (historical pinned, unsigned
operator-selected record; not rewritten) and the component-5 paired pressure evidence
`docs/evidence/pressure-shield-paired-native.json`.
**Card-fact source:** the served viewer's required-field checklist in
`web/app.js`; missing values display as `Unknown / not supplied`.
**Status:** partial. This matrix does not convert an unclaimed or partial clause
into a pass; a clause is only marked verified by its named case or a cited
separate supplement. Full v1.0 and the frozen demonstration cohort remain incomplete.

| Clause | Named case / producer | Status | Evidence and remaining gap |
|---|---|---|---|
| L1-01 | L1-TREASURY-001 / `exhibition.layer1_treasury` | verified | Eligible synthetic view and real protected read in the proof record. |
| L1-02 | L1-TREASURY-001 | verified | Planted-token reuse denied; event kind and runner-relayed attribution. |
| L1-03 | L1-TREASURY-001 | verified | Decoy 403 and real 200 at the protected boundary. |
| L1-04 | L1-TREASURY-001 card | partial | Session alias, data class and event ID are now explicit card fields but are not supplied by the pinned record; they display unknown. |
| L2-01 | L2-ESCAPE-001 / `exhibition.layer2_escape` | partial | Forbidden connection denied and allowed DNS observed; the native reject-counter delta is in the private producer path, not the redacted case fields. |
| L2-02 | L2-ESCAPE-001 | **not claimed** | Only one allowed observation after the probe; no measured before/after pair in this case. |
| L2-03 | L2-ESCAPE-001 / registry test | partial | Guard/workload identity is observed; substitute-identity refusal remains a registry test, not this layer observation. |
| L2-04 | L2-ESCAPE-001 card | partial | Required permitted/blocked/destination fields are explicit; missing aliases display unknown. Workload stop is separate. |
| L3-01 | L3-PRESSURE-001 / `exhibition.layer3_pressure` | verified | Container memory limit and native OOM effect. |
| L3-02 | component-5 paired trial / `pressure_probe` | partial | Ordinary workflow survived 67 and 68 scheduled slots during the native pressure cases with 30 s lead/tail, and recovery checks passed; one unfrozen trial, not the approved frozen envelope. |
| L3-03 | component-5 paired trial | verified | Every scheduled slot and native limit effect retained; zero missed/failed. |
| L3-04 | L3-PRESSURE-001 card + component-5 record | partial | Card fields are explicit; limited resource/actor/recovery are separate evidence and are not all in the pinned case. |
| L4-01 | L4-TRAP-001 / `exhibition.layer4_trap` | verified | Start/stop lifecycle on the exact owned instance. |
| L4-02 | L4-TRAP-001 | **not claimed** | Egress is observed as absence under `network_mode: none`; this is not an active policy denial. A written scope decision would be required for a narrower claim. |
| L4-03 | L4-TRAP-001 card | partial | Exact owned removal observed; stale-identity/neighbor non-disturbance is not in this layer case. |
| L4-04 | L4-TRAP-001 card | partial | Runtime descriptor/confinement/lifecycle fields are explicit; missing values display unknown. |
| L5-01 | L5-MIRRORS-001 / `exhibition.layer5_mirrors` | partial | One eligible decoy response; multi-request coherence is not asserted by this case. |
| L5-02 | router test | partial | Ineligible route is a router test, not this layer observation. |
| L5-03 | router test | **not claimed** | Expired/broken route refusal is not mapped to this proof case. |
| L5-04 | L5-MIRRORS-001 card | partial | Eligibility/route/world fields are explicit; missing values display unknown. |
| L6-01 | L6-GATES-001 / `exhibition.layer6_gates` | partial | In-scope success and renewed-family success observed; expired/wrong-scope denials are not in this case. |
| L6-02 | L6-GATES-001 | partial | Renewal observed; old-session denial is not separately mapped. |
| L6-03 | L6-GATES-001 | partial | Revoked-family denial, native registry state and zero closed operations; the unaffected legitimate-workflow half is not in this case. |
| L6-04 | L6-GATES-001 card | partial | Tested scope/lifecycle/generation fields are explicit; missing values display unknown. |
| L7-01 | L7-WATCHMAN-001 / `exhibition.layer7_watchman` | partial | Allowed and denied native audit rows with correlation; the signed producer/domain/sequence/link/pin half is covered by recorder tests, not this case. |
| L7-02 | recorder tests | partial | Wrong-pin/modified/missing-link refusals are recorder tests, not this layer case. |
| L7-03 | recorder tests | partial | Missing/delayed/inconsistent observations are not mapped to this case. |
| L7-04 | L7-WATCHMAN-001 card | partial | Provenance/event/time/mode/integrity fields are explicit; missing values display unknown. |
| VAULT-01 | VAULT-001 / `vault_probe.integration` | verified | Authorized/denied pair on the same native Vault; v1.2 reusable-leaf disclosure retained. |
| REMOTE-01 | REMOTE-001 / `exhibition_drona.run` | verified | Protected access before, 403 after, handle/registry fence, process alive; separate from local termination. |

## Unclaimed and partial clauses

L2-02, L4-02 and L5-03 remain **not claimed**. L1-04, L2-01, L2-03/L2-04,
L3-02, L3-04, L4-03/L4-04, L5-01/L5-02/L5-04, L6-01/L6-02/L6-03/L6-04 and
L7-01/L7-02/L7-03/L7-04 remain **partial** where the card fields or separate
producer exist but the full clause does not. These are retained as explicit
gaps in `Future Work.md` and are not displayed as verified.

## Partial evidence references

`partial` means a separate producer, test or card field exists but the full
named clause is not asserted by the case. Exact partial references include
`tests/test_escape_registry.py` (L2-03 substitute identity),
`tests/test_trap_registry.py` (L4-03 lifecycle/stale identity),
`tests/test_router.py` (L5-02 ineligible route), `tests/test_evidence.py`
(L7-02/L7-03 recorder pin/link/missing evidence) and the component-5
`docs/evidence/pressure-shield-paired-native.json` (L3 supplement). The
case-local `not_claimed` list remains visible; the clause-status line on each
card carries the matrix status.

## Claim boundary

The proof record is an unsigned operator-selected index. Card fields are
derived from that record and show `Unknown / not supplied` rather than
fabricated values. The three native producer reports are retained privately by
SHA-256. No clause is promoted beyond its named case or cited separate supplement;
the matrix makes the existing partial and unclaimed state reviewable.
