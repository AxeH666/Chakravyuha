# PR65 V1 — first independent review and disposition

**Reviewed head:** `713a38c4d81e4888a3ec38a1db5a79afc6c2e957`
**Base:** `6474294321d2460f8203028f90a75b9bd749fbbb`
**Reviewer:** `chakravyuh-reviewer` subagent (DeepSeek V4.1 Flash 1017), a
separate read-only session dispatched with the repository review prompt.
**Verdict:** **BLOCKED**.
**Not a separate human or GitHub identity.** The same repository owner account
hosts the branch.

This record preserves the first review and its disposition. It is not rewritten
as if the blocking findings had not occurred.

## Blocking findings and disposition

| ID | Finding | Disposition |
|---|---|---|
| B1 | The network-namespace comparison parsed the sibling side to a bare numeric ID but kept the driver side as `net:[…]`, so the comparison was vacuously true. | Fixed: both sides are parsed by `net_namespace_id` / `namespaces_distinct`; tests cover equal and different IDs; V1 was rerun. |
| B2 | `foothold.verified` did not require command exit zero/timeout false and did not require the expected mounts. A failed `cat` returned HTTP 200 with empty output. | Fixed: `command_ok` and `foothold_verified` require HTTP 200, exit 0, no timeout, non-empty config/certificate/password-stat output and the expected mount set; the driver itself now marks a script `INCOMPLETE` on a failed command. Tests cover each failure. |
| B3 | The artifact's source revision differed from the reviewed head and the committed signature/source inputs were not self-checked. | Fixed: V1 was rerun at `c7ac689`; the focused suite verifies the committed signature and re-hashes every `source_inputs` entry. `docs/evidence/adversarial-validation-v1-verification.json` records the commands and results. |

## Non-blocking findings and disposition

| ID | Finding | Disposition |
|---|---|---|
| N1 | The harness module is copied by the existing `chakravyuh` package into images, although the vulnerable listener is not. | Documented precisely; no listener entrypoint or vulnerable route enters the product image. Kept in `chakravyuh/` for consistency with existing lab/probe modules. |
| N2 | The record said the overlay had “no host mounts” although it bind-mounts synthetic state. | Corrected to “no published host ports and only read-only bind mounts from the owned synthetic state directory”. |
| N3 | “2/2 paired trials” overstated one protected and one baseline run. | Corrected to “one paired trial (two variant runs)”. |
| N4 | Raw command responses were not actually retained. | Fixed: raw responses are written to ignored `.local/<project>/adv-v1-raw.json` at `0600`; the record states exactly what is retained. |
| N5 | Native safety omitted privileged/PID/IPC/device/lab-network assertions and `validate_lab_config` was not called in the run. | Fixed: native settings and flags added; `validate_lab_config` runs on the resolved compose config before `up`; tests cover the static checks. |
| N6 | The external probe is a dead-destination negative, not a reachable positive control. | Reclassified as supplemental; the internal lab network is the fence. A reachable sink and network positives are V3 work. |
| N7 | Tests were static and did not cover the computed safety logic. | Fixed: 33 tests now cover namespace IDs, exit/timeout/empty-output failures, expected mounts, every safety flag, committed signature and source inputs. |
| N8 | `source_clean` ignored untracked files. | Renamed to `tracked_source_clean`; `untracked_count` and `worktree_clean` are recorded. |
| N9 | `owned_labels` was hardcoded. | Removed; sibling/driver `owned` is derived from inspected labels and required by the validator. |
| N10 | `process_state_pid` was the container PID, not the command PID. | Renamed to `container_state_pid`; the record states that native command-PID/ancestry correlation is V2/F1 work. |
| N11 | The sibling omitted the encrypted/pressure setup paths. | The sibling now refuses to start with `encrypted_resources` or `pressure_boundary`; V2 must extend and review it before F4/Vault. |
| N12 | `Future Work.md` was stale. | Updated to V1 component pass / V2 next. |

## What the first review accepted

The reviewer accepted the real product-handler import, the absence of the
vulnerable route from the product image/compose, the redaction of the published
artifact, the absence of major effect overclaims, and the retained native
UID/hostname/capability/seccomp/marker/network/cleanup observations subject to
B1/B2. It also recorded that the executing-process correlation remains
self-reported and must be strengthened in F1.

## Merge decision

The reviewed head was **not merged**. Changes were made on the same branch; a
fresh independent review of the new final pushed head is required.
