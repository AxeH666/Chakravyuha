# PR65 V1 — second independent review and disposition

**Reviewed head:** `f60d204b3cb72687b98dce556ae94b85f9656291`
**Previous reviewed head:** `713a38c4d81e4888a3ec38a1db5a79afc6c2e957` (BLOCKED)
**Reviewer:** `chakravyuh-reviewer` subagent (DeepSeek V4.1 Flash 1017), a
separate read-only session. **Not a separate human or GitHub identity.**
**Verdict:** **PASS-with-non-blocking-findings**.

The reviewer confirmed the three blocking findings from the first review were
fixed: numeric network-namespace comparison, strict command exit/timeout/mount
requirements, and a clean `c7ac689` rerun with committed signature/source-input
self-checks. No blocking security, authorization, secret-exposure or false-pass
defect was found.

## Non-blocking findings and disposition

| ID | Finding | Disposition |
|---|---|---|
| NB-1 | Verification record did not name the reviewed head/delta or retain test output; `source_inputs` omitted pre-existing producers. | Fixed: verification record names the artifact commit, records the diff command/expected evidence-only files and focused/full output tails; `source_inputs` expanded to 20 files including business/evidence producers, compose files, `chakravyuh/runtime.py`, `runtime/transport.py` and `runtime/requirements.txt`; contract/plan hashes are re-checked by tests. |
| NB-2 | A failed rerun could overwrite the PASS artifact; tests did not assert verdict/trials. | Fixed: `run_and_publish` refuses to publish a non-PASS artifact; the focused suite asserts `verdict == PASS`, two PASS trials and `cleanup_verified`. |
| NB-3 | Safety-flag computation untested; `MemorySwap` and tmpfs hardening not asserted natively. | Fixed: `safety_observation` is a pure tested function; native checks now include memory swap, tmpfs `noexec/nosuid/nodev`, network membership and read-only mounts; tests cover each unsafe setting. |
| NB-4 | `timed_out` was not retained in the signed artifact. | Fixed: redacted commands retain `returncode` and `timed_out`; a test asserts both. |
| NB-5 | Failed-trial native evidence was discarded. | Partially fixed and documented: a driver command report that contains failures is retained as a FAIL observation with redacted commands; a setup failure before the driver returns remains an INCOMPLETE entry without raw command output. The limitation is stated in the V1 record and verification record. |
| NB-6 | `float()`/JSON errors could escape the JSON failure handler. | Fixed: resource parsing raises `V1Failure`; `main` also catches `KeyError`/`IndexError` and related value errors. |
| NB-7 | Documented CLI output was inexact. | Fixed: the record quotes the actual summary object, including `product_acceptance`. |
| NB-8 | Harness still entered the product image through the `chakravyuh` package. | Fixed: `chakravyuh/adversarial_v1.py` is excluded from every image context by `.dockerignore`; the record now says so. |
| NB-9 | Cleanup filter omitted the owner label. | Fixed: cleanup filters on both instance and owner labels. |

## Observations retained

- The signed artifact's image IDs are local image IDs, not registry digests.
- Local signatures and same-host evidence are not independent custody.
- Native command-process/ancestry correlation remains V2/F1 work; the V1 field
  is the container PID only.
- The external probe is supplemental; the internal lab network is the fence.
- Global image tags and `.local/<project>/` state are retained after cleanup;
  `cleanup_verified` means the owned containers and networks were removed.

## Merge decision

The reviewed head was **not merged**. The dispositions above were committed on
the same branch; the final evidence-only head requires a fresh review.
