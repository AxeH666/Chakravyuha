# Enrolled Android file evidence in ChakraView

PR #192 implements the reporting portion of component 1.3 through the existing signed incident export, scoped OperatorAPI and ChakraView Android panel. Separate reviewer consolidation_pr_review cleared runtime `d7dc514` with 29 independently passing tests, public source/tail verification and an authenticated historical UI rehearsal. Final status-only head review is retained with the PR. It adds no phone-management authority, grant endpoint, provider call or graph infrastructure. PR #191's implementation merged at `99c8af9` under [CPP-01 v1.0](../../pending_answers.md#3-december-2026--cpp-01-progression-disposition-v10). Android native qualification remains incomplete.

## What is functional

The owner signs a report registration pinning the original file registration, installation/resource/client capability, immutable APK bootstrap, separate producer keys, capture key and report key. The read-only viewer loads only the report signing key and public source keys. The download verifier uses public keys and separately pinned tails; it loads no signing, client or policy credentials. A capture process validates finite schemas and original signatures before recording a bounded, signed SQLite journal. Multiple capture writers share an append lock and capacity of 512 records. Missing required evidence, changed signatures, source rollback and contradictory byte records produce an integrity failure, not a verified effect.

A broker's verified claim requires its signed checkpoint and complete original dispatch ticket, owner/operator approvals, writer receipt, verifier proof, signed phone/control observations and the external client rows. The viewer recomputes the existing native join. Recovery references an already verified revocation. Expired-access and retired-issuer denials remain distinct from an earlier successful grant. Incomplete captures can show pending stages but cannot create a verified result. Neither report signing nor configuration relationships confer access.

`HISTORICAL_REPLAY` displays an explicit historical banner; `OFF_DEVICE_FIXTURE` never supplies a verified physical effect. `LIVE_DEVICE` labels only sufficiently recent source observations, with a 15-second display budget. Clock-blocked notes make live freshness unknown. Current access remains unknown because a report is not the tool enforcement boundary. Native observation timestamps are retained separately from capture/import times. Unsynchronized client and host clocks support no cross-device ordering or latency claim.

The existing authenticated viewer, scoped inventory, evidence links, incident download, overview and investigation views are reused. The Android file panel shows installation/resource/client identities, read capability, expected length/digest, last sampled policy revision, separate control bytes, broker-source health, native qualification and recorded response stages. Other systems, all seven rings, independent Vault and the camera report remain intact. Unobserved layer outcomes stay unknown. No new manual-response endpoint bypasses the independent broker.

## Retained native result

The [published signed report](../evidence/android-file-reporting/report.json) contains **two distinct native/control snapshots**, each with HTTP 200 and the original 4,096-byte digest, plus two configured qualification annotations. These were imported from the retained 3 December sessions. They are genuine historical observations, not a new physical run. There is no captured broker checkpoint and no file policy mutation or verified grant/revocation/recovery. Physical qualification displays **BLOCKED**, with current protection unknown. The legacy ambiguous anonymous counter is preserved and labelled. [Capture](../evidence/android-file-reporting/view.png) · [Original failures](../evidence/android-file-grant-attempts.json)

The report registration and producer signatures preserve their original provenance. Report timeline entries describe capture events; the ChakraView file projection uses the underlying observation time for native/client activity and keeps import time separately. A signed qualification annotation records an owner-configured status and source digest; it is not a native enforcement observation.

## Reproduce with existing private evidence

These commands do not contact a phone or change file authority. Use new private output paths; existing artifacts are not overwritten.

```sh
.venv/bin/python -m tools.android_file_view --directory "$FILE_VIEW" init \
  --fixture .local/android-file-grants/native --mode HISTORICAL_REPLAY
.venv/bin/python -m tools.android_file_view --directory "$FILE_VIEW" import \
  --kind native --file "$SIGNED_NATIVE_SNAPSHOT"
.venv/bin/python -m tools.android_file_view --directory "$FILE_VIEW" import \
  --kind qualification --state clock_continuity_lost --artifact "$PRIVATE_CLOCK_ARTIFACT"
.venv/bin/python -m tools.android_file_view --directory "$FILE_VIEW" export \
  --report "$PRIVATE_REPORT" --pins "$PRIVATE_PINS"
.venv/bin/python -m tools.android_file_view --directory "$FILE_VIEW" verify-export \
  --report "$PRIVATE_REPORT" --pins "$PRIVATE_PINS"
.venv/bin/python -m tools.android_file_view --directory "$FILE_VIEW" show --check
```

Use `show` without `--check` to open the authenticated historical interface; close that window to stop its owned loopback API. `--screenshot` writes a masked capture exclusively into an owner-private directory. `import-phase` accepts an actual three-request phase's ticket, receipt, before/after, client JSONL, proof and optional recovery/checkpoint references. No synthetic phase is generated by the tool. Importing actual records does not itself establish that their join passes verification.

For the published verification bundle, take the owner public key, registration and tails from the independently reviewed repository commit as trusted configuration. Do not replace them with keys or tails supplied in an untrusted downloaded report. The [public owner key](../evidence/android-file-reporting/owner-public.json), [signed registration](../evidence/android-file-reporting/registration.json) and [tails](../evidence/android-file-reporting/pins.json) contain no private keys. To use the CLI, copy these public inputs into a new private directory, converting the public-key hex to the 32-byte `owner.pub`, and set file mode 0600/directory mode 0700. `verify-export` needs only that public configuration, the report and pins. It does not need the original enrollment directory or any private signer.

## Remaining Stage 1 gates

This is the read-model/reporting portion of component 1.3. The complete two-cycle physical protocol, 100 revoked refusals, 100 exact sibling reads, both committed-revocation latency samples, recovery, negative authority, lifecycle and removal remain BLOCKED/NOT TESTED under CPP-01. The current basic join verifies three client rows, native counter deltas and the final matching request path. It does not manufacture individual phone records for the other paths or qualify all 50 requests from a batch. Complete per-request native correlation and the full protocol before closing 1.3. Camera/native management gates remain separate. Current reader/iPhone fixture certificates expire at 06:55 UTC on 3 December; a later native run must use valid reviewed trust material without restarting the existing file integration.

Stage 1 is not passed. Completing the authorized nonblocked work does not remove native qualification, custody, portability or the original thresholds. Preserve [the frozen protocol and six-stage register](ANDROID_WIRELESS_STAGE_1_PLAN.md#proposed-frozen-acceptance-protocol), and stop before Stage 4 implementation at the owner's operating-model requirements checkpoint.
