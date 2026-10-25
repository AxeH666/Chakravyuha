# Component 26 self-review

The package calls the existing native/browser and PQC probes and the reviewed
historical scorecard; it introduces no parallel defense or provider integration.
CLI preflight/start/reset/run/verify/export uses loopback HTTPS for registered
reset, the existing role/incident/request-marker checks, fixed subprocess modules,
a private demo lease and conservative crash markers. The native child scenario
keeps its separate shared runner lease. Other direct native CLIs must still be
serialized by the owner; this is not a host-wide scheduler.

At `744e926`, 308 unit tests passed. The first native walkthrough retained FAIL
(35 true checks, then ValueError): the new CLI reset omitted X-Chakra-Request.
The API correctly refused it. All four dashboard fixtures were cleaned, PQC's
24 checks passed, and the failure pack verified while retaining FAIL_OR_UNKNOWN.
At `01ece3b`, only the client header and its regression test changed. All 309
unit tests passed; the fresh documented `demo run` passed 49 native/browser checks
and 24 PQC checks, including the real H offline scenario, stale reset refusal,
local stop, still-running remote process denied access, exact legitimate work,
failed-stop/evidence-outage visibility, exports, reset and exact owned cleanup.
No enforcement/check was weakened. Both raw runs are losslessly retained.

The fresh successful pack and exported copy both verify against the separately
retained public key. Static Chromium rendering loaded both actual screenshots
and all six evidence links without script errors. Visual inspection confirmed
seven rings/center DRONA/separate Vault, explicit UNKNOWN sources/offline status,
and distinct verified local/remote outcomes. No success video or invented data.

The signed manifest binds an exact file allowlist, run ID, source and detached
key fingerprint. The verifier checks file hashes and embedded report/producer
chains, rejects traversal, extra files, symlinks, wrong keys/IDs and acceptance
overclaims. It does not re-execute native enforcement or establish latest state,
independent custody, complete producer redaction or full acceptance. Screenshots
and owner measurements are not cryptographic proof of their visual claims.
Historical scorecard cohorts remain separate and preserve G14/G16 failures.

Secret scan: 12 exact fixture projects, 204 known private keys/credential/plaintext
values, raw/hex/base64 forms across 24 report/package surfaces; PASS. The native
browser probe separately checks synthetic credential/protected-note absence.
Private browser traces, credentials, signing keys and raw logs are excluded from
the published package. Evidence records SHA-256, source fingerprints, cleanup
and the original failure. Unit transcripts retain the three pre-existing
TemporaryDirectory ResourceWarnings; no unit test failed.

Known remaining scope: only four core packages are compared during preflight;
other setup follows uv.lock and the pinned browser instructions. A stopped owner
with live child scenario groups requires exact manual reconciliation; markers
are never silently deleted. Interactive reset remains bound to the original
registered disposable instance and cannot renew credentials or revive routes.
Pressure/network and complete Vault dashboard sources, whole-output accounting,
full scenario baseline parity, live provider, standard Linux and independent
custody remain FW work. This is a working local demonstration, not complete v1.0
acceptance. Final DeepSeek review must approve the exact pushed head before merge.
