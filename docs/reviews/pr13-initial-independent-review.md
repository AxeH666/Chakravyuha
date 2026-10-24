# Independent PR13 review — REQUEST CHANGES

Exact reviewed pushed head: `e7c4db368d0a90e49b4dbe5fe813c237a4b48d00`.
Base: `f513eaab087cf77def1693ae0cdb7bae439ad942`.
Separate review agent `/root/review_pr01`; not the implementer. GitHub owner identity is shared; this is not a separate GitHub-account approval.

## Blocking finding R1 (P1): stolen ordinary session can exhaust revocation listener

`runtime/transport.py:55-58` closes every new connection when eight workers are occupied. `runtime/session_server.py:131-136` admits an arbitrary number of five-second streams from the same valid principal into that shared pool. The operator `/revoke`, login and other users' ordinary requests share it. The new principal budgets in the authorization server do not apply to this listener.

Reproduced twice using real owned Docker/PostgreSQL/mTLS session infrastructure, without modifications to repository sources. Login user-a and user-b, establish eight `/stream` connections with the same user-a token and read an actual first frame from every stream. All eight return 200. While active, operator `/revoke`, operator health, user-b `/whoami` and a legitimate login all fail with `SSLEOFError`. The native registry still shows the attacker family `active`. This is supported stolen-credential activity, not an assumed unlimited volumetric attack. It defeats current Pressure Shield continuity/control-plane capacity requirements and regresses the shared session boundary.

Confirmed run admitted eight streams in 1178.728 ms. After waiting for their bounded lifetime to expire, operator revoke returned 200 with `registry_state=revoked`, zero active operations; the stolen token then returned 401 and user-b returned 200. Thus the failed revocation was capacity starvation, with positive controls before and after.

Correction must bound principal and aggregate stream occupancy while preserving real operator/legitimate capacity. Preserve the supported five-second stream, fresh registry checks, actual stream closure/effect accounting and durable denial evidence. Test same-principal multiple credentials, racing admissions, aggregate principals, release on errors/EOF/expiry, and actual concurrent revocation/benign requests. A larger unpartitioned worker count alone does not solve this path.

Reproduction source: `/tmp/pr13-session-capacity-probe.py`.
Confirmed report: `/tmp/pr13-session-capacity-confirmed-e7c4db3.json`.
Original run and exact original probe retained: `/tmp/pr13-session-capacity-e7c4db3.json`, `/tmp/pr13-session-capacity-initial-probe.py`. Its 300ms post-close recovery checks were too early; the confirmed run explicitly waits six seconds. Both runs reproduce the saturation failure and cleaned their owned fixtures.

## Independently observed passing evidence

- 127 unit/local-TLS/build tests: `/tmp/pr13-independent-unit-e7c4db3.txt`.
- Full native pressure/observer/recovery driver: 91 checks passed, 1000 actions in 25278.423 ms, 38/38 exact parallel legitimate responses, 2492 signed records, fresh pressure-enabled recovery with source-200/restored-403 for the same old token. `/tmp/pr13-independent-pressure-e7c4db3.json`, stderr phase trace alongside it.
- Read native fixed SQL capability/receipt fencing, scoped mTLS RPC, actual mount removal, resource cgroups, outbound absolute deadlines/DNS bounds, live quota attribution, backup policy/custody and error handling. No additional blocking finding established in these paths.
- Independently verified 85 input hashes against actual Git objects at the reviewed head, canonical signed evidence bundle against actual retained public key and report checkpoint, seven trap/eight source-network/four restored-network signatures and four backup audit signatures using actual local custody. Author final bundle independently verified too (2566 records). Actual local custody is not independent off-system custody.
- Shared author regression source maps checked against Git objects at `e271dc5581374ebf296c21d2c90837eb46310e6e`; only later mapped source difference is `chakravyuh/backup_probe.py`'s timing observer correction. Those broad legacy suites were not independently rerun in this review; the new native hostile session probes independently exercise the changed shared transport and expose the blocker despite the author 36-check session pass.
- Reconciliation: `/tmp/pr13-independent-reconciliation-e7c4db3.json`; verifier `/tmp/pr13-reconcile.py`.
- Locked documents unchanged; tracked working tree clean; remote head matches reviewed SHA. All four reviewer deployments (pressure source/fresh plus two session probes) cleaned, no owned containers remain. No tracked edits or commits.

## Limits

No complete product acceptance, either decapitation outcome, complete G11/G14/G16/G17, standard-Linux portability, off-system custody or paid DRONA evaluation established. Existing G16 20% target remains failed and unchanged. Deferred crash reconciliation/complete runtime effect integration and final controller pool topology remain open. These deferrals do not cover R1's reproduced current local failure.

Do not merge this head. Fix R1, self-review, push, then obtain independent exact-head re-review.
