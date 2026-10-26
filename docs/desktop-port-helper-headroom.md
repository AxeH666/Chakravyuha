# Desktop port-check helper startup headroom

The pressure-restore, trap and artifact runs at `ab8ec0f` failed before their full
checks because the temporary port-publication container did not start. Each
recorded three attempts with exit 128 and Docker reporting an init OOM. Those
failures remain retained; that error label alone did not identify a unique cause.

A fixed, interleaved nine-trial experiment at `0f98b2c` changed only the helper's
memory/swap setting. All three 32 MiB trials failed; all three 64 MiB and all three
128 MiB trials started and published the same 13 loopback ports. Image, user,
capability restrictions, pids limit and CPU setting were unchanged. Actual Docker
readback confirmed the settings and every exact owned container was removed.
The signed plan, individual trials, report, public key and exact experiment script
are retained in `docs/evidence/desktop-port-helper-headroom/`.

The correction gives only this short-lived port checker 64 MiB, the smallest
successful tested setting. It does not change application/decoy memory limits,
network enforcement, authorization or backup permissions. Three trials per
setting demonstrate local startup sensitivity, not universal reliability or a
unique physical OOM cause. There is no standard-Linux qualification or formal
benchmark claim.

The normal bootstrap function and affected native suites still need execution at
the committed correction before merge. The live DRONA cohort is running at a
separate frozen main revision; all new native Docker testing waits for its
verified completion and cleanup.

PR41 was independently approved at `cb4014c`, merged as `0452be4`, and its feature
branch/worktree cleanup verified. The new JSON-mode pilot passed with HTTP 200,
strict-schema acceptance, reported usage and verified worker cleanup. Three
pilot attempts remain in one ledger, with USD 0.024 reserved. Live cohort results
are pending; no full G18/G19 or product acceptance PASS is claimed.
