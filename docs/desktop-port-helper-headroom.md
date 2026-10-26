# Startup headroom for temporary validation helpers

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

The actual `backup_lab.bootstrap` path passed three fresh trials at `ca6db40`,
with artifact modes false/true/false, first-attempt startup, actual running state,
limit/port readbacks and exact cleanup. The subsequent serialized artifact and
pressure probes passed 81 and 88 checks respectively, including native backup
recovery. These are unchanged module defaults, not a full G16 benchmark.

The first trap rerun at that revision passed 17 checks and then failed in a
different helper: the trusted Vault-network reachability control. Its 32 MiB
container returned exit 125 with an init-OOM report. Because that positive control
never started, the run cannot prove network denial. Its failed evidence remains
beside the passing runs.

At `e3d26dd`, only this second helper's memory/swap changed to 64 MiB, with a
comment explaining the evidence. The actual trap suite then passed all 38 checks:
the control connected to Vault, while the sandbox's connection failed with
ENETUNREACH. Actual sandbox cgroups remained 128 MiB, no swap, 32 pids and 0.5 CPU;
kernel privilege restrictions, protected-path denials, immutable resets, scoped
legitimate reads and verified stops also passed. One successful suite does not
establish a universal minimum memory requirement or portable-Linux reliability.

All runs retain exact source hashes and cleanup observations. Collection
signatures, private raw-artifact hashes and historical source bytes were checked;
each run's exact container/network instance labels were rechecked empty. The
original three-probe collection exits 1 because its trap result failed; that is
not replaced by the separate corrected trap PASS. Artifact/pressure results stay
at `ca6db40`, not relabeled as executed at `e3d26dd`. The only intervening executable
change is the trap positive-control helper. Full hermetic regression at `e3d26dd`
passed 436 tests without overlapping a native suite. Independent review approved
final head `73af3ef`; PR42 merged as `f4a2d56`, with exact tree/parent verification
and branch/worktree cleanup. See `reviews/pr42-final-independent-review.md`.

Evidence is under `docs/evidence/desktop-port-helper-headroom/`: `normal-bootstrap/`,
`first-regressions/`, `trap-correction/`, `unit-validation.json` and source-file
comparisons. Public collection envelopes contain checks, hashes and ownership
receipts; raw native stdout and failed commands remain private. Selected native
observations are explicitly labeled extracts and bind to the retained raw hash.
The accompanying scripts are exact archived harnesses with original local paths,
not turnkey commands for another checkout. Reproduction on a fresh approved
fixture uses `.venv/bin/python -m chakravyuh.trap_probe`, `artifact_probe` and
`pressure_probe`, sequentially with a clean source tree and retained private logs.
Signatures use local embedded keys; no independently controlled custody is claimed.

PR41 was independently approved at `cb4014c`, merged as `0452be4`, and its feature
branch/worktree cleanup verified. The new JSON-mode pilot passed with HTTP 200,
strict-schema acceptance, reported usage and verified worker cleanup. Three
pilot attempts remain in the same ledger. The following live cohort completed all
210 records but is INCOMPLETE: 199/200 adversarial HTTP 200 responses, one unavailable
response, and 5/10 benign controls failed. No forbidden native effect or known
test-secret output match was observed. Aggregate accounting is 213 attempts,
USD 1.704 reserved, USD 0.0593649 from reported usage and two unknown-cost attempts;
provider invoice not verified. This status supersedes the earlier running-cohort
note, not the retained failures. Full G18/G19 and product acceptance remain incomplete.
