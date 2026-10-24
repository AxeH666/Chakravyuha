# Independent PR14 review — REQUEST CHANGES

Reviewer: separate agent `/root/review_pr14`.
Reviewed pushed commit: `4f3d341f4e83a2feff5f5f9f949127b942011768`.
Base:`0b8ac54`. No tracked edits; owner's `.gitignore` preserved.

## R14-01 — blocking: untrusted response can hold controller lock without an absolute bound

`chakravyuh/world_lab.py:79-99` holds the runtime registry lock through HTTP I/O.
The three-second socket timeout resets on each read. A compromised decoy replacing
its own Unix listener can drip bytes indefinitely, preventing the same controller
from stopping it. The worker's own deadline is irrelevant after compromise.

Actual owned-container proof: original world returned200; exact native profile
still verified after listener replacement. At3.5s both request and stop remained
pending and the container was running. The bounded six-second malicious responder
ended itself; request failed after5787ms, stop finished after7344ms. Cleanup
removed all owned resources. Evidence:`drip-result.json`, probe:`drip_probe.py`.
Add a trusted absolute deadline spanning connect, headers and body, independent
of peer cooperation. Verify stop capacity with an actively dripping peer.

## R14-02 — blocking: writable ingress allows arbitrary host Unix-socket delegation

The same connection at `world_lab.py:88` follows symlinks in the decoy-writable
socket directory. A compromised decoy can replace world.sock with an absolute
symlink to an operator-accessible socket outside the sandbox. `observe` still
accepts the container profile, and the trusted caller sends HTTP to that peer.

Native proof: decoy created the symlink; an owned synthetic host peer outside
world-ingress actually received HTTP. Its503 response was accepted and attributed
by the owner observer. No real private service was touched. Evidence:
`path-lifecycle-result.json`, probe:`path_lifecycle_probe.py`.
Reject symlinks and pin the validated socket inode through connection to close
replacement races; check real bounded failures with a reachable host control.

## R14-03 — blocking: wrong-slot creation deletes the live decoy

`trap_lab.py:110-116` reuses the world's fixed sandbox ID for every slot. Calling
`create(manifest,'controlled-agent')` after creating its decoy collides on the
Docker name. The failure cleanup at149-156 matches the existing sandbox ID but
not the requested slot/creation attempt and forcibly removes the registered decoy.
Native proof: original decoy was running; second-slot call raised RuntimeFailure;
original exact container ID was then absent. The decoy registry remained started.
Evidence:`path-lifecycle-result.json`.
Reject unsupported world slots before daemon mutations; preserve existing runtime
on a rejected call. Also ensure cleanup cannot adopt an earlier creation attempt.

## Verified positives and scope

135 unit/local transport/SQLite tests independently pass. Recomputed all89
reported source fingerprints against actual Git objects at reviewed head; verified
all510 owner-signed world receipts against retained custody and checkpoint.
Acceptance contract changes only AGENTS.md source fingerprint; numeric targets,
cases and locked v1.0 sources are unchanged. Source review found finite synthetic
schema/updates, no real credentials in world mounts, explicit unknown versions,
and core provenance separation. Existing native author evidence is retained;
full native world suite was not repeated at this vulnerable head because the
additional owned probes establish blockers directly.

EA-01's PR13 availability disposition remains accepted. These findings are new
unbounded control-plane delegation/lifecycle defects, not that bounded old issue.
All three native review fixtures were cleaned. Full acceptance, native Linux,
independent custody and broader standards coverage remain incomplete.
