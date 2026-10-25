# Independent PR14 re-review — REQUEST CHANGES

Reviewed pushed head:`9266372e5982d5680afd0d8671d1fc5e46d1223f`.
Reviewer:`/root/review_pr14`. No tracked edits; source and remote head match.

Original findings closed by independent native observation:
- R14-01: hostile drip timed out after3027ms; stop verified after4759ms.
- R14-02: symlink rejected without contacting a reachable foreign peer; positive
  controls passed before and after.
- R14-03: controlled-agent creation refused and original decoy remained running.
  Creation-attempt label also narrows failure cleanup correctly.
138 tests independently pass, including actual inode replacement before connect.
All90 source fingerprints and510 author world signatures reconcile.

R14-04 — blocking: a compromised decoy can prevent its controlled stop simply by
changing `/ingress` permissions. `require()` calls `files.private` on the directory
that is writable/owned by the decoy, and `trap_lab.observe()` invokes `require()`
as a precondition of stop. Native chmod0777 succeeded; stop raised
`private backup path required`; exact original container remained running.
The owner restored0700 solely for test cleanup, then normal stop/remove succeeded.
Evidence:`mode-result.json`; probe:`mode_probe.py`.
Separate immutable lifecycle identity validation from mutable ingress readiness;
continue to reject unsafe ingress for requests while permitting exact owned stop.

R14-05 — readiness race (bounded, but readily correctable): native hostile suite
failed starting its third fixture because create() sees the Unix socket after
bind but before serve() chmod600. The new private-inode check correctly refuses
its transient mode. Set a restrictive umask before socket creation so it is never
briefly public; do not weaken the connection check. Failed report retained as
`faults-corrected.json`. First two fixtures cleaned; third startup failure cleanup
independently checked empty at project `chakravyuh-world-fault-caa1d807`.

No broader security-source delta was found in the fixes. EA-01 PR13 disposition
remains accepted. All four reviewer fixtures are cleaned. Do focused corrections,
unit/hostile regression and exact-head re-review; another fullworld run is not
needed solely for these local lifecycle/readiness fixes if source deltas are
explicitly attributed and prior broad proof remains preserved.
