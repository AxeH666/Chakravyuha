# Router probe cleanup on a shared Docker daemon

The original router run at `ab8ec0f` passed 45 checks but failed cleanup because it
counted every container with an `io.chakravyuh.owner` label. Sixteen unrelated
containers were counted although the runner independently found all three exact
run instances empty. Those containers were not inspected or removed to make the
test pass. The original FAIL remains retained.

The probe now enumerates the exact instance IDs of its authorization and two world
fixtures. It checks containers **and networks**, records each observation, and
fails both cleanup checks if enumeration fails. It does not change routing,
authorization or cleanup permissions. Existing functional assertions remain.

Native validation at `49108a1` passed all 47 router checks plus nine control checks:

- A deliberately created stopped container and internal network were detected
  under their exact test instance; after container removal, the network alone was
  still detected. Removing that network left an empty test scope.
- A separate same-owner container and network remained throughout the full router
  suite. The container was still running with the same exact ID and PID afterward.
- Only the three router instances appeared in its cleanup report. Both additional
  control fixtures were then removed by verified exact owned IDs, and the parent
  independently rechecked all five instances empty.

The first validation wrapper incorrectly treated `router_probe.run()`'s exit-code
return as a report object. The underlying router printed a 47-check PASS, but the
wrapper failed before the after-run persistence controls and produced two JSON
objects. That collection remains INCOMPLETE, not PASS. Its signatures, both
source-bound report objects, raw hashes and cleanup were reconciled. A versioned
wrapper captured the printed report and original exit code correctly, then ran
the entire unchanged suite and all controls again. No product code changed between
those two runs. The corrected collection passed 56 checks with exact cleanup.

The 36 existing focused router unit tests also passed at `49108a1`. These native
and focused tests qualify this probe correction; no complete product acceptance,
formal benchmark or standard-Linux result is claimed. Signatures have local
embedded keys, not independently controlled custody. The earlier 436-test full
suite belongs to PR42 and is not relabeled as a PR43 full-suite run.

Evidence: `docs/evidence/router-cleanup-scope/`. The successful `native-report.json`
is the exact captured output, bound by the signed collection artifact hash. It
contains all checks, source hashes, original router report and control observations.
Failed wrapper raw output remains private. Archived harnesses retain their original
paths; they are provenance, not turnkey commands for another checkout. A normal
fresh-fixture reproduction is `.venv/bin/python -m chakravyuh.router_probe`; keep
private logs, a clean source revision and the shared native-suite lease discipline.

PR42 closure is carried here: reviewed `73af3ef`, merged `f4a2d56`, exact tree and
parents verified, remote/local feature branches and worktree removed. All private
worktree evidence was atomically archived. Its reviewer approved the bounded
availability correction and required no blocking remediation. Documentation
followups are reflected in the current helper and pressure records; historical
review text remains historical.
