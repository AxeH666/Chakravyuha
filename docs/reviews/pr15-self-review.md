# PR15 self-review — before push

- Scope: `chakravyuh/router.py`, `chakravyuh/router_lab.py`,
  `chakravyuh/router_probe.py`, `tests/test_router.py`,
  `docs/evidence/pr15-router.json`, doc updates. Base `main` @ `a3ecf1f`.
- Verified before push (at the pre-fix head `af6f092`; superseded by the
  later rounds in `docs/reviews/pr15-independent-review.md`):
  `tests.test_router` 19/19; `discover tests` 161 OK; `router_probe` PASS
  37/37; zero leftover chakravyuh-labeled containers; staged diff scanned for
  secrets (none; keys are runtime-generated into ignored `.local/`).
- Independent review of the pre-fix head `af6f092` returned BLOCKED with two
  blocking findings and eight non-blocking findings. Dispositions:

| Finding | Disposition |
|---|---|
| B1 unbounded TLS accept (silent peer stalls router and teardown) | Fixed: service now uses `runtime.transport.TLSServer` (handshake in worker under a 1s deadline, bounded workers, header bounds) — the repository's own PR12 pattern. |
| B2 bodies stripped/crashed (PUT/DELETE unread; POST dict crashed http.client; no audit record) | Fixed: bodies read for POST/PUT/DELETE, serialized via `serialize_body` (unit-tested), branch exceptions always produce a recorded decision. Integration check `routed_real_write_reaches_authorizer_policy` proves a body-carrying write reaches the authorizer's policy engine. |
| N3 decision log non-atomic/unsynchronized/unbounded/unverified | Fixed in rounds 2–4 (atomic replace, lock, bound, probe verification): lock-serialized, atomic replace, 8192-entry bound, full chain+signature verification check in the probe. |
| N4 chain link outside signature; no external anchor | Fixed in rounds 2–4 (link embedded in the signed value, owner-held checkpoint, rewind/truncation tests): link embedded in the signed value; owner-held checkpoint file; checkpoint-divergence and rewind unit tests. |
| N5 rejected CAS strands an "active" row later selectable by rollback | Fixed: history append and pointer CAS are one transaction; refusal leaves no row; unit test. |
| N6 certificate-role boundary untested | Fixed: probe adds session-cert→operator-route (403), operator-cert→workspace (403) negatives. |
| N7 concurrent check can miss the transition; denominator mislabeled | Fixed: readers run until both route versions are observed (bounded); `concurrent_reads_span_both_versions` added; denominators count all workspace requests. |
| N8 duplicate check names; container-identity claim unasserted; fixtures | Fixed: unique names; `real_shell_containers_keep_identity` verifies the exact per-instance container sets; fixtures recorded in the report. |
| O3 percent-encoding bypass | Fixed: workspace path percent-decoded before traversal validation; encoded traversal added to the hostile set. |
| O5/O6 dead fields; raw KeyError; unconditional pointer overwrite | Fixed: `previous_active`/strict CAS everywhere (first transition expects the unrouted state); malformed eligibility envelope raises `RouterFailure`; dead field removed. |
| N1 fence spans health subprocesses | Narrowed: per-world health refreshed by a background monitor outside the fence; a stale observation fails closed. Remaining window: the fence still spans the decoy/Envoy round trip (bounded 2–4 s), which can delay a concurrent revoke — recorded in `Future Work.md` (FW-18) with a revoke-during-flight cohort deferred to PR17/18. |
| N2 decoy branch budgets; observer event ceiling | Documented: real branch keeps authorizer budgets; the decoy branch is bounded by the world's own request/storage limits but has no per-principal rate budgets — deferred as FW-18. Per-request health no longer consumes decoy observer events; the 4096-event world capacity remains, worlds are disposable. |
| O1 operator separation is in-process | Documented honestly in `docs/hall-of-mirrors.md`: policy check inside one trusted process, not an isolation boundary. |
| O4 credential-leak assertion absent | Partially fixed: the probe payload check asserts no real-record leakage on the deny path; a full evidence credential scan remains with FW-18 documentation. |
| O2 no retire endpoint | Fixed: operator `POST /router/routes/retire` + probe check. |

- Failed/deferred status is not hidden: PR13's availability limitation, the
  PID-1 platform finding and full-acceptance gates remain open and are
  unaffected by this PR.
