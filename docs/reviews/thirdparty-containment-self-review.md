# Third-party containment integration — self-review

**Author:** implementing agent. **Date:** 15 November 2026. **Branch:**
`integration/juice-shop-containment`. **Reviewed head:** `6c9b1f2` (native
cohort), documentation commit follows. This is the author's self-review, not
independent review.

## Scope

Contain a real, unmodified third-party application (OWASP Juice Shop, pinned by
image digest) that an attacker has already compromised, using only the existing
controls. No locked layer, signed schema, gate threshold, DRONA setting or
G17–G20 was changed. This is a component checkpoint; the V1 scorecard is
unchanged.

## What was run

- **Native cohort:** four attempts at `6c9b1f2`, clean tree, engine `28.4.0`,
  Compose `2.39.2-desktop.1`, cgroup v2. Three passed with 30/30 checks each,
  `AGENT_INSTANCE_TERMINATED`, trigger → verified 16.84 s / 17.03 s / 17.09 s,
  guard output reject deltas +13 / +13 / +13, sibling `/customers/a` 200 before
  and after, zero cleanup errors and zero remaining owned
  containers/networks. The fourth attempt hit a transient 5 s `docker exec`
  timeout in the unchanged `escape_lab.snapshot` and is retained.
- **Hermetic tests:** `tests.test_exhibition_thirdparty` 21/21 PASS.
- **Focused regression:** `test_guarded_target`, `test_response_broker`,
  `test_escape_registry`, `test_business`, `test_treasury`, `test_exhibition`
  50/50 PASS.
- **Full suite:** 908 tests, one pre-existing failure
  (`test_adversarial_v1…test_committed_artifact_binds_contract_and_plan`), which
  also fails on `main` at `ad5970c`; recorded in `Future Work.md`.

## Independent-review findings addressed

The first independent review of `d0319ef` returned PASS with no blocking
findings and a verification gate. The following non-blocking findings were
fixed before the final cohort:

- **Confinement evidence precision:** `_observe` now records
  `ReadonlyRootfs`, `SecurityOpt`, `CapAdd`/`CapDrop`, `Memory`, `PidsLimit`,
  `User` and `LogConfig`, and `confinement_attributes_observed` checks them from
  the live container.
- **Latent overlay conflicts:** `thirdparty_lab.enable()` fails closed unless
  the Escape Barrier is enabled and the pressure overlay is absent.
- **Transient extraction container:** the `docker create` container is labelled
  with the fixture instance so instance-filtered cleanup can find it; `chmod`
  skips symlinks.
- **Correlation-field regression:** the Treasury binding predicate is extracted
  as `treasury_bound()` and covered by hermetic tests, including the retained
  reply-only/event-only defect.
- **Clean-clone test:** the broker test creates the `.local` parent.
- **Provenance:** `run()` records the Compose version, computes
  `source_revision`/`inputs` inside the `try`, and `SOURCE` lists the session,
  authorization, resource, world, router and business modules.
- **Wording:** the `readlink` shim is described as image-specific, not
  WSL2-specific; the superseded `e3f2bc7` and `af7d7e6` passing cohorts are
  disclosed.

## Self-review checks

1. **No locked control changed.** `escape_policy.py`, `escape_registry.py`,
   `guarded_target.py`, `response_broker.py`, `response_lab.py`, `treasury.py`,
   `drona.py` and the signed schemas are untouched. `business_lab.py` gained one
   guarded overlay-ordering line and one readiness branch; the synthetic path is
   unchanged when `manifest["thirdparty"]` is absent.
2. **Confinement preserved and observed.** The overlay keeps `read_only`,
   `cap_drop: ALL`, `no-new-privileges`, non-root user, `restart: no`, owner
   labels and bounded logging. Only `pids_limit` (32 → 128) and `mem_limit`
   (128m → 256m) widen for the Node.js process; two writable paths are host bind
   mounts extracted from the same pinned image. All of these are read back from
   the live container and checked.
3. **Exact target.** `guarded_target.register(..., service="business-b")`
   observes the live guard, container and namespace. The foothold is validated
   against the engine-recorded hostname, uid/gid, shared namespace, PID 1
   command line and the absence of the guard script. The broker receives no
   caller-chosen container, image, command or Docker argument.
4. **Evidence binding.** The Treasury view signature is verified under the
   Treasury view domain; the signed `honeytoken_access` event must carry the
   foothold's own nonce and the registered family/principal/epoch with
   `out_of_scope_bytes == 0`.
5. **Approval separation.** The broker refuses to execute before the separate
   synthetic operator signature; the pre-approval state stays
   `awaiting_approval`.
6. **Native containment.** Verification requires the exact container's native
   `exited`/PID 0 state and the signed quarantine record, not a return code.
   Substitute targets (guard, sibling, sibling guard) are refused.
7. **Continuity.** The sibling guard and workload stay running; the unrelated
   `user-a` `/customers/a` workflow returns 200 with a record before and after.
8. **Redaction.** The public summary contains no tokens, container/family/
   operation IDs, nonces, evidence IDs or workstation paths. Private reports are
   mode 0600 in ignored storage with recorded SHA-256 hashes.
9. **Honest claims.** The foothold is declared, not detected; no claim about
   Juice Shop's own vulnerabilities; offline DRONA only; runner-relayed Treasury
   trigger; timeout-as-denied with native counters as proof; standard Linux
   portability NOT TESTED.
10. **Historical artifacts.** The V1/V2/V3 signed artifacts are unchanged. Their
    source-input tests now declare `business_lab.py` as a later-extended file,
    matching the existing precedent for `runtime.py`, `credential_inventory.py`,
    `drona.py` and `treasury.py`.

## Known limits

- The foothold is an injected `docker exec` probe, not a detected exploit.
- The Treasury request is runner-relayed; it is not proof that the foothold
  process opened the connection.
- Timeout is accepted as denied; the guard's nftables counters are the
  independent proof.
- DRONA is the offline fixture; zero live provider calls.
- The operator approval is a local synthetic key.
- Standard Linux portability is not tested.
- One pre-existing V1 plan-binding test failure exists on `main` and is recorded,
  not fixed here.
- One of four native attempts hit a transient 5 s `docker exec` timeout in the
  unchanged `escape_lab.snapshot`; it is retained and not counted as a pass.

## Verdict

No blocking self-review finding. Ready for independent review at the pushed
head.
